use rist_core::{CongestionControlMode, RecoveryConfig};
use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

const CYCLE: Duration = Duration::from_millis(5);
const MAX_DRAIN_TIME: Duration = Duration::from_millis(100);
// Native's sockets already own the kernel send queue. The caller treats
// buffered writes conservatively as backlog when their media kind is mixed.
pub(super) const ORIGINAL_BACKLOG_LIMIT: usize = 10;
const MAX_PENDING: usize = (1 << 18) - 1;

#[derive(Debug, Clone, Copy)]
pub(super) struct QueuedRetry {
    pub(super) peer: usize,
    pub(super) sequence: u32,
    pub(super) requested_at: Instant,
    unique: bool,
}

#[derive(Debug)]
pub(super) struct SentRetries<T> {
    pub(super) count: usize,
    pub(super) packets: Vec<T>,
    report_peer: Option<usize>,
}

impl<T> SentRetries<T> {
    pub(super) fn new(report_peer: Option<usize>) -> Self {
        Self {
            count: 0,
            packets: Vec::new(),
            report_peer,
        }
    }

    pub(super) fn record(&mut self, peer: usize, packet: impl FnOnce() -> T) {
        self.count += 1;
        if self.report_peer == Some(peer) {
            self.packets.push(packet());
        }
    }
}

/// The pinned sender has one retry FIFO and one successful-send quota per
/// protocol cycle, including when multiple physical peers share a sender.
#[derive(Debug, Default)]
pub(super) struct RetryCadence {
    enabled: bool,
    max_kbps: u32,
    batch_limit: usize,
    provisional: Option<(usize, u32, usize)>,
    next_cycle: Option<Instant>,
    drain_until: Option<Instant>,
    sent_this_cycle: usize,
    queue: VecDeque<QueuedRetry>,
    unique: HashSet<(usize, u32)>,
}

impl RetryCadence {
    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn set_enabled(&mut self, enabled: bool) -> bool {
        if self.enabled == enabled {
            return false;
        }
        self.enabled = enabled;
        self.queue = VecDeque::new();
        self.unique = HashSet::new();
        self.next_cycle = None;
        self.drain_until = None;
        self.sent_this_cycle = 0;
        enabled
    }

    pub(super) fn register_single(&mut self, recovery: &RecoveryConfig) {
        if self.next_cycle.is_none() {
            self.max_kbps = 0;
            self.batch_limit = 0;
        }
        self.register(recovery);
    }

    pub(super) fn register(&mut self, recovery: &RecoveryConfig) {
        self.provisional = None;
        self.update_limit(recovery);
    }

    pub(super) fn register_inherited(&mut self, peer: usize, recovery: &RecoveryConfig) {
        self.provisional = Some((peer, self.max_kbps, self.batch_limit));
        self.update_limit(recovery);
    }

    pub(super) fn register_override(&mut self, peer: usize, recovery: &RecoveryConfig) {
        if let Some((_, max_kbps, batch_limit)) =
            self.provisional.filter(|&(index, _, _)| index == peer)
        {
            self.max_kbps = max_kbps;
            self.batch_limit = batch_limit;
        }
        self.register(recovery);
    }

    pub(super) fn update_inherited(&mut self, recovery: &RecoveryConfig) {
        if let Some((_, max_kbps, batch_limit)) = self.provisional {
            self.max_kbps = max_kbps;
            self.batch_limit = batch_limit;
            self.update_limit(recovery);
        }
    }

    fn update_limit(&mut self, recovery: &RecoveryConfig) {
        let kbps = if recovery.max_bitrate == 0 {
            RecoveryConfig::default().max_bitrate
        } else {
            recovery.max_bitrate
        };
        if kbps <= self.max_kbps {
            return;
        }
        self.max_kbps = kbps;
        let raw = u128::from(kbps) * CYCLE.as_millis() / (8 * 1_400);
        let scaled = raw * 1_000 / recovery.length_max.as_millis().max(1);
        let quota = usize::try_from(scaled.max(1) * 2).unwrap_or(usize::MAX);
        self.batch_limit = self.batch_limit.max(quota);
    }

    pub(super) fn enqueue(
        &mut self,
        peer: usize,
        sequence: u32,
        now: Instant,
        congestion: CongestionControlMode,
    ) -> bool {
        self.provisional = None;
        let unique = congestion != CongestionControlMode::Off;
        if self.queue.len() == MAX_PENDING || unique && !self.unique.insert((peer, sequence)) {
            return false;
        }
        self.queue.push_back(QueuedRetry {
            peer,
            sequence,
            requested_at: now,
            unique,
        });
        true
    }

    /// Establish the protocol clock when the sender first has original media.
    /// Idle cycles need no wakeups. A later request finds the same clock grid.
    pub(super) fn observe_original(&mut self, now: Instant) {
        if self.enabled && self.next_cycle.is_none() {
            self.next_cycle = Some(now + CYCLE);
        }
    }

    pub(super) fn next_due(&self) -> Option<Instant> {
        let first = self.queue.front()?;
        let next = self.next_cycle.unwrap_or(first.requested_at + CYCLE);
        Some(cycle_at_or_after(next, first.requested_at))
    }

    pub(super) fn ready(&self, now: Instant) -> bool {
        self.next_due().is_some_and(|at| at <= now)
    }

    pub(super) fn start_cycle(&mut self, now: Instant) -> bool {
        let Some(due) = self.next_due() else {
            return false;
        };
        if self.batch_limit == 0 || now < due {
            return false;
        }
        let next = cycle_at_or_after(due, now);
        self.next_cycle = Some(if next == now { next + CYCLE } else { next });
        self.drain_until = Some(Instant::now() + MAX_DRAIN_TIME);
        self.sent_this_cycle = 0;
        true
    }

    pub(super) fn pop(&mut self) -> Option<QueuedRetry> {
        if self.sent_this_cycle >= self.batch_limit
            || self.queue.is_empty()
            || self.drain_until.is_some_and(|end| Instant::now() > end)
        {
            return None;
        }
        let retry = self.queue.pop_front()?;
        if retry.unique {
            self.unique.remove(&(retry.peer, retry.sequence));
        }
        Some(retry)
    }

    pub(super) fn sent(&mut self) {
        self.sent_this_cycle += 1;
    }

    pub(super) fn discard_peer(&mut self, peer: usize) {
        self.queue.retain(|retry| retry.peer != peer);
        self.unique.retain(|(index, _)| *index != peer);
    }
}

fn cycle_at_or_after(first: Instant, requested_at: Instant) -> Instant {
    if requested_at <= first {
        return first;
    }
    let remainder_ns = requested_at.duration_since(first).as_nanos() % CYCLE.as_nanos();
    if remainder_ns == 0 {
        requested_at
    } else {
        requested_at + Duration::from_nanos((CYCLE.as_nanos() - remainder_ns) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recovery(kbps: u32, window_ms: u64) -> RecoveryConfig {
        RecoveryConfig {
            max_bitrate: kbps,
            length_max: Duration::from_millis(window_ms),
            ..RecoveryConfig::default()
        }
    }

    #[test]
    fn quota_uses_two_as_the_floor_and_strictly_larger_peer_rates_update_it() {
        let mut cadence = RetryCadence::default();
        cadence.register(&recovery(2_000, 1_000));
        assert_eq!(cadence.batch_limit, 2);
        cadence.register(&recovery(100_000, 1_000));
        assert_eq!(cadence.batch_limit, 88);
        cadence.register(&recovery(100_000, 100));
        assert_eq!(cadence.batch_limit, 88);
        cadence.register(&recovery(200_000, 10_000));
        assert_eq!(cadence.batch_limit, 88);
        cadence.register(&recovery(200_001, 100));
        assert_eq!(cadence.batch_limit, 1_780);
    }

    #[test]
    fn first_configured_override_replaces_its_provisional_sender_defaults() {
        let mut cadence = RetryCadence::default();
        cadence.register_inherited(0, &RecoveryConfig::default());
        cadence.register_override(0, &recovery(2_000, 1_000));
        assert_eq!(cadence.batch_limit, 2);
        assert!(cadence.set_enabled(true));
        assert_eq!(cadence.batch_limit, 2);
    }

    #[test]
    fn idle_clock_has_no_deadline_and_late_service_keeps_its_phase() {
        let mut cadence = RetryCadence::default();
        cadence.set_enabled(true);
        cadence.register(&recovery(2_000, 1_000));
        let start = Instant::now();
        cadence.observe_original(start);
        assert_eq!(cadence.next_due(), None);

        let request = start + Duration::from_millis(1_002);
        cadence.enqueue(0, 7, request, CongestionControlMode::Normal);
        assert_eq!(
            cadence.next_due(),
            Some(start + Duration::from_millis(1_005))
        );
        assert!(cadence.start_cycle(start + Duration::from_millis(1_012)));
        assert_eq!(cadence.pop().unwrap().sequence, 7);
        assert_eq!(cadence.next_due(), None);

        cadence.enqueue(
            0,
            8,
            start + Duration::from_millis(1_013),
            CongestionControlMode::Normal,
        );
        assert_eq!(
            cadence.next_due(),
            Some(start + Duration::from_millis(1_015))
        );
    }

    #[test]
    fn a_cycle_is_shared_across_peers_and_only_success_consumes_quota() {
        let mut cadence = RetryCadence::default();
        cadence.set_enabled(true);
        cadence.register(&recovery(2_000, 1_000));
        let now = Instant::now();
        cadence.observe_original(now - CYCLE);
        let mode = CongestionControlMode::Normal;
        assert!(cadence.enqueue(2, 7, now, mode));
        assert!(cadence.enqueue(2, 9, now, mode));
        assert!(!cadence.enqueue(2, 7, now, mode));
        assert!(cadence.enqueue(1, 7, now, mode));
        assert!(cadence.enqueue(1, 8, now, mode));
        assert_eq!(cadence.next_due(), Some(now));
        assert!(cadence.start_cycle(now));
        let refused = cadence.pop().unwrap();
        assert_eq!((refused.peer, refused.sequence), (2, 7));
        let sent = cadence.pop().unwrap();
        assert_eq!((sent.peer, sent.sequence), (2, 9));
        cadence.sent();
        let other = cadence.pop().unwrap();
        assert_eq!((other.peer, other.sequence), (1, 7));
        cadence.sent();
        assert!(cadence.pop().is_none());
        assert_eq!(cadence.next_due(), Some(now + CYCLE));
        assert!(!cadence.start_cycle(now + Duration::from_millis(4)));
        assert!(cadence.start_cycle(now + CYCLE));
        assert_eq!(cadence.pop().unwrap().sequence, 8);
        cadence.sent();

        // A new request before the next tick waits even with quota left.
        assert!(cadence.enqueue(1, 8, now + CYCLE, CongestionControlMode::Off));
        assert!(cadence.enqueue(1, 8, now + CYCLE, CongestionControlMode::Off));
        assert!(!cadence.start_cycle(now + CYCLE));
        assert!(cadence.start_cycle(now + 2 * CYCLE));
        assert_eq!(cadence.pop().unwrap().sequence, 8);
        cadence.sent();
        assert_eq!(cadence.pop().unwrap().sequence, 8);
        cadence.sent();
        assert!(cadence.next_due().is_none());
    }
}
