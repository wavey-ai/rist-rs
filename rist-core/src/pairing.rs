//! librist payload splitting and deadline-bounded pair merging.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::mpegts::{TS_PACKET_SIZE, TS_PACKET_SIZE_WITH_RS, TS_SYNC_BYTE};
use crate::ReceivedPayload;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SplitMode {
    #[default]
    Off,
    Auto,
    Half,
}

impl SplitMode {
    /// Split at a transport-stream packet boundary in auto mode. For other
    /// payloads librist falls back to a byte midpoint.
    pub fn split(self, payload: &[u8]) -> Option<(&[u8], &[u8])> {
        let midpoint = match self {
            Self::Off => return None,
            Self::Auto
                if payload.len() >= 2 * TS_PACKET_SIZE
                    && payload.len() % TS_PACKET_SIZE == 0
                    && payload[0] == TS_SYNC_BYTE =>
            {
                (payload.len() / TS_PACKET_SIZE / 2) * TS_PACKET_SIZE
            }
            Self::Auto
                if payload.len() >= 2 * TS_PACKET_SIZE_WITH_RS
                    && payload.len() % TS_PACKET_SIZE_WITH_RS == 0
                    && payload[0] == TS_SYNC_BYTE =>
            {
                (payload.len() / TS_PACKET_SIZE_WITH_RS / 2) * TS_PACKET_SIZE_WITH_RS
            }
            Self::Auto | Self::Half => payload.len() / 2,
        };
        Some(payload.split_at(midpoint))
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum MergeMode {
    #[default]
    Off,
    Pairs,
    Auto,
}

impl MergeMode {
    pub fn enabled(self, pair_split_advertised: bool) -> bool {
        self == Self::Pairs || (self == Self::Auto && pair_split_advertised)
    }
}

/// Bounded pending halves across one or more flows. Either half can arrive
/// first. A missing or mismatched half is emitted intact at its deadline.
#[derive(Debug)]
pub struct PayloadPairMerger<Flow> {
    pending: VecDeque<PendingHalf<Flow>>,
    hold: Duration,
}

#[derive(Debug)]
struct PendingHalf<Flow> {
    flow: Flow,
    packet: ReceivedPayload,
    timestamp: u32,
    received_at: Instant,
}

impl<Flow: Eq> PayloadPairMerger<Flow> {
    const MAX_PENDING_HALVES: usize = 256;

    pub fn new(hold: Duration) -> Self {
        Self {
            pending: VecDeque::new(),
            hold,
        }
    }

    /// A complete pair uses half its first wire sequence as the logical
    /// sequence, matching librist's data block.
    pub fn push(
        &mut self,
        flow: Flow,
        packet: ReceivedPayload,
        timestamp: u32,
        now: Instant,
    ) -> Option<(Flow, ReceivedPayload)> {
        if packet.duplicate {
            return None;
        }
        let partner_sequence = packet.sequence ^ 1;
        if let Some(index) = self.pending.iter().position(|half| {
            half.packet.sequence == partner_sequence
                && half.flow == flow
                && half.timestamp == timestamp
                && now.saturating_duration_since(half.received_at) <= self.hold
        }) {
            let partner = self.pending.remove(index).expect("checked pending index");
            let (flow, first, last) = if packet.sequence % 2 == 0 {
                (flow, packet, partner.packet)
            } else {
                (partner.flow, partner.packet, packet)
            };
            return Some((flow, merge_payload_pair(first, last)));
        }

        let oldest = (self.pending.len() == Self::MAX_PENDING_HALVES)
            .then(|| self.pending.pop_front())
            .flatten();
        self.pending.push_back(PendingHalf {
            flow,
            packet,
            timestamp,
            received_at: now,
        });
        oldest.map(|half| (half.flow, half.packet))
    }

    pub fn release_expired(&mut self, now: Instant) -> Option<(Flow, ReceivedPayload)> {
        if self.next_timeout().is_some_and(|deadline| now >= deadline) {
            return self
                .pending
                .pop_front()
                .map(|half| (half.flow, half.packet));
        }
        None
    }

    pub fn next_timeout(&self) -> Option<Instant> {
        self.pending
            .front()
            .and_then(|half| half.received_at.checked_add(self.hold))
    }

    /// Remove held halves for flows that are no longer active.
    pub fn retain_flows(&mut self, mut keep: impl FnMut(&Flow) -> bool) {
        self.pending.retain(|half| keep(&half.flow));
    }

    /// Transfers ownership of an unpaired half when switching to ordered
    /// output, retaining the original wire sequence and arrival time.
    pub fn pop_unpaired(&mut self) -> Option<(Flow, ReceivedPayload, u32, Instant)> {
        self.pending
            .pop_front()
            .map(|half| (half.flow, half.packet, half.timestamp, half.received_at))
    }
}

/// Combine a validated even/odd pair after matching its flow and timestamps.
pub fn merge_payload_pair(
    mut first: ReceivedPayload,
    mut last: ReceivedPayload,
) -> ReceivedPayload {
    first.payload.append(&mut last.payload);
    first.newly_missing.append(&mut last.newly_missing);
    first.sequence /= 2;
    first.recovered |= last.recovered;
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(sequence: u32, payload: &[u8]) -> ReceivedPayload {
        ReceivedPayload {
            sequence,
            payload: payload.to_vec(),
            recovered: false,
            duplicate: false,
            newly_missing: Vec::new(),
        }
    }

    #[test]
    fn auto_splits_mpegts_at_whole_packet_boundaries() {
        let mut ts = [0u8; TS_PACKET_SIZE * 7];
        ts[0] = TS_SYNC_BYTE;
        let (first, second) = SplitMode::Auto.split(&ts).unwrap();
        assert_eq!(first.len(), TS_PACKET_SIZE * 3);
        assert_eq!(second.len(), TS_PACKET_SIZE * 4);
        assert_eq!(
            SplitMode::Auto.split(b"abcde"),
            Some((&b"ab"[..], &b"cde"[..]))
        );
        assert_eq!(SplitMode::Half.split(&ts).unwrap().0.len(), ts.len() / 2);
        assert_eq!(SplitMode::Off.split(&ts), None);
    }

    #[test]
    fn pairs_require_adjacent_sequences_and_matching_source_timestamps() {
        let now = Instant::now();
        let hold = Duration::from_millis(20);
        let mut merger = PayloadPairMerger::new(hold);
        assert_eq!(merger.push(1, packet(15, b"cde"), 9, now), None);
        assert_eq!(
            merger.push(1, packet(14, b"ab"), 9, now),
            Some((1, packet(7, b"abcde")))
        );
        assert_eq!(merger.push(1, packet(16, b"a"), 10, now), None);
        assert_eq!(merger.push(1, packet(17, b"b"), 11, now), None);
        assert_eq!(merger.push(2, packet(17, b"c"), 10, now), None);
        assert_eq!(
            merger.release_expired(now + hold),
            Some((1, packet(16, b"a")))
        );
        assert_eq!(
            merger.release_expired(now + hold),
            Some((1, packet(17, b"b")))
        );
        assert_eq!(
            merger.release_expired(now + hold),
            Some((2, packet(17, b"c")))
        );
        assert_eq!(merger.release_expired(now + hold), None);
    }
}
