use crate::advanced::{
    advanced_nacks, AdvancedControl, AdvancedHeader, AdvancedNackLoss, ADVANCED_CLOCK_HZ,
};
use crate::mpegts::{expand_null_packets, suppress_null_packets};
use crate::packet::rtcp::{
    decode_compound, decode_nacks_from_compound, encode_echo, encode_empty_receiver_report,
    encode_nack, encode_nack_chunk, encode_receiver_report, encode_sdes_cname,
    encode_sender_report, Echo, EchoKind, NackMode, ReceiverReport, RtcpPacket, SenderReport,
    MAX_NACK_PACKET_REQUESTS, MAX_NACK_RECORDS_PER_PACKET,
};
#[cfg(test)]
use crate::packet::rtp::encode_packet_with_extension;
use crate::packet::rtp::{
    encode_packet_into, encode_packet_with_extension_into, RistRtpExtension, RtpHeader, RtpPacket,
    RTP_PAYLOAD_TYPE_MPEGTS,
};
use crate::recovery::{
    receive_age_limit, NackRepeat, NackSchedule, SavedPacket, SenderHistory,
    MAX_TRACKED_HOLE_DISTANCE,
};
use crate::rtt::RttEstimator;
use crate::sequence::extend_near;
use crate::stats::{ReceiverStats, SenderStats};
use crate::time::{calculate_rtt_micros, mpegts_rtp_timestamp, ntp_now, MPEGTS_CLOCK_HZ};
use crate::{
    CongestionControlMode, MissingTracker, RecoveryConfig, RecoveryMode, RecoveryTuning, Result,
    SenderHistoryRtt, SequenceExtender, TailProbe,
};
use std::collections::VecDeque;
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

/// Receivers: the minimum gap between two NACK sends of one flow. A NACK
/// goes out at the first poll at which a hole is due (the caller's poll
/// cadence, 1 ms in the bench), not on a fixed grid; this only bounds the
/// NACK packet rate, as librist's 1 ms NACK loop does.
pub const DEFAULT_RTCP_FEEDBACK_INTERVAL: Duration = Duration::from_millis(1);
/// An echo response implying a longer round trip is ignored.
const MAX_RTT_SAMPLE_MICROS: u64 = 10_000_000;
const HISTORY_ADJUSTMENT_INTERVAL: Duration = Duration::from_millis(100);
const HISTORY_COMPACTION_INTERVAL: Duration = Duration::from_secs(1);
const HISTORY_RTT_FRESHNESS: Duration = Duration::from_secs(2);
pub const DEFAULT_RTCP_REPORT_INTERVAL: Duration = Duration::from_secs(1);
/// Echo requests every 100 ms, as librist (`RIST_PING_INTERVAL`), so both
/// ends keep a current RTT.
pub const DEFAULT_RTCP_ECHO_INTERVAL: Duration = Duration::from_millis(100);
/// NACK packets a receiver flow sends at most per feedback poll.
pub const MAX_NACK_PACKETS_PER_POLL: usize = 64;
// librist flushes a receive group before adding its 200th hole (rist-common.c:1583).
const BONDED_NACK_GROUP_SIZE: usize = 199;

enum NackWire<'a> {
    Rtcp {
        now_ntp: u64,
        echo: bool,
        cname: Option<&'a str>,
        bonded: bool,
    },
    Advanced {
        now_ntp: u64,
        control_ssrc: u32,
        media_ssrc: u32,
        sequence: &'a mut u32,
        bonded: bool,
    },
}

impl NackWire<'_> {
    fn bonded(&self) -> bool {
        match self {
            Self::Rtcp { bonded, .. } | Self::Advanced { bonded, .. } => *bonded,
        }
    }

    fn max_requests(&self) -> usize {
        if self.bonded() {
            BONDED_NACK_GROUP_SIZE
        } else {
            MAX_NACK_PACKET_REQUESTS
        }
    }

    fn prefix(&self, receiver: &SimpleReceiverCore, packet: &mut Vec<u8>) -> usize {
        packet.clear();
        if let Self::Rtcp { now_ntp, cname, .. } = self {
            receiver.encode_receiver_report_with_cname(
                *now_ntp,
                cname.unwrap_or(&receiver.cname),
                packet,
            );
        }
        packet.len()
    }

    fn encode(
        &self,
        receiver: &SimpleReceiverCore,
        missing: &[u32],
        packet: &mut Vec<u8>,
        first: bool,
        sent: usize,
    ) -> (usize, bool) {
        let missing = if self.bonded() {
            // Direct control uses one record per datagram, so a logical
            // receive group can span multiple encoded packets.
            let remaining = BONDED_NACK_GROUP_SIZE - sent % BONDED_NACK_GROUP_SIZE;
            &missing[..missing.len().min(remaining)]
        } else {
            missing
        };
        match self {
            Self::Rtcp { now_ntp, echo, .. } => {
                let count = encode_nack_chunk(
                    receiver.nack_mode,
                    receiver.flow_id,
                    missing,
                    MAX_NACK_RECORDS_PER_PACKET,
                    packet,
                );
                if *echo && first {
                    receiver.encode_echo_request(*now_ntp, packet);
                }
                (count, *echo && first)
            }
            Self::Advanced {
                now_ntp,
                control_ssrc,
                media_ssrc,
                sequence,
                ..
            } => {
                let Some(nack) = advanced_nacks(*media_ssrc, receiver.nack_mode, missing).next()
                else {
                    return (0, false);
                };
                if AdvancedControl::Nack(nack)
                    .encode_packet(**sequence, *now_ntp, *control_ssrc, packet)
                    .is_err()
                {
                    return (0, false);
                }
                let count = match nack.loss {
                    AdvancedNackLoss::Bitmask(mask) => mask.count_ones(),
                    AdvancedNackLoss::Range { additional } => additional,
                };
                (count as usize + 1, false)
            }
        }
    }

    fn sent(&mut self) {
        if let Self::Advanced { sequence, .. } = self {
            **sequence = sequence.wrapping_add(1);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryRefusal {
    Spacing,
    MaxRetries,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundPacket {
    pub sequence: u32,
    pub retry: bool,
    pub bytes: Vec<u8>,
}

/// Accounting for a proactively scheduled repair. These repairs do not use a NACK retry slot.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum ScheduledRepairKind {
    Duplicate {
        native_budget_epoch: Option<Instant>,
    },
    TailProbe,
}

/// A scheduled packet and the accounting to undo if its transport drops it.
#[doc(hidden)]
pub struct ScheduledRepair<T> {
    pub packet: T,
    pub kind: ScheduledRepairKind,
}

impl<T> ScheduledRepair<T> {
    pub(crate) fn map<U>(self, map: impl FnOnce(T) -> U) -> ScheduledRepair<U> {
        ScheduledRepair {
            packet: map(self.packet),
            kind: self.kind,
        }
    }
}

/// What a sender owes the peer for one feedback compound.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeedbackOutcome {
    /// Retransmissions of the NACKed sequences that passed the sender's
    /// checks (send these after `responses`).
    pub retries: Vec<OutboundPacket>,
    /// RTCP compounds answering echo requests: an empty receiver report,
    /// SDES and the echo response with delay 0, as librist builds them
    /// (`lr/udp.c:853-867`).
    pub responses: Vec<Vec<u8>>,
}

/// Decoded feedback for a transport that owns its retry scheduler.
pub struct FeedbackRequests<T> {
    pub sequences: Vec<u32>,
    pub responses: Vec<T>,
}

#[derive(Debug, Clone)]
pub struct SimpleSenderPeerState {
    cname: Option<String>,
    retry_slots: Vec<SenderPeerRetrySlot>,
    retry_mask: usize,
    retry_window_started: Instant,
    retry_window_bytes: u64,
    librist_bandwidth: LibristSenderBandwidth,
    rtt: RttEstimator,
    last_rtt_sample_at: Option<Instant>,
    recovery: Option<(RecoveryConfig, CongestionControlMode)>,
    /// Second copies of repairs, due at the instant given, ordered by due
    /// time (see `schedule_duplicate`).
    duplicates: VecDeque<(Instant, u32, Option<Instant>)>,
    /// When this peer last asked for a retransmission.
    last_nack_at: Option<Instant>,
    stats: SenderStats,
}

/// Duplicates waiting at most per peer; more are not scheduled.
const MAX_PENDING_DUPLICATES: usize = 4_096;

#[derive(Debug, Clone, Copy, Default)]
struct SenderPeerRetrySlot {
    sequence: u32,
    retry_count: u32,
    last_retry_at: Option<Instant>,
    last_request: Option<(Instant, u64)>,
}

#[derive(Debug, Clone, Default)]
struct RateWindow {
    started: Option<Instant>,
    bytes: u64,
    scaled_bitrate: u64,
}

impl RateWindow {
    fn observe(&mut self, now: Instant, bytes: usize, period_us: u64) {
        let Some(started) = self.started else {
            // The first call in librist establishes the sampling epoch.
            self.started = Some(now);
            return;
        };
        let elapsed = now.saturating_duration_since(started).as_micros();
        self.bytes = self.bytes.saturating_add(bytes as u64);
        if elapsed >= u128::from(period_us) {
            let bitrate = (u128::from(self.bytes) * 8_000_000) / elapsed;
            self.scaled_bitrate = (self.scaled_bitrate - self.bitrate())
                .saturating_add(u64::try_from(bitrate).unwrap_or(u64::MAX));
            self.started = Some(now);
            self.bytes = 0;
        }
    }

    fn bitrate(&self) -> u64 {
        self.scaled_bitrate / 8
    }
}

#[derive(Debug, Clone, Default)]
struct BandwidthRate {
    slow: RateWindow,
    fast: RateWindow,
}

impl BandwidthRate {
    fn observe(&mut self, now: Instant, bytes: usize) {
        self.fast.observe(now, bytes, 100_000);
        self.slow.observe(now, bytes, 1_000_000);
    }

    fn replace_pending_bytes(&mut self, before: usize, after: usize) {
        // The gate samples both windows before selecting a batch. The caller
        // charges and, if needed, corrects the bytes at that same instant.
        for rate in [&mut self.fast, &mut self.slow] {
            rate.bytes = rate
                .bytes
                .saturating_sub(before as u64)
                .saturating_add(after as u64);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct LibristSenderBandwidth {
    primary: BandwidthRate,
    repair: BandwidthRate,
}

impl LibristSenderBandwidth {
    fn allows(&mut self, now: Instant, congestion: CongestionControlMode, cap_kbps: u32) -> bool {
        self.primary.observe(now, 0);
        self.repair.observe(now, 0);
        let primary = if congestion == CongestionControlMode::Aggressive {
            &self.primary.fast
        } else {
            &self.primary.slow
        };
        let repair = if congestion == CongestionControlMode::Off {
            &self.repair.slow
        } else {
            &self.repair.fast
        };
        let cap_kbps = if cap_kbps == 0 {
            RecoveryConfig::default().max_bitrate
        } else {
            cap_kbps
        };
        primary.bitrate().saturating_add(repair.bitrate()) <= u64::from(cap_kbps) * 1000
    }
}

impl SimpleSenderPeerState {
    /// Takes back a retransmission of `sequence` that was counted but never
    /// reached the socket: its retry slot and bit-rate charge are returned,
    /// so the next NACK of it is served at once.
    fn unsend_retransmit(&mut self, sequence: u32, payload_len: usize) {
        self.retry_window_bytes = self.retry_window_bytes.saturating_sub(payload_len as u64);
        if let Some(slot) = self
            .retry_slots
            .get_mut(sequence as usize & self.retry_mask)
        {
            if slot.sequence == sequence && slot.retry_count > 0 {
                slot.retry_count -= 1;
                slot.last_retry_at = None;
            }
        }
        self.stats.record_unsent_retransmit(payload_len);
    }

    fn new(flow_id: u32, history_packets: usize) -> Self {
        let capacity = if history_packets == 0 {
            0
        } else {
            history_packets.next_power_of_two()
        };
        Self {
            cname: None,
            retry_slots: vec![SenderPeerRetrySlot::default(); capacity],
            retry_mask: capacity.saturating_sub(1),
            retry_window_started: Instant::now(),
            retry_window_bytes: 0,
            librist_bandwidth: LibristSenderBandwidth::default(),
            rtt: RttEstimator::new(),
            last_rtt_sample_at: None,
            recovery: None,
            duplicates: VecDeque::new(),
            last_nack_at: None,
            stats: SenderStats::new(flow_id),
        }
    }

    pub fn stats(&self) -> SenderStats {
        self.stats
    }

    pub fn set_cname(&mut self, cname: impl Into<String>) {
        self.cname = Some(normalized_cname(cname));
    }

    pub fn cname(&self) -> Option<&str> {
        self.cname.as_deref()
    }

    /// The peer's RTT as measured by this sender's echo requests.
    pub fn rtt(&self) -> RttEstimator {
        self.rtt
    }

    fn history_rtt(&self, now: Instant) -> Option<Duration> {
        let sampled_at = self.last_rtt_sample_at?;
        let estimate = self.rtt.for_renack()?;
        let freshness = HISTORY_RTT_FRESHNESS.max(estimate.saturating_mul(4));
        (now.saturating_duration_since(sampled_at) < freshness).then_some(estimate)
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion: CongestionControlMode,
    ) {
        self.recovery = Some((recovery, congestion));
        self.reset_bitrate_window();
    }

    /// When a duplicate repair for this peer is next due.
    pub fn next_repair_at(&self) -> Option<Instant> {
        self.duplicates.front().map(|(due, _, _)| *due)
    }

    pub fn record_send(&mut self, bytes: usize) {
        self.stats.record_send(bytes);
    }

    pub(crate) fn record_primary_bandwidth(&mut self, now: Instant, bytes: usize) {
        self.librist_bandwidth.primary.observe(now, bytes);
    }

    pub(crate) fn record_repair_bandwidth(&mut self, now: Instant, bytes: usize) {
        self.librist_bandwidth.repair.observe(now, bytes);
    }

    pub(crate) fn replace_repair_bandwidth(&mut self, prepared_bytes: usize, wire_bytes: usize) {
        self.librist_bandwidth
            .repair
            .replace_pending_bytes(prepared_bytes, wire_bytes);
    }

    /// Follows a send history that grew: retry slots are indexed like the
    /// history, so spacing and retry limits stay per sequence.
    fn grow_retry_slots(&mut self, capacity: usize) {
        if self.retry_slots.len() >= capacity || self.retry_slots.is_empty() {
            return;
        }
        let mask = capacity - 1;
        let mut slots = vec![SenderPeerRetrySlot::default(); capacity];
        for slot in self.retry_slots.drain(..) {
            if slot.last_retry_at.is_some() || slot.last_request.is_some() {
                slots[slot.sequence as usize & mask] = slot;
            }
        }
        self.retry_slots = slots;
        self.retry_mask = mask;
    }

    fn reset_bitrate_window(&mut self) {
        self.retry_window_started = Instant::now();
        self.retry_window_bytes = 0;
    }

    fn take_retry(
        &mut self,
        sequence: u32,
        now: Instant,
        minimum_spacing: Duration,
        maximum_retries: u32,
    ) -> std::result::Result<u32, RetryRefusal> {
        let Some(slot) = self.retry_slot(sequence) else {
            return Err(RetryRefusal::MaxRetries);
        };
        if slot.retry_count >= maximum_retries {
            return Err(RetryRefusal::MaxRetries);
        }
        if slot
            .last_retry_at
            .is_some_and(|last| now.saturating_duration_since(last) < minimum_spacing)
        {
            return Err(RetryRefusal::Spacing);
        }
        slot.retry_count += 1;
        slot.last_retry_at = Some(now);
        Ok(slot.retry_count)
    }

    fn retry_slot(&mut self, sequence: u32) -> Option<&mut SenderPeerRetrySlot> {
        let slot = self
            .retry_slots
            .get_mut(sequence as usize & self.retry_mask)?;
        if slot.sequence != sequence {
            *slot = SenderPeerRetrySlot {
                sequence,
                ..SenderPeerRetrySlot::default()
            };
        }
        Some(slot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedPayload {
    pub sequence: u32,
    pub recovered: bool,
    pub duplicate: bool,
    pub newly_missing: Vec<u32>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcpIntervals {
    pub feedback: Duration,
    pub report: Duration,
    pub echo: Duration,
}

impl Default for RtcpIntervals {
    fn default() -> Self {
        Self {
            feedback: DEFAULT_RTCP_FEEDBACK_INTERVAL,
            report: DEFAULT_RTCP_REPORT_INTERVAL,
            echo: DEFAULT_RTCP_ECHO_INTERVAL,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RtcpScheduler {
    intervals: RtcpIntervals,
    next_report: Option<Instant>,
    next_echo: Option<Instant>,
}

impl RtcpScheduler {
    fn new(intervals: RtcpIntervals) -> Self {
        Self {
            intervals,
            next_report: None,
            next_echo: None,
        }
    }

    fn poll_sender(&mut self, now: Instant) -> RtcpDue {
        RtcpDue {
            report: poll_due(&mut self.next_report, now, self.intervals.report),
            echo: poll_due(&mut self.next_echo, now, self.intervals.echo),
        }
    }

    fn poll_receiver_report(&mut self, now: Instant) -> bool {
        poll_due(&mut self.next_report, now, self.intervals.report)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RtcpDue {
    report: bool,
    echo: bool,
}

fn poll_due(next: &mut Option<Instant>, now: Instant, interval: Duration) -> bool {
    let Some(due) = *next else {
        *next = Some(now + interval);
        return false;
    };
    if now < due {
        return false;
    }
    if interval.is_zero() {
        *next = Some(now);
        return true;
    }
    let mut next_due = due + interval;
    while next_due <= now {
        next_due += interval;
    }
    *next = Some(next_due);
    true
}

#[derive(Debug, Clone)]
pub struct SimpleSenderCore {
    ssrc: u32,
    cname: String,
    next_sequence: u32,
    explicit_rtp_sequences: bool,
    history: SenderHistory,
    advanced_history_limit: Option<usize>,
    listener_history_minimum: Duration,
    listener_history_maximum: Duration,
    history_managed_by_peers: bool,
    next_history_adjustment: Option<Instant>,
    next_history_compaction: Option<Instant>,
    null_packet_suppression: bool,
    rtcp: RtcpScheduler,
    sender_report_clock: Option<fn() -> u64>,
    stats: SenderStats,
    recovery: RecoveryConfig,
    congestion_control: CongestionControlMode,
    tuning: RecoveryTuning,
    recovery_state: SimpleSenderPeerState,
    tail: TailProbeState,
    /// The last packet when the history is disabled (zero packets).
    scratch: Vec<u8>,
    /// The first data packet was sent (and its copy scheduled).
    first_sent: bool,
}

/// What the tail-loss probe (B4) knows about the data sent.
#[derive(Debug, Clone, Copy, Default)]
struct TailProbeState {
    last_sent_at: Option<Instant>,
    last_sequence: u32,
    /// Probes of the last packet so far (at most TAIL_PROBES_PER_TAIL) and
    /// when the latest went out; reset by the next data packet.
    probes: u32,
    last_probe_at: Option<Instant>,
    /// Smoothed gap between data packets (1/16), in microseconds: the
    /// mean, pauses between bursts included.
    gap_micros: f64,
    /// Smoothed gap inside a burst (1/8): of the gaps no longer than the
    /// mean only. Both start at the first gap.
    burst_gap_micros: f64,
    gaps_seen: bool,
    /// Probe allowance: tail_probe_max_per_mille per data packet, capped.
    tokens: f64,
}

/// The probe allowance saved up at most (probes in a row).
const TAIL_PROBE_MAX_TOKENS: f64 = 4.0;
const TAIL_PROBE_MIN_IDLE: Duration = Duration::from_millis(2);
/// Probes of one tail while the sender stays idle: at idle, 2 x idle and
/// 4 x idle after the last packet. A short outage that swallows the first
/// probe (and the frame's tail) is usually over by the third.
const TAIL_PROBES_PER_TAIL: u32 = 3;

impl TailProbeState {
    fn on_send(&mut self, sequence: u32, now: Instant, per_mille: u32) {
        if let Some(last) = self.last_sent_at {
            let gap = now.saturating_duration_since(last).as_micros() as f64;
            if !self.gaps_seen {
                self.gaps_seen = true;
                self.gap_micros = gap;
                self.burst_gap_micros = gap;
            } else {
                if gap <= self.gap_micros {
                    self.burst_gap_micros += (gap - self.burst_gap_micros) / 8.0;
                }
                self.gap_micros += (gap - self.gap_micros) / 16.0;
            }
        }
        self.last_sent_at = Some(now);
        self.last_sequence = sequence;
        self.probes = 0;
        self.last_probe_at = None;
        self.tokens = (self.tokens + f64::from(per_mille) / 1_000.0).min(TAIL_PROBE_MAX_TOKENS);
    }

    /// The idle time after which the last packet is probed: a few usual
    /// gaps inside a burst, at least 2 ms. Bursts of n packets every T
    /// have a mean gap of about T / n, so a few mean gaps would exceed T
    /// for small n (low-rate video, audio) and the next burst would always
    /// come first; the gaps inside a burst are the ones no longer than the
    /// mean. A sender that never pauses (CBR) has every gap near the mean
    /// and never reaches it.
    fn idle(&self) -> Duration {
        Duration::from_micros((4.0 * self.burst_gap_micros) as u64).max(TAIL_PROBE_MIN_IDLE)
    }

    /// When the next probe of the last packet is due, sent at `last_sent`:
    /// `idle` after it, then twice the time since the previous probe's
    /// schedule (idle x 2^k after the last packet when polled on time;
    /// spaced from the actual probe when polled late).
    fn next_probe_at(&self, last_sent: Instant) -> Option<Instant> {
        if self.probes >= TAIL_PROBES_PER_TAIL {
            return None;
        }
        let idle = self.idle();
        Some(match (self.probes, self.last_probe_at) {
            (0, _) | (_, None) => last_sent + idle,
            (probes, Some(at)) => at + idle.saturating_mul(1 << (probes - 1).min(16)),
        })
    }

    fn probe_taken(&mut self, now: Instant) {
        self.probes += 1;
        self.last_probe_at = Some(now);
    }
}

/// An original may use an egress clock while the saved RTP packet keeps
/// the source clock for repair. Restore the header when the send completes.
struct OriginalRtpTimestamp<'a> {
    packet: &'a mut [u8],
    source: [u8; 4],
}

impl<'a> OriginalRtpTimestamp<'a> {
    fn new(packet: &'a mut [u8], timestamp: u32) -> Self {
        let source = packet[4..8].try_into().expect("encoded RTP timestamp");
        packet[4..8].copy_from_slice(&timestamp.to_be_bytes());
        Self { packet, source }
    }
}

impl Drop for OriginalRtpTimestamp<'_> {
    fn drop(&mut self) {
        self.packet[4..8].copy_from_slice(&self.source);
    }
}

pub(crate) fn with_original_rtp_timestamp<R>(
    packet: &mut [u8],
    timestamp: Option<u64>,
    send: impl FnOnce(&[u8]) -> R,
) -> R {
    if let Some(timestamp) = timestamp {
        let original = OriginalRtpTimestamp::new(packet, mpegts_rtp_timestamp(timestamp));
        send(original.packet)
    } else {
        send(packet)
    }
}

/// Shared RTP media available while a bonded sender transmits its original.
pub struct SimplePeerPayload<'a>(&'a mut [u8]);

impl SimplePeerPayload<'_> {
    /// Give one path the original's wire bytes with its optional egress timestamp.
    pub fn with_original_timestamp<R>(
        &mut self,
        timestamp: Option<u64>,
        send: impl FnOnce(&[u8]) -> R,
    ) -> R {
        with_original_rtp_timestamp(self.0, timestamp, send)
    }
}

impl SimpleSenderCore {
    /// A sender with flow id `ssrc`. The least significant bit marks
    /// retransmissions on the wire, so it is cleared (as librist does with
    /// `flow_id &= ~1`): an odd value would make every original look like a
    /// repair to the receiver.
    pub fn new(ssrc: u32, history_packets: usize) -> Self {
        let ssrc = ssrc & !1;
        Self {
            ssrc,
            cname: "rust".to_string(),
            next_sequence: 0,
            explicit_rtp_sequences: false,
            history: SenderHistory::new(history_packets),
            advanced_history_limit: None,
            null_packet_suppression: false,
            rtcp: RtcpScheduler::new(RtcpIntervals::default()),
            sender_report_clock: None,
            stats: SenderStats::new(ssrc),
            recovery: RecoveryConfig::default(),
            congestion_control: CongestionControlMode::default(),
            tuning: RecoveryTuning::default(),
            recovery_state: SimpleSenderPeerState::new(ssrc, history_packets),
            tail: TailProbeState::default(),
            scratch: Vec::new(),
            listener_history_minimum: Duration::ZERO,
            listener_history_maximum: Duration::ZERO,
            history_managed_by_peers: false,
            next_history_adjustment: None,
            next_history_compaction: None,
            first_sent: false,
        }
        .with_history_retention()
    }

    pub fn with_cname(mut self, cname: impl Into<String>) -> Self {
        self.set_cname(cname);
        self
    }

    pub fn set_cname(&mut self, cname: impl Into<String>) {
        self.cname = normalized_cname(cname);
    }

    pub fn cname(&self) -> &str {
        &self.cname
    }

    pub fn with_rtcp_intervals(mut self, intervals: RtcpIntervals) -> Self {
        self.rtcp = RtcpScheduler::new(intervals);
        self
    }

    pub fn with_null_packet_suppression(mut self, enabled: bool) -> Self {
        self.null_packet_suppression = enabled;
        self
    }

    pub fn with_recovery_config(
        mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) -> Self {
        self.set_recovery_config(recovery, congestion_control);
        self
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        self.recovery = recovery;
        self.congestion_control = congestion_control;
        self.recovery_state.reset_bitrate_window();
        self.apply_history_retention();
    }

    pub fn with_recovery_tuning(mut self, tuning: RecoveryTuning) -> Self {
        self.set_recovery_tuning(tuning);
        self
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        self.tuning = tuning;
        self.apply_history_retention();
    }

    pub fn recovery_tuning(&self) -> RecoveryTuning {
        self.tuning
    }

    /// Recovery settings used by this sender or by a peer sharing its history.
    pub fn send_recovery_settings<'a>(
        &'a self,
        peer: Option<&'a SimpleSenderPeerState>,
    ) -> (&'a RecoveryConfig, CongestionControlMode) {
        peer.and_then(|peer| peer.recovery.as_ref()).map_or(
            (&self.recovery, self.congestion_control),
            |(config, mode)| (config, *mode),
        )
    }

    /// Packets currently addressable in the send history (it grows with
    /// [`RecoveryTuning::history_by_time`]).
    pub fn history_capacity(&self) -> usize {
        self.history.capacity()
    }

    pub(crate) fn recovery_offer_ms(&self, peer: Option<&SimpleSenderPeerState>) -> u16 {
        if self.history_capacity() == 0 {
            return 0;
        }
        let recovery = peer
            .and_then(|state| state.recovery.as_ref())
            .map_or(&self.recovery, |(recovery, _)| recovery);
        if recovery.mode == RecoveryMode::Disabled {
            return 0;
        }
        let age = history_retention(recovery, SenderHistoryRtt::ConfiguredMinimum, None);
        u16::try_from(age.as_millis()).unwrap_or(u16::MAX)
    }

    pub(crate) fn librist_buffer_offer_target_ms(
        &self,
        previous_ms: u64,
        recovery: Option<&RecoveryConfig>,
    ) -> u64 {
        const LIBRIST_TICKS_PER_MS: u32 = 4_294_967;
        let recovery = recovery.unwrap_or(&self.recovery);
        let buffer_ms = u32::try_from(recovery.length_max.as_millis()).unwrap_or(u32::MAX);
        let rtt_ms =
            u32::try_from(librist_history_rtt_floor(recovery).as_millis()).unwrap_or(u32::MAX);
        let two_rtts_ticks = rtt_ms.wrapping_mul(LIBRIST_TICKS_PER_MS).wrapping_mul(2);
        // C compares the tick-scaled RTT against the previous millisecond
        // target using uint32_t arithmetic, then writes milliseconds.
        if u64::from(buffer_ms.wrapping_add(two_rtts_ticks)) > previous_ms {
            u64::from(buffer_ms) + u64::from(two_rtts_ticks / LIBRIST_TICKS_PER_MS)
        } else {
            previous_ms
        }
    }

    pub(crate) fn set_advanced_history_limit(&mut self, packets: usize) {
        self.advanced_history_limit = Some(packets);
        self.apply_history_retention();
    }

    pub(crate) fn saved_packet(&self, sequence: u32) -> Option<&SavedPacket> {
        self.history.get(sequence)
    }

    fn with_history_retention(mut self) -> Self {
        self.apply_history_retention();
        self
    }

    fn apply_history_retention(&mut self) {
        self.next_history_adjustment = None;
        let policy = self.tuning.sender_history_rtt;
        let listener = if policy == SenderHistoryRtt::ConfiguredMinimum {
            self.listener_history_minimum
        } else {
            self.listener_history_maximum
        };
        self.set_history_retention(
            history_retention(&self.recovery, policy, None).max(listener),
            policy == SenderHistoryRtt::ConfiguredMinimum,
        );
    }

    fn set_history_retention(&mut self, retention: Duration, librist_expiry: bool) {
        let retention = if self.tuning.history_by_time {
            retention
        } else {
            Duration::ZERO
        };
        let limit = self.advanced_history_limit.unwrap_or_else(|| {
            self.tuning
                .max_history_packets
                .min(crate::recovery::MAX_ADDRESSABLE_HISTORY)
        });
        if librist_expiry {
            self.history.set_librist_retention(retention, limit);
        } else {
            self.history.set_retention_limit(retention, limit);
        }
    }

    /// Reserve history for a configured listener before its first peer is admitted.
    pub fn extend_history_for_listener(&mut self, recovery: &RecoveryConfig) {
        self.listener_history_minimum = self.listener_history_minimum.max(history_retention(
            recovery,
            SenderHistoryRtt::ConfiguredMinimum,
            None,
        ));
        self.listener_history_maximum = self.listener_history_maximum.max(history_retention(
            recovery,
            SenderHistoryRtt::ConfiguredMaximum,
            None,
        ));
        self.apply_history_retention();
    }

    /// Refresh on the next send after adding, replacing, or reconfiguring a peer.
    pub fn peer_history_changed(&mut self) {
        self.next_history_adjustment = None;
    }

    /// Refresh a shared sender history for its configured or admitted
    /// physical peers. The largest required window protects every path.
    pub fn refresh_history_for_peers<'a>(
        &mut self,
        now: Instant,
        peers: impl Iterator<Item = &'a SimpleSenderPeerState>,
    ) {
        self.history_managed_by_peers = true;
        if !self.history_adjustment_due(now) {
            return;
        }
        let policy = self.tuning.sender_history_rtt;
        let retention = peers
            .map(|peer| {
                let recovery = peer
                    .recovery
                    .as_ref()
                    .map_or(&self.recovery, |(recovery, _)| recovery);
                history_retention(recovery, policy, peer.history_rtt(now))
            })
            .max()
            .unwrap_or_else(|| {
                history_retention(&self.recovery, policy, self.recovery_state.history_rtt(now))
            });
        let listener = if policy == SenderHistoryRtt::ConfiguredMaximum {
            self.listener_history_maximum
        } else {
            self.listener_history_minimum
        };
        self.update_history(
            retention.max(listener),
            policy == SenderHistoryRtt::ConfiguredMinimum,
            now,
        );
    }

    pub(crate) fn refresh_history_to_session_offer(&mut self, now: Instant, retention: Duration) {
        self.history_managed_by_peers = true;
        if self.tuning.history_by_time
            && (self.history.retention() != retention || self.history_adjustment_due(now))
        {
            self.update_history(retention, true, now);
        }
    }

    fn history_adjustment_due(&self, now: Instant) -> bool {
        self.tuning.history_by_time && self.next_history_adjustment.map_or(true, |at| now >= at)
    }

    fn update_history(&mut self, retention: Duration, librist_expiry: bool, now: Instant) {
        self.set_history_retention(retention, librist_expiry);
        self.next_history_adjustment = now.checked_add(HISTORY_ADJUSTMENT_INTERVAL);
        if self.next_history_compaction.map_or(true, |at| now >= at) {
            self.history.compact(now);
            self.next_history_compaction = now.checked_add(HISTORY_COMPACTION_INTERVAL);
        }
    }

    pub fn enable_null_packet_suppression(&mut self) {
        self.null_packet_suppression = true;
    }

    pub fn disable_null_packet_suppression(&mut self) {
        self.null_packet_suppression = false;
    }

    pub fn null_packet_suppression_enabled(&self) -> bool {
        self.null_packet_suppression
    }

    pub fn send_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> OutboundPacket {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.send_payload_with_sequence(sequence, payload, ntp_timestamp, now)
    }

    pub fn send_payload_with_sequence(
        &mut self,
        sequence: u32,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> OutboundPacket {
        if sequence.wrapping_sub(self.next_sequence) < (1 << 31) {
            self.next_sequence = sequence.wrapping_add(1);
        }
        self.store_payload(sequence, payload, ntp_timestamp, now, None);
        OutboundPacket {
            sequence,
            retry: false,
            bytes: self.stored_packet(sequence).to_vec(),
        }
    }

    /// [`Self::send_payload`] without an owned copy: the RTP packet is
    /// encoded once, straight into its send-history slot (whose buffer is
    /// reused), and `send` gets the sequence and those bytes. Nothing is
    /// allocated once the history is warm.
    pub fn send_payload_with<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        send: impl FnOnce(u32, &[u8]) -> R,
    ) -> R {
        self.send_payload_with_rtp_sequence(payload, ntp_timestamp, now, None, send)
    }

    /// Optionally writes a caller-provided RTP sequence without advancing
    /// the automatic sequence counter, like `RIST_DATA_FLAGS_USE_SEQ`.
    pub fn send_payload_with_rtp_sequence<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        send: impl FnOnce(u32, &[u8]) -> R,
    ) -> R {
        self.send_payload_with_original_timestamp(payload, ntp_timestamp, None, now, sequence, send)
    }

    /// Override the original's wire clock while keeping the source time in the repair history.
    pub fn send_payload_with_original_timestamp<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        original_timestamp: Option<u64>,
        now: Instant,
        sequence: Option<u16>,
        send: impl FnOnce(u32, &[u8]) -> R,
    ) -> R {
        self.send_payload_with_wire_timestamp(
            payload,
            ntp_timestamp,
            original_timestamp,
            now,
            sequence,
            None,
            send,
        )
    }

    /// Store one source timestamp and share the RTP packet across original sends.
    pub fn prepare_payload_with_rtp_sequence<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        send: impl FnOnce(u32, SimplePeerPayload<'_>) -> R,
    ) -> R {
        self.prepare_payload_with_writable_rtp(
            payload,
            ntp_timestamp,
            now,
            sequence,
            None,
            |sequence, packet| send(sequence, SimplePeerPayload(packet)),
        )
    }

    pub(crate) fn send_payload_with_rtp_sequence_and_source_port<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(u32, &[u8]) -> R,
    ) -> R {
        self.send_payload_with_wire_timestamp(
            payload,
            ntp_timestamp,
            None,
            now,
            sequence,
            source_port,
            send,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_payload_with_wire_timestamp<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        original_timestamp: Option<u64>,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(u32, &[u8]) -> R,
    ) -> R {
        self.prepare_payload_with_writable_rtp(
            payload,
            ntp_timestamp,
            now,
            sequence,
            source_port,
            |sequence, packet| {
                with_original_rtp_timestamp(packet, original_timestamp, |bytes| {
                    send(sequence, bytes)
                })
            },
        )
    }

    pub(crate) fn prepare_payload_with_writable_rtp<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(u32, &mut [u8]) -> R,
    ) -> R {
        let sequence = if let Some(sequence) = sequence {
            self.explicit_rtp_sequences = true;
            self.tail.last_sent_at.map_or(u32::from(sequence), |_| {
                extend_near(self.tail.last_sequence, sequence)
            })
        } else {
            let sequence = self.next_sequence;
            self.next_sequence = self.next_sequence.wrapping_add(1);
            sequence
        };
        self.store_payload(sequence, payload, ntp_timestamp, now, source_port);
        let packet = match self.history.get_mut(sequence) {
            Some(stored) => &mut stored.payload,
            None => &mut self.scratch,
        };
        send(sequence, packet)
    }

    /// Encodes the RTP packet into the history (or the scratch buffer when
    /// the history is disabled) and records the send.
    fn store_payload(
        &mut self,
        sequence: u32,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        source_port: Option<NonZeroU16>,
    ) {
        if !self.history_managed_by_peers && self.history_adjustment_due(now) {
            let policy = self.tuning.sender_history_rtt;
            let retention =
                history_retention(&self.recovery, policy, self.recovery_state.history_rtt(now));
            let listener = if policy == SenderHistoryRtt::ConfiguredMinimum {
                self.listener_history_minimum
            } else {
                self.listener_history_maximum
            };
            self.update_history(
                retention.max(listener),
                policy == SenderHistoryRtt::ConfiguredMinimum,
                now,
            );
        }
        let header = RtpHeader::new_mpegts(
            sequence as u16,
            mpegts_rtp_timestamp(ntp_timestamp),
            self.ssrc,
        );
        let suppress = self.null_packet_suppression;
        let len = match self.history.insert_with_media_metadata(
            sequence,
            now,
            ntp_timestamp,
            source_port,
            |out| encode_payload_into(suppress, header, payload, out),
        ) {
            Some(stored) => stored.payload_len,
            None => {
                self.scratch.clear();
                encode_payload_into(suppress, header, payload, &mut self.scratch);
                self.scratch.len()
            }
        };
        self.stats.record_send(len);
        if !self.first_sent {
            self.first_sent = true;
            self.duplicate_first_packet(sequence, now);
        }
        self.tail
            .on_send(sequence, now, self.tuning.tail_probe_max_per_mille);
    }

    /// A sender whose first packet is not copied (tests of the other
    /// repairs).
    #[cfg(test)]
    pub(crate) fn without_startup_copy(mut self) -> Self {
        self.first_sent = true;
        self
    }

    /// The first data packet of a flow goes out again `duplicate_gap`
    /// later and once more `first_packet_late_copy` later (with
    /// `duplicate_late_repairs`): a receiver cannot NACK what precedes the
    /// first packet it gets, and the late copy survives a loss burst that
    /// takes the first packets and the first copy. The copies are marked as
    /// retransmissions; a receiver that has the original drops them as
    /// duplicates (and an ordered buffer takes a duplicate of its first
    /// payload as the start of the stream).
    fn duplicate_first_packet(&mut self, sequence: u32, now: Instant) {
        if !self.tuning.duplicate_late_repairs
            || self.recovery.mode == RecoveryMode::Disabled
            || self.history.get(sequence).is_none()
        {
            return;
        }
        let queue = &mut self.recovery_state.duplicates;
        schedule_duplicate(queue, now + self.tuning.duplicate_gap, sequence, None);
        if self.tuning.first_packet_late_copy > self.tuning.duplicate_gap {
            schedule_duplicate(
                queue,
                now + self.tuning.first_packet_late_copy,
                sequence,
                None,
            );
        }
    }

    /// The packet [`Self::store_payload`] just stored for `sequence`.
    fn stored_packet(&self, sequence: u32) -> &[u8] {
        match self.history.get(sequence) {
            Some(stored) => &stored.payload,
            None => &self.scratch,
        }
    }

    pub fn retransmit(&mut self, sequences: &[u32]) -> Vec<OutboundPacket> {
        self.retransmit_at(sequences, Instant::now())
    }

    pub fn retransmit_at(&mut self, sequences: &[u32], now: Instant) -> Vec<OutboundPacket> {
        let packets = self.retransmit_mapped_at(sequences, now, retry_packet);
        if self.tuning.librist_bandwidth {
            for packet in &packets {
                self.recovery_state
                    .record_repair_bandwidth(now, packet.bytes.len());
            }
        }
        packets
    }

    pub(crate) fn retransmit_mapped_at<T>(
        &mut self,
        sequences: &[u32],
        now: Instant,
        materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Vec<T> {
        let (context, state) = self.split();
        context.retransmit(sequences, now, state, materialize)
    }

    /// Service an admitted retry using the request's queue age.
    pub fn retransmit_queued_at(
        &mut self,
        sequence: u32,
        requested_at: Instant,
        now: Instant,
    ) -> Option<OutboundPacket> {
        let packet = self.retransmit_queued_mapped_at(sequence, requested_at, now, retry_packet)?;
        if self.tuning.librist_bandwidth {
            self.recovery_state
                .record_repair_bandwidth(now, packet.bytes.len());
        }
        Some(packet)
    }

    pub(crate) fn retransmit_queued_mapped_at<T>(
        &mut self,
        sequence: u32,
        requested_at: Instant,
        now: Instant,
        materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Option<T> {
        let (context, state) = self.split();
        context.retransmit_queued(sequence, requested_at, now, state, materialize)
    }

    /// Repairs the sender sends on its own, due at `now`: second copies of
    /// late repairs ([`RecoveryTuning::duplicate_late_repairs`]). Send them
    /// like retransmissions. Call this from the caller's poll; see
    /// [`Self::next_repair_at`].
    pub fn poll_repairs_at(&mut self, now: Instant) -> Vec<OutboundPacket> {
        self.poll_repairs_limited_at(now, usize::MAX)
    }

    /// [`Self::poll_repairs_at`], at most `limit` repairs (the room left in
    /// the caller's send queue). The rest stay due and uncounted: poll
    /// again once there is room, or drop them with
    /// [`Self::discard_due_repairs_at`] when the socket would block.
    pub fn poll_repairs_limited_at(&mut self, now: Instant, limit: usize) -> Vec<OutboundPacket> {
        self.poll_scheduled_repairs_limited_at(now, limit)
            .into_iter()
            .map(|repair| repair.packet)
            .collect()
    }

    #[doc(hidden)]
    pub fn poll_scheduled_repairs_limited_at(
        &mut self,
        now: Instant,
        limit: usize,
    ) -> Vec<ScheduledRepair<OutboundPacket>> {
        let packets = self.poll_repairs_mapped_at(now, limit, retry_packet);
        if self.tuning.librist_bandwidth {
            for repair in &packets {
                self.recovery_state
                    .record_repair_bandwidth(now, repair.packet.bytes.len());
            }
        }
        packets
    }

    pub(crate) fn poll_repairs_mapped_at<T>(
        &mut self,
        now: Instant,
        limit: usize,
        mut materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Vec<ScheduledRepair<T>> {
        let mut out = Vec::new();
        due_duplicates(
            &self.history,
            now,
            &mut self.recovery_state,
            &mut out,
            limit,
            self.tuning
                .librist_bandwidth
                .then_some((self.congestion_control, self.recovery.max_bitrate)),
            &mut materialize,
        );
        if out.len() < limit && self.tail_probe_at().is_some_and(|at| at <= now) {
            self.send_tail_probe(now, &mut out, materialize);
        }
        out
    }

    /// Drops the repairs due at `now` without sending them, for a caller
    /// whose socket would block with its send queue full: they are counted
    /// in `repairs_dropped_queue_full`, not as retransmissions, and the
    /// schedule moves on (a due tail probe counts as taken). Returns the
    /// repairs dropped.
    pub fn discard_due_repairs_at(&mut self, now: Instant) -> usize {
        let mut dropped = discard_due_duplicates(&self.history, now, &mut self.recovery_state);
        if self.tail_probe_at().is_some_and(|at| at <= now) {
            self.tail.probe_taken(now);
            self.recovery_state.stats.repairs_dropped_queue_full += 1;
            dropped += 1;
        }
        dropped
    }

    /// Takes back the retransmission of `sequence` (from
    /// [`Self::retransmit_at`] or a feedback outcome) when it could not be
    /// sent because the socket would block with the send queue full: it
    /// leaves `retransmitted_packets` for `repairs_dropped_queue_full`, and
    /// the sequence's retry spacing is cleared so the receiver's next NACK
    /// of it is served.
    pub fn retransmit_not_sent(&mut self, sequence: u32) {
        self.retransmit_not_sent_with_wire_bytes(sequence, None);
    }

    pub(crate) fn retransmit_not_sent_with_wire_bytes(
        &mut self,
        sequence: u32,
        wire_bytes: Option<usize>,
    ) {
        let saved = self.history.get(sequence);
        let payload_len = saved.map_or(0, |packet| packet.payload_len);
        self.recovery_state.unsend_retransmit(sequence, payload_len);
        if self.tuning.librist_bandwidth {
            self.recovery_state.replace_repair_bandwidth(
                wire_bytes.unwrap_or_else(|| saved.map_or(0, |packet| packet.payload.len())),
                0,
            );
        }
    }

    /// [`Self::retransmit_not_sent`] for one peer of a multi-peer sender.
    pub fn retransmit_not_sent_for_peer(&self, state: &mut SimpleSenderPeerState, sequence: u32) {
        self.retransmit_not_sent_for_peer_with_wire_bytes(state, sequence, None);
    }

    pub(crate) fn retransmit_not_sent_for_peer_with_wire_bytes(
        &self,
        state: &mut SimpleSenderPeerState,
        sequence: u32,
        wire_bytes: Option<usize>,
    ) {
        let saved = self.history.get(sequence);
        let payload_len = saved.map_or(0, |packet| packet.payload_len);
        state.unsend_retransmit(sequence, payload_len);
        if self.tuning.librist_bandwidth {
            state.replace_repair_bandwidth(
                wire_bytes.unwrap_or_else(|| saved.map_or(0, |packet| packet.payload.len())),
                0,
            );
        }
    }

    #[doc(hidden)]
    pub fn scheduled_repair_not_sent(
        &mut self,
        sequence: u32,
        wire_bytes: usize,
        kind: ScheduledRepairKind,
    ) {
        if matches!(kind, ScheduledRepairKind::TailProbe) {
            self.tail.tokens += 1.0;
        }
        unsend_scheduled_repair(
            &self.history,
            &mut self.recovery_state,
            self.tuning.librist_bandwidth,
            sequence,
            wire_bytes,
            kind,
        );
    }

    #[doc(hidden)]
    pub fn scheduled_repair_not_sent_for_peer(
        &self,
        state: &mut SimpleSenderPeerState,
        sequence: u32,
        wire_bytes: usize,
        kind: ScheduledRepairKind,
    ) {
        unsend_scheduled_repair(
            &self.history,
            state,
            self.tuning.librist_bandwidth,
            sequence,
            wire_bytes,
            kind,
        );
    }

    /// Record a sent RTCP datagram on Simple's sender feedback path.
    pub fn record_control_bandwidth(&mut self, now: Instant, bytes: usize) {
        if self.tuning.librist_bandwidth {
            self.recovery_state.record_primary_bandwidth(now, bytes);
        }
    }

    pub(crate) fn record_repair_bandwidth(&mut self, now: Instant, bytes: usize) {
        if self.tuning.librist_bandwidth {
            self.recovery_state.record_repair_bandwidth(now, bytes);
        }
    }

    /// Record per-peer sender RTCP bandwidth on the separate Simple control path.
    pub fn record_control_bandwidth_for_peer(
        &self,
        state: &mut SimpleSenderPeerState,
        now: Instant,
        bytes: usize,
    ) {
        if self.tuning.librist_bandwidth {
            state.record_primary_bandwidth(now, bytes);
        }
    }

    /// When the tail-loss probe (B4) of the last data packet is due, if one
    /// is armed: `RecoveryTuning::tail_probe` On, or Auto within
    /// `tail_probe_loss_window` of the last NACK; fewer than
    /// `TAIL_PROBES_PER_TAIL` probes since the last data packet; and the
    /// probe allowance (`tail_probe_max_per_mille` of the data packets)
    /// has room. Single-peer senders only.
    fn tail_probe_at(&self) -> Option<Instant> {
        let last_sent = self.tail.last_sent_at?;
        // Nothing is known about the stream's gaps before its second packet.
        if self.tail.tokens < 1.0 || !self.tail.gaps_seen {
            return None;
        }
        match self.tuning.tail_probe {
            TailProbe::Off => return None,
            TailProbe::On => {}
            TailProbe::Auto => {
                let nacked = self.recovery_state.last_nack_at?;
                if last_sent.saturating_duration_since(nacked) > self.tuning.tail_probe_loss_window
                {
                    return None;
                }
            }
        }
        self.tail.next_probe_at(last_sent)
    }

    /// Resends the last data packet, marked as a retransmission: a
    /// receiver that lost it repairs it now instead of when the next burst
    /// reveals the gap; one that lost more sees the hole at once; one that
    /// has it drops a duplicate. Repeated with backoff while the sender
    /// stays idle (see `TailProbeState::next_probe_at`).
    fn send_tail_probe<T>(
        &mut self,
        now: Instant,
        out: &mut Vec<ScheduledRepair<T>>,
        materialize: impl FnOnce(u32, &[u8]) -> T,
    ) {
        self.tail.probe_taken(now);
        if self.recovery.mode == RecoveryMode::Disabled {
            return;
        }
        let Some(packet) = self.history.get(self.tail.last_sequence) else {
            return;
        };
        let state = &mut self.recovery_state;
        if now.saturating_duration_since(state.retry_window_started) >= Duration::from_secs(1) {
            state.retry_window_started = now;
            state.retry_window_bytes = 0;
        }
        let maximum_bytes = u64::from(self.recovery.max_bitrate)
            .saturating_mul(1_000)
            .saturating_div(8);
        let bytes = state
            .retry_window_bytes
            .saturating_add(packet.payload_len as u64);
        if self.tuning.librist_bandwidth {
            if !state.librist_bandwidth.allows(
                now,
                self.congestion_control,
                self.recovery.max_bitrate,
            ) {
                state.stats.retransmit_refused_bitrate += 1;
                return;
            }
        } else if maximum_bytes > 0 && bytes > maximum_bytes {
            state.stats.retransmit_refused_bitrate += 1;
            return;
        } else {
            state.retry_window_bytes = bytes;
        }
        self.tail.tokens -= 1.0;
        state.stats.record_retransmit(packet.payload_len);
        state.stats.tail_probes += 1;
        out.push(ScheduledRepair {
            packet: materialize(packet.sequence, &packet.payload),
            kind: ScheduledRepairKind::TailProbe,
        });
    }

    /// [`Self::poll_repairs_at`] for one peer of a multi-peer sender.
    pub fn poll_repairs_for_peer_at(
        &self,
        state: &mut SimpleSenderPeerState,
        now: Instant,
    ) -> Vec<OutboundPacket> {
        self.poll_repairs_for_peer_limited_at(state, now, usize::MAX)
    }

    /// [`Self::poll_repairs_limited_at`] for one peer of a multi-peer sender.
    pub fn poll_repairs_for_peer_limited_at(
        &self,
        state: &mut SimpleSenderPeerState,
        now: Instant,
        limit: usize,
    ) -> Vec<OutboundPacket> {
        self.poll_scheduled_repairs_for_peer_limited_at(state, now, limit)
            .into_iter()
            .map(|repair| repair.packet)
            .collect()
    }

    #[doc(hidden)]
    pub fn poll_scheduled_repairs_for_peer_limited_at(
        &self,
        state: &mut SimpleSenderPeerState,
        now: Instant,
        limit: usize,
    ) -> Vec<ScheduledRepair<OutboundPacket>> {
        let out = self.poll_repairs_mapped_for_peer_at(state, now, limit, retry_packet);
        if self.tuning.librist_bandwidth {
            for repair in &out {
                state.record_repair_bandwidth(now, repair.packet.bytes.len());
            }
        }
        out
    }

    pub(crate) fn poll_repairs_mapped_for_peer_at<T>(
        &self,
        state: &mut SimpleSenderPeerState,
        now: Instant,
        limit: usize,
        materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Vec<ScheduledRepair<T>> {
        let mut out = Vec::new();
        let (recovery, congestion) = state.recovery.as_ref().map_or(
            (&self.recovery, self.congestion_control),
            |(recovery, congestion)| (recovery, *congestion),
        );
        let budget = self
            .tuning
            .librist_bandwidth
            .then_some((congestion, recovery.max_bitrate));
        due_duplicates(
            &self.history,
            now,
            state,
            &mut out,
            limit,
            budget,
            materialize,
        );
        out
    }

    /// [`Self::discard_due_repairs_at`] for one peer of a multi-peer sender.
    pub fn discard_due_repairs_for_peer_at(
        &self,
        state: &mut SimpleSenderPeerState,
        now: Instant,
    ) -> usize {
        discard_due_duplicates(&self.history, now, state)
    }

    /// When [`Self::poll_repairs_at`] next has something to send.
    pub fn next_repair_at(&self) -> Option<Instant> {
        [self.recovery_state.next_repair_at(), self.tail_probe_at()]
            .into_iter()
            .flatten()
            .min()
    }

    /// When the next SR or echo request of [`Self::poll_rtcp`] is due
    /// (`None` before the first poll arms the schedule).
    pub fn next_rtcp_at(&self) -> Option<Instant> {
        [self.rtcp.next_report, self.rtcp.next_echo]
            .into_iter()
            .flatten()
            .min()
    }

    pub fn new_peer_state(&self) -> SimpleSenderPeerState {
        SimpleSenderPeerState::new(self.ssrc, self.history.capacity())
    }

    pub fn retransmit_for_peer_at(
        &self,
        state: &mut SimpleSenderPeerState,
        sequences: &[u32],
        now: Instant,
    ) -> Vec<OutboundPacket> {
        let packets = self.retransmit_mapped_for_peer_at(state, sequences, now, retry_packet);
        if self.tuning.librist_bandwidth {
            for packet in &packets {
                state.record_repair_bandwidth(now, packet.bytes.len());
            }
        }
        packets
    }

    pub(crate) fn retransmit_mapped_for_peer_at<T>(
        &self,
        state: &mut SimpleSenderPeerState,
        sequences: &[u32],
        now: Instant,
        materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Vec<T> {
        let config = state.recovery.clone();
        self.context_for_peer(config.as_ref())
            .retransmit(sequences, now, state, materialize)
    }

    /// Service one admitted retry for a peer sharing the send history.
    pub fn retransmit_queued_for_peer_at(
        &self,
        state: &mut SimpleSenderPeerState,
        sequence: u32,
        requested_at: Instant,
        now: Instant,
    ) -> Option<OutboundPacket> {
        let packet = self.retransmit_queued_mapped_for_peer_at(
            state,
            sequence,
            requested_at,
            now,
            retry_packet,
        )?;
        if self.tuning.librist_bandwidth {
            state.record_repair_bandwidth(now, packet.bytes.len());
        }
        Some(packet)
    }

    pub(crate) fn retransmit_queued_mapped_for_peer_at<T>(
        &self,
        state: &mut SimpleSenderPeerState,
        sequence: u32,
        requested_at: Instant,
        now: Instant,
        materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Option<T> {
        let config = state.recovery.clone();
        self.context_for_peer(config.as_ref()).retransmit_queued(
            sequence,
            requested_at,
            now,
            state,
            materialize,
        )
    }

    /// Retransmissions for one feedback compound. Echo requests in it are
    /// not answered here; use [`Self::handle_feedback_outcome_at`].
    pub fn handle_feedback(&mut self, packet: &[u8]) -> Result<Vec<OutboundPacket>> {
        self.handle_feedback_at(packet, ntp_now())
    }

    pub fn handle_feedback_at(
        &mut self,
        packet: &[u8],
        now_ntp: u64,
    ) -> Result<Vec<OutboundPacket>> {
        Ok(self
            .handle_feedback_outcome_at(packet, now_ntp, Instant::now())?
            .retries)
    }

    /// Handles one feedback compound: takes RTT samples from echo
    /// responses, answers echo requests and retransmits the NACKed
    /// sequences that pass the sender's checks.
    pub fn handle_feedback_outcome_at(
        &mut self,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<FeedbackOutcome> {
        let (retries, responses) =
            self.handle_feedback_mapped_at(packet, now_ntp, now, retry_packet)?;
        if self.tuning.librist_bandwidth {
            for retry in &retries {
                self.recovery_state
                    .record_repair_bandwidth(now, retry.bytes.len());
            }
        }
        Ok(FeedbackOutcome { retries, responses })
    }

    pub(crate) fn handle_feedback_mapped_at<T>(
        &mut self,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
        materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Result<(Vec<T>, Vec<Vec<u8>>)> {
        let (context, state) = self.split();
        context.handle_feedback(state, packet, now_ntp, now, materialize)
    }

    /// Process feedback and resolve NACKs at admission without sending their retries.
    pub fn decode_feedback_requests(
        &mut self,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<FeedbackRequests<Vec<u8>>> {
        let (context, state) = self.split();
        context.decode_feedback(state, packet, now_ntp, now)
    }

    pub fn handle_feedback_for_peer(
        &self,
        state: &mut SimpleSenderPeerState,
        packet: &[u8],
    ) -> Result<Vec<OutboundPacket>> {
        self.handle_feedback_for_peer_at(state, packet, ntp_now(), Instant::now())
    }

    pub fn handle_feedback_for_peer_at(
        &self,
        state: &mut SimpleSenderPeerState,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<Vec<OutboundPacket>> {
        Ok(self
            .handle_feedback_outcome_for_peer_at(state, packet, now_ntp, now)?
            .retries)
    }

    /// [`Self::handle_feedback_outcome_at`] for one peer of a multi-peer
    /// sender.
    pub fn handle_feedback_outcome_for_peer_at(
        &self,
        state: &mut SimpleSenderPeerState,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<FeedbackOutcome> {
        let (retries, responses) =
            self.handle_feedback_mapped_for_peer_at(state, packet, now_ntp, now, retry_packet)?;
        if self.tuning.librist_bandwidth {
            for retry in &retries {
                state.record_repair_bandwidth(now, retry.bytes.len());
            }
        }
        Ok(FeedbackOutcome { retries, responses })
    }

    pub(crate) fn handle_feedback_mapped_for_peer_at<T>(
        &self,
        state: &mut SimpleSenderPeerState,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
        materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Result<(Vec<T>, Vec<Vec<u8>>)> {
        let config = state.recovery.clone();
        self.context_for_peer(config.as_ref()).handle_feedback(
            state,
            packet,
            now_ntp,
            now,
            materialize,
        )
    }

    /// Decode feedback for one peer sharing the send history.
    pub fn decode_feedback_requests_for_peer(
        &self,
        state: &mut SimpleSenderPeerState,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<FeedbackRequests<Vec<u8>>> {
        let config = state.recovery.clone();
        self.context_for_peer(config.as_ref())
            .decode_feedback(state, packet, now_ntp, now)
    }

    /// Admit decoded requests using the pinned sender's request timestamps.
    /// The enqueue callback reports whether the retry entered the FIFO.
    pub fn admit_paced_requests(
        &mut self,
        sequences: &[u32],
        now: Instant,
        multiple_peers: bool,
        enqueue: impl FnMut(u32, CongestionControlMode) -> bool,
    ) {
        let (context, state) = self.split();
        context.admit_paced_requests(state, sequences, now, multiple_peers, enqueue);
    }

    /// Admit requests for one peer sharing the send history.
    pub fn admit_paced_requests_for_peer(
        &self,
        state: &mut SimpleSenderPeerState,
        sequences: &[u32],
        now: Instant,
        multiple_peers: bool,
        enqueue: impl FnMut(u32, CongestionControlMode) -> bool,
    ) {
        let config = state.recovery.clone();
        self.context_for_peer(config.as_ref()).admit_paced_requests(
            state,
            sequences,
            now,
            multiple_peers,
            enqueue,
        );
    }

    /// The answer to an echo request: an empty receiver report, SDES and an
    /// echo response with the request's SSRC and timestamp and delay 0.
    pub fn build_echo_response(&self, request: Echo) -> Vec<u8> {
        build_echo_response(self.ssrc, &self.cname, request)
    }

    fn context_for_peer<'a>(
        &'a self,
        config: Option<&'a (RecoveryConfig, CongestionControlMode)>,
    ) -> SenderContext<'a> {
        let (recovery, congestion_control) = config
            .map(|(recovery, congestion)| (recovery, *congestion))
            .unwrap_or((&self.recovery, self.congestion_control));
        SenderContext {
            ssrc: self.ssrc,
            cname: &self.cname,
            reference: self.feedback_sequence_reference(),
            explicit_rtp_sequences: self.explicit_rtp_sequences,
            history: &self.history,
            recovery,
            congestion_control,
            tuning: &self.tuning,
        }
    }

    /// The shared sender parts beside the single-peer recovery state.
    fn split(&mut self) -> (SenderContext<'_>, &mut SimpleSenderPeerState) {
        (
            SenderContext {
                ssrc: self.ssrc,
                cname: &self.cname,
                reference: self.feedback_sequence_reference(),
                explicit_rtp_sequences: self.explicit_rtp_sequences,
                history: &self.history,
                recovery: &self.recovery,
                congestion_control: self.congestion_control,
                tuning: &self.tuning,
            },
            &mut self.recovery_state,
        )
    }

    pub fn next_sequence(&self) -> u32 {
        self.next_sequence
    }

    fn feedback_sequence_reference(&self) -> u32 {
        if self.explicit_rtp_sequences {
            self.tail.last_sequence
        } else {
            self.next_sequence.wrapping_sub(1)
        }
    }

    pub fn set_next_sequence(&mut self, sequence: u32) {
        self.next_sequence = sequence;
    }

    pub fn stats(&self) -> SenderStats {
        let recovery = self.recovery_state.stats;
        SenderStats {
            flow_id: self.stats.flow_id,
            sent_packets: self.stats.sent_packets,
            sent_bytes: self.stats.sent_bytes,
            ..recovery
        }
    }

    pub fn build_echo_request(&self, ntp_timestamp: u64) -> Vec<u8> {
        self.build_rtcp_payload(ntp_timestamp, false, true, None, None)
    }

    pub fn build_sender_report(&self, ntp_timestamp: u64) -> Vec<u8> {
        self.build_rtcp_payload(ntp_timestamp, true, false, None, None)
    }

    /// Select the NTP-format media clock used for the RTP field of sender
    /// reports. The report's NTP field still uses the supplied control time.
    pub fn set_sender_report_clock(&mut self, clock: Option<fn() -> u64>) {
        self.sender_report_clock = clock;
    }

    pub(crate) fn report_media_ntp(&self, ntp_timestamp: u64) -> u64 {
        self.sender_report_clock
            .map_or(ntp_timestamp, |clock| clock())
    }

    pub fn poll_rtcp(&mut self, now: Instant, ntp_timestamp: u64) -> Option<Vec<u8>> {
        let due = self.poll_rtcp_due(now)?;
        Some(self.build_due_rtcp_payload(due, ntp_timestamp, None))
    }

    pub(crate) fn poll_rtcp_due(&mut self, now: Instant) -> Option<RtcpDue> {
        let due = self.rtcp.poll_sender(now);
        (due.report || due.echo).then_some(due)
    }

    pub(crate) fn build_due_rtcp_payload(
        &self,
        due: RtcpDue,
        ntp_timestamp: u64,
        cname: Option<&str>,
    ) -> Vec<u8> {
        self.build_rtcp_payload(ntp_timestamp, due.report, due.echo, cname, None)
    }

    pub(crate) fn build_due_rtcp_payload_at_media_time(
        &self,
        due: RtcpDue,
        ntp_timestamp: u64,
        media_ntp: u64,
        cname: Option<&str>,
    ) -> Vec<u8> {
        self.build_rtcp_payload(ntp_timestamp, due.report, due.echo, cname, Some(media_ntp))
    }

    /// Builds a control compound for the selected peer's report and echo deadlines.
    pub fn build_rtcp_for_peer(
        &self,
        peer: &SimpleSenderPeerState,
        ntp_timestamp: u64,
        report: bool,
        echo: bool,
    ) -> Vec<u8> {
        self.build_rtcp_payload(ntp_timestamp, report, echo, peer.cname(), None)
    }

    fn build_rtcp_payload(
        &self,
        ntp_timestamp: u64,
        report: bool,
        echo: bool,
        cname: Option<&str>,
        media_ntp: Option<u64>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        if report {
            let media_ntp = media_ntp.unwrap_or_else(|| self.report_media_ntp(ntp_timestamp));
            self.encode_sender_report(ntp_timestamp, media_ntp, &mut out);
            encode_sdes_cname(self.ssrc, cname.unwrap_or(&self.cname), &mut out);
        } else {
            encode_empty_receiver_report(self.ssrc, &mut out);
            if let Some(cname) = cname {
                encode_sdes_cname(self.ssrc, cname, &mut out);
            }
        }
        if echo {
            encode_echo(
                Echo {
                    ssrc: self.ssrc,
                    ntp_timestamp,
                    kind: EchoKind::Request,
                },
                &mut out,
            );
        }
        out
    }

    fn encode_sender_report(&self, ntp_timestamp: u64, media_ntp: u64, out: &mut Vec<u8>) {
        encode_sender_report(
            SenderReport {
                ssrc: self.ssrc,
                ntp_timestamp,
                rtp_timestamp: mpegts_rtp_timestamp(media_ntp),
                // RFC 3550 §6.4.1: sender packet and octet counts wrap modulo 2^32.
                sender_packets: self.stats.sent_packets as u32,
                sender_bytes: self.stats.sent_bytes as u32,
            },
            out,
        );
    }
}

fn history_retention(
    recovery: &RecoveryConfig,
    policy: SenderHistoryRtt,
    measured: Option<Duration>,
) -> Duration {
    let minimum = librist_history_rtt_floor(recovery);
    let maximum = recovery.rtt_max.max(minimum);
    let rtt = match policy {
        SenderHistoryRtt::Adaptive => measured.unwrap_or(maximum).clamp(minimum, maximum),
        SenderHistoryRtt::ConfiguredMinimum => minimum,
        SenderHistoryRtt::ConfiguredMaximum => maximum,
    };
    recovery
        .length_max
        .max(recovery.length_min)
        .saturating_add(rtt.saturating_mul(2))
}

fn librist_history_rtt_floor(recovery: &RecoveryConfig) -> Duration {
    // The pinned library normalizes milliseconds against its retry budget
    // before computing the sender's history and advertising the buffer.
    let retries = librist_max_retries(recovery);
    let minimum = recovery.length_min.as_millis() / u128::from(retries);
    let minimum = u64::try_from(minimum).unwrap_or(u64::MAX);
    recovery.rtt_min.max(Duration::from_millis(minimum.max(3)))
}

fn librist_max_retries(recovery: &RecoveryConfig) -> u32 {
    if (2..=100).contains(&recovery.max_retries) {
        recovery.max_retries
    } else {
        20
    }
}

/// The RTP packet for `payload`, null packets suppressed (with the NPD
/// extension) when `suppress` is on and that saves bytes, appended to `out`.
fn encode_payload_into(suppress: bool, header: RtpHeader, payload: &[u8], out: &mut Vec<u8>) {
    if !suppress || payload.len() > 7 * crate::mpegts::TS_PACKET_SIZE_WITH_RS {
        return encode_packet_into(header, payload, out);
    }
    match suppress_null_packets(payload) {
        Ok(suppressed) if suppressed.bytes_suppressed > 0 => encode_packet_with_extension_into(
            header,
            RistRtpExtension::new_npd(suppressed.npd_bits),
            &suppressed.payload,
            out,
        ),
        _ => encode_packet_into(header, payload, out),
    }
}

fn retransmit_from_history(
    context: &SenderContext<'_>,
    sequences: &[u32],
    now: Instant,
    state: &mut SimpleSenderPeerState,
    requested_at: Option<Instant>,
    mut send: impl FnMut(u32, &[u8]),
) {
    let history = context.history;
    let recovery = context.recovery;
    let congestion_control = context.congestion_control;
    if requested_at.is_none() {
        state.stats.nack_requests += sequences.len() as u64;
    }
    if recovery.mode == RecoveryMode::Disabled {
        return;
    }
    let librist = context.tuning.librist_bandwidth;
    if !librist
        && now.saturating_duration_since(state.retry_window_started) >= Duration::from_secs(1)
    {
        state.retry_window_started = now;
        state.retry_window_bytes = 0;
    }
    let (spacing, max_retries) = if requested_at.is_some() {
        (Duration::ZERO, librist_max_retries(recovery))
    } else {
        (
            sender_retry_spacing(&state.rtt, recovery, congestion_control),
            recovery.max_retries,
        )
    };
    let maximum_bytes = u64::from(recovery.max_bitrate) * 125;
    let rtt = state
        .rtt
        .for_renack()
        .unwrap_or(recovery.rtt_min)
        .clamp(recovery.rtt_min, recovery.rtt_max.max(recovery.rtt_min));
    for &sequence in sequences {
        let Some(packet) = history.get(sequence) else {
            state.stats.retransmit_refused_not_in_history += 1;
            continue;
        };
        if requested_at.is_none() && !context.repair_still_useful(packet, now, rtt) {
            state.stats.retransmit_refused_too_old += 1;
            continue;
        }
        let over_bandwidth = if librist {
            !state
                .librist_bandwidth
                .allows(now, congestion_control, recovery.max_bitrate)
        } else {
            maximum_bytes > 0
                && state
                    .retry_window_bytes
                    .saturating_add(packet.payload_len as u64)
                    > maximum_bytes
        };
        if over_bandwidth {
            state.stats.retransmit_refused_bitrate += 1;
            continue;
        }
        if requested_at.is_some_and(|at| {
            now.saturating_duration_since(at).as_millis() > recovery.length_max.as_millis()
        }) {
            state.stats.retransmit_refused_too_old += 1;
            continue;
        }
        let retry_count = match state.take_retry(sequence, now, spacing, max_retries) {
            Ok(count) => count,
            Err(RetryRefusal::Spacing) => {
                state.stats.retransmit_refused_spacing += 1;
                continue;
            }
            Err(RetryRefusal::MaxRetries) => {
                state.stats.retransmit_refused_max_retries += 1;
                continue;
            }
        };
        if !librist {
            state.retry_window_bytes = state
                .retry_window_bytes
                .saturating_add(packet.payload_len as u64);
        }
        state.stats.record_retransmit(packet.payload_len);
        send(packet.sequence, &packet.payload);
        if context.tuning.duplicate_late_repairs
            && (retry_count >= 2 || context.last_chance(packet, now, rtt))
            && state.duplicates.len() < MAX_PENDING_DUPLICATES
            && (librist
                || maximum_bytes == 0
                || state
                    .retry_window_bytes
                    .saturating_add(packet.payload_len as u64)
                    <= maximum_bytes)
        {
            // Charged now, sent duplicate_gap later so one loss burst does
            // not take both copies.
            if !librist {
                state.retry_window_bytes = state
                    .retry_window_bytes
                    .saturating_add(packet.payload_len as u64);
            }
            schedule_duplicate(
                &mut state.duplicates,
                now + context.tuning.duplicate_gap,
                sequence,
                (!librist).then_some(state.retry_window_started),
            );
        }
    }
}

/// Queues a duplicate repair due at `due`, keeping the queue ordered by
/// due time (repairs are queued `duplicate_gap` ahead, the late copy of the
/// first packet further: those after it go in front of it).
fn schedule_duplicate(
    queue: &mut VecDeque<(Instant, u32, Option<Instant>)>,
    due: Instant,
    sequence: u32,
    native_budget_epoch: Option<Instant>,
) {
    let entry = (due, sequence, native_budget_epoch);
    if queue.back().map_or(true, |(last, _, _)| *last <= due) {
        queue.push_back(entry);
    } else {
        let index = queue.partition_point(|(at, _, _)| *at <= due);
        queue.insert(index, entry);
    }
}

/// Duplicate repairs due at `now` (see `RecoveryTuning::duplicate_late_repairs`),
/// until `out` holds `limit` packets; the rest stay queued and uncounted.
fn due_duplicates<T>(
    history: &SenderHistory,
    now: Instant,
    state: &mut SimpleSenderPeerState,
    out: &mut Vec<ScheduledRepair<T>>,
    limit: usize,
    budget: Option<(CongestionControlMode, u32)>,
    mut materialize: impl FnMut(u32, &[u8]) -> T,
) {
    while let Some(&(due, sequence, native_budget_epoch)) = state.duplicates.front() {
        if due > now || out.len() >= limit {
            break;
        }
        state.duplicates.pop_front();
        let Some(packet) = history.get(sequence) else {
            continue;
        };
        if budget.is_some_and(|(congestion, bitrate)| {
            !state.librist_bandwidth.allows(now, congestion, bitrate)
        }) {
            state.stats.retransmit_refused_bitrate += 1;
            continue;
        }
        state.stats.record_retransmit(packet.payload_len);
        state.stats.duplicate_repairs += 1;
        out.push(ScheduledRepair {
            packet: materialize(sequence, &packet.payload),
            kind: ScheduledRepairKind::Duplicate {
                native_budget_epoch,
            },
        });
    }
}

fn unsend_scheduled_repair(
    history: &SenderHistory,
    state: &mut SimpleSenderPeerState,
    librist_bandwidth: bool,
    sequence: u32,
    wire_bytes: usize,
    kind: ScheduledRepairKind,
) {
    let payload_len = history.get(sequence).map_or(0, |packet| packet.payload_len);
    let native_budget_epoch = match kind {
        ScheduledRepairKind::Duplicate {
            native_budget_epoch,
        } => {
            state.stats.duplicate_repairs = state.stats.duplicate_repairs.saturating_sub(1);
            native_budget_epoch
        }
        ScheduledRepairKind::TailProbe => {
            state.stats.tail_probes = state.stats.tail_probes.saturating_sub(1);
            (!librist_bandwidth).then_some(state.retry_window_started)
        }
    };
    if native_budget_epoch == Some(state.retry_window_started) {
        state.retry_window_bytes = state.retry_window_bytes.saturating_sub(payload_len as u64);
    }
    if librist_bandwidth {
        state.replace_repair_bandwidth(wire_bytes, 0);
    }
    state.stats.record_unsent_retransmit(payload_len);
}

/// Drops the duplicate repairs due at `now` unsent: counted in
/// `repairs_dropped_queue_full`, their bit-rate charge returned.
fn discard_due_duplicates(
    history: &SenderHistory,
    now: Instant,
    state: &mut SimpleSenderPeerState,
) -> usize {
    let mut dropped = 0;
    while let Some(&(due, sequence, _)) = state.duplicates.front() {
        if due > now {
            break;
        }
        state.duplicates.pop_front();
        if let Some(packet) = history.get(sequence) {
            state.retry_window_bytes = state
                .retry_window_bytes
                .saturating_sub(packet.payload_len as u64);
        }
        state.stats.repairs_dropped_queue_full += 1;
        dropped += 1;
    }
    dropped
}

/// The re-NACK policy for holes whose repairs the sender sends after
/// `queued_ahead` repairs of the same batch (`RecoveryTuning::renack_drain`):
/// the delay grows by the time the sender needs to send those, at the
/// packet gap measured inside bursts, by at most twice the delay itself.
fn renack_after_drain(
    repeat: NackRepeat,
    gap: Option<Duration>,
    queued_ahead: usize,
) -> NackRepeat {
    let Some(gap) = gap else {
        return repeat;
    };
    let ahead = u32::try_from(queued_ahead).unwrap_or(u32::MAX);
    let drain = gap
        .saturating_mul(ahead)
        .min(repeat.delay.saturating_mul(2));
    NackRepeat {
        delay: repeat.delay + drain,
        ..repeat
    }
}

/// Byte 11 of an RTP packet holds the SSRC's least significant bit.
const RTP_SSRC_LSB_OFFSET: usize = 11;

/// A copy of a stored RTP packet with the SSRC retry bit set, as librist
/// marks retransmissions (`flow_id | 1`). Receivers clear the bit and use it
/// to tell repairs from originals.
fn retry_marked(rtp: &[u8]) -> Vec<u8> {
    let mut bytes = rtp.to_vec();
    if let Some(byte) = bytes.get_mut(RTP_SSRC_LSB_OFFSET) {
        *byte |= 1;
    }
    bytes
}

pub(crate) fn retry_packet(sequence: u32, rtp: &[u8]) -> OutboundPacket {
    OutboundPacket {
        sequence,
        retry: true,
        bytes: retry_marked(rtp),
    }
}

/// The parts of a [`SimpleSenderCore`] that serve one peer's feedback, so the
/// single-peer state can be borrowed beside them.
struct SenderContext<'a> {
    ssrc: u32,
    cname: &'a str,
    reference: u32,
    explicit_rtp_sequences: bool,
    history: &'a SenderHistory,
    recovery: &'a RecoveryConfig,
    congestion_control: CongestionControlMode,
    tuning: &'a RecoveryTuning,
}

impl SenderContext<'_> {
    fn handle_feedback<T>(
        &self,
        state: &mut SimpleSenderPeerState,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
        materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Result<(Vec<T>, Vec<Vec<u8>>)> {
        let FeedbackRequests {
            sequences,
            responses,
        } = self.decode_feedback(state, packet, now_ntp, now)?;
        let retries = self.retransmit(&sequences, now, state, materialize);
        Ok((retries, responses))
    }

    fn decode_feedback(
        &self,
        state: &mut SimpleSenderPeerState,
        packet: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<FeedbackRequests<Vec<u8>>> {
        state.stats.record_feedback();
        let mut echo_requests = Vec::new();
        let sequences =
            decode_sender_feedback(packet, now_ntp, now, self, state, &mut echo_requests)?;
        if !sequences.is_empty() {
            state.last_nack_at = Some(now);
        }
        let cname = state.cname().unwrap_or(self.cname);
        let responses = echo_requests
            .into_iter()
            .map(|request| build_echo_response(self.ssrc, cname, request))
            .collect::<Vec<_>>();
        state.stats.echo_responses += responses.len() as u64;
        Ok(FeedbackRequests {
            sequences,
            responses,
        })
    }

    fn retransmit<T>(
        &self,
        sequences: &[u32],
        now: Instant,
        state: &mut SimpleSenderPeerState,
        mut materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Vec<T> {
        state.grow_retry_slots(self.history.capacity());
        let mut packets = Vec::new();
        retransmit_from_history(self, sequences, now, state, None, |sequence, payload| {
            packets.push(materialize(sequence, payload));
        });
        packets
    }

    fn admit_paced_requests(
        &self,
        state: &mut SimpleSenderPeerState,
        sequences: &[u32],
        now: Instant,
        multiple_peers: bool,
        mut enqueue: impl FnMut(u32, CongestionControlMode) -> bool,
    ) {
        state.stats.nack_requests += sequences.len() as u64;
        if self.recovery.mode == RecoveryMode::Disabled {
            return;
        }
        state.grow_retry_slots(self.history.capacity());
        let last_rtt = Duration::from_micros(state.rtt.last_micros().unwrap_or(0));
        let rtt = if multiple_peers {
            // librist 0.2.20 compares the buffer minimum's raw millisecond
            // count with the measured RTT in 32.32 NTP ticks.
            let buffer_ticks =
                u32::try_from(self.recovery.length_min.as_millis()).unwrap_or(u32::MAX);
            let floor_ns = (u64::from(buffer_ticks) * 1_000_000_000) >> 32;
            last_rtt.max(Duration::from_nanos(floor_ns))
        } else {
            let minimum = librist_history_rtt_floor(self.recovery);
            last_rtt.clamp(minimum, self.recovery.rtt_max.max(minimum))
        };
        let spacing = match self.congestion_control {
            CongestionControlMode::Off => Duration::ZERO,
            CongestionControlMode::Normal => rtt,
            CongestionControlMode::Aggressive => rtt.saturating_mul(2),
        };
        for &sequence in sequences {
            let Some(packet) = self.history.get(sequence) else {
                state.stats.retransmit_refused_not_in_history += 1;
                continue;
            };
            let Some(slot) = state.retry_slot(sequence) else {
                continue;
            };
            if let Some((last, insertion)) = slot.last_request {
                if packet.insertion != insertion {
                    slot.retry_count = 0;
                    slot.last_retry_at = None;
                }
                if (multiple_peers || packet.insertion == insertion)
                    && now.saturating_duration_since(last) < spacing
                {
                    state.stats.retransmit_refused_spacing += 1;
                    continue;
                }
            }
            if enqueue(sequence, self.congestion_control) {
                slot.last_request = Some((now, packet.insertion));
            }
        }
    }

    fn retransmit_queued<T>(
        &self,
        sequence: u32,
        requested_at: Instant,
        now: Instant,
        state: &mut SimpleSenderPeerState,
        mut materialize: impl FnMut(u32, &[u8]) -> T,
    ) -> Option<T> {
        let mut packet = None;
        retransmit_from_history(
            self,
            &[sequence],
            now,
            state,
            Some(requested_at),
            |sequence, payload| {
                packet = Some(materialize(sequence, payload));
            },
        );
        packet
    }

    /// Whether a repair of `packet` sent now can still be used.
    ///
    /// A rist-rs receiver detects a hole when a later packet arrives and
    /// keeps asking for L after that; librist gives up about 1.1 x L after
    /// the hole's (interpolated) arrival. The detecting packet is the first
    /// one after the hole that got through: the successor, or, when that
    /// was lost too (the last two packets of a frame), a packet of the next
    /// burst. It can have been any packet sent since, so the only age that
    /// proves a repair useless is that of the newest packet sent: once even
    /// that is older than L, every possible detection is. A request is
    /// refused only when both
    /// - the packet is older than L + 2 x rtt_min (librist's sender bound,
    ///   which covers librist receivers), and
    /// - the newest packet was sent more than L + rtt + 5 ms ago (rtt =
    ///   clamp(measured, rtt_min, rtt_max)): the stream stopped.
    ///
    /// While a stream runs, a request is never refused for its age: after
    /// a burst or outage of any length the receiver detects the loss only
    /// when the first packet after it arrives, and may ask for L after
    /// that, so no time measured from the lost packet or its successor
    /// bounds a useful request. The receiver stops asking once a repair
    /// cannot arrive in time (rist-rs skips such NACKs, librist gives up
    /// at 1.1 x L), and the history (at most 2^15 packets, all a 16-bit
    /// NACK can name), retry limits, spacing and retransmit budget bound
    /// the rest.
    fn repair_still_useful(&self, packet: &SavedPacket, now: Instant, rtt: Duration) -> bool {
        let length = effective_recovery_age(self.recovery);
        let age = now.saturating_duration_since(packet.inserted_at);
        if age <= repair_age_floor(length, self.recovery.rtt_min) {
            return true;
        }
        let newest_sent = self
            .history
            .get(self.reference)
            .map_or(packet.inserted_at, |newest| {
                newest.inserted_at.max(packet.inserted_at)
            });
        now.saturating_duration_since(newest_sent) <= length + rtt + REPAIR_AGE_SLACK
    }
}

impl SenderContext<'_> {
    /// No later attempt for `packet` can bring a repair back in time: the
    /// receiver would re-request about 1.1 x rtt after this repair and the
    /// answer needs another half RTT, which is past L after the successor.
    fn last_chance(&self, packet: &SavedPacket, now: Instant, rtt: Duration) -> bool {
        let since_successor =
            now.saturating_duration_since(successor_sent_at(self.history, packet));
        since_successor + rtt.mul_f64(1.5) > effective_recovery_age(self.recovery)
    }
}

/// Slack on the sender's repair age for jitter between the paths.
const REPAIR_AGE_SLACK: Duration = Duration::from_millis(5);

/// When the packet after `packet` was first sent (`packet`'s own send time
/// when the successor is not in the history).
fn successor_sent_at(history: &SenderHistory, packet: &SavedPacket) -> Instant {
    history
        .get(packet.sequence.wrapping_add(1))
        .map(|successor| successor.inserted_at)
        .filter(|sent| *sent >= packet.inserted_at)
        .unwrap_or(packet.inserted_at)
}

fn build_echo_response(ssrc: u32, cname: &str, request: Echo) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    encode_empty_receiver_report(ssrc, &mut out);
    encode_sdes_cname(ssrc, cname, &mut out);
    encode_echo(
        Echo {
            ssrc: request.ssrc,
            ntp_timestamp: request.ntp_timestamp,
            kind: EchoKind::Response { delay: 0 },
        },
        &mut out,
    );
    out
}

pub(crate) fn normalized_cname(cname: impl Into<String>) -> String {
    let mut cname = cname.into();
    let mut end = cname
        .as_bytes()
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(cname.len())
        .min(127);
    while !cname.is_char_boundary(end) {
        end -= 1;
    }
    cname.truncate(end);
    cname
}

/// The minimum time between two repairs of one sequence for one peer:
/// 0.9 x clamp(rtt, rtt_min, rtt_max), doubled in aggressive mode, none
/// with congestion control off. `rtt` is the smaller of the smoothed and the
/// last echo sample, so the sender errs early: a receiver re-requests after
/// 1.1 x its own (larger) estimate, and a copy of a NACK sent a few
/// milliseconds after the first is still refused.
fn sender_retry_spacing(
    rtt: &RttEstimator,
    recovery: &RecoveryConfig,
    congestion_control: CongestionControlMode,
) -> Duration {
    let rtt = rtt
        .for_spacing()
        .unwrap_or(recovery.rtt_min)
        .clamp(recovery.rtt_min, recovery.rtt_max.max(recovery.rtt_min));
    match congestion_control {
        CongestionControlMode::Off => Duration::ZERO,
        CongestionControlMode::Normal => rtt.mul_f64(0.9),
        CongestionControlMode::Aggressive => rtt.mul_f64(1.8),
    }
}

/// Decodes one feedback compound for a sender: takes RTT samples from echo
/// responses, collects echo requests and returns the NACKed sequences
/// extended near the newest sequence sent. Decode failures are counted.
fn decode_sender_feedback(
    packet: &[u8],
    now_ntp: u64,
    now: Instant,
    context: &SenderContext<'_>,
    state: &mut SimpleSenderPeerState,
    echo_requests: &mut Vec<Echo>,
) -> Result<Vec<u32>> {
    let reference = context.reference;
    let decoded =
        update_sender_rtcp_state(packet, now_ntp, now, context.ssrc, state, echo_requests)
            .and_then(|()| decode_nacks_from_compound(packet));
    match decoded {
        Ok(sequences) => Ok(sequences
            .into_iter()
            .map(|sequence| {
                let wire = sequence as u16;
                let extended = extend_near(reference, wire);
                if context.explicit_rtp_sequences && context.history.get(extended).is_none() {
                    context
                        .history
                        .stored_rtp_sequence(wire)
                        .unwrap_or(extended)
                } else {
                    extended
                }
            })
            .collect()),
        Err(error) => {
            state.stats.feedback_decode_errors += 1;
            Err(error)
        }
    }
}

/// Takes RTT samples from echo responses and collects echo requests.
///
/// A response counts only when it answers a request of this sender (its
/// SSRC is `ssrc`, as librist checks against the peer's SSRC) and gives a
/// plausible RTT: a timestamp not in the future and at most
/// `MAX_RTT_SAMPLE_MICROS`, the receiver's own filter. A wall-clock step or a
/// stray response would otherwise feed srtt a sample of zero or of seconds,
/// and an inflated srtt makes every repair a last chance (B3 duplicates)
/// until it decays.
fn update_sender_rtcp_state(
    packet: &[u8],
    now_ntp: u64,
    now: Instant,
    ssrc: u32,
    state: &mut SimpleSenderPeerState,
    echo_requests: &mut Vec<Echo>,
) -> Result<()> {
    for packet in decode_compound(packet)? {
        match packet {
            RtcpPacket::Echo(Echo {
                ssrc: echo_ssrc,
                ntp_timestamp,
                kind: EchoKind::Response { delay },
            }) => {
                if echo_ssrc & !1 != ssrc || ntp_timestamp > now_ntp {
                    continue;
                }
                let rtt = calculate_rtt_micros(ntp_timestamp, now_ntp, delay);
                if rtt > MAX_RTT_SAMPLE_MICROS {
                    continue;
                }
                state.rtt.sample(rtt);
                state.last_rtt_sample_at = Some(now);
                state.stats.rtt_micros = state.rtt.srtt_micros();
            }
            RtcpPacket::Echo(
                request @ Echo {
                    kind: EchoKind::Request,
                    ..
                },
            ) => echo_requests.push(request),
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct PlayoutBufferRamp {
    from: Duration,
    to: Duration,
    starts_at: Instant,
    step: Duration,
    interval: Duration,
}

impl PlayoutBufferRamp {
    const STEPS: u32 = 100;
    const COOLDOWN: Duration = Duration::from_secs(2);

    fn new(from: Duration, to: Duration, now: Instant) -> Option<Self> {
        let difference = from.max(to) - from.min(to);
        if difference <= Duration::from_millis(15) {
            return None;
        }
        let step = difference / Self::STEPS;
        Some(Self {
            from,
            to,
            starts_at: now,
            step,
            interval: step.saturating_mul(8),
        })
    }

    fn may_restart(self, now: Instant) -> bool {
        let ramp = self.interval.saturating_mul(Self::STEPS);
        now.saturating_duration_since(self.starts_at) >= ramp.saturating_add(Self::COOLDOWN)
    }

    fn state(self, now: Instant) -> crate::recovery::ReceiveBufferState {
        let elapsed = now.saturating_duration_since(self.starts_at);
        let completed =
            (elapsed.as_nanos() / self.interval.as_nanos()).min(u128::from(Self::STEPS)) as u32;
        let finished = completed == Self::STEPS;
        let window = if finished {
            self.to
        } else if self.from < self.to {
            self.from
                .saturating_add(self.step.saturating_mul(completed))
        } else {
            self.from
                .saturating_sub(self.step.saturating_mul(completed))
        };
        crate::recovery::ReceiveBufferState {
            window,
            scaling: !self.may_restart(now),
            next_update: if finished {
                None
            } else {
                self.starts_at
                    .checked_add(self.interval.saturating_mul(completed + 1))
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum PlayoutWindow {
    Stable(Duration),
    Ramping(PlayoutBufferRamp),
}

#[derive(Debug, Clone)]
pub struct SimpleReceiverCore {
    advanced_history_limit: Option<usize>,
    direct_media_seen: bool,
    retained_advanced_cutover: bool,
    flow_id: u32,
    cname: String,
    nack_mode: NackMode,
    sequence_extender: SequenceExtender,
    missing_tracker: MissingTracker,
    peer_ssrc: Option<u32>,
    base_sequence: Option<u32>,
    highest_sequence: Option<u32>,
    main_rtp_time: MainRtpTime,
    highest_source_phase: Option<u32>,
    playout_reanchor: Option<PlayoutReanchor>,
    retained_sequence_skipped: u32,
    framing_received_base: u64,
    last_sender_report: Option<ReceivedSenderReport>,
    last_buffer_loss_sample: [u64; 3],
    peer_recovery_target: Option<Duration>,
    playout_window: Option<PlayoutWindow>,
    next_recovery_window_update: Option<Instant>,
    rtcp: RtcpScheduler,
    stats: ReceiverStats,
    recovery: RecoveryConfig,
    congestion_control: CongestionControlMode,
    return_window_started: Instant,
    return_window_bytes: u64,
    nack_scratch: Vec<u32>,
    nack_packet_scratch: Vec<u8>,
    tuning: RecoveryTuning,
    rtt: RttEstimator,
    /// Next echo request; set at the first data packet.
    next_echo_at: Option<Instant>,
    /// No NACK packet before this instant (the feedback interval).
    next_nack_packet_at: Option<Instant>,
    /// Largest recent reordering, for the adaptive first-NACK delay.
    reorder: ReorderEstimate,
    /// A retry-marked packet was seen: unmarked arrivals are originals.
    sender_marks_retries: bool,
    /// When the last data packet arrived.
    last_arrival_at: Option<Instant>,
    last_bonded_original_at: Option<Instant>,
    bonded_media_spacing: RttEstimator,
    /// Packet gap inside bursts (re-NACK drain).
    burst_rate: BurstRate,
    /// How fast the highest sequence moves (duplicate ring size, outage
    /// evidence).
    advance: SequenceAdvance,
    /// Consecutive originals read as stale far behind the highest, and the
    /// low 16 bits of the last one: a long enough run in sequence order is
    /// a sender that jumped its numbering, read forward.
    far_run: u32,
    far_run_last: u16,
    /// Smallest echo-measured RTT: Karn samples under half of it are refused.
    echo_rtt_min_us: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct PlayoutReanchor {
    source_phase: Option<u32>,
    window: Duration,
    first_refusal: Option<Instant>,
}

impl PlayoutReanchor {
    fn accepts(&mut self, phase: u32, clock_hz: u64, retry: bool, now: Instant) -> bool {
        if retry {
            return false;
        }
        let behind = self
            .source_phase
            .map_or(0, |highest| highest.wrapping_sub(phase) as i32);
        if self.window.is_zero()
            || behind <= 0
            || (behind as u128) * 1_000_000_000 <= self.window.as_nanos() * u128::from(clock_hz)
        {
            return true;
        }
        now.saturating_duration_since(*self.first_refusal.get_or_insert(now)) >= self.window
    }
}

#[derive(Debug, Clone, Copy)]
struct ReceivedSenderReport {
    report: SenderReport,
    received_ntp: u64,
    // A validated Direct relabel changes the lookup ID of a retained report.
    flow_id: u32,
}

/// The highest source time on the current Main sequence timeline. Use
/// extended ticks so a retained cutover still works across RTP clock wrap.
#[derive(Debug, Clone, Copy, Default)]
struct MainRtpTime {
    latest: Option<MainRtpSample>,
    cutover: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
struct MainRtpSample {
    sequence: u32,
    timestamp: u32,
    ticks: i64,
}

impl MainRtpTime {
    fn extend(&self, timestamp: u32) -> i64 {
        self.latest.map_or(0, |latest| {
            latest.ticks + i64::from(timestamp.wrapping_sub(latest.timestamp) as i32)
        })
    }

    fn note_original(&mut self, sample: MainRtpSample) {
        if let Some(latest) = self.latest.as_mut() {
            if (sample.sequence.wrapping_sub(latest.sequence) as i32) > 0 {
                latest.sequence = sample.sequence;
                if sample.ticks > latest.ticks {
                    *latest = sample;
                }
            }
        } else {
            self.latest = Some(sample);
        }
    }
}

/// Marks per recovery window kept by [`SequenceAdvance`].
const ADVANCE_MARKS: usize = 8;

/// Originals in a row, each one after the other in sequence order and all
/// far behind the highest with no gap in arrivals, after which the receiver
/// accepts that the sender's numbering jumped.
const FAR_RUN_RESYNC: u32 = 32;

/// How far ahead of the highest a retransmission is read without an
/// outage to explain it: a tail probe after that many packets lost at the
/// end of a burst. A repair would have to arrive 64512 or more behind the
/// highest to be misread within it.
const RETRY_AHEAD_ALLOWANCE: u32 = 1_024;

/// The duplicate ring covers this many times the most sequences the
/// highest advanced within one recovery window.
const DUPLICATE_RING_HEADROOM: u32 = 2;

/// The packet gap inside bursts, from runs of arrivals less than
/// `BURST_RUN_BREAK` apart: a run of at least `BURST_RUN_MIN_PACKETS` gives
/// a sample (span / gaps), smoothed 1/4. Batched reads (many packets at one
/// clock reading) still average out over a run. A paced stream whose
/// packets are 1 ms or more apart forms no runs and has no gap.
#[derive(Debug, Clone, Copy, Default)]
struct BurstRate {
    run_start: Option<Instant>,
    run_last: Option<Instant>,
    run_packets: u32,
    /// Smoothed gap in microseconds (0: not known yet).
    gap_micros: f64,
}

const BURST_RUN_BREAK: Duration = Duration::from_millis(1);
const BURST_RUN_MIN_PACKETS: u32 = 32;
const BURST_RUN_MAX_PACKETS: u32 = 1_024;

impl BurstRate {
    fn observe(&mut self, now: Instant) {
        match self.run_last {
            Some(last) if now.saturating_duration_since(last) < BURST_RUN_BREAK => {
                self.run_packets += 1;
                self.run_last = Some(now);
                if self.run_packets >= BURST_RUN_MAX_PACKETS {
                    self.close_run();
                    self.start_run(now);
                }
            }
            _ => {
                self.close_run();
                self.start_run(now);
            }
        }
    }

    fn start_run(&mut self, now: Instant) {
        self.run_start = Some(now);
        self.run_last = Some(now);
        self.run_packets = 1;
    }

    fn close_run(&mut self) {
        let (Some(start), Some(last)) = (self.run_start, self.run_last) else {
            return;
        };
        if self.run_packets < BURST_RUN_MIN_PACKETS {
            return;
        }
        let span = last.saturating_duration_since(start).as_secs_f64() * 1e6;
        if span <= 0.0 {
            return;
        }
        let gap = span / f64::from(self.run_packets - 1);
        if self.gap_micros == 0.0 {
            self.gap_micros = gap;
        } else {
            self.gap_micros += (gap - self.gap_micros) / 4.0;
        }
    }

    /// The smoothed gap, once a run has been measured.
    fn gap(&self) -> Option<Duration> {
        (self.gap_micros > 0.0).then(|| Duration::from_secs_f64(self.gap_micros / 1e6))
    }
}

/// How far the highest sequence moved within about one recovery window:
/// sizes the duplicate-detection ring, and tells the first packet after a
/// long outage (the time since the last arrival is consistent with the
/// sequences skipped) from a stale packet (no such time passed).
const ADVANCE_MARK_SLOTS: usize = ADVANCE_MARKS + 1;

#[derive(Debug, Clone, Default)]
struct SequenceAdvance {
    /// Fixed ring of `(instant, highest)` every `window / ADVANCE_MARKS`, at
    /// most `ADVANCE_MARKS + 1` of them (never heap-allocates on the RX path).
    marks: [Option<(Instant, u32)>; ADVANCE_MARK_SLOTS],
    marks_head: usize,
    marks_len: usize,
    next_mark_at: Option<Instant>,
    /// The most sequences the highest advanced between the oldest mark and
    /// a new one.
    max_window: u32,
    /// The highest sequence rate seen over at least half a window, in
    /// packets per second (0: not known yet).
    max_rate_pps: f64,
}

impl SequenceAdvance {
    /// Records the highest sequence at `now` once per mark interval.
    /// Returns the largest advance within a window when it changed.
    fn observe(&mut self, highest: u32, now: Instant, window: Duration) -> Option<u32> {
        if self.next_mark_at.is_some_and(|at| now < at) {
            return None;
        }
        let interval = (window / ADVANCE_MARKS as u32).max(Duration::from_millis(1));
        self.next_mark_at = Some(now + interval);
        if self.marks_len == ADVANCE_MARK_SLOTS {
            self.marks_head = (self.marks_head + 1) % ADVANCE_MARK_SLOTS;
            self.marks_len -= 1;
        }
        let tail = (self.marks_head + self.marks_len) % ADVANCE_MARK_SLOTS;
        self.marks[tail] = Some((now, highest));
        self.marks_len += 1;
        let (since, first) = self.marks[self.marks_head]?;
        let advance = highest.wrapping_sub(first);
        if advance >= 1 << 31 {
            return None;
        }
        let span = now.saturating_duration_since(since);
        if span >= window / 2 && !span.is_zero() {
            let rate = f64::from(advance) / span.as_secs_f64();
            if rate > self.max_rate_pps {
                self.max_rate_pps = rate;
            }
        }
        if advance > self.max_window {
            self.max_window = advance;
            return Some(advance);
        }
        None
    }

    /// Forgets the marks (a new sender, or a forward jump that is no
    /// rate); the rates seen are kept.
    fn reset(&mut self) {
        self.marks = [None; ADVANCE_MARK_SLOTS];
        self.marks_head = 0;
        self.marks_len = 0;
        self.next_mark_at = None;
    }
}

/// The largest recent displacement of an original packet (hole detection
/// to arrival), decaying with a fixed half-life.
#[derive(Debug, Clone, Copy, Default)]
struct ReorderEstimate {
    micros: f64,
    at: Option<Instant>,
}

const REORDER_HALF_LIFE_SECS: f64 = 10.0;

impl ReorderEstimate {
    fn at(&self, now: Instant) -> Duration {
        let Some(at) = self.at else {
            return Duration::ZERO;
        };
        let elapsed = now.saturating_duration_since(at).as_secs_f64();
        let decayed = self.micros * (-elapsed / REORDER_HALF_LIFE_SECS).exp2();
        Duration::from_micros(decayed as u64)
    }

    fn sample(&mut self, displacement: Duration, now: Instant) {
        let current = self.at(now).as_micros() as f64;
        self.micros = current.max(displacement.as_micros() as f64);
        self.at = Some(now);
    }
}

impl SimpleReceiverCore {
    pub fn new(flow_id: u32, cname: impl Into<String>, nack_mode: NackMode) -> Self {
        Self {
            flow_id,
            cname: normalized_cname(cname),
            nack_mode,
            sequence_extender: SequenceExtender::new(),
            missing_tracker: default_receiver_tracker(),
            advanced_history_limit: None,
            direct_media_seen: false,
            retained_advanced_cutover: false,
            peer_ssrc: None,
            base_sequence: None,
            highest_sequence: None,
            main_rtp_time: MainRtpTime::default(),
            highest_source_phase: None,
            playout_reanchor: None,
            retained_sequence_skipped: 0,
            framing_received_base: 0,
            last_sender_report: None,
            last_buffer_loss_sample: [0; 3],
            peer_recovery_target: None,
            playout_window: None,
            next_recovery_window_update: None,
            rtcp: RtcpScheduler::new(RtcpIntervals::default()),
            stats: ReceiverStats::new(flow_id),
            recovery: RecoveryConfig::default(),
            congestion_control: CongestionControlMode::default(),
            return_window_started: Instant::now(),
            return_window_bytes: 0,
            nack_scratch: Vec::new(),
            nack_packet_scratch: Vec::new(),
            tuning: RecoveryTuning::default(),
            rtt: RttEstimator::new(),
            next_echo_at: None,
            next_nack_packet_at: None,
            reorder: ReorderEstimate::default(),
            sender_marks_retries: false,
            last_arrival_at: None,
            last_bonded_original_at: None,
            bonded_media_spacing: RttEstimator::new(),
            burst_rate: BurstRate::default(),
            advance: SequenceAdvance::default(),
            far_run: 0,
            far_run_last: 0,
            echo_rtt_min_us: None,
        }
        .with_startup_window()
    }

    fn with_startup_window(mut self) -> Self {
        self.apply_startup_window();
        self
    }

    pub fn with_rtcp_intervals(mut self, intervals: RtcpIntervals) -> Self {
        self.rtcp = RtcpScheduler::new(intervals);
        self
    }

    pub fn with_recovery_tuning(mut self, tuning: RecoveryTuning) -> Self {
        self.set_recovery_tuning(tuning);
        self
    }

    /// Start an independent receiver flow with this receiver's configuration.
    pub fn fresh_for_flow(&self, flow_id: u32) -> Self {
        Self::new(flow_id, self.cname.as_str(), self.nack_mode)
            .with_rtcp_intervals(self.rtcp.intervals)
            .with_recovery_config(self.recovery.clone(), self.congestion_control)
            .with_recovery_tuning(self.tuning)
    }

    pub fn set_cname(&mut self, cname: impl Into<String>) {
        self.cname = normalized_cname(cname);
    }

    /// Set the receiver's control cadence while retaining its recovery state.
    pub fn set_rtcp_intervals(&mut self, intervals: RtcpIntervals) {
        self.rtcp = RtcpScheduler::new(intervals);
        self.next_echo_at = self.next_echo_at.map(|_| Instant::now());
    }

    /// Restart path-specific RTCP timing after a control socket changes.
    /// Media statistics and missing packets stay associated with the flow.
    pub fn reset_rtcp_path(&mut self, now: Instant) {
        self.last_sender_report = None;
        self.rtt = RttEstimator::new();
        self.echo_rtt_min_us = None;
        self.rtcp = RtcpScheduler::new(self.rtcp.intervals);
        self.next_echo_at = self.next_echo_at.map(|_| now);
        self.last_bonded_original_at = None;
        self.bonded_media_spacing = RttEstimator::new();
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        self.tuning = tuning;
        self.apply_startup_window();
    }

    /// The tracker's startup window: [`RecoveryTuning::ordered_startup_hold`]
    /// of the recovery age (the hold of the default ordered buffer).
    fn apply_startup_window(&mut self) {
        let window = self
            .tuning
            .ordered_startup_hold(self.missing_tracker.recovery_age());
        self.missing_tracker.set_startup_window(window);
    }

    pub fn recovery_tuning(&self) -> RecoveryTuning {
        self.tuning
    }

    /// The RTT this receiver measured (echo and Karn samples).
    pub fn rtt(&self) -> RttEstimator {
        self.rtt
    }

    /// Current age limit for the flow's missing packets.
    pub fn recovery_age(&self) -> Duration {
        self.missing_tracker.recovery_age()
    }

    pub(crate) fn nack_time_left(&self, now: Instant) -> Duration {
        let age = receive_age_limit(self.playout_buffer_state(now).window);
        self.missing_tracker
            .next_due_expiry_at(now, age)
            .map_or(age, |deadline| deadline - now)
    }

    /// Set the retention window without resetting sequence tracking or RTT.
    pub fn set_recovery_age(&mut self, age: Duration, now: Instant) {
        self.peer_recovery_target = None;
        self.playout_window = None;
        self.next_recovery_window_update = None;
        if age != self.recovery_age() {
            self.missing_tracker.set_recovery_age(age, now);
        }
    }

    /// The current playout window while progressing toward the negotiated
    /// peer target. Target and playout are maintained on separate schedules.
    pub fn playout_buffer_state(&self, now: Instant) -> crate::recovery::ReceiveBufferState {
        let window = match self.playout_window {
            Some(PlayoutWindow::Ramping(ramp)) => return ramp.state(now),
            Some(PlayoutWindow::Stable(window)) => window,
            None => self.recovery_age(),
        };
        crate::recovery::ReceiveBufferState {
            window,
            scaling: false,
            next_update: None,
        }
    }

    pub(crate) fn adapt_recovery_age(&mut self, target: Duration, now: Instant) {
        let current = self.playout_buffer_state(now);
        if !current.scaling {
            self.playout_window = Some(PlayoutBufferRamp::new(current.window, target, now).map_or(
                PlayoutWindow::Stable(current.window),
                PlayoutWindow::Ramping,
            ));
        }
        self.peer_recovery_target = Some(target);
        self.update_recovery_window(now);
    }

    pub(crate) fn peer_recovery_target(&self) -> Duration {
        self.peer_recovery_target
            .unwrap_or_else(|| self.recovery_age())
    }

    fn sync_recovery_window(&mut self, now: Instant) {
        if self
            .next_recovery_window_update
            .is_some_and(|next| now >= next)
        {
            self.update_recovery_window(now);
        }
    }

    fn update_recovery_window(&mut self, now: Instant) {
        let state = self.playout_buffer_state(now);
        self.next_recovery_window_update = state.next_update;
        if state.window != self.recovery_age() {
            self.missing_tracker.set_recovery_age(state.window, now);
        }
    }

    pub(crate) fn adjust_recovery_buffer(
        &mut self,
        sender_limit: Duration,
        rtt_multiplier: u32,
        now: Instant,
        shared_stats: Option<ReceiverStats>,
    ) -> Option<Duration> {
        if self.stats.received_packets == 0 && self.stats.duplicate_packets == 0 {
            return None;
        }
        let maximum = self.recovery.length_max.min(sender_limit);
        if maximum < self.recovery.length_min {
            return None;
        }
        let stats = shared_stats.unwrap_or_else(|| self.stats());
        let sample = [
            stats.holes_expired,
            stats.recovered_on_third_request,
            stats.recovered_after_third_request,
        ];
        let [previous_loss, previous_third, previous_more] =
            std::mem::replace(&mut self.last_buffer_loss_sample, sample);
        let loss = sample[0].saturating_sub(previous_loss);
        let third = sample[1].saturating_sub(previous_third);
        let more = sample[2].saturating_sub(previous_more);
        let target = if loss > 25 {
            maximum
        } else {
            let rtt = self
                .rtt
                .srtt_micros()
                .map(|us| {
                    Duration::from_micros(us).clamp(
                        self.recovery.rtt_min,
                        self.recovery.rtt_max.max(self.recovery.rtt_min),
                    )
                })
                .unwrap_or(self.recovery.rtt_min);
            let base = rtt
                .saturating_mul(rtt_multiplier)
                .saturating_add(self.recovery.reorder_buffer);
            let factor = 100_u32
                .saturating_add(5 * loss as u32)
                .saturating_add(u32::try_from(third).unwrap_or(u32::MAX))
                .saturating_add(u32::try_from(more).unwrap_or(u32::MAX).saturating_mul(2));
            (base.saturating_mul(factor) / 100).max(
                self.peer_recovery_target()
                    .saturating_sub(Duration::from_millis(50)),
            )
        };
        let target = target.clamp(self.recovery.length_min, maximum);
        self.adapt_recovery_age(target, now);
        Some(target)
    }

    pub fn with_recovery_config(
        mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) -> Self {
        self.set_recovery_config(recovery, congestion_control);
        self
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        self.peer_recovery_target = None;
        self.playout_window = None;
        self.next_recovery_window_update = None;
        self.missing_tracker.reconfigure_playout(
            recovery_window_packets(&recovery),
            effective_recovery_age(&recovery),
        );
        self.missing_tracker
            .set_initial_nack_delay(recovery.reorder_buffer);
        self.recovery = recovery;
        self.apply_startup_window();
        self.congestion_control = congestion_control;
        self.return_window_started = Instant::now();
        self.return_window_bytes = 0;
    }

    pub fn accept_packet(&mut self, packet: &[u8]) -> Result<ReceivedPayload> {
        self.accept_packet_at(packet, Instant::now())
    }

    /// [`Self::accept_packet`] with the caller's clock reading.
    pub fn accept_packet_at(&mut self, packet: &[u8], now: Instant) -> Result<ReceivedPayload> {
        let packet = RtpPacket::decode(packet)?;
        self.accept_rtp_packet_at(packet, now)
    }

    pub fn accept_rtp_packet(&mut self, packet: RtpPacket<'_>) -> Result<ReceivedPayload> {
        self.accept_rtp_packet_at(packet, Instant::now())
    }

    /// [`Self::accept_rtp_packet`] with the caller's clock reading, so a
    /// transport that already read the clock for the datagram does not read
    /// it again.
    ///
    /// A set SSRC least significant bit marks a retransmission (librist, and
    /// rist-rs senders since P7): it is cleared before the SSRC is compared,
    /// so a repair never looks like a new sender.
    pub fn accept_rtp_packet_at(
        &mut self,
        mut packet: RtpPacket<'_>,
        now: Instant,
    ) -> Result<ReceivedPayload> {
        let retry = packet.header.ssrc & 1 == 1;
        packet.header.ssrc &= !1;
        self.accept_rtp_packet_with_retry_at(packet, retry, now)
    }

    /// [`Self::accept_rtp_packet_at`] for a transport that already read and
    /// cleared the retry bit of the SSRC (the Main profile keys flows by
    /// `ssrc & !1`). `retry` says whether the datagram was a retransmission.
    pub fn accept_rtp_packet_with_retry_at(
        &mut self,
        packet: RtpPacket<'_>,
        retry: bool,
        now: Instant,
    ) -> Result<ReceivedPayload> {
        self.accept_short_sequence_packet(packet, retry, now, false, false)
            .map(|(received, _)| received)
    }

    /// Main can retain the source clock while the sender changes sequence
    /// numbering. Signal the cutover to playout without restarting RTCP.
    pub(crate) fn accept_main_rtp_packet_with_retry_at(
        &mut self,
        packet: RtpPacket<'_>,
        retry: bool,
        now: Instant,
        bonded: bool,
    ) -> Result<(ReceivedPayload, bool)> {
        self.accept_short_sequence_packet(packet, retry, now, bonded, true)
    }

    fn accept_short_sequence_packet(
        &mut self,
        packet: RtpPacket<'_>,
        retry: bool,
        now: Instant,
        bonded: bool,
        main: bool,
    ) -> Result<(ReceivedPayload, bool)> {
        if packet.header.payload_type != RTP_PAYLOAD_TYPE_MPEGTS {
            return Err(crate::Error::UnsupportedRtpPayloadType(
                packet.header.payload_type,
            ));
        }
        let payload = if let Some(extension) = packet.extension {
            if extension.has_null_packet_deletion() {
                // A malformed NPD map leaves the original RTP payload intact.
                expand_null_packets(packet.payload, extension.npd_bits)
                    .unwrap_or_else(|_| packet.payload.to_vec())
            } else {
                packet.payload.to_vec()
            }
        } else {
            packet.payload.to_vec()
        };
        let wire_sequence = packet.header.sequence_number;
        let timestamp = packet.header.timestamp;
        let reanchoring =
            self.peer_ssrc == Some(packet.header.ssrc) && self.playout_reanchor.is_some();
        if reanchoring && !self.accepts_playout_packet(timestamp, MPEGTS_CLOCK_HZ, retry, now) {
            return Ok((
                self.ignore_stale_payload(u32::from(wire_sequence), retry, payload),
                false,
            ));
        }
        self.sync_recovery_window(now);
        self.set_peer_ssrc(packet.header.ssrc);
        if reanchoring {
            self.begin_playout_reanchor();
        }
        if !bonded && self.advanced_history_limit.take().is_some() {
            self.missing_tracker
                .set_hole_distance(MAX_TRACKED_HOLE_DISTANCE);
        }
        let highest = self.highest_sequence;
        let source_ticks = main.then(|| self.main_rtp_time.extend(timestamp));
        if let Some(ticks) = source_ticks {
            if self
                .main_rtp_time
                .cutover
                .is_some_and(|cutover| ticks < cutover)
            {
                // A delayed packet of the previous numbering must not fill
                // a current hole or advance the new receive sequence.
                let sequence = highest.map_or(u32::from(wire_sequence), |highest| {
                    extend_near(highest, wire_sequence)
                });
                return Ok((self.ignore_stale_payload(sequence, retry, payload), false));
            }
            // librist advances the source timeline but suppresses recovery
            // for a gap over half the ring. A retry may advance the queue,
            // so also compare against the last accepted original.
            let rollback = highest
                .zip(self.main_rtp_time.latest)
                .and_then(|(highest, latest)| {
                    let forward = wire_sequence.wrapping_sub(highest as u16);
                    (!retry
                        && ticks > latest.ticks
                        && wire_sequence.wrapping_sub(latest.sequence as u16) > 1 << 15
                        && forward > 1 << 15)
                        .then_some((highest, u32::from(forward)))
                });
            if let Some((highest, forward)) = rollback {
                let sequence = highest.wrapping_add(forward);
                self.main_rtp_time.note_original(MainRtpSample {
                    sequence,
                    timestamp,
                    ticks,
                });
                self.main_rtp_time.cutover = Some(ticks);
                self.retained_sequence_skipped =
                    self.retained_sequence_skipped.wrapping_add(forward - 1);
                self.missing_tracker.reset();
                // Re-anchor an active flow even at the u32 boundary.
                self.missing_tracker.set_startup_window(Duration::ZERO);
                self.far_run = 0;
                let received = self.observe_payload(sequence, retry, payload, now);
                self.note_source_phase(timestamp);
                self.apply_startup_window();
                return Ok((received, true));
            }
        }
        let sequence = match highest {
            Some(highest) => self.extend_received(highest, wire_sequence, retry, now),
            None => self.sequence_extender.extend(wire_sequence),
        };
        let received = self.observe_payload(sequence, retry, payload, now);
        if !retry && !received.duplicate {
            self.note_source_phase(timestamp);
        }
        if reanchoring {
            self.apply_startup_window();
        }
        if let Some(ticks) = source_ticks.filter(|_| !retry && !received.duplicate) {
            self.main_rtp_time.note_original(MainRtpSample {
                sequence,
                timestamp,
                ticks,
            });
        }
        Ok((received, false))
    }

    pub(crate) fn accept_full_sequence_at(
        &mut self,
        ssrc: u32,
        header: &AdvancedHeader,
        payload: Vec<u8>,
        now: Instant,
        history_limit: usize,
    ) -> ReceivedPayload {
        let sequence = header.sequence;
        let retry = header.retransmit;
        let reanchoring = self.peer_ssrc == Some(ssrc) && self.playout_reanchor.is_some();
        if reanchoring
            && !self.accepts_playout_packet(header.timestamp, ADVANCED_CLOCK_HZ, retry, now)
        {
            return self.ignore_stale_payload(sequence, retry, payload);
        }
        self.sync_recovery_window(now);
        self.set_peer_ssrc(ssrc);
        if reanchoring {
            self.begin_playout_reanchor();
        }
        if self.main_rtp_time.latest.is_some() {
            // The full-width Direct timeline uses its own clock and framing.
            self.main_rtp_time = MainRtpTime::default();
        }
        let cutover = self.retained_advanced_cutover;
        if cutover && retry {
            return self.ignore_stale_payload(sequence, retry, payload);
        }
        if self.advanced_history_limit != Some(history_limit) {
            if !cutover
                && self.advanced_history_limit.is_none()
                && self
                    .highest_sequence
                    .is_some_and(|highest| extend_near(highest, sequence as u16) != sequence)
            {
                // A Main fallback packet carries only low sequence bits. The
                // first full wire sequence can reveal a different epoch.
                self.reset_sequence_tracking();
            }
            self.advanced_history_limit = Some(history_limit);
            self.missing_tracker
                .set_hole_distance(history_limit.saturating_sub(1).min(i32::MAX as usize) as u32);
        }
        if cutover {
            if let Some(highest) = self.highest_sequence.take() {
                // The new raw sequence can start on either side of the
                // old one. Keep the RTCP's count of actual packets across
                // the change, without reporting the skipped slots as lost.
                let skipped = sequence.wrapping_sub(highest).wrapping_sub(1);
                self.retained_sequence_skipped =
                    self.retained_sequence_skipped.wrapping_add(skipped);
            }
            self.retained_advanced_cutover = false;
            self.missing_tracker.set_startup_window(Duration::ZERO);
        }
        self.direct_media_seen = true;
        let received = self.observe_payload(sequence, retry, payload, now);
        if !retry && !received.duplicate {
            self.note_source_phase(header.timestamp);
        }
        if cutover || reanchoring {
            self.apply_startup_window();
        }
        received
    }

    /// Wait for an original that can establish a new playout and recovery run.
    pub fn request_playout_reanchor(&mut self, window: Duration, uses_source_clock: bool) {
        self.playout_reanchor.get_or_insert(PlayoutReanchor {
            source_phase: self.highest_source_phase.filter(|_| uses_source_clock),
            window,
            first_refusal: None,
        });
    }

    /// The normalized SSRC whose media sequence the tracker currently holds.
    pub fn peer_ssrc(&self) -> Option<u32> {
        self.peer_ssrc
    }

    fn accepts_playout_packet(
        &mut self,
        phase: u32,
        clock_hz: u64,
        retry: bool,
        now: Instant,
    ) -> bool {
        match &mut self.playout_reanchor {
            Some(reanchor) => reanchor.accepts(phase, clock_hz, retry, now),
            None => true,
        }
    }

    fn begin_playout_reanchor(&mut self) {
        self.reset_receive_framing();
        self.missing_tracker.set_startup_window(Duration::ZERO);
    }

    fn note_source_phase(&mut self, phase: u32) {
        if !self
            .highest_source_phase
            .is_some_and(|highest| (phase.wrapping_sub(highest) as i32) <= 0)
        {
            self.highest_source_phase = Some(phase);
        }
    }

    fn ignore_stale_payload(
        &mut self,
        sequence: u32,
        retry: bool,
        payload: Vec<u8>,
    ) -> ReceivedPayload {
        self.stats.retry_packets_received += u64::from(retry);
        self.stats.stale_far_behind += 1;
        self.stats.record_receive(
            payload.len(),
            true,
            false,
            0,
            self.missing_tracker.missing_len(),
        );
        ReceivedPayload {
            sequence,
            recovered: false,
            duplicate: true,
            newly_missing: Vec::new(),
            payload,
        }
    }

    fn set_peer_ssrc(&mut self, ssrc: u32) {
        if self.peer_ssrc.is_some_and(|peer_ssrc| peer_ssrc != ssrc) {
            self.reset_sequence_tracking();
        }
        self.peer_ssrc = Some(ssrc);
    }

    fn reset_sequence_tracking(&mut self) {
        self.sequence_extender.reset();
        self.missing_tracker.reset();
        self.base_sequence = None;
        self.highest_sequence = None;
        self.main_rtp_time = MainRtpTime::default();
        self.highest_source_phase = None;
        self.playout_reanchor = None;
        self.retained_advanced_cutover = false;
        self.retained_sequence_skipped = 0;
        self.advance.reset();
        self.far_run = 0;
    }

    /// Clear a bonded leg's obsolete media sequence state after the shared
    /// Main flow has accepted a retained-clock cutover.
    pub(crate) fn reset_retained_main_sequence(&mut self) {
        self.reset_sequence_tracking();
    }

    pub(crate) fn reset_receive_framing(&mut self) {
        self.reset_sequence_tracking();
        self.missing_tracker
            .set_hole_distance(MAX_TRACKED_HOLE_DISTANCE);
        self.advanced_history_limit = None;
        self.direct_media_seen = false;
        self.stats.currently_missing_packets = 0;
        self.next_nack_packet_at = None;
        self.framing_received_base = self
            .stats
            .received_packets
            .saturating_sub(self.stats.duplicate_packets);
        self.last_bonded_original_at = None;
        self.bonded_media_spacing = RttEstimator::new();
    }

    pub(crate) fn reset_retained_advanced_sequence(&mut self) {
        self.missing_tracker.reset();
        self.stats.currently_missing_packets = 0;
        self.advance.reset();
        self.far_run = 0;
        self.next_nack_packet_at = None;
        self.retained_advanced_cutover = true;
    }

    pub(crate) fn advanced_sequence_rolled_back(&self, sequence: u32) -> bool {
        self.highest_sequence
            .is_some_and(|highest| (sequence.wrapping_sub(highest) as i32) < 0)
    }

    pub(crate) fn has_receive_media(&self) -> bool {
        self.stats.received_packets != 0
    }

    pub(crate) fn has_direct_media(&self) -> bool {
        self.direct_media_seen
    }

    /// Rebind the active tracker to its validated RTCP identity. The
    /// target can supply control timing but has no admitted media state.
    pub(crate) fn promote_advanced_flow(&mut self, flow_id: u32, target: Option<Self>) {
        if let Some(report) = &mut self.last_sender_report {
            if report.flow_id == self.flow_id {
                report.flow_id = flow_id;
            }
        }
        self.flow_id = flow_id;
        self.stats.flow_id = flow_id;
        self.peer_ssrc = Some(flow_id);
        if let Some(target) = target {
            if let Some(report) = target
                .last_sender_report
                .filter(|report| report.flow_id == flow_id)
            {
                self.last_sender_report = Some(report);
            }
            if !self.rtt.is_measured() && target.rtt.is_measured() {
                self.rtt = target.rtt;
                self.echo_rtt_min_us = target.echo_rtt_min_us;
                self.stats.rtt_samples_echo = target.stats.rtt_samples_echo;
            }
        }
    }

    fn observe_payload(
        &mut self,
        sequence: u32,
        retry: bool,
        payload: Vec<u8>,
        now: Instant,
    ) -> ReceivedPayload {
        if self.base_sequence.is_none() {
            self.base_sequence = Some(sequence);
        }
        let highest = match self.highest_sequence {
            Some(highest) if (sequence.wrapping_sub(highest) as i32) <= 0 => highest,
            Some(highest) => {
                if sequence.wrapping_sub(highest) > MAX_TRACKED_HOLE_DISTANCE / 2 {
                    self.stats.forward_jumps += 1;
                    // The jump is not a rate: a renumbering sender skips
                    // tens of thousands in no time. Measure from here.
                    self.advance.reset();
                }
                sequence
            }
            None => sequence,
        };
        self.highest_sequence = Some(highest);
        self.last_arrival_at = Some(now);
        self.burst_rate.observe(now);
        self.grow_duplicate_ring(highest, now);
        let observation = self.missing_tracker.observe_at(sequence, now);
        if retry {
            self.stats.retry_packets_received += 1;
        }
        if observation.recovered {
            self.on_hole_recovered(retry, now);
        }
        if !observation.newly_missing.is_empty() {
            // Keep next_poll_at() exact for the new holes.
            let delay = self.first_nack_delay(now);
            self.missing_tracker.set_initial_nack_delay(delay);
        }
        if self.tuning.measure_rtt && self.next_echo_at.is_none() {
            // The first echo request goes out with the first report.
            self.next_echo_at = Some(now);
        }
        let currently_missing = self.missing_tracker.missing_len();
        self.stats.record_receive(
            payload.len(),
            observation.duplicate,
            observation.recovered,
            observation.newly_missing.len(),
            currently_missing,
        );
        ReceivedPayload {
            sequence,
            recovered: observation.recovered,
            duplicate: observation.duplicate,
            newly_missing: observation.newly_missing,
            payload,
        }
    }

    /// Takes a Karn sample from the hole just recovered: only a repair
    /// marked as a retransmission, of a hole NACKed exactly once, gives an
    /// unambiguous NACK-to-repair time. It includes the sender's service
    /// delay, which is what the re-NACK interval has to cover.
    ///
    /// An original that fills a hole is a reordering sample for the
    /// adaptive first-NACK delay: always when the sender marks its
    /// retransmissions (seen once), otherwise only when no NACK went out
    /// yet or the arrival came too soon after it to be its repair.
    fn on_hole_recovered(&mut self, retry: bool, now: Instant) {
        let Some(hole) = self.missing_tracker.last_recovered() else {
            return;
        };
        if retry {
            self.sender_marks_retries = true;
            self.stats.recovered_on_third_request += u64::from(hole.nack_count == 3);
            self.stats.recovered_after_third_request += u64::from(hole.nack_count > 3);
        } else {
            let half_rtt = self
                .rtt
                .min_micros()
                .map_or(self.recovery.rtt_min, Duration::from_micros)
                / 2;
            let original = self.sender_marks_retries
                || hole.nack_count == 0
                || hole
                    .last_nack_at
                    .is_some_and(|nacked| now.saturating_duration_since(nacked) < half_rtt);
            if original {
                self.reorder
                    .sample(now.saturating_duration_since(hole.first_missing_at), now);
                self.stats.reorder_samples += 1;
            }
        }
        if !retry || !self.tuning.measure_rtt {
            return;
        }
        // Karn: with one NACK the repair answers it. With several and no
        // RTT yet (the backoff sent more before the first repair came
        // back), the first repair most likely answers the first NACK: a
        // bootstrap sample that errs late, so a sender that does not
        // answer echo requests still ends the backoff after one RTT.
        let nacked_at = match hole.nack_count {
            1 => hole.last_nack_at,
            2.. if !self.rtt.is_measured() => hole.first_nack_at,
            _ => None,
        };
        if let Some(nacked_at) = nacked_at {
            let sample = now.saturating_duration_since(nacked_at);
            if sample.is_zero() {
                return;
            }
            // A repair faster than half the best echo RTT cannot answer
            // this NACK: an earlier request's (or a duplicate) repair.
            if self
                .echo_rtt_min_us
                .is_some_and(|min| sample.as_micros() < u128::from(min / 2))
            {
                self.stats.rtt_samples_karn_rejected += 1;
                return;
            }
            self.rtt.sample_duration(sample);
            self.stats.rtt_samples_karn += 1;
        }
    }

    /// Grows the duplicate-detection ring so it covers
    /// [`DUPLICATE_RING_HEADROOM`] times the most sequences the stream
    /// advanced within one recovery window: a late duplicate repair is then
    /// still recognised, whatever max_bitrate says, at any rate up to the
    /// 16-bit horizon.
    fn grow_duplicate_ring(&mut self, highest: u32, now: Instant) {
        let window = self.missing_tracker.recovery_age();
        if let Some(advance) = self.advance.observe(highest, now, window) {
            let limit = self
                .advanced_history_limit
                .unwrap_or(MAX_RECEIVER_RING_PACKETS as usize);
            let wanted = (advance.saturating_mul(DUPLICATE_RING_HEADROOM) as usize).min(limit);
            if wanted > self.missing_tracker.capacity() {
                self.missing_tracker.grow_capacity(wanted);
            }
        }
    }

    /// Extends a received 16-bit sequence relative to the highest sequence
    /// seen, not the last packet, so a repair far behind does not shift the
    /// cycle of the next packet.
    ///
    /// A low-16 value up to 32768 behind the highest is read as behind,
    /// except for an original (not retry-marked) packet with no open hole
    /// and real evidence that it is the first after a gap of more than
    /// 32767 sequences:
    /// - the time since the last arrival, at twice the fastest sequence
    ///   rate seen, covers the sequences the forward reading skips (or,
    ///   before a rate is known, is at least the recovery age); or
    /// - it is the [`FAR_RUN_RESYNC`]-th of a run of originals, each more
    ///   than half the horizon behind and one after the other in sequence
    ///   order, with no packet read normally in between (a sender that
    ///   renumbered without a pause).
    ///
    /// A retransmission is read ahead of the highest only as far as a
    /// tail probe can be (see [`Self::extend_retry`]). Nor is an original
    /// read forward only because it is older than the duplicate ring: a
    /// late duplicate repair would otherwise open 32767 phantom holes,
    /// whose NACKs fetch ancient packets whose duplicates open more.
    fn extend_received(&mut self, highest: u32, sequence: u16, retry: bool, now: Instant) -> u32 {
        let near = extend_near(highest, sequence);
        let behind = highest.wrapping_sub(near);
        if retry {
            return self.extend_retry(highest, near, now);
        }
        if behind == 0 || behind >= 1 << 31 {
            self.far_run = 0;
            return near;
        }
        if behind <= MAX_TRACKED_HOLE_DISTANCE && self.missing_tracker.hole(near).is_some() {
            self.far_run = 0;
            return near;
        }
        let forward = u32::from(sequence.wrapping_sub(highest as u16));
        if self.outage_explains(forward, now) {
            self.far_run = 0;
            return highest.wrapping_add(forward);
        }
        if behind <= MAX_TRACKED_HOLE_DISTANCE / 2 {
            self.far_run = 0;
            return near;
        }
        if self.far_run > 0 && sequence == self.far_run_last.wrapping_add(1) {
            self.far_run += 1;
        } else {
            self.far_run = 1;
        }
        self.far_run_last = sequence;
        if self.far_run >= FAR_RUN_RESYNC {
            self.far_run = 0;
            return highest.wrapping_add(forward);
        }
        self.stats.stale_far_behind += 1;
        near
    }

    /// Extends a retransmission. Repairs answer NACKs of holes behind the
    /// highest; only a tail probe (the sender's newest packet, resent after
    /// a pause) can lie ahead, by the packets lost at the end of a burst.
    /// The nearest reading of a repair that arrives more than 32768 behind
    /// the highest (time from original to repair x rate > 2^15: late NACKs
    /// plus RTT, a duplicate copy, repairs queued at the sender) lies
    /// ahead, and read forward it would open phantom holes and deliver its
    /// payload under the wrong sequence. So a retry is read ahead only up
    /// to [`RETRY_AHEAD_ALLOWANCE`], or as far as the time since the last
    /// arrival explains (as for an original after an outage); otherwise it
    /// is read behind, where the tracker refuses it, and counted in
    /// `stale_far_behind`.
    fn extend_retry(&mut self, highest: u32, near: u32, now: Instant) -> u32 {
        let ahead = near.wrapping_sub(highest);
        if ahead == 0
            || ahead >= 1 << 31
            || ahead <= RETRY_AHEAD_ALLOWANCE
            || self.outage_explains(ahead, now)
        {
            return near;
        }
        self.stats.stale_far_behind += 1;
        near.wrapping_sub(1 << 16)
    }

    /// Whether the time since the last arrival can explain `forward`
    /// sequences lost: at twice the fastest rate seen it would have sent
    /// that many, or, with no rate known yet, it is at least the recovery
    /// age.
    fn outage_explains(&self, forward: u32, now: Instant) -> bool {
        let Some(last) = self.last_arrival_at else {
            return true;
        };
        let idle = now.saturating_duration_since(last);
        if self.advance.max_rate_pps > 0.0 {
            idle.as_secs_f64() * self.advance.max_rate_pps * 2.0 >= f64::from(forward)
        } else {
            // Without a rate only a far reading: a packet a little behind
            // after a pause is a late one, not 60000 lost.
            idle >= self.missing_tracker.recovery_age()
                && (1 << 16) - forward > MAX_TRACKED_HOLE_DISTANCE / 2
        }
    }

    pub fn build_feedback(&self) -> Vec<u8> {
        self.build_feedback_at(ntp_now())
    }

    pub fn build_feedback_at(&self, now_ntp: u64) -> Vec<u8> {
        self.build_feedback_at_with_cname(now_ntp, &self.cname)
    }

    fn build_feedback_at_with_cname(&self, now_ntp: u64, cname: &str) -> Vec<u8> {
        let missing = self.missing_tracker.missing_sequences().collect::<Vec<_>>();
        let mut out = Vec::new();
        self.encode_receiver_report_with_cname(now_ntp, cname, &mut out);
        encode_nack(self.nack_mode, self.flow_id, &missing, &mut out);
        out
    }

    pub fn build_feedback_and_record(&mut self) -> Vec<u8> {
        self.build_feedback_and_record_at(ntp_now())
    }

    pub fn build_feedback_and_record_at(&mut self, now_ntp: u64) -> Vec<u8> {
        self.stats.record_feedback();
        self.build_feedback_at(now_ntp)
    }

    pub(crate) fn build_feedback_and_record_with_cname(&mut self, cname: &str) -> Vec<u8> {
        self.stats.record_feedback();
        self.build_feedback_at_with_cname(ntp_now(), cname)
    }

    /// Build shared-flow feedback using the selected bonded leg's RTCP identity.
    pub fn build_bonded_feedback_via(&mut self, leg: &Self) -> Vec<u8> {
        self.last_sender_report = leg.last_sender_report;
        self.build_feedback_and_record_with_cname(&leg.cname)
    }

    pub fn build_receiver_report(&self, now_ntp: u64) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_receiver_report(now_ntp, &mut out);
        out
    }

    /// Returns the next due RTCP packet: a NACK (with a full receiver report)
    /// or a periodic receiver report. Returns at most one packet; holes that
    /// do not fit stay due for the next poll. See [`Self::poll_rtcp_into`].
    pub fn poll_rtcp(&mut self, now: Instant, now_ntp: u64) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.poll_rtcp_into(now, now_ntp, &mut out, 1);
        out.pop()
    }

    /// Appends up to `max_packets` due RTCP packets to `out` and returns how
    /// many it appended.
    ///
    /// Due holes are requested oldest first, in packets of at most
    /// [`MAX_NACK_RECORDS_PER_PACKET`] records (and at most 4096 sequences),
    /// each a full receiver report + SDES + NACK compound. A hole counts as
    /// requested only when its packet is returned: holes beyond
    /// `max_packets` stay due, and holes refused by the return bandwidth
    /// (`return_max_bitrate`, or `max_bitrate`) are deferred to the next
    /// budget window. A hole is requested at most once per poll, whatever
    /// the repeat delay. When no NACK goes out, a due periodic receiver
    /// report is returned instead.
    pub fn poll_rtcp_into(
        &mut self,
        now: Instant,
        now_ntp: u64,
        out: &mut Vec<Vec<u8>>,
        max_packets: usize,
    ) -> usize {
        self.poll_rtcp_with(now, now_ntp, max_packets, |packet| {
            out.push(packet.to_vec());
            true
        })
    }

    /// [`Self::poll_rtcp_into`] for a transport that sends each packet as it
    /// is built: `send` puts one packet on the wire and returns whether it
    /// went out. Holes count as requested (NACK count, repeat schedule,
    /// [`ReceiverStats`] NACK counters) only once `send` accepted their
    /// packet. When `send` returns `false`, the holes of that packet and of
    /// every packet not yet built stay due from `now`, nothing more is sent
    /// in this poll, and the return bandwidth charged for the refused packet
    /// is given back. Returns the number of packets `send` accepted.
    pub fn poll_rtcp_with<F>(
        &mut self,
        now: Instant,
        now_ntp: u64,
        max_packets: usize,
        mut send: F,
    ) -> usize
    where
        F: FnMut(&[u8]) -> bool,
    {
        if max_packets == 0 {
            return 0;
        }
        self.sync_recovery_window(now);
        // Nothing is offered to `send` after it refused a packet.
        let mut refused = false;
        let mut send = |packet: &[u8]| {
            refused = refused || !send(packet);
            !refused
        };
        let report_due = self.rtcp.poll_receiver_report(now);
        let mut echo = self.echo_due(now);
        let mut produced = 0;
        let first_nack_delay = self.first_nack_delay(now);
        self.missing_tracker
            .set_initial_nack_delay(first_nack_delay);
        self.stats.first_nack_delay_micros = first_nack_delay.as_micros() as u64;
        if self.nack_packet_due(now) {
            let wire = NackWire::Rtcp {
                now_ntp,
                echo,
                cname: None,
                bonded: false,
            };
            let (count, echo_sent) = self.push_due_nacks(now, max_packets, wire, &mut send);
            produced = count;
            if produced > 0 {
                self.next_nack_packet_at = Some(now + self.rtcp.intervals.feedback);
            }
            if echo_sent {
                self.echo_sent(now);
                echo = false;
            }
        }
        if produced == 0 {
            produced = self.send_due_report(now, now_ntp, report_due, echo, send);
        }
        produced
    }

    pub(crate) fn poll_rtcp_reports_with(
        &mut self,
        now: Instant,
        now_ntp: u64,
        send: impl FnMut(&[u8]) -> bool,
    ) -> usize {
        let report_due = self.rtcp.poll_receiver_report(now);
        let echo = self.echo_due(now);
        self.send_due_report(now, now_ntp, report_due, echo, send)
    }

    fn send_due_report(
        &mut self,
        now: Instant,
        now_ntp: u64,
        report_due: bool,
        echo: bool,
        mut send: impl FnMut(&[u8]) -> bool,
    ) -> usize {
        if report_due || echo {
            let mut report = Vec::with_capacity(96);
            self.encode_receiver_report(now_ntp, &mut report);
            if echo {
                self.encode_echo_request(now_ntp, &mut report);
            }
            if send(&report) {
                self.stats.record_feedback();
                if echo {
                    self.echo_sent(now);
                }
                return 1;
            }
        }
        0
    }

    /// The earliest instant at which [`Self::poll_rtcp_with`] can have
    /// something to send: a due NACK (not before the feedback interval since
    /// the last NACK packet), an echo request or a periodic report. `None`
    /// when nothing is scheduled. It can be early, never late. O(1).
    pub fn next_poll_at(&self) -> Option<Instant> {
        let echo = self.next_echo_at.filter(|_| self.tuning.measure_rtt);
        [self.next_nack_at(), echo, self.rtcp.next_report]
            .into_iter()
            .flatten()
            .min()
    }

    /// When a NACK is next due for this recovery flow.
    pub fn next_nack_at(&self) -> Option<Instant> {
        self.missing_tracker
            .next_nack_at()
            .map(|at| self.next_nack_packet_at.map_or(at, |gap| at.max(gap)))
    }

    /// Account for a media arrival on one bonded leg without opening holes
    /// in the leg's control state. The shared receiver tracks the holes.
    pub fn note_bonded_payload(&mut self, received: &ReceivedPayload, retry: bool, now: Instant) {
        if !retry {
            if let Some(previous) = self.last_bonded_original_at.replace(now) {
                self.bonded_media_spacing
                    .sample_duration(now.saturating_duration_since(previous));
            }
        }
        if self.tuning.measure_rtt && self.next_echo_at.is_none() {
            self.next_echo_at = Some(now);
        }
        self.stats.retry_packets_received += u64::from(retry);
        self.stats.record_receive(
            received.payload.len(),
            received.duplicate,
            received.recovered,
            0,
            0,
        );
    }

    pub(crate) fn note_advanced_bonded_payload(
        &mut self,
        received: &ReceivedPayload,
        retry: bool,
        now: Instant,
    ) {
        self.direct_media_seen = true;
        self.note_bonded_payload(received, retry, now);
    }

    pub(crate) fn bonded_media_interval(&self) -> Option<Duration> {
        // A single short gap can be part of a burst on an otherwise sparse leg.
        if self.bonded_media_spacing.samples() < 2 {
            return None;
        }
        self.bonded_media_spacing.for_renack()
    }

    /// Send one leg's periodic report and echo request. The sequence and
    /// loss fields describe the shared flow. Sender-report timing stays on
    /// the leg that received the sender report.
    pub fn poll_bonded_control(
        &mut self,
        flow: &SimpleReceiverCore,
        now: Instant,
        now_ntp: u64,
        mut send: impl FnMut(&[u8]) -> bool,
    ) {
        let echo = self.echo_due(now);
        if !self.rtcp.poll_receiver_report(now) && !echo {
            return;
        }
        let mut packet = Vec::with_capacity(96);
        let mut report = flow.receiver_report(now_ntp);
        let local = self.receiver_report(now_ntp);
        report.last_sender_report = local.last_sender_report;
        report.delay_since_last_sender_report = local.delay_since_last_sender_report;
        encode_receiver_report(report, &mut packet);
        encode_sdes_cname(flow.flow_id, &self.cname, &mut packet);
        if echo {
            self.encode_echo_request(now_ntp, &mut packet);
        }
        if send(&packet) {
            self.stats.record_feedback();
            if echo {
                self.echo_sent(now);
            }
        }
    }

    /// Sends bonded NACK groups with control measurements from one leg.
    pub fn poll_bonded_nacks_via(
        &mut self,
        leg: &SimpleReceiverCore,
        now: Instant,
        now_ntp: u64,
        send: impl FnMut(&[u8]) -> bool,
    ) -> usize {
        self.last_sender_report = leg.last_sender_report;
        self.poll_bonded_nacks_with_cname(now, now_ntp, Some(leg.rtt()), Some(&leg.cname), send)
    }

    /// Send shared-flow NACKs and account for successful sends on their leg.
    pub fn poll_bonded_nacks_recording_leg(
        &mut self,
        leg: &mut Self,
        now: Instant,
        now_ntp: u64,
        send: impl FnMut(&[u8]) -> bool,
    ) -> usize {
        let entries_before = self.stats.nack_entries_sent;
        let copies_before = self.stats.nack_copies_sent;
        let packets = self.poll_bonded_nacks_via(leg, now, now_ntp, send);
        leg.stats.nack_entries_sent += self.stats.nack_entries_sent - entries_before;
        leg.stats.nack_copies_sent += self.stats.nack_copies_sent - copies_before;
        leg.stats.nack_packets += packets as u64;
        leg.stats.feedback_packets += packets as u64;
        packets
    }

    /// Send shared-flow NACKs with the selected leg's RTT estimate.
    pub fn poll_bonded_nacks(
        &mut self,
        now: Instant,
        now_ntp: u64,
        rtt: Option<RttEstimator>,
        send: impl FnMut(&[u8]) -> bool,
    ) -> usize {
        self.poll_bonded_nacks_with_cname(now, now_ntp, rtt, None, send)
    }

    pub(crate) fn poll_bonded_nacks_with_cname(
        &mut self,
        now: Instant,
        now_ntp: u64,
        rtt: Option<RttEstimator>,
        cname: Option<&str>,
        send: impl FnMut(&[u8]) -> bool,
    ) -> usize {
        self.poll_nacks(
            now,
            rtt,
            NackWire::Rtcp {
                now_ntp,
                echo: false,
                cname,
                bonded: true,
            },
            send,
        )
    }

    pub(crate) fn poll_advanced_nacks(
        &mut self,
        now: Instant,
        now_ntp: u64,
        rtt: Option<RttEstimator>,
        (control_ssrc, media_ssrc, sequence): (u32, u32, &mut u32),
        bonded: bool,
        send: impl FnMut(&[u8]) -> bool,
    ) -> usize {
        let wire = NackWire::Advanced {
            now_ntp,
            control_ssrc,
            media_ssrc,
            sequence,
            bonded,
        };
        self.poll_nacks(now, rtt, wire, send)
    }

    fn poll_nacks(
        &mut self,
        now: Instant,
        rtt: Option<RttEstimator>,
        wire: NackWire<'_>,
        mut send: impl FnMut(&[u8]) -> bool,
    ) -> usize {
        self.sync_recovery_window(now);
        if !self.nack_packet_due(now) {
            return 0;
        }
        if let Some(rtt) = rtt {
            self.rtt = rtt;
        }
        let (sent, _) = self.push_due_nacks(now, MAX_NACK_PACKETS_PER_POLL, wire, &mut send);
        if sent > 0 {
            self.next_nack_packet_at = Some(now + self.rtcp.intervals.feedback);
        }
        sent
    }

    /// The first-NACK delay: `reorder_buffer`, or with
    /// `adaptive_first_nack` clamp(1.5 x observed reordering + 1 ms,
    /// first_nack_floor, reorder_buffer), the reordering decaying with a
    /// 10 s half-life. On a path that does not reorder the first NACK goes
    /// out within a few milliseconds, which buys an attempt and lands a
    /// lost frame tail within the frame deadline at short RTTs.
    pub fn first_nack_delay(&self, now: Instant) -> Duration {
        let ceiling = self.recovery.reorder_buffer;
        if !self.tuning.adaptive_first_nack {
            return ceiling;
        }
        let adaptive = self
            .reorder
            .at(now)
            .mul_f64(1.5)
            .saturating_add(Duration::from_millis(1));
        adaptive.max(self.tuning.first_nack_floor).min(ceiling)
    }

    fn nack_packet_due(&self, now: Instant) -> bool {
        self.next_nack_packet_at.map_or(true, |at| now >= at)
            && self
                .missing_tracker
                .next_nack_at()
                .is_some_and(|at| at <= now)
    }

    fn echo_due(&self, now: Instant) -> bool {
        self.tuning.measure_rtt && self.next_echo_at.is_some_and(|at| now >= at)
    }

    fn echo_sent(&mut self, now: Instant) {
        self.next_echo_at = Some(now + self.rtcp.intervals.echo);
        self.stats.echo_requests_sent += 1;
    }

    fn encode_echo_request(&self, now_ntp: u64, out: &mut Vec<u8>) {
        encode_echo(
            Echo {
                ssrc: self.flow_id,
                ntp_timestamp: now_ntp,
                kind: EchoKind::Request,
            },
            out,
        );
    }

    /// The NACK timing for this poll.
    ///
    /// - First NACK after `reorder_buffer`.
    /// - Re-NACK after 1.1 x rtt_c + `renack_margin` (2.2 x in aggressive
    ///   mode, as the sender doubles its spacing), with
    ///   rtt_c = clamp(max(srtt, last), rtt_min, rtt_max), as librist
    ///   (`lr/rist-common.c:1045-1063`) but with the receiver's own RTT.
    /// - Until the first RTT sample the repeat delay doubles per attempt,
    ///   so a long path is not flooded when rtt_min is small.
    /// - A hole is no longer requested when less than one measured RTT is
    ///   left before its deadline: the repair could not arrive in time.
    fn nack_schedule(&self, now: Instant) -> (NackSchedule, NackRepeat) {
        let recovery = &self.recovery;
        let rtt_min = recovery.rtt_min;
        let rtt_max = recovery.rtt_max.max(rtt_min);
        let measuring = self.tuning.measure_rtt;
        let measured = measuring.then(|| self.rtt.for_renack()).flatten();
        let rtt = measured.unwrap_or(rtt_min).clamp(rtt_min, rtt_max);
        let multiplier = match self.congestion_control {
            CongestionControlMode::Aggressive => 2.2,
            CongestionControlMode::Off | CongestionControlMode::Normal => 1.1,
        };
        // A copy of each NACK a few ms later (B2): the sender refuses it
        // by its spacing when the first arrived. The gap stays below
        // 0.4 x rtt_min, under the spacing (0.9 x rtt_min) of a sender that
        // has no RTT of its own (one that never polls its RTCP). Not with
        // congestion control off (the sender would serve every copy), and
        // not when that leaves less than 1 ms (tiny rtt_min).
        let copy_gap = (rtt / 20)
            .clamp(Duration::from_millis(1), Duration::from_millis(5))
            .min(rtt_min.mul_f64(0.4));
        let copy_gap = (self.tuning.redundant_nacks
            && self.congestion_control != CongestionControlMode::Off
            && copy_gap >= Duration::from_millis(1))
        .then_some(copy_gap);
        // The next attempt is 1.1 x rtt after the copy reached the sender.
        let repeat = NackRepeat {
            delay: rtt.mul_f64(multiplier)
                + self.tuning.renack_margin
                + copy_gap.unwrap_or_default(),
            backoff: measuring && measured.is_none(),
            copy_gap,
        };
        let initial_delay = self.first_nack_delay(now);
        let max_cutoff = self
            .missing_tracker
            .recovery_age()
            .saturating_sub(initial_delay);
        let min_time_left = if measuring {
            self.rtt
                .for_spacing()
                .map(|sample| sample.clamp(rtt_min, rtt_max).min(max_cutoff))
                .unwrap_or(Duration::ZERO)
        } else {
            Duration::ZERO
        };
        let schedule = NackSchedule {
            initial_delay,
            repeat_delay: repeat.delay,
            max_retries: recovery.max_retries,
            min_time_left,
        };
        (schedule, repeat)
    }

    /// Takes the due holes once, sized by what `max_packets` packets can
    /// carry, and encodes them into packets oldest first. Holes committed
    /// here are never taken again in the same poll, even with a zero repeat
    /// delay; holes that do not fit stay due from `now`.
    ///
    /// With `echo`, the first packet also carries an echo request; returns
    /// the packets sent and whether that first packet went out.
    fn push_due_nacks(
        &mut self,
        now: Instant,
        max_packets: usize,
        mut wire: NackWire<'_>,
        send: &mut dyn FnMut(&[u8]) -> bool,
    ) -> (usize, bool) {
        let (schedule, repeat) = self.nack_schedule(now);
        let drain_gap = self
            .tuning
            .renack_drain
            .then(|| self.burst_rate.gap())
            .flatten();
        let mut due = std::mem::take(&mut self.nack_scratch);
        due.clear();
        // Take enough requests to fill the remaining packets, bounded by
        // the tracked-hole horizon.
        let limit = max_packets
            .saturating_mul(wire.max_requests())
            .min(MAX_TRACKED_HOLE_DISTANCE as usize + 1);
        self.missing_tracker
            .take_due_nacks(now, &schedule, limit, &mut due);
        let mut produced = 0;
        let mut sent = 0;
        let mut echo_sent = false;
        let mut retry_at = now;
        if !due.is_empty() {
            let mut packet = std::mem::take(&mut self.nack_packet_scratch);
            let prefix_len = wire.prefix(self, &mut packet);
            while sent < due.len() && produced < max_packets {
                packet.truncate(prefix_len);
                let (count, with_echo) =
                    wire.encode(self, &due[sent..], &mut packet, produced == 0, sent);
                if count == 0 {
                    break;
                }
                if !self.allow_return_bytes(now, packet.len()) {
                    retry_at = self.return_window_started + Duration::from_secs(1);
                    break;
                }
                if !send(&packet) {
                    self.return_window_bytes =
                        self.return_window_bytes.saturating_sub(packet.len() as u64);
                    break;
                }
                let chunk_repeat = renack_after_drain(repeat, drain_gap, sent + count);
                wire.sent();
                self.missing_tracker
                    .commit_nacks_with(&due[sent..sent + count], now, chunk_repeat);
                self.stats.record_nack_packet(count);
                echo_sent |= with_echo;
                produced += 1;
                sent += count;
            }
            self.nack_packet_scratch = packet;
        }
        let stopped = sent < due.len();
        if stopped {
            self.missing_tracker.defer_nacks(&due[sent..], retry_at);
            self.stats.nack_entries_deferred += (due.len() - sent) as u64;
        }
        due.clear();
        if !stopped && produced < max_packets {
            let copy_limit = (max_packets - produced).saturating_mul(wire.max_requests());
            self.missing_tracker
                .take_due_copies(now, copy_limit, &mut due);
            let (copies, copy_echo) = self.send_nack_copies(
                &due,
                now,
                &mut wire,
                max_packets - produced,
                produced == 0,
                send,
            );
            produced += copies;
            echo_sent |= copy_echo;
            due.clear();
        } else {
            self.missing_tracker.discard_due_copies(now);
        }
        self.nack_scratch = due;
        (produced, echo_sent)
    }

    /// Sends NACK copies (best effort: copies that do not fit the return
    /// budget or are refused by `send` are dropped; holes are unchanged).
    fn send_nack_copies(
        &mut self,
        copies: &[u32],
        now: Instant,
        wire: &mut NackWire<'_>,
        max_packets: usize,
        allow_echo: bool,
        send: &mut dyn FnMut(&[u8]) -> bool,
    ) -> (usize, bool) {
        let mut produced = 0;
        let mut echo_sent = false;
        let mut sent = 0;
        let mut packet = std::mem::take(&mut self.nack_packet_scratch);
        let prefix_len = wire.prefix(self, &mut packet);
        while sent < copies.len() && produced < max_packets {
            packet.truncate(prefix_len);
            let (count, with_echo) = wire.encode(
                self,
                &copies[sent..],
                &mut packet,
                allow_echo && produced == 0,
                sent,
            );
            if count == 0 {
                break;
            }
            if !self.allow_return_bytes(now, packet.len()) {
                break;
            }
            if !send(&packet) {
                self.return_window_bytes =
                    self.return_window_bytes.saturating_sub(packet.len() as u64);
                break;
            }
            self.stats.feedback_packets += 1;
            wire.sent();
            self.stats.nack_packets += 1;
            self.stats.nack_copies_sent += count as u64;
            echo_sent |= with_echo;
            produced += 1;
            sent += count;
        }
        self.nack_packet_scratch = packet;
        (produced, echo_sent)
    }

    fn allow_return_bytes(&mut self, now: Instant, bytes: usize) -> bool {
        if self.tuning.librist_bandwidth {
            return true;
        }
        if now.saturating_duration_since(self.return_window_started) >= Duration::from_secs(1) {
            self.return_window_started = now;
            self.return_window_bytes = 0;
        }
        let bitrate = if self.recovery.return_max_bitrate == 0 {
            self.recovery.max_bitrate
        } else {
            self.recovery.return_max_bitrate
        };
        let maximum_bytes = u64::from(bitrate).saturating_mul(1_000).saturating_div(8);
        if self.return_window_bytes.saturating_add(bytes as u64) > maximum_bytes {
            return false;
        }
        self.return_window_bytes = self.return_window_bytes.saturating_add(bytes as u64);
        true
    }

    pub fn missing_sequences(&self) -> Vec<u32> {
        self.missing_tracker.missing_sequences().collect()
    }

    pub fn stats(&self) -> ReceiverStats {
        let mut stats = self.stats;
        stats.apply_tracker_counters(self.missing_tracker.counters());
        stats.rtt_micros = self.rtt.srtt_micros();
        stats.rtt_min_micros = self.rtt.min_micros();
        stats.duplicate_window_packets = self.missing_tracker.capacity() as u64;
        stats
    }

    pub fn handle_rtcp(&mut self, packet: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.handle_rtcp_at(packet, ntp_now())
    }

    pub fn handle_rtcp_at(&mut self, packet: &[u8], now_ntp: u64) -> Result<Vec<Vec<u8>>> {
        self.handle_rtcp_with_report_at(packet, now_ntp)
            .map(|(responses, _)| responses)
    }

    /// Process an RTCP compound and return the sender report in this datagram.
    pub fn handle_rtcp_with_report(
        &mut self,
        packet: &[u8],
    ) -> Result<(Vec<Vec<u8>>, Option<SenderReport>)> {
        self.handle_rtcp_with_report_at(packet, ntp_now())
    }

    /// The RTP and wall-clock timestamps from the latest valid sender report.
    pub fn sender_report(&self) -> Option<SenderReport> {
        self.last_sender_report.map(|report| report.report)
    }

    pub(crate) fn sender_report_for_flow(&self, flow_id: u32) -> Option<SenderReport> {
        self.last_sender_report
            .filter(|report| report.flow_id == flow_id)
            .map(|report| report.report)
    }

    pub(crate) fn handle_rtcp_with_report_at(
        &mut self,
        packet: &[u8],
        now_ntp: u64,
    ) -> Result<(Vec<Vec<u8>>, Option<SenderReport>)> {
        Ok(self.handle_rtcp_packets(decode_compound(packet)?, now_ntp))
    }

    /// Handle a validated RTCP compound already decoded by the transport.
    pub fn handle_rtcp_packets(
        &mut self,
        packets: impl IntoIterator<Item = RtcpPacket>,
        now_ntp: u64,
    ) -> (Vec<Vec<u8>>, Option<SenderReport>) {
        let mut responses = Vec::new();
        let mut sender_report = None;
        for packet in packets {
            match packet {
                RtcpPacket::SenderReport(report) => {
                    // As on data: the SSRC's least significant bit is the
                    // retry mark, not part of the flow id, so an odd SSRC
                    // here must not look like a new sender to the next
                    // data packet (which would drop every open hole).
                    let flow_id = report.ssrc & !1;
                    self.peer_ssrc = Some(flow_id);
                    self.last_sender_report = Some(ReceivedSenderReport {
                        report,
                        received_ntp: now_ntp,
                        flow_id,
                    });
                    sender_report = Some(report);
                }
                RtcpPacket::Echo(Echo {
                    ssrc,
                    ntp_timestamp,
                    kind: EchoKind::Request,
                }) => {
                    responses.push(self.build_echo_response(ssrc, ntp_timestamp, now_ntp));
                }
                RtcpPacket::Echo(Echo {
                    ssrc,
                    ntp_timestamp,
                    kind: EchoKind::Response { delay },
                }) if self.tuning.measure_rtt
                    && (ssrc & !1) == (self.flow_id & !1)
                    && ntp_timestamp <= now_ntp =>
                {
                    let rtt = calculate_rtt_micros(ntp_timestamp, now_ntp, delay);
                    if rtt <= MAX_RTT_SAMPLE_MICROS {
                        self.rtt.sample(rtt);
                        self.echo_rtt_min_us =
                            Some(self.echo_rtt_min_us.map_or(rtt, |min| min.min(rtt)));
                        self.stats.rtt_samples_echo += 1;
                    }
                }
                _ => {}
            }
        }
        (responses, sender_report)
    }

    /// Answer an echo request without changing receive or recovery state.
    pub fn build_echo_response(&self, ssrc: u32, ntp_timestamp: u64, now_ntp: u64) -> Vec<u8> {
        self.encode_echo_response(ssrc, ntp_timestamp, now_ntp, &self.cname)
    }

    /// Echo with the selected receiver CNAME before a source has a flow.
    pub fn build_echo_response_with_cname(
        &self,
        ssrc: u32,
        ntp_timestamp: u64,
        now_ntp: u64,
        cname: &str,
    ) -> Vec<u8> {
        self.encode_echo_response(ssrc, ntp_timestamp, now_ntp, &normalized_cname(cname))
    }

    fn encode_echo_response(
        &self,
        ssrc: u32,
        ntp_timestamp: u64,
        now_ntp: u64,
        cname: &str,
    ) -> Vec<u8> {
        let mut response = Vec::new();
        self.encode_receiver_report_with_cname(now_ntp, cname, &mut response);
        encode_echo(
            Echo {
                ssrc,
                ntp_timestamp,
                kind: EchoKind::Response { delay: 0 },
            },
            &mut response,
        );
        response
    }

    fn encode_receiver_report(&self, now_ntp: u64, out: &mut Vec<u8>) {
        self.encode_receiver_report_with_cname(now_ntp, &self.cname, out);
    }

    fn encode_receiver_report_with_cname(&self, now_ntp: u64, cname: &str, out: &mut Vec<u8>) {
        encode_receiver_report(self.receiver_report(now_ntp), out);
        encode_sdes_cname(self.flow_id, cname, out);
    }

    fn receiver_report(&self, now_ntp: u64) -> ReceiverReport {
        let base_sequence = self.base_sequence.unwrap_or(0);
        let highest_sequence = self.highest_sequence.unwrap_or(0);
        let expected_packets = if self.highest_sequence.is_some() {
            let interval = highest_sequence.wrapping_sub(base_sequence);
            u64::from(interval.wrapping_sub(self.retained_sequence_skipped)) + 1
        } else {
            0
        };
        let received_unique = self
            .stats
            .received_packets
            .saturating_sub(self.stats.duplicate_packets)
            .saturating_sub(self.framing_received_base);
        let cumulative_loss = expected_packets.saturating_sub(received_unique);
        let fraction_lost = cumulative_loss
            .saturating_mul(256)
            .checked_div(expected_packets)
            .unwrap_or(0)
            .min(255) as u8;
        let (last_sender_report, delay_since_last_sender_report) =
            self.last_sender_report.map_or((0, 0), |report| {
                let lsr = ((report.report.ntp_timestamp >> 16) & 0xffff_ffff) as u32;
                let dlsr = (now_ntp.saturating_sub(report.received_ntp) >> 16)
                    .min(u64::from(u32::MAX)) as u32;
                (lsr, dlsr)
            });

        ReceiverReport {
            ssrc: self.flow_id,
            recv_ssrc: self.peer_ssrc.unwrap_or(self.flow_id),
            fraction_lost,
            // RFC 3550 §6.4.1: signed 24-bit integer; clamp at max positive value.
            cumulative_packet_loss: cumulative_loss.min(0x007f_ffff) as u32,
            highest_sequence,
            jitter: 0,
            last_sender_report,
            delay_since_last_sender_report,
        }
    }
}

/// Smallest payload assumed when sizing the receiver's duplicate-detection
/// ring: seven 188-byte MPEG-TS packets, the usual RIST datagram.
const RECEIVER_WINDOW_PAYLOAD_FLOOR: u128 = 7 * 188;
const MIN_RECEIVER_WINDOW_PACKETS: u128 = 1_024;
const MAX_RECEIVER_RING_PACKETS: u128 = 32_768;

fn recovery_window_packets(config: &RecoveryConfig) -> usize {
    // max_bitrate is expressed in kbit/s. The ring only tells duplicates from
    // late packets; holes are tracked separately up to the 16-bit NACK
    // horizon whatever its size, so it no longer drives CPU or hole safety.
    let bits = u128::from(config.max_bitrate)
        .saturating_mul(1_000)
        .saturating_mul(effective_recovery_age(config).as_millis());
    let packets = bits
        .saturating_div(8)
        .saturating_div(RECEIVER_WINDOW_PAYLOAD_FLOOR)
        .saturating_div(1_000)
        .clamp(MIN_RECEIVER_WINDOW_PACKETS, MAX_RECEIVER_RING_PACKETS);
    usize::try_from(packets).unwrap_or(MAX_RECEIVER_RING_PACKETS as usize)
}

fn default_receiver_tracker() -> MissingTracker {
    let recovery = RecoveryConfig::default();
    let mut tracker = MissingTracker::with_playout_limits(
        recovery_window_packets(&recovery),
        effective_recovery_age(&recovery),
    );
    tracker.set_initial_nack_delay(recovery.reorder_buffer);
    tracker
}

fn effective_recovery_age(config: &RecoveryConfig) -> Duration {
    config.length_min
        + config
            .length_max
            .saturating_sub(config.length_min)
            .div_f64(2.0)
}

fn repair_age_floor(length: Duration, rtt_min: Duration) -> Duration {
    length.saturating_add(rtt_min.saturating_mul(2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mpegts::{TS_NULL_PID, TS_PACKET_SIZE, TS_SYNC_BYTE};
    use crate::packet::rtp::{encode_packet, RtpHeader, RIST_RTP_EXTENSION_NPD_FLAG};
    use crate::time::ntp_from_unix_duration;
    use std::time::Duration;

    #[test]
    fn negotiated_playout_converges_in_steps_while_the_peer_target_updates() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut receiver = SimpleReceiverCore::new(42, "receiver", NackMode::Range);
        receiver.set_recovery_age(ms(560), start);
        receiver.adapt_recovery_age(ms(120), start);
        assert_eq!(receiver.peer_recovery_target(), ms(120));
        assert_eq!(receiver.recovery_age(), ms(560));
        let initial = receiver.playout_buffer_state(start);
        assert_eq!(initial.window, ms(560));
        assert_eq!(
            initial.next_update,
            Some(start + Duration::from_micros(35_200))
        );
        assert!(initial.scaling);

        receiver.adapt_recovery_age(ms(200), start + ms(1_760));
        assert_eq!(receiver.peer_recovery_target(), ms(200));
        assert_eq!(receiver.recovery_age(), ms(340));
        assert_eq!(
            receiver.playout_buffer_state(start + ms(1_760)).window,
            ms(340)
        );
        let settled = receiver.playout_buffer_state(start + ms(3_520));
        assert_eq!(settled.window, ms(120));
        assert!(settled.scaling);
        assert_eq!(settled.next_update, None);

        let end_of_cooldown = start + ms(5_520);
        assert!(!receiver.playout_buffer_state(end_of_cooldown).scaling);
        receiver.adapt_recovery_age(ms(135), end_of_cooldown);
        assert_eq!(
            receiver.playout_buffer_state(end_of_cooldown).window,
            ms(120)
        );
        assert!(!receiver.playout_buffer_state(end_of_cooldown).scaling);
        receiver.adapt_recovery_age(ms(200), end_of_cooldown + ms(1_000));
        assert_eq!(
            receiver
                .playout_buffer_state(end_of_cooldown + ms(1_640))
                .window,
            ms(200)
        );
    }

    #[test]
    fn repairs_remain_eligible_until_the_live_window_shrinks() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut receiver = SimpleReceiverCore::new(42, "receiver", NackMode::Range)
            .with_recovery_tuning(RecoveryTuning::librist_like());
        let accept = |receiver: &mut SimpleReceiverCore, sequence, ssrc, at| {
            receiver
                .accept_packet_at(
                    &encode_packet(RtpHeader::new_mpegts(sequence, 0, ssrc), b"media"),
                    at,
                )
                .unwrap()
        };
        receiver.set_recovery_age(ms(560), start);
        accept(&mut receiver, 100, 42, start);
        accept(&mut receiver, 102, 42, start);
        receiver.adapt_recovery_age(ms(120), start);

        let mut requested = Vec::new();
        receiver.poll_bonded_nacks(start + ms(250), 0, None, |packet| {
            requested.extend(decode_nacks_from_compound(packet).unwrap());
            true
        });
        assert_eq!(requested, [101]);
        assert!(accept(&mut receiver, 101, 43, start + ms(300)).recovered);

        let settled = start + ms(3_520);
        accept(&mut receiver, 104, 42, settled);
        requested.clear();
        receiver.poll_bonded_nacks(settled + ms(150), 0, None, |packet| {
            requested.extend(decode_nacks_from_compound(packet).unwrap());
            true
        });
        assert!(requested.is_empty());
        assert!(receiver.missing_sequences().is_empty());
    }

    #[test]
    fn receiver_requests_a_hole_through_the_strict_110_percent_cutoff() {
        let start = Instant::now();
        let window = Duration::from_millis(200);
        let cutoff = Duration::from_millis(220);
        for elapsed in [cutoff, cutoff + Duration::from_nanos(1)] {
            let mut receiver = SimpleReceiverCore::new(42, "receiver", NackMode::Range)
                .with_recovery_tuning(RecoveryTuning::librist_like());
            receiver.set_recovery_age(window, start);
            for sequence in [100, 102] {
                receiver
                    .accept_packet_at(
                        &encode_packet(RtpHeader::new_mpegts(sequence, 0, 42), b"media"),
                        start,
                    )
                    .unwrap();
            }
            let mut requested = Vec::new();
            receiver.poll_bonded_nacks(start + elapsed, 0, None, |packet| {
                requested.extend(decode_nacks_from_compound(packet).unwrap());
                true
            });
            if elapsed == cutoff {
                assert_eq!(requested, [101]);
                assert_eq!(receiver.missing_sequences(), [101]);
            } else {
                assert!(requested.is_empty());
                assert_eq!(receiver.stats().holes_expired, 1);
            }
        }
    }

    #[test]
    fn sends_and_receives_payload_without_io() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);

        let packet = sender.send_payload(b"payload", ntp, now);
        let received = receiver.accept_packet(&packet.bytes).unwrap();
        assert_eq!(received.sequence, 0);
        assert_eq!(received.payload, b"payload");
        assert!(received.newly_missing.is_empty());
    }

    #[test]
    fn rejects_non_mpegts_rtp_payload_type() {
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let mut header = RtpHeader::new_mpegts(0, 90_000, 0x1122_3344);
        header.payload_type = 72;
        let packet = encode_packet(header, b"not mpeg-ts");

        let err = receiver.accept_packet(&packet).unwrap_err();
        assert_eq!(err, crate::Error::UnsupportedRtpPayloadType(72));
    }

    #[test]
    fn detects_loss_and_retransmits_from_feedback() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);

        let first = sender.send_payload(b"first", ntp, now);
        let lost = sender.send_payload(b"lost", ntp, now);
        let third = sender.send_payload(b"third", ntp, now);

        receiver.accept_packet(&first.bytes).unwrap();
        let observed = receiver.accept_packet(&third.bytes).unwrap();
        assert_eq!(observed.newly_missing, vec![1]);

        let feedback = receiver.build_feedback();
        let retries = sender.handle_feedback(&feedback).unwrap();
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].sequence, lost.sequence);
        assert!(retries[0].retry);
        assert_eq!(sender.stats().feedback_packets, 1);
        assert_eq!(sender.stats().retransmitted_packets, 1);

        let recovered = receiver.accept_packet(&retries[0].bytes).unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.payload, b"lost");
        assert_eq!(receiver.stats().total_missing_packets, 1);
        assert_eq!(receiver.stats().currently_missing_packets, 0);
        assert_eq!(receiver.stats().recovered_packets, 1);
    }

    #[test]
    fn sender_suppresses_null_packets_when_enabled() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64).with_null_packet_suppression(true);
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);

        let mut payload = Vec::new();
        payload.extend_from_slice(&ts_packet(0x0100, b"first"));
        payload.extend_from_slice(&ts_packet(TS_NULL_PID, b""));
        payload.extend_from_slice(&ts_packet(0x0101, b"third"));

        let packet = sender.send_payload(&payload, ntp, now);
        let decoded = RtpPacket::decode(&packet.bytes).unwrap();
        let extension = decoded.extension.unwrap();
        assert_eq!(extension.flags, RIST_RTP_EXTENSION_NPD_FLAG);
        assert_eq!(extension.npd_bits, 1 << 5);
        assert_eq!(decoded.payload.len(), TS_PACKET_SIZE * 2);

        let received = receiver.accept_packet(&packet.bytes).unwrap();
        assert_eq!(received.payload, payload);
    }

    #[test]
    fn echo_response_updates_sender_rtt() {
        let request_ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let response_ntp =
            ntp_from_unix_duration(Duration::from_secs(1) + Duration::from_millis(7));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);

        let request = sender.build_echo_request(request_ntp);
        let responses = receiver.handle_rtcp(&request).unwrap();
        assert_eq!(responses.len(), 1);

        let retries = sender
            .handle_feedback_at(&responses[0], response_ntp)
            .unwrap();
        assert!(retries.is_empty());
        assert_eq!(sender.stats().rtt_micros, Some(7_000));
    }

    #[test]
    fn sender_peer_states_isolate_retry_limits_and_rtt() {
        let start = Instant::now();
        let request_ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut recovery = RecoveryConfig {
            max_retries: 1,
            max_bitrate: 100_000,
            ..RecoveryConfig::default()
        };
        recovery.length_min = Duration::from_secs(1);
        recovery.length_max = Duration::from_secs(1);
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64)
            .with_recovery_config(recovery, CongestionControlMode::Off);
        let packet = sender.send_payload(b"shared-history", request_ntp, start);
        let mut peer_a = sender.new_peer_state();
        let mut peer_b = sender.new_peer_state();

        assert_eq!(
            sender
                .retransmit_for_peer_at(&mut peer_a, &[packet.sequence], start)
                .len(),
            1
        );
        assert_eq!(
            sender
                .retransmit_for_peer_at(&mut peer_b, &[packet.sequence], start)
                .len(),
            1
        );
        assert!(sender
            .retransmit_for_peer_at(&mut peer_a, &[packet.sequence], start)
            .is_empty());
        assert_eq!(peer_a.stats().retransmitted_packets, 1);
        assert_eq!(peer_b.stats().retransmitted_packets, 1);

        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let response = receiver
            .handle_rtcp(&sender.build_echo_request(request_ntp))
            .unwrap()
            .remove(0);
        sender
            .handle_feedback_for_peer_at(
                &mut peer_a,
                &response,
                request_ntp + (7_u64 << 32) / 1_000,
                start,
            )
            .unwrap();
        sender
            .handle_feedback_for_peer_at(
                &mut peer_b,
                &response,
                request_ntp + (20_u64 << 32) / 1_000,
                start,
            )
            .unwrap();

        assert_eq!(peer_a.stats().rtt_micros, Some(7_000));
        assert_eq!(peer_b.stats().rtt_micros, Some(20_000));
    }

    #[test]
    fn receiver_feedback_includes_full_receiver_report() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let mut receiver = SimpleReceiverCore::new(0x5566_7788, "rust", NackMode::Range);

        let first = sender.send_payload(b"first", ntp, now);
        let _lost = sender.send_payload(b"lost", ntp, now);
        let third = sender.send_payload(b"third", ntp, now);

        receiver.accept_packet(&first.bytes).unwrap();
        receiver.accept_packet(&third.bytes).unwrap();

        let feedback = receiver.build_feedback_at(ntp);
        assert_eq!(decode_nacks_from_compound(&feedback).unwrap(), vec![1]);
        assert_eq!(
            decode_compound(&feedback).unwrap(),
            vec![
                RtcpPacket::ReceiverReport(ReceiverReport {
                    ssrc: 0x5566_7788,
                    recv_ssrc: 0x1122_3344,
                    fraction_lost: 85,
                    cumulative_packet_loss: 1,
                    highest_sequence: 2,
                    jitter: 0,
                    last_sender_report: 0,
                    delay_since_last_sender_report: 0,
                }),
                RtcpPacket::SourceDescription {
                    ssrc: 0x5566_7788,
                    cname: "rust".to_string(),
                },
                RtcpPacket::Nack(vec![1]),
            ]
        );
    }

    #[test]
    fn sender_polls_scheduled_sender_report_and_echo() {
        let start = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let intervals = RtcpIntervals {
            feedback: Duration::from_millis(20),
            report: Duration::from_millis(10),
            echo: Duration::from_millis(10),
        };
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64).with_rtcp_intervals(intervals);

        assert_eq!(sender.poll_rtcp(start, ntp), None);
        let packet = sender
            .poll_rtcp(start + Duration::from_millis(10), ntp)
            .unwrap();

        assert_eq!(
            decode_compound(&packet).unwrap(),
            vec![
                RtcpPacket::SenderReport(SenderReport {
                    ssrc: 0x1122_3344,
                    ntp_timestamp: ntp,
                    rtp_timestamp: mpegts_rtp_timestamp(ntp),
                    sender_packets: 0,
                    sender_bytes: 0,
                }),
                RtcpPacket::SourceDescription {
                    ssrc: 0x1122_3344,
                    cname: "rust".to_string(),
                },
                RtcpPacket::Echo(Echo {
                    ssrc: 0x1122_3344,
                    ntp_timestamp: ntp,
                    kind: EchoKind::Request,
                }),
            ]
        );
    }

    const FLOW: u32 = 0x1122_3344;

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    fn data(sequence: u32) -> Vec<u8> {
        encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, FLOW), b"ts")
    }

    fn retry_data(sequence: u32) -> Vec<u8> {
        encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, FLOW | 1), b"ts")
    }

    /// A receiver with `tuning` that saw 0 and 2 (hole 1) at `t0`.
    fn receiver_with_hole(
        tuning: RecoveryTuning,
        recovery: RecoveryConfig,
    ) -> (SimpleReceiverCore, Instant) {
        let t0 = Instant::now();
        let mut receiver = SimpleReceiverCore::new(FLOW, "rust", NackMode::Range)
            .with_recovery_config(recovery, CongestionControlMode::Normal)
            .with_recovery_tuning(tuning);
        receiver.accept_packet_at(&data(0), t0).unwrap();
        receiver.accept_packet_at(&data(2), t0).unwrap();
        (receiver, t0)
    }

    /// Polls every millisecond from `from` to `to` (inclusive) and returns
    /// the millisecond offsets from `t0` at which a NACK for `sequence` went
    /// out.
    fn nack_times(
        receiver: &mut SimpleReceiverCore,
        t0: Instant,
        from: u64,
        to: u64,
        sequence: u32,
    ) -> Vec<u64> {
        let mut times = Vec::new();
        for offset in from..=to {
            let mut packets = Vec::new();
            receiver.poll_rtcp_into(t0 + ms(offset), 0, &mut packets, 64);
            if packets.iter().any(|packet| {
                decode_nacks_from_compound(packet)
                    .unwrap()
                    .contains(&sequence)
            }) {
                times.push(offset);
            }
        }
        times
    }

    fn echo_response(request_ntp: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_empty_receiver_report(FLOW, &mut out);
        encode_echo(
            Echo {
                ssrc: FLOW,
                ntp_timestamp: request_ntp,
                kind: EchoKind::Response { delay: 0 },
            },
            &mut out,
        );
        out
    }

    /// Feeds one echo RTT sample of `rtt` to `receiver`.
    fn learn_rtt(receiver: &mut SimpleReceiverCore, rtt: Duration) {
        let sent = ntp_from_unix_duration(Duration::from_secs(100));
        let back = ntp_from_unix_duration(Duration::from_secs(100) + rtt);
        receiver.handle_rtcp_at(&echo_response(sent), back).unwrap();
    }

    fn fixed_first_nack() -> RecoveryTuning {
        RecoveryTuning::librist_like()
    }

    #[test]
    fn nack_due_at_1ms_poll_not_20ms_grid() {
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), RecoveryConfig::default());
        // reorder_buffer 15 ms: the first poll at or after t0 + 15 ms sends it.
        assert_eq!(nack_times(&mut receiver, t0, 0, 15, 1), vec![15]);
        assert_eq!(receiver.missing_tracker.hole(1).unwrap().nack_count, 1);
    }

    /// A receiver (librist-like timing, `renack_drain` as given, RTT 30 ms)
    /// that measured a 10 us gap inside bursts and, at t0 + 2 ms, saw
    /// every even sequence from 64 to 1264: holes 65, 67, ..., 1263 (600,
    /// three NACK packets of 200).
    fn receiver_with_600_scattered_holes(renack_drain: bool) -> (SimpleReceiverCore, Instant) {
        let t0 = Instant::now();
        let mut receiver = SimpleReceiverCore::new(FLOW, "rust", NackMode::Range)
            .with_recovery_config(RecoveryConfig::default(), CongestionControlMode::Normal)
            .with_recovery_tuning(RecoveryTuning {
                renack_drain,
                ..RecoveryTuning::librist_like()
            });
        for sequence in 0..64_u32 {
            let at = t0 + Duration::from_micros(10 * u64::from(sequence));
            receiver.accept_packet_at(&data(sequence), at).unwrap();
        }
        for sequence in (64..=1_264_u32).step_by(2) {
            receiver
                .accept_packet_at(&data(sequence), t0 + ms(2))
                .unwrap();
        }
        learn_rtt(&mut receiver, ms(30));
        (receiver, t0)
    }

    #[test]
    fn renack_waits_for_the_repairs_queued_ahead_in_the_batch() {
        // First NACK 15 ms after detection (17); re-NACK 1.1 x 30 + 1 = 34
        // ms later, plus the drain of the repairs NACKed up to and with
        // the hole's packet at 10 us each: 2 ms for the first 200 holes,
        // 6 ms for the last 200.
        let (mut receiver, t0) = receiver_with_600_scattered_holes(true);
        let mut times = std::collections::BTreeMap::new();
        for offset in 0..=60_u64 {
            let mut packets = Vec::new();
            receiver.poll_rtcp_into(t0 + ms(offset), 0, &mut packets, 64);
            for packet in &packets {
                for sequence in decode_nacks_from_compound(packet).unwrap() {
                    times.entry(sequence).or_insert_with(Vec::new).push(offset);
                }
            }
        }
        assert_eq!(times[&65], vec![17, 53]);
        assert_eq!(times[&465], vec![17, 55]);
        assert_eq!(times[&1263], vec![17, 57]);

        // Off: every hole 34 ms after the first NACK.
        let (mut receiver, t0) = receiver_with_600_scattered_holes(false);
        assert_eq!(nack_times(&mut receiver, t0, 0, 60, 1263), vec![17, 51]);
    }

    #[test]
    fn renack_drain_is_capped_and_needs_a_measured_burst_gap() {
        let repeat = NackRepeat {
            delay: ms(3),
            backoff: false,
            copy_gap: Some(ms(1)),
        };
        assert_eq!(renack_after_drain(repeat, None, 10_000), repeat);
        let drained = renack_after_drain(repeat, Some(Duration::from_micros(9)), 100);
        assert_eq!(drained.delay, Duration::from_micros(3_900));
        assert_eq!(drained.copy_gap, Some(ms(1)));
        // At most twice the delay: a 745-packet batch at 9 us (6.7 ms)
        // waits 6 ms more, not more.
        assert_eq!(
            renack_after_drain(repeat, Some(Duration::from_micros(9)), 745).delay,
            ms(9)
        );

        // A paced stream (1 ms or more between packets) forms no bursts.
        let t0 = Instant::now();
        let mut paced = BurstRate::default();
        for index in 0..100_u64 {
            paced.observe(t0 + ms(index));
        }
        assert_eq!(paced.gap(), None);
        // Bursts of 64 packets 20 us apart every 10 ms; a batched read (one
        // clock reading for 16 packets) still averages to about 20 us.
        let mut bursty = BurstRate::default();
        for burst in 0..4_u64 {
            for index in 0..64_u64 {
                let read = index / 16 * 16;
                bursty.observe(t0 + ms(10 * burst) + Duration::from_micros(20 * read));
            }
        }
        let gap = bursty.gap().unwrap();
        assert!(
            gap >= Duration::from_micros(15) && gap <= Duration::from_micros(20),
            "{gap:?}"
        );
    }

    #[test]
    fn renack_uses_measured_rtt() {
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), RecoveryConfig::default());
        learn_rtt(&mut receiver, ms(30));
        assert_eq!(receiver.stats().rtt_micros, Some(30_000));
        // 1.1 x 30 ms + 1 ms margin = 34 ms between attempts, not rtt_min 5.
        assert_eq!(
            nack_times(&mut receiver, t0, 0, 120, 1),
            vec![15, 49, 83, 117]
        );
    }

    #[test]
    fn renack_clamps_the_measured_rtt_to_rtt_min_and_rtt_max() {
        let recovery = RecoveryConfig {
            rtt_max: ms(20),
            ..RecoveryConfig::default()
        };
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), recovery);
        learn_rtt(&mut receiver, ms(1));
        // clamp(1, 5, 20) = 5: 5.5 + 1 = 6.5 ms between attempts.
        assert_eq!(nack_times(&mut receiver, t0, 0, 30, 1), vec![15, 22, 29]);
        learn_rtt(&mut receiver, ms(400));
        // max(srtt, last) = 400, clamped to rtt_max 20: 23 ms.
        assert_eq!(nack_times(&mut receiver, t0, 31, 60, 1), vec![36, 59]);
    }

    #[test]
    fn unmeasured_rtt_backs_off() {
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), RecoveryConfig::default());
        // No RTT sample: 6.5 ms, then 13, 26, 52 ms after each attempt.
        assert_eq!(
            nack_times(&mut receiver, t0, 0, 200, 1),
            vec![15, 22, 35, 61, 113]
        );
        assert!(receiver.stats().echo_requests_sent > 0);
        assert_eq!(receiver.stats().rtt_micros, None);
    }

    #[test]
    fn without_rtt_measurement_renacks_follow_rtt_min_without_backoff() {
        let tuning = RecoveryTuning {
            measure_rtt: false,
            ..fixed_first_nack()
        };
        let (mut receiver, t0) = receiver_with_hole(tuning, RecoveryConfig::default());
        learn_rtt(&mut receiver, ms(30));
        assert_eq!(receiver.stats().rtt_micros, None, "echo ignored");
        assert_eq!(nack_times(&mut receiver, t0, 0, 30, 1), vec![15, 22, 29]);
        assert_eq!(receiver.stats().echo_requests_sent, 0);
    }

    #[test]
    fn no_nack_after_deadline() {
        let recovery = RecoveryConfig {
            length_min: ms(100),
            length_max: ms(100),
            ..RecoveryConfig::default()
        };
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), recovery);
        learn_rtt(&mut receiver, ms(30));
        // 15 and 49 can bring a repair back before 100 ms; at 83 only 17 ms
        // are left, less than one RTT, so the hole is given up.
        assert_eq!(nack_times(&mut receiver, t0, 0, 99, 1), vec![15, 49]);
        assert_eq!(receiver.stats().nack_too_late, 1);
    }

    #[test]
    fn nack_packets_respect_the_feedback_gap() {
        let t0 = Instant::now();
        let mut receiver = SimpleReceiverCore::new(FLOW, "rust", NackMode::Range)
            .with_recovery_tuning(fixed_first_nack());
        receiver.accept_packet_at(&data(0), t0).unwrap();
        receiver.accept_packet_at(&data(2), t0).unwrap();
        receiver
            .accept_packet_at(&data(4), t0 + Duration::from_micros(500))
            .unwrap();
        let mut sent = Vec::new();
        for offset_us in (15_000..=16_000).step_by(500) {
            let mut packets = Vec::new();
            receiver.poll_rtcp_into(t0 + Duration::from_micros(offset_us), 0, &mut packets, 64);
            for packet in packets {
                for sequence in decode_nacks_from_compound(&packet).unwrap() {
                    sent.push((offset_us, sequence));
                }
            }
        }
        // Hole 3 is due at 15.5 ms but waits for the 1 ms gap.
        assert_eq!(sent, vec![(15_000, 1), (16_000, 3)]);
    }

    #[test]
    fn receiver_sends_echo_and_learns_rtt() {
        let t0 = Instant::now();
        let base = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 64);
        let mut receiver = SimpleReceiverCore::new(FLOW, "rust", NackMode::Range);
        assert_eq!(receiver.next_poll_at(), None, "nothing before data");
        let packet = sender.send_payload(b"x", base, t0);
        receiver.accept_packet_at(&packet.bytes, t0).unwrap();
        // The first echo request goes out with the first report, at once.
        assert_eq!(receiver.next_poll_at(), Some(t0));
        let request = receiver.poll_rtcp(t0, base).unwrap();
        assert!(decode_compound(&request)
            .unwrap()
            .contains(&RtcpPacket::Echo(Echo {
                ssrc: FLOW,
                ntp_timestamp: base,
                kind: EchoKind::Request,
            })));
        let response = sender
            .handle_feedback_outcome_at(&request, base, t0)
            .unwrap()
            .responses
            .remove(0);
        let back = ntp_from_unix_duration(Duration::from_secs(1) + ms(30));
        receiver.handle_rtcp_at(&response, back).unwrap();
        let stats = receiver.stats();
        assert_eq!(stats.rtt_micros, Some(30_000));
        assert_eq!(stats.rtt_min_micros, Some(30_000));
        assert_eq!(stats.rtt_samples_echo, 1);
        assert_eq!(stats.echo_requests_sent, 1);
        // The next one is due one echo interval later.
        assert_eq!(receiver.poll_rtcp(t0 + ms(99), base), None);
        assert_eq!(
            receiver.next_poll_at(),
            Some(t0 + DEFAULT_RTCP_ECHO_INTERVAL)
        );
    }

    #[test]
    fn echo_request_rides_on_a_due_nack() {
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), RecoveryConfig::default());
        receiver.next_echo_at = Some(t0 + ms(15));
        let packet = receiver.poll_rtcp(t0 + ms(15), 7).unwrap();
        let decoded = decode_compound(&packet).unwrap();
        assert_eq!(decode_nacks_from_compound(&packet).unwrap(), vec![1]);
        assert!(decoded.contains(&RtcpPacket::Echo(Echo {
            ssrc: FLOW,
            ntp_timestamp: 7,
            kind: EchoKind::Request,
        })));
        assert_eq!(receiver.stats().echo_requests_sent, 1);
    }

    fn adaptive_tuning() -> RecoveryTuning {
        RecoveryTuning {
            adaptive_first_nack: true,
            ..RecoveryTuning::librist_like()
        }
    }

    #[test]
    fn first_nack_delay_adapts_to_observed_reorder() {
        let (mut receiver, t0) = receiver_with_hole(adaptive_tuning(), RecoveryConfig::default());
        // No reordering seen: the floor of 2 ms, not reorder_buffer 15 ms.
        assert_eq!(receiver.next_poll_at(), Some(t0));
        assert_eq!(nack_times(&mut receiver, t0, 1, 3, 1), vec![2]);
        assert_eq!(receiver.stats().first_nack_delay_micros, 2_000);
        // The sender marks its repairs: every unmarked arrival is an original.
        assert!(
            receiver
                .accept_packet_at(&retry_data(1), t0 + ms(4))
                .unwrap()
                .recovered
        );

        // Packet 4 arrives 6 ms after 5 revealed it missing (and after a
        // spurious NACK at 2 ms): reordering of 6 ms.
        let t1 = t0 + ms(10);
        receiver.accept_packet_at(&data(3), t1).unwrap();
        receiver.accept_packet_at(&data(5), t1).unwrap();
        assert_eq!(nack_times(&mut receiver, t0, 11, 13, 4), vec![12]);
        assert!(
            receiver
                .accept_packet_at(&data(4), t1 + ms(6))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.stats().reorder_samples, 1);
        // 1.5 x 6 + 1 = 10 ms.
        assert_eq!(receiver.first_nack_delay(t1 + ms(6)), ms(10));
        // It decays with a 10 s half-life: 1.5 x 3 + 1 = 5.5 ms.
        assert_eq!(
            receiver.first_nack_delay(t1 + ms(6) + Duration::from_secs(10)),
            Duration::from_micros(5_500)
        );
        // Never above reorder_buffer.
        receiver.reorder.sample(ms(50), t1 + ms(7));
        assert_eq!(receiver.first_nack_delay(t1 + ms(7)), ms(15));
    }

    #[test]
    fn reorder_ignores_retry_marked_repairs() {
        let (mut receiver, t0) = receiver_with_hole(adaptive_tuning(), RecoveryConfig::default());
        assert_eq!(nack_times(&mut receiver, t0, 0, 3, 1), vec![2]);
        // The repair arrives 30 ms after detection: not reordering.
        assert!(
            receiver
                .accept_packet_at(&retry_data(1), t0 + ms(30))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.stats().reorder_samples, 0);
        assert_eq!(receiver.first_nack_delay(t0 + ms(30)), ms(2));
    }

    #[test]
    fn unmarked_late_arrival_after_a_nack_is_ambiguous_until_retries_are_marked() {
        // A sender that does not mark retries (rist-rs before P7): an
        // arrival long after our NACK may be the repair, so no sample.
        let (mut receiver, t0) = receiver_with_hole(adaptive_tuning(), RecoveryConfig::default());
        assert_eq!(nack_times(&mut receiver, t0, 0, 3, 1), vec![2]);
        assert!(
            receiver
                .accept_packet_at(&data(1), t0 + ms(30))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.stats().reorder_samples, 0);
        // An original before any NACK is always a sample.
        receiver.accept_packet_at(&data(4), t0 + ms(31)).unwrap();
        assert!(
            receiver
                .accept_packet_at(&data(3), t0 + ms(32))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.stats().reorder_samples, 1);
        assert_eq!(
            receiver.first_nack_delay(t0 + ms(32)),
            Duration::from_micros(2_500)
        );
    }

    fn redundant_tuning() -> RecoveryTuning {
        RecoveryTuning {
            redundant_nacks: true,
            ..RecoveryTuning::librist_like()
        }
    }

    #[test]
    fn redundant_nack_is_not_counted_as_attempt() {
        let (mut receiver, t0) = receiver_with_hole(redundant_tuning(), RecoveryConfig::default());
        learn_rtt(&mut receiver, ms(30));
        // Copy gap 30 / 20 = 1.5 ms; next attempt 1.1 x 30 + 1 + 1.5 = 35.5
        // ms after the first.
        assert_eq!(
            nack_times(&mut receiver, t0, 0, 60, 1),
            vec![15, 17, 51, 53]
        );
        let stats = receiver.stats();
        assert_eq!(receiver.missing_tracker.hole(1).unwrap().nack_count, 2);
        assert_eq!(stats.nack_entries_sent, 2);
        assert_eq!(stats.nack_copies_sent, 2);
        assert_eq!(stats.nack_packets, 4);
    }

    #[test]
    fn no_nack_copies_with_congestion_control_off_or_a_tiny_rtt() {
        let (mut receiver, t0) = receiver_with_hole(redundant_tuning(), RecoveryConfig::default());
        receiver.congestion_control = CongestionControlMode::Off;
        learn_rtt(&mut receiver, ms(30));
        assert_eq!(nack_times(&mut receiver, t0, 0, 50, 1), vec![15, 49]);
        let recovery = RecoveryConfig {
            rtt_min: ms(1),
            ..RecoveryConfig::default()
        };
        let (mut receiver, t0) = receiver_with_hole(redundant_tuning(), recovery);
        learn_rtt(&mut receiver, ms(1));
        // A 1 ms copy gap would not stay below the sender's spacing.
        assert_eq!(nack_times(&mut receiver, t0, 0, 20, 1), vec![15, 18]);
        assert_eq!(receiver.stats().nack_copies_sent, 0);
    }

    #[test]
    fn nack_copy_gap_stays_under_a_sender_spacing_of_rtt_min() {
        // RTT 200 ms would give a 5 ms gap, but a sender without an RTT of
        // its own spaces repairs by 0.9 x rtt_min = 4.5 ms: the gap is held
        // at 0.4 x rtt_min = 2 ms so the copy is still refused.
        let (mut receiver, t0) = receiver_with_hole(redundant_tuning(), RecoveryConfig::default());
        learn_rtt(&mut receiver, ms(200));
        assert_eq!(nack_times(&mut receiver, t0, 0, 20, 1), vec![15, 17]);
    }

    #[test]
    fn spacing_refuses_copy_accepts_next_attempt() {
        let start = Instant::now();
        let base = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 64);
        // The sender measured 1.05 x the receiver's RTT.
        let request = sender.build_echo_request(base);
        let mut echo_peer = SimpleReceiverCore::new(FLOW, "rust", NackMode::Range);
        let response = echo_peer.handle_rtcp_at(&request, base).unwrap().remove(0);
        sender
            .handle_feedback_outcome_at(&response, base + (31_500u64 << 32) / 1_000_000, start)
            .unwrap();
        assert_eq!(sender.stats().rtt_micros, Some(31_500));
        let t0 = start;
        for index in 0..3_u32 {
            sender.send_payload(&index.to_be_bytes(), base, t0);
        }
        let mut receiver = SimpleReceiverCore::new(FLOW, "rust", NackMode::Range)
            .with_recovery_tuning(redundant_tuning());
        receiver.accept_packet_at(&data(0), t0).unwrap();
        receiver.accept_packet_at(&data(2), t0).unwrap();
        learn_rtt(&mut receiver, ms(30));
        let mut served = Vec::new();
        for offset in 0..=60 {
            let now = t0 + ms(offset);
            let mut packets = Vec::new();
            receiver.poll_rtcp_into(now, base, &mut packets, 64);
            for packet in packets {
                if decode_nacks_from_compound(&packet).unwrap().is_empty() {
                    continue;
                }
                let outcome = sender
                    .handle_feedback_outcome_at(&packet, base, now)
                    .unwrap();
                served.push((offset, outcome.retries.len()));
            }
        }
        // Each copy is refused because its attempt arrived; the next
        // attempt clears the 0.9 x 31.5 ms spacing.
        assert_eq!(served, vec![(15, 1), (17, 0), (51, 1), (53, 0)]);
        assert_eq!(sender.stats().retransmit_refused_spacing, 2);

        // When an attempt is lost, its copy is the first request: served.
        let mut lonely = SimpleSenderCore::new(FLOW, 64);
        for index in 0..3_u32 {
            lonely.send_payload(&index.to_be_bytes(), base, t0);
        }
        assert_eq!(lonely.retransmit_at(&[1], t0 + ms(17)).len(), 1);
    }

    #[test]
    fn first_repair_ends_the_backoff_without_echo() {
        // A sender that answers no echo request (rist-rs before P8): the
        // backoff sent three NACKs before the first repair came back.
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), RecoveryConfig::default());
        receiver.accept_packet_at(&data(4), t0).unwrap();
        assert_eq!(nack_times(&mut receiver, t0, 0, 44, 1), vec![15, 22, 35]);
        assert_eq!(receiver.rtt().srtt_micros(), None);
        // The repair answering the first NACK arrives 30 ms after it.
        assert!(
            receiver
                .accept_packet_at(&retry_data(1), t0 + ms(45))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.rtt().srtt_micros(), Some(30_000));
        assert_eq!(receiver.stats().rtt_samples_karn, 1);
        // Hole 3 is now re-requested every 1.1 x 30 + 1 = 34 ms, no more
        // doubling (its last NACK was at 35 with a 26 ms backoff step).
        assert_eq!(nack_times(&mut receiver, t0, 45, 130, 3), vec![61, 95, 129]);
    }

    #[test]
    fn karn_sample_only_first_attempt_retry_flag() {
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), RecoveryConfig::default());
        receiver.accept_packet_at(&data(4), t0).unwrap();
        receiver.accept_packet_at(&data(6), t0).unwrap();
        // Holes 1, 3 and 5 are NACKed once at 15 ms.
        let mut packets = Vec::new();
        receiver.poll_rtcp_into(t0 + ms(15), 0, &mut packets, 64);
        // A retry-marked repair of hole 1, 7 ms after its single NACK.
        assert!(
            receiver
                .accept_packet_at(&retry_data(1), t0 + ms(22))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.stats().rtt_samples_karn, 1);
        assert_eq!(receiver.rtt().last_micros(), Some(7_000));
        // An unmarked arrival of hole 3: an original, not a sample.
        assert!(
            receiver
                .accept_packet_at(&data(3), t0 + ms(23))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.stats().rtt_samples_karn, 1);
        // Hole 5 NACKed a second time: its repair is ambiguous.
        receiver.poll_rtcp_into(t0 + ms(40), 0, &mut packets, 64);
        assert_eq!(receiver.missing_tracker.hole(5).unwrap().nack_count, 2);
        assert!(
            receiver
                .accept_packet_at(&retry_data(5), t0 + ms(45))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.stats().rtt_samples_karn, 1);
        assert_eq!(receiver.stats().retry_packets_received, 2);
    }

    #[test]
    fn karn_samples_far_under_the_echo_rtt_are_refused() {
        let (mut receiver, t0) = receiver_with_hole(fixed_first_nack(), RecoveryConfig::default());
        receiver.accept_packet_at(&data(4), t0).unwrap();
        learn_rtt(&mut receiver, ms(20));
        let mut packets = Vec::new();
        receiver.poll_rtcp_into(t0 + ms(15), 0, &mut packets, 64);
        // 3 ms after its only NACK: no repair of that NACK comes back in
        // less than half the 20 ms echo RTT.
        assert!(
            receiver
                .accept_packet_at(&retry_data(1), t0 + ms(18))
                .unwrap()
                .recovered
        );
        let stats = receiver.stats();
        assert_eq!(stats.rtt_samples_karn, 0);
        assert_eq!(stats.rtt_samples_karn_rejected, 1);
        assert_eq!(receiver.rtt().min_micros(), Some(20_000));
        // 12 ms (over half the echo RTT): a sample.
        assert!(
            receiver
                .accept_packet_at(&retry_data(3), t0 + ms(27))
                .unwrap()
                .recovered
        );
        assert_eq!(receiver.stats().rtt_samples_karn, 1);
        assert_eq!(receiver.rtt().last_micros(), Some(12_000));
    }

    #[test]
    fn sender_serves_a_repair_after_a_long_burst_while_streaming() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let recovery = RecoveryConfig {
            length_min: ms(40),
            length_max: ms(40),
            rtt_max: ms(50),
            ..RecoveryConfig::default()
        };
        let sender = || {
            let mut sender = SimpleSenderCore::new(FLOW, 1_024)
                .with_recovery_config(recovery.clone(), CongestionControlMode::Normal);
            for index in 0..400_u64 {
                sender.send_payload(b"cbr", ntp, t + ms(index));
            }
            sender
        };
        // Packets 10 to 300 are lost (a 290 ms burst, far more than
        // 2 x rtt_max): the receiver sees the hole when 301 arrives and
        // may ask for L after that. Packet 10's successor went out at
        // 11 ms, so a bound measured from it (L + 2 x rtt_max + 5 ms =
        // 156 ms) would refuse these requests although they can still
        // arrive in time.
        let mut after_burst = sender();
        assert_eq!(after_burst.retransmit_at(&[10], t + ms(330)).len(), 1);
        let mut latest = sender();
        assert_eq!(latest.retransmit_at(&[10], t + ms(399)).len(), 1);
        assert_eq!(latest.stats().retransmit_refused_too_old, 0);
    }

    #[test]
    fn the_first_packet_goes_out_twice() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 64);
        let first = sender.send_payload(b"first", ntp, t);
        let second = sender.send_payload(b"second", ntp, t);
        assert_eq!(sender.next_repair_at(), Some(t + ms(1)));
        let copies = sender.poll_repairs_at(t + ms(1));
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].sequence, first.sequence);
        assert!(copies[0].retry);
        assert_eq!(sender.stats().duplicate_repairs, 1);
        // Only the first packet of the flow.
        sender.send_payload(b"third", ntp, t + ms(2));
        assert!(sender.poll_repairs_at(t + ms(3)).is_empty());
        // And once more, late enough that the burst which took the first
        // packets and the first copy has passed.
        assert_eq!(sender.next_repair_at(), Some(t + ms(12)));
        let late = sender.poll_repairs_at(t + ms(12));
        assert_eq!(late.len(), 1);
        assert_eq!(late[0].sequence, first.sequence);
        assert!(late[0].retry);
        assert_eq!(sender.stats().duplicate_repairs, 2);
        assert_eq!(sender.next_repair_at(), None);

        // The first copy lost: the receiver starts at the second packet, then
        // the copy arrives (late, not a duplicate) and an ordered buffer with
        // a startup hold puts it first.
        let mut receiver = SimpleReceiverCore::new(FLOW, "rust", NackMode::Range);
        let mut ordered = crate::recovery::OrderedPayloadBuffer::with_deadline(64, ms(50))
            .with_startup_hold(ms(5));
        let mut out = Vec::new();
        let received = receiver.accept_packet_at(&second.bytes, t).unwrap();
        ordered.push_into(received, t, &mut out).unwrap();
        assert!(out.is_empty());
        let received = receiver
            .accept_packet_at(&copies[0].bytes, t + ms(1))
            .unwrap();
        assert!(!received.duplicate);
        assert_eq!(received.sequence, first.sequence);
        ordered.push_into(received, t + ms(1), &mut out).unwrap();
        assert_eq!(
            out.iter()
                .map(|payload| payload.payload.clone())
                .collect::<Vec<_>>(),
            vec![b"first".to_vec(), b"second".to_vec()]
        );

        // librist_like (no duplicate repairs): no copy.
        let mut plain =
            SimpleSenderCore::new(FLOW, 64).with_recovery_tuning(RecoveryTuning::librist_like());
        plain.send_payload(b"first", ntp, t);
        assert_eq!(plain.next_repair_at(), None);
    }

    /// The duplicate queue stays ordered by due time when a repair's copy
    /// is queued after the late copy of the first packet.
    #[test]
    fn duplicates_are_queued_by_due_time() {
        let t = Instant::now();
        let mut queue = VecDeque::new();
        schedule_duplicate(&mut queue, t + ms(1), 0, None);
        schedule_duplicate(&mut queue, t + ms(12), 0, None);
        schedule_duplicate(&mut queue, t + ms(6), 7, None);
        schedule_duplicate(&mut queue, t + ms(12), 9, None);
        schedule_duplicate(&mut queue, t + ms(13), 10, None);
        assert_eq!(
            queue
                .iter()
                .map(|(due, sequence, _)| (*due - t, *sequence))
                .collect::<Vec<_>>(),
            vec![
                (ms(1), 0),
                (ms(6), 7),
                (ms(12), 0),
                (ms(12), 9),
                (ms(13), 10)
            ]
        );
    }

    #[test]
    fn retransmission_policy_enforces_spacing_age_retry_and_bitrate_limits() {
        let start = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut recovery = RecoveryConfig {
            length_min: Duration::from_millis(100),
            length_max: Duration::from_millis(100),
            rtt_min: Duration::from_millis(10),
            rtt_max: Duration::from_millis(10),
            max_retries: 1,
            max_bitrate: 100_000,
            ..RecoveryConfig::default()
        };
        let mut sender = SimpleSenderCore::new(2, 8)
            .with_recovery_config(recovery.clone(), CongestionControlMode::Normal);
        let packet = sender.send_payload(b"payload", ntp, start);

        assert_eq!(sender.retransmit_at(&[packet.sequence], start).len(), 1);
        assert!(sender
            .retransmit_at(&[packet.sequence], start + Duration::from_millis(10))
            .is_empty());

        recovery.max_retries = 20;
        recovery.max_bitrate = 1;
        let mut bitrate_limited = SimpleSenderCore::new(2, 8)
            .with_recovery_config(recovery.clone(), CongestionControlMode::Off);
        let large = bitrate_limited.send_payload(&vec![0; 256], ntp, start);
        assert!(bitrate_limited
            .retransmit_at(&[large.sequence], start)
            .is_empty());

        recovery.max_bitrate = 100_000;
        let mut expired = SimpleSenderCore::new(2, 8)
            .with_recovery_config(recovery.clone(), CongestionControlMode::Off);
        let old = expired.send_payload(b"old", ntp, start);
        expired.send_payload(b"successor", ntp, start);
        // Older than L + 2 x rtt_min (120 ms) and its successor older than
        // L + rtt + 5 ms (115 ms).
        assert!(expired
            .retransmit_at(&[old.sequence], start + Duration::from_millis(121))
            .is_empty());

        // Every refusal is counted by reason.
        assert_eq!(sender.stats().nack_requests, 2);
        assert_eq!(sender.stats().retransmit_refused_max_retries, 1);
        assert_eq!(bitrate_limited.stats().retransmit_refused_bitrate, 1);
        assert_eq!(expired.stats().retransmit_refused_too_old, 1);
        assert!(expired
            .retransmit_at(&[old.sequence + 50], start)
            .is_empty());
        assert_eq!(expired.stats().retransmit_refused_not_in_history, 1);
        assert_eq!(expired.stats().nack_requests, 2);

        let mut spaced = SimpleSenderCore::new(2, 8)
            .with_recovery_config(recovery, CongestionControlMode::Normal);
        let packet = spaced.send_payload(b"spaced", ntp, start);
        assert_eq!(spaced.retransmit_at(&[packet.sequence], start).len(), 1);
        assert!(spaced
            .retransmit_at(&[packet.sequence], start + Duration::from_millis(5))
            .is_empty());
        let stats = spaced.stats();
        assert_eq!(stats.retransmit_refused_spacing, 1);
        assert_eq!(stats.retransmitted_packets, 1);
        assert_eq!(stats.sent_packets, 1);

        assert!(spaced.handle_feedback_at(&[0x80, 201, 0], ntp).is_err());
        assert_eq!(spaced.stats().feedback_decode_errors, 1);
        assert_eq!(spaced.stats().feedback_packets, 1);
    }

    #[test]
    fn librist_bandwidth_uses_mode_specific_windows_and_a_strict_cap() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut bandwidth = LibristSenderBandwidth::default();
        bandwidth.primary.observe(at(0), 8_000);
        bandwidth.repair.observe(at(0), 8_000);
        assert!(bandwidth.allows(at(100), CongestionControlMode::Aggressive, 1));
        // Exactly 1 kb/s in the fast window is permitted.
        bandwidth.primary.observe(at(150), 100);
        assert!(bandwidth.allows(at(200), CongestionControlMode::Aggressive, 1));
        assert_eq!(bandwidth.primary.fast.bitrate(), 1_000);
        bandwidth.primary.observe(at(250), 100);
        assert!(!bandwidth.allows(at(300), CongestionControlMode::Aggressive, 1));
        assert!(bandwidth.allows(at(300), CongestionControlMode::Normal, 1));
        bandwidth.repair.observe(at(350), 300);
        assert!(!bandwidth.allows(at(400), CongestionControlMode::Normal, 1));
        assert!(bandwidth.allows(at(400), CongestionControlMode::Off, 1));
        bandwidth.repair.observe(at(500), 500);
        bandwidth.primary.observe(at(600), 500);
        assert!(!bandwidth.allows(at(1_000), CongestionControlMode::Off, 1));
        assert_eq!(bandwidth.primary.slow.bitrate(), 700);
        assert_eq!(bandwidth.repair.slow.bitrate(), 800);
    }

    #[test]
    fn librist_simple_rates_charge_rtcp_control_and_successful_repair_wire_bytes() {
        let now = Instant::now();
        let mut sender = SimpleSenderCore::new(2, 8)
            .with_recovery_config(
                RecoveryConfig {
                    max_bitrate: 1,
                    ..RecoveryConfig::default()
                },
                CongestionControlMode::Aggressive,
            )
            .with_recovery_tuning(RecoveryTuning::librist_like());
        // Simple media and the RTCP endpoint on which repairs are requested
        // have separate primary counters in librist.
        let first = sender.send_payload(&[0; 220], 0, now);
        let second = sender.send_payload(b"second", 0, now);
        let third = sender.send_payload(b"third", 0, now);
        sender.record_control_bandwidth(now, 0);
        let repair = sender.retransmit_at(&[first.sequence], now).pop().unwrap();
        assert_eq!(repair.bytes.len(), 232);
        sender.retransmit_not_sent(first.sequence);
        assert_eq!(sender.recovery_state.librist_bandwidth.repair.fast.bytes, 0);

        let next = now + Duration::from_millis(100);
        assert_eq!(sender.retransmit_at(&[first.sequence], next).len(), 1);
        let later = next + Duration::from_millis(100);
        assert!(sender.retransmit_at(&[second.sequence], later).is_empty());
        assert_eq!(sender.stats().retransmit_refused_bitrate, 1);
        assert_eq!(
            sender
                .recovery_state
                .librist_bandwidth
                .repair
                .fast
                .bitrate(),
            2_320
        );

        let mut control_limited = sender.clone();
        control_limited.recovery_state.librist_bandwidth.repair = BandwidthRate::default();
        control_limited.record_control_bandwidth(later, 300);
        let final_probe = later + Duration::from_millis(100);
        assert!(control_limited
            .retransmit_at(&[third.sequence], final_probe)
            .is_empty());
        assert_eq!(
            control_limited
                .recovery_state
                .librist_bandwidth
                .primary
                .fast
                .bitrate(),
            3_000
        );
    }

    fn frame_sender(length_ms: u64) -> SimpleSenderCore {
        let recovery = RecoveryConfig {
            length_min: ms(length_ms),
            length_max: ms(length_ms),
            ..RecoveryConfig::default()
        };
        SimpleSenderCore::new(FLOW, 64)
            .without_startup_copy()
            .with_recovery_config(recovery, CongestionControlMode::Normal)
    }

    #[test]
    fn sender_age_by_newest_send_serves_frame_tails() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        // L 40 ms, rtt_min 5: the tail of one frame, the next frame 40 ms
        // later, the tail NACK 17 ms after that (reorder 15 + RTT 1 + poll).
        let mut sender = frame_sender(40);
        let tail = sender.send_payload(b"tail", ntp, t);
        sender.send_payload(b"next frame", ntp, t + ms(40));
        assert_eq!(sender.retransmit_at(&[tail.sequence], t + ms(57)).len(), 1);

        // The last two packets of a frame lost: the next frame detects both,
        // so the one before the tail is served too, although its successor
        // was sent at once.
        let mut sender = frame_sender(40);
        let before_tail = sender.send_payload(b"before tail", ntp, t);
        sender.send_payload(b"tail", ntp, t);
        sender.send_payload(b"next frame", ntp, t + ms(40));
        assert_eq!(
            sender
                .retransmit_at(&[before_tail.sequence], t + ms(57))
                .len(),
            1
        );

        // Once even the newest packet is older than L + rtt + 5 ms
        // (40 + 5 + 5), no receiver can use a repair: refused.
        let mut sender = frame_sender(40);
        let tail = sender.send_payload(b"tail", ntp, t);
        sender.send_payload(b"next frame", ntp, t + ms(40));
        assert!(sender
            .retransmit_at(&[tail.sequence], t + ms(40 + 40 + 5 + 6))
            .is_empty());
        assert_eq!(sender.stats().retransmit_refused_too_old, 1);
    }

    #[test]
    fn sender_serves_retry_up_to_l_plus_two_rtt_min() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        // A packet in the middle of a burst, the stream stopped after it:
        // served up to L + 2 x rtt_min (50 ms).
        let mut sender = frame_sender(40);
        let packet = sender.send_payload(b"mid", ntp, t);
        sender.send_payload(b"next", ntp, t);
        assert_eq!(
            sender.retransmit_at(&[packet.sequence], t + ms(50)).len(),
            1
        );
        let mut sender = frame_sender(40);
        let packet = sender.send_payload(b"mid", ntp, t);
        sender.send_payload(b"next", ntp, t);
        assert!(sender
            .retransmit_at(&[packet.sequence], t + ms(51))
            .is_empty());
        // While the stream runs (a packet sent just now) it is served at
        // any age: the receiver decides when a repair is too late.
        sender.send_payload(b"now", ntp, t + ms(200));
        assert_eq!(
            sender.retransmit_at(&[packet.sequence], t + ms(201)).len(),
            1
        );
    }

    #[test]
    fn history_grows_to_keep_packets_for_l_plus_two_rtt_max() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let recovery = RecoveryConfig {
            length_min: ms(40),
            length_max: ms(40),
            rtt_max: ms(20),
            ..RecoveryConfig::default()
        };
        // 8 slots, but 1000 packets sent within the 80 ms retention.
        let mut sender = SimpleSenderCore::new(FLOW, 8)
            .with_recovery_config(recovery.clone(), CongestionControlMode::Normal);
        for index in 0..1_000_u32 {
            sender.send_payload(
                &index.to_be_bytes(),
                ntp,
                t + Duration::from_micros(u64::from(index) * 50),
            );
        }
        assert_eq!(sender.history_capacity(), 1_024);
        let now = t + ms(45);
        assert_eq!(sender.retransmit_at(&[0, 500, 999], now).len(), 3);
        // Beyond the retention the history evicts again instead of growing.
        for index in 1_000..3_000_u32 {
            sender.send_payload(
                &index.to_be_bytes(),
                ntp,
                t + ms(200) + Duration::from_micros(u64::from(index)),
            );
        }
        assert_eq!(sender.history_capacity(), 2_048);

        // With history_by_time off the fixed count of 8 is kept.
        let mut fixed = SimpleSenderCore::new(FLOW, 8)
            .with_recovery_config(recovery.clone(), CongestionControlMode::Normal)
            .with_recovery_tuning(RecoveryTuning {
                history_by_time: false,
                ..RecoveryTuning::default()
            });
        for index in 0..100_u32 {
            fixed.send_payload(&index.to_be_bytes(), ntp, t);
        }
        assert_eq!(fixed.history_capacity(), 8);
        assert!(fixed.retransmit_at(&[0], t).is_empty());
        assert_eq!(fixed.stats().retransmit_refused_not_in_history, 1);

        // And never beyond max_history_packets.
        let mut capped = SimpleSenderCore::new(FLOW, 8)
            .with_recovery_config(recovery, CongestionControlMode::Normal)
            .with_recovery_tuning(RecoveryTuning {
                max_history_packets: 100,
                ..RecoveryTuning::default()
            });
        for index in 0..1_000_u32 {
            capped.send_payload(&index.to_be_bytes(), ntp, t);
        }
        assert_eq!(capped.history_capacity(), 128);
    }

    fn history_echo(rtt: Duration) -> (Vec<u8>, u64) {
        let start = Duration::from_secs(1);
        let reply = build_echo_response(
            FLOW,
            "receiver",
            Echo {
                ssrc: FLOW,
                ntp_timestamp: ntp_from_unix_duration(start),
                kind: EchoKind::Request,
            },
        );
        (reply, ntp_from_unix_duration(start + rtt))
    }

    #[test]
    fn paced_retries_measure_spacing_at_ingress_and_age_in_the_queue() {
        let start = Instant::now();
        let recovery = RecoveryConfig {
            length_min: ms(1_000),
            length_max: ms(1_000),
            rtt_min: ms(60),
            rtt_max: ms(60),
            ..RecoveryConfig::default()
        };
        let mut sender = SimpleSenderCore::new(FLOW, 16)
            .with_recovery_config(recovery, CongestionControlMode::Normal)
            .with_recovery_tuning(RecoveryTuning::librist_like());
        let sequence = sender.send_payload(b"media", 0, start).sequence;
        let mut queued = Vec::new();
        let mut enqueue = |sequence, _| {
            queued.push(sequence);
            true
        };
        sender.admit_paced_requests(&[sequence], start, false, &mut enqueue);
        assert!(sender
            .retransmit_queued_at(sequence, start, start + ms(30))
            .is_some());
        sender.admit_paced_requests(&[sequence], start + ms(55), false, &mut enqueue);
        assert_eq!(sender.stats().retransmit_refused_spacing, 1);
        let repeat = start + ms(60);
        sender.admit_paced_requests(&[sequence], repeat, false, &mut enqueue);
        assert!(sender
            .retransmit_queued_at(sequence, repeat, repeat)
            .is_some());
        assert_eq!(queued, [sequence, sequence]);
        assert_eq!(sender.stats().nack_requests, 3);

        let late = start + ms(2_000);
        assert!(sender
            .retransmit_queued_at(sequence, repeat, late)
            .is_none());
        assert_eq!(sender.stats().retransmit_refused_too_old, 1);
        assert!(sender.retransmit_queued_at(sequence, late, late).is_some());

        let mut peer = sender.new_peer_state();
        let (echo, ntp) = history_echo(ms(60));
        sender
            .handle_feedback_outcome_for_peer_at(&mut peer, &echo, ntp, start)
            .unwrap();
        let mut queued = Vec::new();
        for offset in [0, 55, 65, 130] {
            sender.admit_paced_requests_for_peer(
                &mut peer,
                &[sequence],
                start + ms(offset),
                true,
                |_, _| {
                    queued.push(offset);
                    true
                },
            );
        }
        assert_eq!(queued, [0, 65, 130]);
    }

    #[test]
    fn compatible_single_history_retires_packets_during_continuous_media() {
        let start = Instant::now();
        let recovery = RecoveryConfig {
            length_min: ms(200),
            length_max: ms(200),
            rtt_min: ms(25),
            ..RecoveryConfig::default()
        };
        let mut sender = SimpleSenderCore::new(FLOW, 128)
            .with_recovery_config(recovery, CongestionControlMode::Normal)
            .with_recovery_tuning(RecoveryTuning::librist_like());
        let first = sender.send_payload(b"media", 0, start).sequence;
        for index in 1..=50 {
            sender.send_payload(b"media", 0, start + ms(10 * index));
        }
        let now = start + ms(501);
        let mut queued = Vec::new();
        sender.admit_paced_requests(&[first, first + 49], now, false, |sequence, _| {
            queued.push(sequence);
            true
        });
        assert_eq!(queued, [first + 49]);
        assert_eq!(sender.stats().retransmit_refused_not_in_history, 1);
    }

    #[test]
    fn sender_history_tracks_measured_rtt_and_keeps_cold_and_stale_headroom() {
        let start = Instant::now();
        let mut sender = SimpleSenderCore::new(FLOW, 16).with_recovery_config(
            RecoveryConfig {
                length_min: ms(120),
                length_max: ms(120),
                rtt_min: ms(15),
                ..RecoveryConfig::default()
            },
            CongestionControlMode::Normal,
        );
        for sequence in 0..30_u32 {
            sender.send_payload(b"media", 0, start + ms(u64::from(sequence)));
        }
        assert_eq!(sender.history.retention(), ms(1_120));

        let (echo, ntp) = history_echo(ms(30));
        sender
            .handle_feedback_outcome_at(&echo, ntp, start + ms(31))
            .unwrap();
        for sequence in 30..310_u32 {
            sender.send_payload(b"media", 0, start + ms(u64::from(sequence) + 2));
        }
        assert_eq!(sender.history.retention(), ms(180));
        assert_eq!(sender.history_capacity(), 256);
        assert_eq!(sender.retransmit_at(&[145], start + ms(312)).len(), 1);

        let (echo, ntp) = history_echo(ms(180));
        sender
            .handle_feedback_outcome_at(&echo, ntp, start + ms(320))
            .unwrap();
        for sequence in 310..780_u32 {
            sender.send_payload(b"media", 0, start + ms(u64::from(sequence) + 20));
        }
        assert_eq!(sender.history.retention(), ms(480));
        assert_eq!(sender.history_capacity(), 512);
        assert_eq!(sender.retransmit_at(&[340], start + ms(800)).len(), 1);

        sender.send_payload(b"media", 0, start + ms(2_320));
        assert_eq!(sender.history.retention(), ms(1_120));
    }

    #[test]
    fn shared_history_uses_each_paths_own_recovery_policy_and_rtt() {
        let start = Instant::now();
        let mut sender = SimpleSenderCore::new(FLOW, 16).with_recovery_config(
            RecoveryConfig {
                length_min: ms(80),
                length_max: ms(120),
                rtt_min: ms(15),
                ..RecoveryConfig::default()
            },
            CongestionControlMode::Normal,
        );
        let mut fast = sender.new_peer_state();
        let mut far = sender.new_peer_state();
        let far_recovery = RecoveryConfig {
            length_min: ms(250),
            length_max: ms(450),
            rtt_min: ms(25),
            rtt_max: ms(250),
            ..RecoveryConfig::default()
        };
        far.set_recovery_config(far_recovery, CongestionControlMode::Normal);
        for (peer, duration) in [(&mut fast, ms(30)), (&mut far, ms(180))] {
            let (echo, ntp) = history_echo(duration);
            sender
                .handle_feedback_outcome_for_peer_at(peer, &echo, ntp, start)
                .unwrap();
        }
        sender.refresh_history_for_peers(start, [&fast, &far].into_iter());
        assert_eq!(sender.history.retention(), ms(810));
        sender.send_payload(b"media", 0, start + ms(101));
        assert_eq!(sender.history.retention(), ms(810));

        sender.set_recovery_tuning(RecoveryTuning::librist_like());
        sender.refresh_history_for_peers(start + ms(101), [&fast, &far].into_iter());
        assert_eq!(sender.history.retention(), ms(500));
        assert_eq!(sender.recovery_offer_ms(Some(&far)), 500);
        assert_eq!(sender.recovery_offer_ms(Some(&fast)), 150);

        sender.set_recovery_tuning(RecoveryTuning {
            sender_history_rtt: SenderHistoryRtt::ConfiguredMaximum,
            ..RecoveryTuning::default()
        });
        sender.refresh_history_for_peers(start + ms(102), [&fast, &far].into_iter());
        assert_eq!(sender.history.retention(), ms(1_120));

        sender.set_recovery_tuning(RecoveryTuning::default());
        sender.refresh_history_for_peers(start + ms(103), [&fast, &far].into_iter());
        assert_eq!(sender.history.retention(), ms(810));
        far.set_recovery_config(
            RecoveryConfig {
                length_min: ms(100),
                length_max: ms(100),
                ..RecoveryConfig::default()
            },
            CongestionControlMode::Normal,
        );
        sender.peer_history_changed();
        sender.refresh_history_for_peers(start + ms(104), [&fast, &far].into_iter());
        assert_eq!(sender.history.retention(), ms(460));
    }

    #[test]
    fn librist_history_target_uses_the_effective_minimum_rtt() {
        let recovery = RecoveryConfig {
            length_min: ms(450),
            length_max: ms(450),
            rtt_min: ms(15),
            ..RecoveryConfig::default()
        };
        let sender = SimpleSenderCore::new(FLOW, 16)
            .with_recovery_config(recovery, CongestionControlMode::Normal)
            .with_recovery_tuning(RecoveryTuning::librist_like());
        // librist uses integral milliseconds: 450 / 20 = 22.
        assert_eq!(sender.history.retention(), ms(494));
        assert_eq!(sender.recovery_offer_ms(None), 494);
    }

    #[test]
    fn adaptive_history_keeps_the_advertised_floor_with_a_lower_measured_rtt() {
        let start = Instant::now();
        let mut sender = SimpleSenderCore::new(FLOW, 16);
        let (echo, ntp) = history_echo(ms(5));
        sender
            .handle_feedback_outcome_at(&echo, ntp, start)
            .unwrap();
        sender.send_payload(b"media", 0, start);
        assert_eq!(sender.recovery_offer_ms(None), 1100);
        assert_eq!(sender.history.retention(), ms(1100));
    }

    #[test]
    fn history_stops_growing_at_the_16_bit_nack_horizon() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        assert_eq!(
            RecoveryTuning::default().max_history_packets,
            crate::recovery::MAX_ADDRESSABLE_HISTORY
        );
        // Even when asked for more, 40 000 packets inside the retention
        // grow the table to 2^15 only.
        let mut sender = SimpleSenderCore::new(FLOW, 8).with_recovery_tuning(RecoveryTuning {
            max_history_packets: 1 << 20,
            ..RecoveryTuning::default()
        });
        for _ in 0..40_000 {
            sender.send_payload(b"", ntp, t);
        }
        assert_eq!(sender.history_capacity(), 1 << 15);
        // Everything a NACK can still name (32 767 behind the newest) is
        // there; what is further back could not be requested anyway.
        let newest = 39_999_u32;
        let oldest_addressable = newest - 0x7fff;
        assert_eq!(
            extend_near(newest, oldest_addressable as u16),
            oldest_addressable
        );
        assert_eq!(sender.retransmit_at(&[oldest_addressable], t).len(), 1);
        // A fixed history asked for explicitly is never shrunk.
        let large = SimpleSenderCore::new(FLOW, 1 << 16);
        assert_eq!(large.history_capacity(), 1 << 16);
    }

    #[test]
    fn retry_spacing_survives_history_growth() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 8);
        for index in 0..4_u32 {
            sender.send_payload(&index.to_be_bytes(), ntp, t);
        }
        assert_eq!(sender.retransmit_at(&[1], t).len(), 1);
        // The history grows to 16 while sequence 1 is spaced.
        for index in 4..16_u32 {
            sender.send_payload(&index.to_be_bytes(), ntp, t);
        }
        assert_eq!(sender.history_capacity(), 16);
        assert!(sender.retransmit_at(&[1], t + ms(1)).is_empty());
        assert_eq!(sender.stats().retransmit_refused_spacing, 1);
        // 9 shared sequence 1's old slot; it has its own now.
        assert_eq!(sender.retransmit_at(&[9], t + ms(1)).len(), 1);
    }

    /// A sender with three duplicate repairs (of 1, 2 and 3) due at t + 11 ms.
    fn sender_with_three_duplicates(t: Instant) -> SimpleSenderCore {
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 64).without_startup_copy();
        for index in 0..5_u32 {
            sender.send_payload(&index.to_be_bytes(), ntp, t);
        }
        assert_eq!(sender.retransmit_at(&[1, 2, 3], t).len(), 3);
        assert_eq!(sender.retransmit_at(&[1, 2, 3], t + ms(10)).len(), 3);
        assert_eq!(sender.next_repair_at(), Some(t + ms(11)));
        sender
    }

    #[test]
    fn limited_poll_hands_over_only_what_fits_and_counts_only_that() {
        let t = Instant::now();
        let mut sender = sender_with_three_duplicates(t);
        let before = sender.stats();
        // Room for one: one copy, counted; the others stay due, uncounted.
        let first = sender.poll_repairs_limited_at(t + ms(11), 1);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].sequence, 1);
        let stats = sender.stats();
        assert_eq!(stats.duplicate_repairs, 1);
        assert_eq!(
            stats.retransmitted_packets,
            before.retransmitted_packets + 1
        );
        assert_eq!(sender.next_repair_at(), Some(t + ms(11)));
        assert!(sender.poll_repairs_limited_at(t + ms(11), 0).is_empty());
        // Room again: the rest, in order.
        let rest = sender.poll_repairs_limited_at(t + ms(12), 8);
        assert_eq!(
            rest.iter()
                .map(|repair| repair.sequence)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(sender.stats().duplicate_repairs, 3);
        assert_eq!(sender.stats().repairs_dropped_queue_full, 0);
        assert_eq!(sender.next_repair_at(), None);
    }

    #[test]
    fn discarded_repairs_are_counted_as_dropped_not_sent() {
        let t = Instant::now();
        let mut sender = sender_with_three_duplicates(t);
        let before = sender.stats();
        assert_eq!(sender.poll_repairs_limited_at(t + ms(11), 1).len(), 1);
        // The socket would block with the queue full: the rest are dropped.
        assert_eq!(sender.discard_due_repairs_at(t + ms(11)), 2);
        let stats = sender.stats();
        assert_eq!(stats.duplicate_repairs, 1);
        assert_eq!(
            stats.retransmitted_packets,
            before.retransmitted_packets + 1
        );
        assert_eq!(stats.repairs_dropped_queue_full, 2);
        // Nothing stays due, so a caller does not wake for them again.
        assert_eq!(sender.next_repair_at(), None);
        assert_eq!(sender.discard_due_repairs_at(t + ms(20)), 0);
    }

    #[test]
    fn a_due_tail_probe_that_cannot_be_sent_is_dropped_and_backs_off() {
        let t = Instant::now();
        let mut sender = SimpleSenderCore::new(FLOW, 1_024)
            .without_startup_copy()
            .with_recovery_tuning(RecoveryTuning {
                tail_probe: TailProbe::On,
                ..RecoveryTuning::default()
            });
        send_burst(&mut sender, 200, t);
        assert_eq!(sender.next_repair_at(), Some(t + ms(2)));
        // No room at all: the probe is not handed over.
        assert!(sender.poll_repairs_limited_at(t + ms(2), 0).is_empty());
        assert_eq!(sender.discard_due_repairs_at(t + ms(2)), 1);
        let stats = sender.stats();
        assert_eq!(stats.tail_probes, 0);
        assert_eq!(stats.retransmitted_packets, 0);
        assert_eq!(stats.repairs_dropped_queue_full, 1);
        // The next probe of the same tail is still due, later.
        assert_eq!(sender.next_repair_at(), Some(t + ms(4)));
        assert_eq!(sender.poll_repairs_at(t + ms(4)).len(), 1);
        assert_eq!(sender.stats().tail_probes, 1);
    }

    #[test]
    fn a_retransmission_not_sent_is_taken_back_and_served_on_the_next_nack() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 64).without_startup_copy();
        for index in 0..4_u32 {
            sender.send_payload(&index.to_be_bytes(), ntp, t);
        }
        let retries = sender.retransmit_at(&[1, 2], t);
        assert_eq!(retries.len(), 2);
        // Only the first reached the socket.
        sender.retransmit_not_sent(2);
        let stats = sender.stats();
        assert_eq!(stats.retransmitted_packets, 1);
        assert_eq!(stats.retransmitted_bytes, retries[0].bytes.len() as u64);
        assert_eq!(stats.repairs_dropped_queue_full, 1);
        // A repeat NACK at once: 1 is spaced (it went out), 2 is served.
        let again = sender.retransmit_at(&[1, 2], t + ms(1));
        assert_eq!(
            again.iter().map(|retry| retry.sequence).collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(sender.stats().retransmit_refused_spacing, 1);
    }

    #[test]
    fn a_tail_probe_after_a_short_outage_shows_the_lost_tail() {
        // A frame of 1000 packets 10 us apart; an outage from +8 ms to
        // +17 ms takes its last 200 packets and the probes at +12 and
        // +14 ms (idle 2 ms). The third probe, at +18 ms, arrives: the
        // receiver sees the lost tail then, not when the next frame comes
        // at +40 ms.
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 4_096)
            .without_startup_copy()
            .with_recovery_tuning(RecoveryTuning {
                tail_probe: TailProbe::On,
                tail_probe_max_per_mille: 1_000,
                ..RecoveryTuning::default()
            });
        let mut receiver = SimpleReceiverCore::new(FLOW, "rust", NackMode::Range);
        let lost = |at: Instant| at >= t + ms(8) && at < t + ms(17);
        let mut last_at = t;
        for index in 0..1_000_u64 {
            let at = t + Duration::from_micros(10 * index);
            let packet = sender.send_payload(b"frame part", ntp, at);
            if !lost(at) {
                receiver.accept_packet_at(&packet.bytes, at).unwrap();
            }
            last_at = at;
        }
        let mut probe_times = Vec::new();
        let mut revealed = None;
        let mut at = last_at;
        while at < t + ms(40) {
            for probe in sender.poll_repairs_at(at) {
                probe_times.push(at.duration_since(last_at));
                if !lost(at) {
                    let received = receiver.accept_packet_at(&probe.bytes, at).unwrap();
                    if !received.newly_missing.is_empty() && revealed.is_none() {
                        revealed = Some((at, received.newly_missing.len()));
                    }
                }
            }
            at += Duration::from_micros(500);
        }
        assert_eq!(probe_times, vec![ms(2), ms(4), ms(8)]);
        let (revealed_at, missing) = revealed.expect("the third probe shows the hole");
        assert_eq!(revealed_at, last_at + ms(8));
        assert!(missing >= 190, "{missing}");
    }

    #[test]
    fn second_attempt_is_sent_twice() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 64).without_startup_copy();
        for index in 0..3_u32 {
            sender.send_payload(&index.to_be_bytes(), ntp, t);
        }
        // First request: one repair, no duplicate (L 1000 leaves time).
        assert_eq!(sender.retransmit_at(&[1], t).len(), 1);
        assert_eq!(sender.next_repair_at(), None);
        // Asked again after the spacing: the first repair was lost, so this
        // one is sent twice, the copy duplicate_gap (1 ms) later.
        assert_eq!(sender.retransmit_at(&[1], t + ms(10)).len(), 1);
        assert_eq!(sender.next_repair_at(), Some(t + ms(11)));
        assert!(sender
            .poll_repairs_at(t + Duration::from_micros(10_500))
            .is_empty());
        let copies = sender.poll_repairs_at(t + ms(11));
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].sequence, 1);
        assert!(copies[0].retry);
        assert_eq!(
            RtpPacket::decode(&copies[0].bytes).unwrap().header.ssrc,
            FLOW | 1
        );
        assert_eq!(sender.next_repair_at(), None);
        let stats = sender.stats();
        assert_eq!(stats.duplicate_repairs, 1);
        assert_eq!(stats.retransmitted_packets, 3);
    }

    #[test]
    fn last_chance_duplicate_only_when_no_further_attempt_fits() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        // L 40, rtt = rtt_min 5: a further attempt needs 1.5 x 5 = 7.5 ms.
        let first_request = |at: u64| {
            let mut sender = frame_sender(40);
            for index in 0..3_u32 {
                sender.send_payload(&index.to_be_bytes(), ntp, t);
            }
            sender.retransmit_at(&[1], t + ms(at));
            sender.next_repair_at()
        };
        assert_eq!(
            first_request(32),
            None,
            "32 + 7.5 < 40: another attempt fits"
        );
        assert_eq!(
            first_request(33),
            Some(t + ms(34)),
            "33 + 7.5 > 40: last chance"
        );
    }

    #[test]
    fn duplicates_respect_the_retransmit_budget_and_the_switch() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        // A budget for exactly two payloads per second.
        let recovery = RecoveryConfig {
            max_bitrate: 1,
            ..RecoveryConfig::default()
        };
        let mut sender = SimpleSenderCore::new(FLOW, 64)
            .without_startup_copy()
            .with_recovery_config(recovery, CongestionControlMode::Normal);
        let packet = sender.send_payload(&[0; 50], ntp, t);
        sender.send_payload(&[1; 50], ntp, t);
        let size = packet.bytes.len() as u64;
        assert!(2 * size <= 125 && 3 * size > 125);
        assert_eq!(sender.retransmit_at(&[0], t).len(), 1);
        assert_eq!(sender.retransmit_at(&[0], t + ms(10)).len(), 1);
        assert_eq!(sender.next_repair_at(), None, "no room for the copy");

        let mut off = SimpleSenderCore::new(FLOW, 64)
            .without_startup_copy()
            .with_recovery_tuning(RecoveryTuning {
                duplicate_late_repairs: false,
                ..RecoveryTuning::default()
            });
        off.send_payload(b"a", ntp, t);
        off.send_payload(b"b", ntp, t);
        off.retransmit_at(&[0], t);
        off.retransmit_at(&[0], t + ms(10));
        assert_eq!(off.next_repair_at(), None);
    }

    fn nack_compound(sequences: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_empty_receiver_report(FLOW, &mut out);
        encode_nack(NackMode::Range, FLOW, sequences, &mut out);
        out
    }

    fn send_burst(sender: &mut SimpleSenderCore, count: u32, at: Instant) {
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        for _ in 0..count {
            sender.send_payload(b"frame part", ntp, at);
        }
    }

    #[test]
    fn tail_probe_repeats_with_backoff_while_idle() {
        let t = Instant::now();
        let mut sender = SimpleSenderCore::new(FLOW, 1_024).without_startup_copy();
        // 200 packets earn the 4 probes the allowance holds (2 % each).
        send_burst(&mut sender, 200, t);
        // Auto: nothing until the peer has asked for a retransmission.
        assert_eq!(sender.next_repair_at(), None);
        sender
            .handle_feedback_outcome_at(&nack_compound(&[0]), 0, t)
            .unwrap();
        // The last packet, 2 ms after the burst ended.
        assert_eq!(sender.next_repair_at(), Some(t + ms(2)));
        assert!(sender.poll_repairs_at(t + ms(1)).is_empty());
        let probe = sender.poll_repairs_at(t + ms(2));
        assert_eq!(probe.len(), 1);
        assert_eq!(probe[0].sequence, 199);
        assert!(probe[0].retry);
        assert_eq!(
            RtpPacket::decode(&probe[0].bytes).unwrap().header.ssrc,
            FLOW | 1
        );
        // Again at 2 x and 4 x idle after the last packet while the sender
        // stays idle (a short outage may take the first probe), then no more.
        assert_eq!(sender.next_repair_at(), Some(t + ms(4)));
        assert!(sender.poll_repairs_at(t + ms(3)).is_empty());
        let second = sender.poll_repairs_at(t + ms(4));
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].sequence, 199);
        assert_eq!(sender.next_repair_at(), Some(t + ms(8)));
        assert_eq!(sender.poll_repairs_at(t + ms(8)).len(), 1);
        assert_eq!(sender.next_repair_at(), None);
        assert!(sender.poll_repairs_at(t + ms(20)).is_empty());
        assert_eq!(sender.stats().tail_probes, 3);
        // The next burst re-arms it, from the first probe.
        send_burst(&mut sender, 200, t + ms(40));
        assert_eq!(sender.next_repair_at(), Some(t + ms(42)));
        // Polled late, the next probe is spaced from the late one, not sent
        // back to back with it.
        assert_eq!(sender.poll_repairs_at(t + ms(50)).len(), 1);
        assert_eq!(sender.next_repair_at(), Some(t + ms(52)));
        // A data packet stops the probes of the old tail.
        send_burst(&mut sender, 1, t + ms(51));
        assert_eq!(sender.next_repair_at(), Some(t + ms(53)));
        assert_eq!(sender.stats().tail_probes, 4);

        // On: no NACK needed. Off: never.
        for (mode, expected) in [(TailProbe::On, 1), (TailProbe::Off, 0)] {
            let mut sender = SimpleSenderCore::new(FLOW, 1_024)
                .without_startup_copy()
                .with_recovery_tuning(RecoveryTuning {
                    tail_probe: mode,
                    ..RecoveryTuning::default()
                });
            send_burst(&mut sender, 100, t);
            assert_eq!(
                sender.poll_repairs_at(t + ms(2)).len(),
                expected,
                "{mode:?}"
            );
        }
    }

    #[test]
    fn tail_probe_respects_budget() {
        let t = Instant::now();
        let mut sender = SimpleSenderCore::new(FLOW, 1_024)
            .without_startup_copy()
            .with_recovery_tuning(RecoveryTuning {
                tail_probe: TailProbe::On,
                ..RecoveryTuning::default()
            });
        // 50 bursts of 10 packets, 40 ms apart: 2 % of 500 packets is 10.
        let mut probes = 0;
        for burst in 0..50 {
            let at = t + ms(40 * burst);
            send_burst(&mut sender, 10, at);
            probes += sender.poll_repairs_at(at + ms(20)).len();
        }
        assert_eq!(probes, 10);
        assert_eq!(sender.stats().tail_probes, 10);
    }

    #[test]
    fn tail_probe_fires_after_every_burst_of_a_low_rate_stream() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        // 2 and 3 packets 100 us apart every 40 ms (25 fps under 1 Mbit/s):
        // the mean gap is 13 to 20 ms, four of them more than a frame.
        for per_frame in [2_u32, 3] {
            let mut sender = SimpleSenderCore::new(FLOW, 1_024)
                .without_startup_copy()
                .with_recovery_tuning(RecoveryTuning {
                    tail_probe: TailProbe::On,
                    tail_probe_max_per_mille: 1_000,
                    ..RecoveryTuning::default()
                });
            let mut probes = Vec::new();
            for frame in 0..50_u32 {
                let start = t + ms(40 * u64::from(frame));
                for index in 0..per_frame {
                    let at = start + Duration::from_micros(100 * u64::from(index));
                    sender.send_payload(b"frame part", ntp, at);
                }
                let last = start + Duration::from_micros(100 * u64::from(per_frame - 1));
                // Due 2 ms after the burst, well before the next one.
                assert_eq!(sender.next_repair_at(), Some(last + ms(2)), "{per_frame}");
                for repair in sender.poll_repairs_at(start + ms(39)) {
                    probes.push(repair.sequence);
                }
            }
            let tails = (0..50).map(|frame| frame * per_frame + per_frame - 1);
            assert_eq!(probes, tails.collect::<Vec<_>>(), "{per_frame}");
            assert_eq!(sender.stats().tail_probes, 50);
        }
    }

    #[test]
    fn tail_probe_never_fires_for_a_sender_that_does_not_pause() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(FLOW, 1_024)
            .without_startup_copy()
            .with_recovery_tuning(RecoveryTuning {
                tail_probe: TailProbe::On,
                ..RecoveryTuning::default()
            });
        // CBR at one packet per 2.2 ms (5 Mbit/s): the probe waits 4 gaps.
        let mut probes = 0;
        for index in 0..1_000_u64 {
            let at = t + Duration::from_micros(index * 2_200);
            probes += sender.poll_repairs_at(at).len();
            sender.send_payload(b"cbr", ntp, at);
        }
        assert_eq!(probes, 0);
        // Armed about 4 x 2.2 ms after the last packet.
        let last = t + Duration::from_micros(999 * 2_200);
        let due = sender.next_repair_at().unwrap();
        assert!(due > last + Duration::from_micros(8_700) && due <= last + ms(9));

        // Nor with jitter: gaps of 1.9 to 2.5 ms.
        let mut jittered = SimpleSenderCore::new(FLOW, 1_024)
            .without_startup_copy()
            .with_recovery_tuning(RecoveryTuning {
                tail_probe: TailProbe::On,
                tail_probe_max_per_mille: 1_000,
                ..RecoveryTuning::default()
            });
        let mut at = t;
        let mut probes = 0;
        for index in 0..1_000_u64 {
            at += Duration::from_micros(1_900 + (index * 7_919 % 601));
            probes += jittered.poll_repairs_at(at).len();
            jittered.send_payload(b"cbr", ntp, at);
        }
        assert_eq!(probes, 0);
    }

    #[test]
    fn malformed_npd_map_delivers_the_original_rtp_payload() {
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let header = RtpHeader::new_mpegts(0, 90_000, 1);
        let packet = encode_packet_with_extension(
            header,
            RistRtpExtension::new_npd(1 << 6),
            b"valid-opaque-payload",
        );
        let received = receiver.accept_packet(&packet).unwrap();
        assert_eq!(received.payload, b"valid-opaque-payload");
    }

    #[test]
    fn bounded_recovery_repairs_zero_to_twenty_five_percent_loss_with_reordering() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));

        for loss_percent in [0usize, 1, 10, 25] {
            let mut sender = SimpleSenderCore::new(0x1122_3344, 512);
            let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Bitmask);
            let packets = (0u32..400)
                .map(|sequence| sender.send_payload(&sequence.to_be_bytes(), ntp, now))
                .collect::<Vec<_>>();
            let mut arrivals = packets
                .iter()
                .filter(|packet| {
                    packet.sequence == 0
                        || packet.sequence == 399
                        || (packet.sequence as usize * 37) % 100 >= loss_percent
                })
                .collect::<Vec<_>>();
            for pair in arrivals.chunks_exact_mut(2) {
                pair.swap(0, 1);
            }
            for packet in arrivals {
                receiver.accept_packet(&packet.bytes).unwrap();
            }

            let missing_before = receiver.missing_sequences();
            if loss_percent == 0 {
                assert!(missing_before.is_empty());
                continue;
            }
            assert!(!missing_before.is_empty());
            let feedback = receiver.build_feedback();
            let retries = sender.handle_feedback(&feedback).unwrap();
            for retry in retries {
                receiver.accept_packet(&retry.bytes).unwrap();
            }
            assert!(
                receiver.missing_sequences().is_empty(),
                "{loss_percent}% loss was not fully repaired"
            );
        }
    }

    #[test]
    fn receiver_resets_sequence_window_when_the_sender_ssrc_restarts() {
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let old = encode_packet(RtpHeader::new_mpegts(40_000, 90_000, 10), b"old");
        // 11 would be SSRC 10's retry bit; a restart picks a new flow id.
        let restarted = encode_packet(RtpHeader::new_mpegts(0, 90_000, 12), b"restarted");

        assert_eq!(receiver.accept_packet(&old).unwrap().sequence, 40_000);
        let received = receiver.accept_packet(&restarted).unwrap();
        assert_eq!(received.sequence, 0);
        assert!(!received.duplicate);
        assert!(received.newly_missing.is_empty());
        assert!(receiver.missing_sequences().is_empty());
    }

    #[test]
    fn receiver_ring_uses_a_ts_payload_floor_and_allocates_lazily() {
        let product = RecoveryConfig::default();
        // 100 Mbit/s for 1 s of 1316-byte payloads is 9498 packets.
        assert_eq!(recovery_window_packets(&product), 9_498);
        let receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range)
            .with_recovery_config(product.clone(), CongestionControlMode::Normal);
        assert_eq!(receiver.missing_tracker.capacity(), 16_384);

        let tiny = RecoveryConfig {
            max_bitrate: 1_000,
            length_min: Duration::from_millis(50),
            length_max: Duration::from_millis(50),
            ..RecoveryConfig::default()
        };
        assert_eq!(recovery_window_packets(&tiny), 1_024);
        let huge = RecoveryConfig {
            max_bitrate: u32::MAX,
            length_min: Duration::from_secs(30),
            length_max: Duration::from_secs(30),
            ..RecoveryConfig::default()
        };
        assert_eq!(recovery_window_packets(&huge), 32_768);
    }

    /// The caller's poll period in the packing tests (above the 15 ms
    /// reorder buffer, so every poll finds the holes due).
    const TICK: Duration = Duration::from_millis(20);

    /// No echo requests, no RTT measurement, no extras: re-NACKs at
    /// 1.1 x rtt_min + 1 ms. For tests about packing, not timing.
    fn static_tuning() -> RecoveryTuning {
        RecoveryTuning {
            measure_rtt: false,
            ..RecoveryTuning::librist_like()
        }
    }

    fn lossy_receiver(recovery: RecoveryConfig, holes: u32) -> (SimpleReceiverCore, Instant) {
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_recovery_config(recovery, CongestionControlMode::Normal)
            .with_recovery_tuning(static_tuning());
        let start = Instant::now();
        for n in 0..=holes {
            let packet =
                encode_packet(RtpHeader::new_mpegts((2 * n) as u16, 0, 0x1122_3344), b"ts");
            receiver.accept_packet_at(&packet, start).unwrap();
        }
        (receiver, start)
    }

    #[test]
    fn many_holes_produce_several_mtu_sized_nack_packets_oldest_first() {
        let (mut receiver, start) = lossy_receiver(RecoveryConfig::default(), 5_000);
        assert_eq!(receiver.missing_sequences().len(), 5_000);
        let now = start + TICK;
        let mut packets = Vec::new();
        assert_eq!(receiver.poll_rtcp_into(now, 0, &mut packets, 64), 25);
        let mut requested = Vec::new();
        for packet in &packets {
            assert!(packet.len() <= 1_200, "{} bytes", packet.len());
            assert!(matches!(
                decode_compound(packet).unwrap()[0],
                RtcpPacket::ReceiverReport(_)
            ));
            requested.extend(decode_nacks_from_compound(packet).unwrap());
        }
        assert_eq!(requested, (0..5_000).map(|n| 2 * n + 1).collect::<Vec<_>>());
        let stats = receiver.stats();
        assert_eq!(stats.nack_packets, 25);
        assert_eq!(stats.nack_entries_sent, 5_000);
        assert_eq!(stats.nack_entries_deferred, 0);
        assert_eq!(stats.feedback_packets, 25);
        assert_eq!(receiver.missing_tracker.hole(1).unwrap().nack_count, 1);
    }

    #[test]
    fn legacy_poll_rtcp_sends_one_packet_and_keeps_the_rest_due() {
        let (mut receiver, start) = lossy_receiver(RecoveryConfig::default(), 500);
        let first = receiver.poll_rtcp(start + TICK, 0).unwrap();
        let requested = decode_nacks_from_compound(&first).unwrap();
        assert_eq!(requested, (0..200).map(|n| 2 * n + 1).collect::<Vec<_>>());
        assert_eq!(receiver.missing_tracker.hole(401).unwrap().nack_count, 0);
        // The next poll serves the repeat of the oldest holes first, then
        // the holes never requested.
        let mut packets = Vec::new();
        receiver.poll_rtcp_into(start + 2 * TICK, 0, &mut packets, 64);
        let requested = packets
            .iter()
            .flat_map(|packet| decode_nacks_from_compound(packet).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(requested.len(), 500);
        assert_eq!(requested[0], 1);
        assert_eq!(receiver.missing_tracker.hole(1).unwrap().nack_count, 2);
        assert_eq!(receiver.missing_tracker.hole(401).unwrap().nack_count, 1);
    }

    #[test]
    fn refused_return_bandwidth_keeps_holes_due_for_the_next_window() {
        let recovery = RecoveryConfig {
            return_max_bitrate: 1,
            length_min: Duration::from_secs(3),
            length_max: Duration::from_secs(3),
            ..RecoveryConfig::default()
        };
        // 1 kbit/s is 125 bytes per second: less than one NACK for 30 holes.
        let (mut receiver, start) = lossy_receiver(recovery, 30);
        receiver.set_recovery_tuning(RecoveryTuning {
            librist_bandwidth: false,
            ..static_tuning()
        });
        let window = receiver.return_window_started;
        let mut packets = Vec::new();
        let now = start + TICK;
        assert_eq!(receiver.poll_rtcp_into(now, 0, &mut packets, 64), 0);
        let stats = receiver.stats();
        assert_eq!(stats.nack_packets, 0);
        assert_eq!(stats.feedback_packets, 0);
        assert_eq!(stats.nack_entries_deferred, 30);
        let hole = receiver.missing_tracker.hole(1).unwrap();
        assert_eq!(hole.nack_count, 0);
        assert_eq!(hole.next_nack_at, Some(window + Duration::from_secs(1)));

        receiver.recovery.return_max_bitrate = 100_000;
        let later = window + Duration::from_secs(1) + TICK;
        assert_eq!(receiver.poll_rtcp_into(later, 0, &mut packets, 64), 1);
        assert_eq!(
            decode_nacks_from_compound(&packets[0]).unwrap(),
            (0..30).map(|n| 2 * n + 1).collect::<Vec<_>>()
        );
        assert_eq!(receiver.missing_tracker.hole(1).unwrap().nack_count, 1);
        assert_eq!(receiver.stats().nack_entries_sent, 30);
    }

    #[test]
    fn librist_like_sends_due_nacks_with_a_low_configured_return_cap() {
        let recovery = RecoveryConfig {
            return_max_bitrate: 1,
            ..RecoveryConfig::default()
        };
        let (mut receiver, start) = lossy_receiver(recovery, 30);
        receiver.set_recovery_tuning(RecoveryTuning::librist_like());
        let mut packets = Vec::new();
        assert_eq!(
            receiver.poll_rtcp_into(start + TICK, 0, &mut packets, 64),
            1
        );
        assert!(packets[0].len() > 125);
        assert_eq!(decode_nacks_from_compound(&packets[0]).unwrap().len(), 30);
    }

    #[test]
    fn sequences_extend_relative_to_the_highest_not_the_last_packet() {
        let start = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        // An even SSRC: these are originals (an odd one marks every packet
        // as a retransmission).
        let packet =
            |sequence: u32| encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, 2), b"ts");
        receiver.accept_packet_at(&packet(8_999), start).unwrap();
        // Lose 9000, then everything up to 40000 arrives.
        for sequence in 9_001..=40_000 {
            receiver.accept_packet_at(&packet(sequence), start).unwrap();
        }
        // The repair of 9000 (31000 behind) arrives, then a packet after a
        // further burst: 33000 ahead of the repair but near the highest.
        let repair = receiver.accept_packet_at(&packet(9_000), start).unwrap();
        assert!(repair.recovered);
        assert_eq!(repair.sequence, 9_000);
        let next = receiver.accept_packet_at(&packet(42_000), start).unwrap();
        assert_eq!(next.sequence, 42_000);
        assert!(!next.duplicate);
        assert_eq!(next.newly_missing.len(), 1_999);
    }

    fn accept_main_media(
        receiver: &mut SimpleReceiverCore,
        sequence: u16,
        timestamp: u32,
        retry: bool,
        now: Instant,
    ) -> (ReceivedPayload, bool) {
        let packet = RtpPacket {
            header: RtpHeader::new_mpegts(sequence, timestamp, 2),
            extension: None,
            payload: b"ts",
        };
        receiver
            .accept_main_rtp_packet_with_retry_at(packet, retry, now, false)
            .unwrap()
    }

    #[test]
    fn main_clock_renumbering_accepts_immediately_and_preserves_feedback() {
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let now = Instant::now();
        let report = SenderReport {
            ssrc: 2,
            ntp_timestamp: 500 << 32,
            rtp_timestamp: 90_000,
            sender_packets: 1,
            sender_bytes: 2,
        };
        receiver.handle_rtcp_packets([RtcpPacket::SenderReport(report)], report.ntp_timestamp);
        receiver.rtt.sample(12_345);
        for sequence in [1094, 1095] {
            let (received, discontinuity) = accept_main_media(
                &mut receiver,
                sequence,
                90_000 + u32::from(sequence),
                false,
                now,
            );
            assert_eq!(received.sequence, u32::from(sequence));
            assert!(!discontinuity);
        }

        let (cutover, discontinuity) = accept_main_media(&mut receiver, 5, 92_000, false, now);
        assert!(discontinuity);
        assert_eq!(cutover.sequence, 65_541);
        assert!(!cutover.duplicate);
        assert!(cutover.newly_missing.is_empty());
        assert_eq!(receiver.next_nack_at(), None);
        let (next, discontinuity) = accept_main_media(&mut receiver, 6, 92_001, false, now);
        assert_eq!(next.sequence, 65_542);
        assert!(!discontinuity);
        assert_eq!(receiver.sender_report(), Some(report));
        assert_eq!(receiver.rtt().srtt_micros(), Some(12_345));
        let rr = receiver.receiver_report(report.ntp_timestamp);
        assert_eq!(rr.highest_sequence, 65_542);
        assert_eq!(rr.cumulative_packet_loss, 0);
        assert_eq!(receiver.stats().received_packets, 4);
        assert_eq!(receiver.stats().forward_jumps, 1);
    }

    #[test]
    fn main_clock_renumbering_discards_old_originals_and_retries_across_clock_wrap() {
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let now = Instant::now();
        let original = |receiver: &mut _, sequence, timestamp| {
            accept_main_media(receiver, sequence, timestamp, false, now)
        };
        original(&mut receiver, 1094, u32::MAX - 60);
        original(&mut receiver, 1096, u32::MAX - 40);
        assert_eq!(receiver.missing_sequences(), [1095]);
        assert!(original(&mut receiver, 5, u32::MAX - 15).1);
        assert!(receiver.missing_sequences().is_empty());

        let (late_original, discontinuity) = original(&mut receiver, 1097, u32::MAX - 30);
        assert!(late_original.duplicate);
        assert!(!discontinuity);
        let (next, discontinuity) = original(&mut receiver, 7, 15);
        assert_eq!(next.newly_missing, [65_542]);
        assert!(!discontinuity);
        let (late_retry, discontinuity) =
            accept_main_media(&mut receiver, 6, u32::MAX - 20, true, now);
        assert!(late_retry.duplicate);
        assert!(!discontinuity);
        assert_eq!(receiver.missing_sequences(), [65_542]);
        let nack = receiver.poll_rtcp(now + TICK, 0).unwrap();
        assert_eq!(decode_nacks_from_compound(&nack).unwrap(), [6]);
        let (repair, discontinuity) = accept_main_media(&mut receiver, 6, 1, true, now + TICK);
        assert!(repair.recovered);
        assert!(!discontinuity);

        // Continued timestamps more than half a cycle from the cutover
        // still belong to the current timeline.
        for (sequence, timestamp) in [(8, 1 << 30), (9, 1 << 31), (10, 3 << 30)] {
            let (received, discontinuity) = original(&mut receiver, sequence, timestamp);
            assert!(!received.duplicate);
            assert!(!discontinuity);
        }
        assert_eq!(receiver.receiver_report(0).cumulative_packet_loss, 1);
    }

    #[test]
    fn main_clock_renumbering_distinguishes_reordering_retries_and_sequence_wrap() {
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let now = Instant::now();
        accept_main_media(&mut receiver, 65_533, u32::MAX - 50, false, now);
        // A future retry may open holes without changing the original clock.
        let (tail, discontinuity) =
            accept_main_media(&mut receiver, 65_535, u32::MAX - 5, true, now);
        assert!(!discontinuity);
        assert_eq!(tail.newly_missing, [65_534]);
        let (late, discontinuity) =
            accept_main_media(&mut receiver, 65_534, u32::MAX - 30, false, now);
        assert!(late.recovered);
        assert!(!discontinuity);
        let (duplicate, discontinuity) =
            accept_main_media(&mut receiver, 65_533, u32::MAX - 50, false, now);
        assert!(duplicate.duplicate);
        assert!(!discontinuity);
        let (wrapped, discontinuity) = accept_main_media(&mut receiver, 0, 9, false, now);
        assert_eq!(wrapped.sequence, 65_536);
        assert!(!discontinuity);
    }

    #[test]
    fn main_clock_renumbering_distinguishes_a_reused_wire_sequence_from_its_duplicate() {
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let now = Instant::now();
        for sequence in 100..=102 {
            accept_main_media(&mut receiver, sequence, u32::from(sequence), false, now);
        }
        let (old, discontinuity) = accept_main_media(&mut receiver, 100, 100, false, now);
        assert!(old.duplicate);
        assert!(!discontinuity);
        let (new, discontinuity) = accept_main_media(&mut receiver, 100, 103, false, now);
        assert!(!new.duplicate);
        assert!(discontinuity);
        assert_eq!(new.sequence, 65_636);
    }

    #[test]
    fn main_clock_renumbering_applies_only_to_main_short_sequences() {
        let now = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        for (sequence, timestamp) in [(1094, 10), (1095, 11), (5, 12)] {
            let packet = encode_packet(RtpHeader::new_mpegts(sequence, timestamp, 2), b"ts");
            assert_eq!(
                receiver.accept_packet_at(&packet, now).unwrap().sequence,
                u32::from(sequence)
            );
        }

        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        accept_main_media(&mut receiver, 1094, 10, false, now);
        accept_main_media(&mut receiver, 1095, 11, false, now);
        assert!(accept_main_media(&mut receiver, 5, 12, false, now).1);
        receiver.accept_full_sequence_at(
            2,
            &AdvancedHeader::direct(65_543, 0, 2),
            b"direct".to_vec(),
            now,
            8_192,
        );
        let (fallback, discontinuity) = accept_main_media(&mut receiver, 8, 1, false, now);
        assert_eq!(fallback.sequence, 65_544);
        assert!(!fallback.duplicate);
        assert!(!discontinuity);
    }

    #[test]
    fn playout_reanchor_waits_for_current_original_or_one_window() {
        let start = Instant::now();
        let window = Duration::from_millis(100);
        let mut receiver = SimpleReceiverCore::new(2, "rust", NackMode::Range);
        // Cross the RTP phase boundary on the same logical flow.
        accept_main_media(&mut receiver, 1_000, u32::MAX - 50, false, start);
        accept_main_media(&mut receiver, 1_002, 50, false, start);
        assert_eq!(receiver.missing_tracker.missing_len(), 1);
        receiver.request_playout_reanchor(window, true);
        let old_phase = 50u32.wrapping_sub(9_001);

        let (retry, _) = accept_main_media(&mut receiver, 7, 100, true, start);
        assert!(retry.duplicate);
        let first_refusal = start + window;
        let (old, _) = accept_main_media(&mut receiver, 7, old_phase, false, first_refusal);
        assert!(old.duplicate);
        let just_before = first_refusal + window - Duration::from_nanos(1);
        let (old, _) = accept_main_media(&mut receiver, 8, old_phase, false, just_before);
        assert!(old.duplicate);
        assert_eq!(receiver.missing_tracker.missing_len(), 1);

        let (restart, discontinuity) =
            accept_main_media(&mut receiver, 9, old_phase, false, first_refusal + window);
        assert_eq!(restart.sequence, 9);
        assert!(!restart.duplicate);
        assert!(!restart.recovered);
        assert!(!discontinuity);
        assert!(restart.newly_missing.is_empty());
        assert_eq!(receiver.missing_tracker.missing_len(), 0);
        assert_eq!(receiver.stats.received_packets, 6);
    }

    #[test]
    fn playout_reanchor_accepts_direct_media_at_the_source_age_boundary() {
        let now = Instant::now();
        let mut receiver = SimpleReceiverCore::new(2, "rust", NackMode::Range);
        let accept = |sequence, timestamp, retry| {
            let mut header = AdvancedHeader::direct(sequence, timestamp, 2);
            header.retransmit = retry;
            header
        };
        let send = |receiver: &mut SimpleReceiverCore, header| {
            receiver.accept_full_sequence_at(2, &header, Vec::new(), now, 8_192)
        };
        send(&mut receiver, accept(90_000, 1_000_000, false));
        receiver.request_playout_reanchor(Duration::from_millis(100), true);
        assert!(send(&mut receiver, accept(2, 899_999, false)).duplicate);
        assert!(send(&mut receiver, accept(3, 900_000, true)).duplicate);
        let restarted = send(&mut receiver, accept(4, 900_000, false));
        assert_eq!(restarted.sequence, 4);
        assert!(!restarted.duplicate);
        assert!(restarted.newly_missing.is_empty());
    }

    #[test]
    fn outage_longer_than_horizon_resyncs_without_dropping() {
        let start = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let packet =
            |sequence: u32| encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, 2), b"ts");
        // 10000 packets per second for one second, the recovery age (L).
        let at = |sequence: u32| start + Duration::from_micros(u64::from(sequence) * 100);
        for sequence in 0..=10_000 {
            receiver
                .accept_packet_at(&packet(sequence), at(sequence))
                .unwrap();
        }
        // An outage of 40000 packets (4 s): the low 16 bits of the next
        // packet lie 25535 "behind" the highest, with no hole. Four seconds
        // at that rate explain the forward reading.
        for sequence in 50_001..=50_100 {
            let received = receiver
                .accept_packet_at(&packet(sequence), at(sequence))
                .unwrap();
            assert!(!received.duplicate, "{sequence} refused as a duplicate");
            assert!(!received.recovered);
            assert_eq!(received.sequence, sequence);
        }
        assert_eq!(receiver.highest_sequence, Some(50_100));
        // Of the 40000 lost, those within the horizon of 50100 stay tracked.
        let oldest = 50_100 - MAX_TRACKED_HOLE_DISTANCE;
        let missing = receiver.missing_sequences();
        assert_eq!(missing.first(), Some(&oldest));
        assert_eq!(missing.last(), Some(&50_000));
        let stats = receiver.stats();
        assert_eq!(stats.duplicate_packets, 0);
        assert_eq!(stats.holes_unaddressable, u64::from(oldest - 10_001));
        assert_eq!(stats.forward_jumps, 1);
        assert_eq!(stats.stale_far_behind, 0);
    }

    #[test]
    fn outage_before_a_rate_is_known_resyncs_after_the_recovery_age() {
        let start = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let packet =
            |sequence: u32| encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, 2), b"ts");
        for sequence in 0..=1_000 {
            receiver.accept_packet_at(&packet(sequence), start).unwrap();
        }
        // No time passed: 41001 is stale (read behind), not 40000 lost.
        let stale = receiver.accept_packet_at(&packet(41_001), start).unwrap();
        assert_eq!(stale.sequence, 41_001_u32.wrapping_sub(65_536));
        assert!(stale.duplicate);
        // After the recovery age (1 s) of silence it is the next packet.
        let later = start + Duration::from_secs(1);
        let next = receiver.accept_packet_at(&packet(41_002), later).unwrap();
        assert_eq!(next.sequence, 41_002);
        assert!(!next.duplicate);
        // A packet a little behind after a pause stays behind.
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        for sequence in 0..=1_000 {
            receiver.accept_packet_at(&packet(sequence), start).unwrap();
        }
        let late = receiver.accept_packet_at(&packet(990), later).unwrap();
        assert_eq!(late.sequence, 990);
        assert!(late.duplicate);
    }

    #[test]
    fn a_sender_that_renumbers_without_a_pause_is_followed_after_a_run() {
        let start = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let packet =
            |sequence: u32| encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, 2), b"ts");
        let mut now = start;
        for sequence in 0..=20_000 {
            now = start + Duration::from_micros(u64::from(sequence) * 50);
            receiver.accept_packet_at(&packet(sequence), now).unwrap();
        }
        // The sender jumps 40000 ahead and carries on at the same rate.
        let mut accepted = Vec::new();
        for step in 0..64_u32 {
            now += Duration::from_micros(50);
            let received = receiver
                .accept_packet_at(&packet(60_001 + step), now)
                .unwrap();
            if received.sequence == 60_001 + step {
                accepted.push(step);
            }
        }
        let first = FAR_RUN_RESYNC - 1;
        assert_eq!(accepted, (first..64).collect::<Vec<_>>());
        let stats = receiver.stats();
        assert_eq!(stats.stale_far_behind, u64::from(first));
        assert_eq!(stats.forward_jumps, 1);
        // Repairs (retry-marked) never count toward the run, nor read forward.
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        for sequence in 0..=20_000 {
            now = start + Duration::from_micros(u64::from(sequence) * 50);
            receiver.accept_packet_at(&packet(sequence), now).unwrap();
        }
        for step in 0..64_u32 {
            let repair = encode_packet(
                RtpHeader::new_mpegts((60_001 + step) as u16, 0, 2 | 1),
                b"r",
            );
            let received = receiver.accept_packet_at(&repair, now).unwrap();
            assert_eq!(received.sequence, (60_001 + step).wrapping_sub(65_536));
        }
        assert_eq!(receiver.stats().forward_jumps, 0);
    }

    /// A stream at `pps` loses one packet; its repair arrives
    /// `repair_after` later and the sender's duplicate of that repair 1 ms
    /// after it, when the repair is already further behind than the ring
    /// that max_bitrate (100 Mbit/s) sizes. The duplicate must be a
    /// duplicate, not the first packet after a 32767-packet gap.
    fn late_duplicate_repair(pps: f64, repair_after: Duration, marked: bool) -> ReceiverStats {
        let length = Duration::from_millis(400);
        let recovery = RecoveryConfig {
            max_bitrate: 100_000,
            length_min: length,
            length_max: length,
            ..RecoveryConfig::default()
        };
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range)
            .with_recovery_config(recovery, CongestionControlMode::Normal);
        let start = Instant::now();
        let ssrc = 0x1122_3344_u32;
        let at = |index: u32| start + Duration::from_secs_f64(f64::from(index) / pps);
        let lost = 5_000_u32;
        let repair_at = at(lost) + repair_after;
        let duplicate_at = repair_at + ms(1);
        let retry_ssrc = if marked { ssrc | 1 } else { ssrc };
        let repair = encode_packet(RtpHeader::new_mpegts(lost as u16, 0, retry_ssrc), b"r");
        let (mut repaired, mut duplicated) = (false, false);
        for index in 0..lost + 40_000 {
            let now = at(index);
            if !repaired && now >= repair_at {
                let received = receiver.accept_packet_at(&repair, repair_at).unwrap();
                assert!(received.recovered, "{pps}: the repair recovers the hole");
                repaired = true;
            }
            if !duplicated && now >= duplicate_at {
                let received = receiver.accept_packet_at(&repair, duplicate_at).unwrap();
                assert_eq!(received.sequence, lost, "{pps}: read behind");
                assert!(received.duplicate, "{pps}: refused as a duplicate");
                assert!(received.newly_missing.is_empty(), "{pps}: no phantom holes");
                duplicated = true;
            }
            if index != lost {
                let packet = encode_packet(RtpHeader::new_mpegts(index as u16, 0, ssrc), b"o");
                let received = receiver.accept_packet_at(&packet, now).unwrap();
                assert_eq!(received.sequence, index);
            }
        }
        assert!(duplicated);
        assert!(receiver.missing_sequences().is_empty());
        receiver.stats()
    }

    #[test]
    fn a_late_duplicate_repair_beyond_the_ring_is_not_read_forward() {
        // 16160 pkt/s (170 Mbit/s): 4200 behind; 32000 (337 Mbit/s): 8320.
        for pps in [16_160.0, 32_000.0] {
            for marked in [true, false] {
                let stats = late_duplicate_repair(pps, ms(260), marked);
                assert_eq!(stats.holes_unaddressable, 0, "{pps} {marked}");
                assert_eq!(stats.total_missing_packets, 1, "{pps} {marked}");
                assert_eq!(stats.forward_jumps, 0, "{pps} {marked}");
                assert_eq!(stats.duplicate_packets, 1, "{pps} {marked}");
                // The ring grew to cover the recovery window at this rate.
                assert!(
                    stats.duplicate_window_packets as f64 >= pps * 0.4,
                    "{pps}: ring {}",
                    stats.duplicate_window_packets
                );
            }
        }
    }

    #[test]
    fn a_repair_more_than_32768_behind_is_not_read_forward() {
        // 40000 pkt/s: one second of stream is more than 2^15 packets, so
        // the nearest reading of a repair for packet 100 lies ahead.
        let start = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let at = |i: u32| start + Duration::from_secs_f64(f64::from(i) / 40_000.0);
        let original = |i: u32| encode_packet(RtpHeader::new_mpegts(i as u16, 0, 2), b"o");
        for i in (0..=40_000_u32).filter(|&i| i != 100) {
            receiver.accept_packet_at(&original(i), at(i)).unwrap();
        }
        let repair = encode_packet(RtpHeader::new_mpegts(100, 0, 2 | 1), b"r");
        let received = receiver.accept_packet_at(&repair, at(40_000)).unwrap();
        assert_eq!(received.sequence, 100);
        assert!(received.duplicate);
        assert!(received.newly_missing.is_empty());
        assert_eq!(receiver.highest_sequence, Some(40_000));
        let stats = receiver.stats();
        assert_eq!(stats.forward_jumps, 0);
        assert_eq!(stats.stale_far_behind, 1);
        // The real 65636 is not taken for a duplicate when it comes.
        for i in 40_001..=65_636_u32 {
            let received = receiver.accept_packet_at(&original(i), at(i)).unwrap();
            assert_eq!(received.sequence, i);
            assert!(!received.duplicate, "{i}");
        }
        assert_eq!(receiver.stats().total_missing_packets, 1);
    }

    #[test]
    fn a_tail_probe_ahead_of_the_highest_is_read_forward() {
        let start = Instant::now();
        let packet = |sequence: u32, ssrc: u32| {
            encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, ssrc), b"ts")
        };
        let at = |sequence: u32| start + ms(u64::from(sequence));
        let stream = || {
            let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
            for sequence in 0..=2_000 {
                receiver
                    .accept_packet_at(&packet(sequence, 2), at(sequence))
                    .unwrap();
            }
            receiver
        };
        // The last four of a burst lost; the probe resends the newest.
        let mut receiver = stream();
        let probe = receiver
            .accept_packet_at(&packet(2_005, 3), at(2_005) + ms(2))
            .unwrap();
        assert_eq!(probe.sequence, 2_005);
        assert!(!probe.duplicate);
        assert_eq!(probe.newly_missing, vec![2_001, 2_002, 2_003, 2_004]);
        // 3000 lost at the tail: the silence explains them.
        let mut receiver = stream();
        let probe = receiver
            .accept_packet_at(&packet(5_000, 3), at(5_000) + ms(2))
            .unwrap();
        assert_eq!(probe.sequence, 5_000);
        assert!(!probe.duplicate);
        // The same 3000 ahead with no silence: a repair 62536 behind.
        let mut receiver = stream();
        let stale = receiver
            .accept_packet_at(&packet(5_000, 3), at(2_000))
            .unwrap();
        assert_eq!(stale.sequence, 5_000_u32.wrapping_sub(1 << 16));
        assert!(stale.duplicate);
        assert!(stale.newly_missing.is_empty());
        assert_eq!(receiver.highest_sequence, Some(2_000));
        assert_eq!(receiver.stats().stale_far_behind, 1);
    }

    #[test]
    fn a_renumbering_jump_does_not_inflate_the_measured_rate() {
        let start = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let packet =
            |sequence: u32| encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, 2), b"ts");
        // 1000 pkt/s for two seconds, then the sender jumps 40000 ahead
        // and carries on at the same rate for another two.
        let mut now = start;
        for sequence in 0..=2_000 {
            now = start + ms(u64::from(sequence));
            receiver.accept_packet_at(&packet(sequence), now).unwrap();
        }
        for step in 1..=2_000_u32 {
            now += ms(1);
            receiver
                .accept_packet_at(&packet(42_000 + step), now)
                .unwrap();
        }
        assert_eq!(receiver.highest_sequence, Some(44_000));
        assert_eq!(receiver.stats().forward_jumps, 1);
        assert!(
            receiver.advance.max_rate_pps < 1_500.0,
            "rate {}",
            receiver.advance.max_rate_pps
        );
        // So 0.3 s of silence does not explain 45536 lost: an unmarked
        // original 20000 behind stays behind.
        now += ms(300);
        let stale = receiver.accept_packet_at(&packet(24_000), now).unwrap();
        assert_eq!(stale.sequence, 24_000);
        assert_eq!(receiver.highest_sequence, Some(44_000));
        assert_eq!(receiver.stats().forward_jumps, 1);
    }

    #[test]
    fn packets_behind_within_the_ring_or_on_a_hole_still_extend_backward() {
        let start = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let packet =
            |sequence: u32| encode_packet(RtpHeader::new_mpegts(sequence as u16, 0, 1), b"ts");
        receiver.accept_packet_at(&packet(65_530), start).unwrap();
        // Forward across the 16-bit wrap, leaving 65531..=65535 missing.
        let wrapped = receiver.accept_packet_at(&packet(65_536), start).unwrap();
        assert_eq!(wrapped.sequence, 65_536);
        assert_eq!(wrapped.newly_missing.len(), 5);
        // A duplicate inside the ring stays a duplicate.
        let duplicate = receiver.accept_packet_at(&packet(65_530), start).unwrap();
        assert!(duplicate.duplicate);
        assert_eq!(duplicate.sequence, 65_530);
        // A repair of an open hole stays a repair.
        let repair = receiver.accept_packet_at(&packet(65_533), start).unwrap();
        assert!(repair.recovered);
        assert_eq!(repair.sequence, 65_533);
    }

    #[test]
    fn zero_repeat_sends_one_nack_per_poll() {
        let recovery = RecoveryConfig {
            rtt_min: Duration::ZERO,
            rtt_max: Duration::ZERO,
            reorder_buffer: Duration::ZERO,
            length_min: Duration::from_secs(5),
            length_max: Duration::from_secs(5),
            ..RecoveryConfig::default()
        };
        let (mut receiver, start) = lossy_receiver(recovery, 1);
        assert_eq!(receiver.missing_sequences(), vec![1]);
        for tick in 1..=3_u32 {
            let now = start + TICK * tick;
            let mut packets = Vec::new();
            assert_eq!(receiver.poll_rtcp_into(now, 0, &mut packets, 64), 1);
            assert_eq!(decode_nacks_from_compound(&packets[0]).unwrap(), vec![1]);
            assert_eq!(receiver.missing_tracker.hole(1).unwrap().nack_count, tick);
        }
        let stats = receiver.stats();
        assert_eq!(stats.nack_packets, 3);
        assert_eq!(stats.nack_entries_sent, 3);
        assert_eq!(stats.nack_entries_deferred, 0);
    }

    fn contiguous_loss_receiver(lost: u16) -> (SimpleReceiverCore, Instant) {
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range)
            .with_recovery_tuning(static_tuning());
        let start = Instant::now();
        for sequence in [0, lost + 1] {
            let packet = encode_packet(RtpHeader::new_mpegts(sequence, 0, 2), b"ts");
            receiver.accept_packet_at(&packet, start).unwrap();
        }
        assert_eq!(receiver.poll_rtcp_into(start, 0, &mut Vec::new(), 1), 0);
        (receiver, start)
    }

    #[test]
    fn one_packet_poll_carries_a_whole_contiguous_burst_in_ranges() {
        let (mut receiver, start) = contiguous_loss_receiver(1_000);
        let packet = receiver.poll_rtcp(start + TICK, 0).unwrap();
        assert_eq!(
            decode_nacks_from_compound(&packet).unwrap(),
            (1..=1_000).collect::<Vec<_>>()
        );
        let stats = receiver.stats();
        assert_eq!(stats.nack_entries_sent, 1_000);
        assert_eq!(stats.nack_entries_deferred, 0);
        assert_eq!(receiver.missing_tracker.hole(1_000).unwrap().nack_count, 1);
    }

    #[test]
    fn one_packet_poll_stops_at_the_per_packet_sequence_cap() {
        let (mut receiver, start) = contiguous_loss_receiver(5_000);
        let packet = receiver.poll_rtcp(start + TICK, 0).unwrap();
        let requested = decode_nacks_from_compound(&packet).unwrap();
        assert_eq!(requested.len(), MAX_NACK_PACKET_REQUESTS);
        assert_eq!(requested[0], 1);
        let stats = receiver.stats();
        assert_eq!(stats.nack_entries_sent, MAX_NACK_PACKET_REQUESTS as u64);
        assert_eq!(stats.nack_entries_deferred, 0);
        assert_eq!(receiver.missing_tracker.hole(4_096).unwrap().nack_count, 1);
        assert_eq!(receiver.missing_tracker.hole(4_097).unwrap().nack_count, 0);
    }

    #[test]
    fn a_refused_send_commits_only_the_packets_that_went_out() {
        let (mut receiver, start) = lossy_receiver(RecoveryConfig::default(), 1_000);
        receiver.set_recovery_tuning(RecoveryTuning {
            librist_bandwidth: false,
            ..static_tuning()
        });
        let now = start + TICK;
        let mut calls = 0;
        let mut accepted = Vec::new();
        let produced = receiver.poll_rtcp_with(now, 0, 64, |packet| {
            calls += 1;
            if calls <= 2 {
                accepted.push(packet.to_vec());
                true
            } else {
                false
            }
        });
        assert_eq!(produced, 2);
        // Nothing is offered after the refusal, not even a report.
        assert_eq!(calls, 3);
        let sent = accepted
            .iter()
            .flat_map(|packet| decode_nacks_from_compound(packet).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(sent, (0..400).map(|n| 2 * n + 1).collect::<Vec<_>>());
        let stats = receiver.stats();
        assert_eq!(stats.nack_packets, 2);
        assert_eq!(stats.feedback_packets, 2);
        assert_eq!(stats.nack_entries_sent, 400);
        assert_eq!(stats.nack_entries_deferred, 600);
        let bytes = accepted.iter().map(Vec::len).sum::<usize>() as u64;
        assert_eq!(receiver.return_window_bytes, bytes);
        assert_eq!(receiver.missing_tracker.hole(799).unwrap().nack_count, 1);
        let refused = receiver.missing_tracker.hole(801).unwrap();
        assert_eq!(refused.nack_count, 0);
        assert_eq!(refused.last_nack_at, None);
        assert_eq!(refused.next_nack_at, Some(now));

        // The next poll requests the refused holes (and repeats the sent ones).
        let mut packets = Vec::new();
        receiver.poll_rtcp_into(now + TICK, 0, &mut packets, 64);
        let requested = packets
            .iter()
            .flat_map(|packet| decode_nacks_from_compound(packet).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(requested.len(), 1_000);
        assert_eq!(receiver.missing_tracker.hole(801).unwrap().nack_count, 1);
    }

    #[test]
    fn a_refused_report_is_not_counted() {
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        let start = Instant::now();
        assert_eq!(receiver.poll_rtcp_into(start, 0, &mut Vec::new(), 1), 0);
        let mut calls = 0;
        let report_due = start + DEFAULT_RTCP_REPORT_INTERVAL;
        let produced = receiver.poll_rtcp_with(report_due, 0, 1, |_| {
            calls += 1;
            false
        });
        assert_eq!((produced, calls), (0, 1));
        assert_eq!(receiver.stats().feedback_packets, 0);
    }

    #[test]
    fn receiver_report_counts_expected_packets_across_the_u32_rollover() {
        let start = Instant::now();
        let mut receiver = SimpleReceiverCore::new(1, "rust", NackMode::Range);
        receiver.highest_sequence = Some(u32::MAX - 1);
        receiver.base_sequence = Some(u32::MAX - 1);
        receiver.sequence_extender.extend(u16::MAX - 1);
        receiver.missing_tracker.observe_at(u32::MAX - 1, start);
        receiver.stats.received_packets = 1;
        let packet = encode_packet(RtpHeader::new_mpegts(2, 0, 1), b"ts");
        assert_eq!(
            receiver.accept_packet_at(&packet, start).unwrap().sequence,
            2
        );
        let report = receiver.receiver_report(0);
        assert_eq!(report.highest_sequence, 2);
        // Expected u32::MAX-1 ..= 2 (5 packets), received 2.
        assert_eq!(report.cumulative_packet_loss, 3);
    }

    fn echo_request_compound(ssrc: u32, ntp_timestamp: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_empty_receiver_report(ssrc, &mut out);
        encode_echo(
            Echo {
                ssrc,
                ntp_timestamp,
                kind: EchoKind::Request,
            },
            &mut out,
        );
        out
    }

    #[test]
    fn sender_answers_echo_request() {
        let request_ntp = ntp_from_unix_duration(Duration::from_secs(5));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64).with_cname("tx");
        let outcome = sender
            .handle_feedback_outcome_at(
                &echo_request_compound(0x5566_7788, request_ntp),
                request_ntp,
                Instant::now(),
            )
            .unwrap();
        assert!(outcome.retries.is_empty());
        assert_eq!(outcome.responses.len(), 1);
        let decoded = decode_compound(&outcome.responses[0]).unwrap();
        assert_eq!(
            decoded.last(),
            Some(&RtcpPacket::Echo(Echo {
                ssrc: 0x5566_7788,
                ntp_timestamp: request_ntp,
                kind: EchoKind::Response { delay: 0 },
            }))
        );
        // librist's layout: empty RR and SDES of the sender's flow first, so
        // a Main receiver routes the response to that flow.
        assert_eq!(&outcome.responses[0][4..8], &0x1122_3344u32.to_be_bytes());
        assert!(decoded.contains(&RtcpPacket::SourceDescription {
            ssrc: 0x1122_3344,
            cname: "tx".to_string(),
        }));
        assert_eq!(sender.stats().echo_responses, 1);
        // The legacy entry point still retransmits but does not answer.
        let retries = sender
            .handle_feedback_at(&echo_request_compound(1, request_ntp), request_ntp)
            .unwrap();
        assert!(retries.is_empty());
        assert_eq!(sender.stats().echo_responses, 2);
    }

    #[test]
    fn receiver_answer_to_sender_echo_feeds_a_smoothed_rtt() {
        let base = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        for (sent_ms, rtt_ms) in [(0u64, 8u64), (100, 16)] {
            let sent = base + (sent_ms << 32) / 1000;
            let request = sender.build_echo_request(sent);
            let response = receiver.handle_rtcp_at(&request, sent).unwrap().remove(0);
            let back = sent + (rtt_ms << 32) / 1000;
            sender
                .handle_feedback_outcome_at(&response, back, Instant::now())
                .unwrap();
        }
        // 8 ms seeds the estimate; 16 ms moves it by one eighth.
        assert_eq!(sender.stats().rtt_micros, Some(9_000));
    }

    #[test]
    fn sender_ignores_implausible_and_foreign_echo_responses() {
        let base = ntp_from_unix_duration(Duration::from_secs(100));
        let at = |ms: u64| base + (ms << 32) / 1000;
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let response = |ssrc: u32, sent: u64| {
            build_echo_response(
                0x5566_7788,
                "rx",
                Echo {
                    ssrc,
                    ntp_timestamp: sent,
                    kind: EchoKind::Request,
                },
            )
        };
        let feed = |sender: &mut SimpleSenderCore, packet: &[u8], now_ntp: u64| {
            sender
                .handle_feedback_outcome_at(packet, now_ntp, Instant::now())
                .unwrap();
        };
        // A request stamped in the future (a wall-clock step back).
        feed(&mut sender, &response(0x1122_3344, at(5_000)), at(1_000));
        // A request 11 s old (a step forward, or a stale response).
        feed(&mut sender, &response(0x1122_3344, at(0)), at(11_000));
        // A response to someone else's request.
        feed(&mut sender, &response(0x0bad_0000, at(10_990)), at(11_000));
        assert_eq!(sender.stats().rtt_micros, None);
        // A plausible answer to this sender's own request counts.
        feed(&mut sender, &response(0x1122_3344, at(10_993)), at(11_000));
        assert_eq!(sender.stats().rtt_micros, Some(7_000));
    }

    #[test]
    fn retry_sets_ssrc_lsb_and_keeps_every_other_byte() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let original = sender.send_payload(b"lost", ntp, now);
        let retries = sender.retransmit_at(&[original.sequence], now);
        assert_eq!(retries.len(), 1);
        let retry = &retries[0].bytes;
        assert_eq!(RtpPacket::decode(retry).unwrap().header.ssrc, 0x1122_3345);
        let mut unmarked = retry.clone();
        unmarked[11] &= !1;
        assert_eq!(unmarked, original.bytes);
    }

    #[test]
    fn simple_receiver_accepts_retry_marked_ssrc() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let packets = (0..6)
            .map(|index| sender.send_payload(&[index], ntp, now))
            .collect::<Vec<_>>();
        receiver.accept_packet(&packets[0].bytes).unwrap();
        receiver.accept_packet(&packets[3].bytes).unwrap();
        receiver.accept_packet(&packets[5].bytes).unwrap();
        assert_eq!(receiver.missing_sequences(), vec![1, 2, 4]);

        // A librist (or rist-rs) retransmission carries SSRC | 1.
        let retry = sender.retransmit_at(&[2], now);
        let recovered = receiver.accept_packet(&retry[0].bytes).unwrap();
        assert!(recovered.recovered);
        assert!(!recovered.duplicate);
        assert_eq!(recovered.payload, vec![2]);
        // The other holes survive: the retry bit is not a new sender.
        assert_eq!(receiver.missing_sequences(), vec![1, 4]);
        assert_eq!(receiver.stats().retry_packets_received, 1);
        assert_eq!(receiver.stats().holes_reset, 0);
        // The receiver report names the flow, not the retry SSRC.
        let report = receiver.build_receiver_report(ntp);
        assert_eq!(&report[8..12], &0x1122_3344u32.to_be_bytes());
    }

    #[test]
    fn sender_clears_the_retry_bit_of_an_odd_ssrc() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleSenderCore::new(0x1122_3345, 64);
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let packets = (0..3)
            .map(|index| sender.send_payload(&[index], ntp, now))
            .collect::<Vec<_>>();
        for packet in &packets {
            assert_eq!(
                RtpPacket::decode(&packet.bytes).unwrap().header.ssrc,
                0x1122_3344
            );
        }
        receiver.accept_packet(&packets[0].bytes).unwrap();
        receiver.accept_packet(&packets[2].bytes).unwrap();
        // Originals are not repairs.
        assert_eq!(receiver.stats().retry_packets_received, 0);
        let retry = sender.retransmit_at(&[1], now);
        assert_eq!(
            RtpPacket::decode(&retry[0].bytes).unwrap().header.ssrc,
            0x1122_3345
        );
        assert!(receiver.accept_packet(&retry[0].bytes).unwrap().recovered);
        assert_eq!(receiver.stats().retry_packets_received, 1);
        // RTCP and stats name the even flow id too.
        assert_eq!(
            &sender.build_sender_report(ntp)[4..8],
            &0x1122_3344u32.to_be_bytes()
        );
        assert_eq!(
            &sender.build_echo_request(ntp)[4..8],
            &0x1122_3344u32.to_be_bytes()
        );
        assert_eq!(sender.stats().flow_id, 0x1122_3344);
    }

    #[test]
    fn sender_report_with_an_odd_ssrc_keeps_the_open_holes() {
        // A sender whose SSRC has the retry bit set (a legacy rist-rs
        // sender, or any RTP sender with an odd SSRC): its data and its SR
        // both carry the odd value.
        for ssrc in [0x1122_3344, 0x1122_3345] {
            let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
            let data =
                |sequence| encode_packet(RtpHeader::new_mpegts(sequence, 90_000, ssrc), b"data");
            receiver.accept_packet(&data(0)).unwrap();
            receiver.accept_packet(&data(2)).unwrap();
            assert_eq!(receiver.missing_sequences(), vec![1], "{ssrc:#x}");

            let mut report = Vec::new();
            encode_sender_report(
                SenderReport {
                    ssrc,
                    ntp_timestamp: ntp_from_unix_duration(Duration::from_secs(1)),
                    rtp_timestamp: 90_000,
                    sender_packets: 3,
                    sender_bytes: 12,
                },
                &mut report,
            );
            receiver.handle_rtcp(&report).unwrap();
            let next = receiver.accept_packet(&data(3)).unwrap();
            assert_eq!(next.sequence, 3, "{ssrc:#x}");
            assert_eq!(receiver.missing_sequences(), vec![1], "{ssrc:#x}");
            assert_eq!(receiver.stats().holes_reset, 0, "{ssrc:#x}");
        }
    }

    #[test]
    fn rtt_spike_does_not_deadlock_fresh_hole_nacks() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let recovery = RecoveryConfig {
            length_min: ms(120),
            length_max: ms(120),
            reorder_buffer: ms(15),
            rtt_min: ms(20),
            rtt_max: ms(500),
            ..RecoveryConfig::default()
        };
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_recovery_config(recovery, CongestionControlMode::Normal)
            .with_recovery_tuning(adaptive_tuning());

        // Inject a 2-second echo RTT spike (> recovery_age).
        let sent_ntp = ntp_from_unix_duration(Duration::from_secs(10));
        let recv_ntp = ntp_from_unix_duration(Duration::from_secs(12));
        let mut echo_resp = Vec::new();
        encode_echo(
            Echo {
                ssrc: 0x1122_3344,
                ntp_timestamp: sent_ntp,
                kind: EchoKind::Response { delay: 0 },
            },
            &mut echo_resp,
        );
        receiver
            .handle_rtcp_with_report_at(&echo_resp, recv_ntp)
            .unwrap();
        assert_eq!(receiver.stats().rtt_samples_echo, 1);

        // Open a fresh hole (seq 1 missing) and verify its first NACK is sent,
        // rather than abandoned before a single attempt.
        let pkt = |seq| encode_packet(RtpHeader::new_mpegts(seq, 90_000, 0x1122_3344), b"data");
        receiver.accept_packet_at(&pkt(0), start).unwrap();
        receiver.accept_packet_at(&pkt(2), start).unwrap();
        let due_at = receiver.next_nack_at().unwrap();
        let nack = receiver.poll_rtcp(due_at, recv_ntp).unwrap();
        assert_eq!(decode_nacks_from_compound(&nack).unwrap(), vec![1]);
    }

    #[test]
    fn send_payload_with_sequence_above_32768_extends_nacks_correctly() {
        let start = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(5));
        let mut sender = SimpleSenderCore::new(0x1122_3344, 64);
        let _ = sender.send_payload_with_sequence(40_000, b"hello", ntp, start);
        let nack = crate::packet::rtcp::encode_nack_compound(
            NackMode::Range,
            0x1122_3344,
            "rx",
            &[40_000],
        );
        let outcome = sender
            .handle_feedback_outcome_at(&nack, ntp, start + Duration::from_millis(20))
            .unwrap();
        assert_eq!(outcome.retries.len(), 1);
        assert_eq!(outcome.retries[0].sequence, 40_000);
    }

    #[test]
    fn receiver_ignores_foreign_ssrc_echo_responses() {
        let mut receiver = SimpleReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_recovery_tuning(adaptive_tuning());
        let sent_ntp = ntp_from_unix_duration(Duration::from_secs(10));
        let recv_ntp = ntp_from_unix_duration(Duration::from_secs(10) + Duration::from_millis(25));
        let mut foreign = Vec::new();
        encode_echo(
            Echo {
                ssrc: 0x5566_7788,
                ntp_timestamp: sent_ntp,
                kind: EchoKind::Response { delay: 0 },
            },
            &mut foreign,
        );
        receiver
            .handle_rtcp_with_report_at(&foreign, recv_ntp)
            .unwrap();
        assert_eq!(receiver.stats().rtt_samples_echo, 0);
        assert_eq!(receiver.rtt().srtt_micros(), None);
    }

    fn ts_packet(pid: u16, label: &[u8]) -> Vec<u8> {
        let mut packet = vec![0xff; TS_PACKET_SIZE];
        packet[0] = TS_SYNC_BYTE;
        packet[1..3].copy_from_slice(&pid.to_be_bytes());
        packet[3] = 0x10;
        packet[4..4 + label.len()].copy_from_slice(label);
        packet
    }
}
