use crate::ReceivedPayload;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::error::Error;
use std::fmt;
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

pub const DEFAULT_RECEIVER_WINDOW_PACKETS: usize = 8_192;
pub const DEFAULT_RECOVERY_AGE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct SavedPacket {
    pub sequence: u32,
    pub inserted_at: Instant,
    pub retry_count: u32,
    pub last_retry_at: Option<Instant>,
    pub payload_len: usize,
    pub(crate) source_ntp: u64,
    pub(crate) virtual_source_port: Option<NonZeroU16>,
    pub(crate) insertion: u64,
    /// Exact bytes accepted for transmission. Retries must reuse this buffer.
    pub payload: Vec<u8>,
}

/// The most packets a sender history grows to by time: requests carry
/// 16-bit sequences that the sender extends near the newest sequence sent,
/// so nothing more than 2^15 behind it can ever be named.
pub const MAX_ADDRESSABLE_HISTORY: usize = 1 << 15;

#[derive(Debug, Clone)]
pub struct SenderHistory {
    slots: Vec<Option<SavedPacket>>,
    mask: usize,
    len: usize,
    retention: Duration,
    librist_expiry: bool,
    minimum_packets: usize,
    max_packets: usize,
    order: VecDeque<(u32, u64)>,
    insertion: u64,
}

/// Restores wire order before a recovered RIST payload is exposed as bytes.
///
/// [`ReceivedPayload`] reports arrival order so protocol users can inspect
/// duplicates and recovery events. Byte-stream consumers must additionally
/// hold later packets behind a sequence gap; otherwise a retransmission is
/// appended after the data that followed it and corrupts the reconstructed
/// stream.
///
/// Sequences are extended to 64 bits relative to the release point, so the
/// buffer is a `BTreeMap` walk (O(log n) per packet) and crosses the u32
/// rollover like any other sequence. An in-order packet with nothing held
/// takes a fast path that touches no map.
///
/// A packet behind the release point (a repair that arrives after its gap
/// was skipped, or a copy of a packet already released) is dropped and
/// counted as late; it is never held.
///
/// A stream that jumps backwards for good (a sender restart, or a receiver
/// peer re-created after idle eviction, which restarts sequence extension)
/// would otherwise be late forever. After [`RESYNC_LATE_RUN`] consecutive
/// pushes that are each more than [`RESYNC_HORIZON`] (or the bound, if
/// larger) behind and step forward from one another, a
/// [`OverflowPolicy::SkipOldestGap`] buffer releases what it holds and
/// restarts at the incoming sequence (counted in
/// [`OrderedStats::resyncs`]); a [`OverflowPolicy::FailClosed`] buffer
/// returns [`OrderedPayloadBufferError`] for each such push until
/// [`OrderedPayloadBuffer::reset`]. A late repair is never that far behind
/// and arrives among in-order packets, which end the run.
///
/// # Stream start
///
/// With a startup hold ([`OrderedPayloadBuffer::with_startup_hold`]; on by
/// default in [`OrderedPayloadBuffer::with_deadline`]) the start of a stream
/// is recovered like its middle:
/// - A first payload at sequence 0 is released at once (librist and rist-rs
///   number from 0, so nothing precedes it).
/// - A first payload at sequence 1 to [`ZERO_START_REACH`] is held behind
///   a gap back to 0, with the ordinary gap deadline: the receiver (with
///   `RecoveryTuning::startup_recovery`) NACKs those sequences as holes.
/// - Any other first payload is held (with what follows it) until the
///   start is known or the hold expires. Meanwhile a payload up to
///   [`STARTUP_REACH`] below the lowest held one becomes the new lowest
///   instead of being dropped as late (reordering at the start, or the
///   sender's retry-marked copy of a lost first packet). The start is known
///   when the lowest held sequence is at most [`ZERO_START_REACH`] (then the
///   gap back to 0 is an ordinary gap), or when the lowest held sequence
///   arrives a second time (a rist-rs sender sends its first packet again,
///   so a duplicate of it says nothing came before). When the hold ends the
///   gaps above the lowest held payload are ordinary gaps, with deadlines
///   from the arrival of their first successor.
///
/// Callers push duplicates too (they are counted and dropped): a duplicate
/// of the first packet ends the hold early.
#[derive(Debug, Clone)]
pub struct OrderedPayloadBuffer {
    /// The next extended sequence to release.
    next: Option<u64>,
    /// Held payloads by extended sequence; every key is above `next`.
    /// Arrivals are non-decreasing in key: a payload inserted before a held
    /// one takes the earlier arrival, so the first entry's arrival is when
    /// the gap at `next` was first seen.
    pending: BTreeMap<u64, PendingPayload>,
    max_pending_packets: usize,
    reorder_delay: Duration,
    scaling_window: Option<Duration>,
    playout_age_window: Option<Duration>,
    stale_discards: Vec<u32>,
    stale_dropped: u64,
    stale_run: u8,
    reanchor_window: Option<Duration>,
    overflow: OverflowPolicy,
    stats: OrderedStats,
    flow_buffer_start: bool,
    discontinuity: bool,
    /// Consecutive pushes far behind the release point, and the last of
    /// them (see [`RESYNC_LATE_RUN`]).
    late_run: u32,
    late_run_last: u32,
    /// How long the first payload of a stream may wait for what precedes
    /// it (see [`OrderedPayloadBuffer::with_startup_hold`]); zero: not at
    /// all. Capped at `reorder_delay` when applied.
    startup_hold: Duration,
    /// While the start of the stream is unknown: when the hold ends.
    /// Nothing has been released, and `next` is the lowest held key.
    startup_until: Option<Instant>,
}

/// How far below the lowest held payload an [`OrderedPayloadBuffer`] (and a
/// receiver with `RecoveryTuning::startup_recovery`) still takes a packet as
/// the start of the stream while the startup hold lasts.
pub const STARTUP_REACH: u32 = 1 << 10;

/// A stream whose lowest sequence seen at its start is at most this is
/// taken to start at sequence 0: librist (0.2.20, `ctx->common.seq_rtp`
/// starts at 0) and rist-rs senders number from 0, so the sequences below
/// it were lost or are still on their way, and are recovered as holes.
pub const ZERO_START_REACH: u32 = 16;

/// The default first-payload hold of [`OrderedPayloadBuffer::with_deadline`]
/// (capped at its gap deadline): it covers a rist-rs sender's late copy of
/// its first packet (`RecoveryTuning::first_packet_late_copy`, 12 ms) and
/// the reordering of a jittery path at the start.
pub const DEFAULT_STARTUP_HOLD: Duration = Duration::from_millis(25);

/// Consecutive far-behind pushes after which an [`OrderedPayloadBuffer`]
/// takes the stream as restarted.
pub const RESYNC_LATE_RUN: u32 = 8;

/// How far behind the release point a push must be to count toward a
/// resync: half the 16-bit horizon a NACK can reach back.
pub const RESYNC_HORIZON: u32 = 1 << 15;

#[derive(Debug, Clone)]
struct PendingPayload {
    arrival: Instant,
    deadline: Option<PlayoutDeadline>,
    payload: ReceivedPayload,
}

#[derive(Debug, Clone, Copy)]
struct PlayoutDeadline {
    original: Instant,
    packet_time: Option<Instant>,
    arrived_at: Instant,
}

/// The live recovery window and its scheduled change during ordered playout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveBufferState {
    pub window: Duration,
    pub scaling: bool,
    pub next_update: Option<Instant>,
}

impl PlayoutDeadline {
    fn contiguous(self, scaling_window: Option<Duration>) -> Instant {
        self.packet_time
            .zip(scaling_window)
            .and_then(|(time, window)| time.checked_add(window))
            .map_or(self.original, |adjusted| self.original.min(adjusted))
    }

    fn fixed(original: Instant, arrived_at: Instant) -> Self {
        Self {
            original,
            packet_time: None,
            arrived_at,
        }
    }

    fn ready_at(
        self,
        gap: bool,
        scaling_window: Option<Duration>,
        age_window: Option<Duration>,
    ) -> Instant {
        let scheduled = if gap {
            self.original
        } else {
            self.contiguous(scaling_window)
        };
        let age_deadline = age_window.and_then(|window| {
            let limit = if gap {
                strict_age_limit(window.saturating_mul(2))
            } else {
                receive_age_limit(window)
            };
            self.arrived_at.checked_add(limit)
        });
        age_deadline.map_or(scheduled, |deadline| scheduled.min(deadline))
    }

    fn is_stale(self, now: Instant, window: Option<Duration>) -> bool {
        window.is_some_and(|window| {
            now.saturating_duration_since(self.arrived_at) > window.saturating_mul(2)
        })
    }
}

fn strict_age_limit(window: Duration) -> Duration {
    window.saturating_add(Duration::from_nanos(1))
}

pub(crate) fn receive_age_limit(window: Duration) -> Duration {
    // A packet at exactly 110% is still within the librist window.
    strict_age_limit(window.saturating_add(window / 10))
}

/// What an [`OrderedPayloadBuffer`] does when more than its bound is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowPolicy {
    /// Refuse the packet with [`OrderedPayloadBufferError`] (after first
    /// releasing any gap whose deadline has passed). The behaviour of
    /// [`OrderedPayloadBuffer::new`] and
    /// [`OrderedPayloadBuffer::with_reorder_delay`].
    FailClosed,
    /// Skip the oldest gap (counted in [`OrderedStats`]) until the bound
    /// holds again, so a push never fails. The behaviour of
    /// [`OrderedPayloadBuffer::with_deadline`].
    SkipOldestGap,
}

/// What happened to one pushed payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderedPush {
    /// The payload, or a gap's deadline, released at least one payload.
    Released,
    /// Held behind a gap; nothing was released.
    Held,
    /// Already held, or flagged as a duplicate by the receiver: dropped.
    Duplicate,
    /// Behind the release point: dropped and counted in
    /// [`OrderedStats::late_dropped`].
    Late,
}

/// Metadata for one packet released by ordered playout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedRelease {
    pub payload: ReceivedPayload,
    /// Playout skipped an unresolved wire gap immediately before this packet.
    pub discontinuity: bool,
    /// This is the first release after buffer initialization or a restart.
    pub flow_buffer_start: bool,
}

trait OrderedOutput {
    fn len(&self) -> usize;
    fn push_release(&mut self, release: OrderedRelease);
}

impl OrderedOutput for Vec<OrderedRelease> {
    fn len(&self) -> usize {
        self.len()
    }

    fn push_release(&mut self, release: OrderedRelease) {
        self.push(release);
    }
}

impl OrderedOutput for Vec<ReceivedPayload> {
    fn len(&self) -> usize {
        self.len()
    }

    fn push_release(&mut self, release: OrderedRelease) {
        self.push(release.payload);
    }
}

/// Counters of an [`OrderedPayloadBuffer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OrderedStats {
    /// Payloads released in order.
    pub released: u64,
    /// Gaps given up (at their deadline, at the bound, or by `flush_all`).
    pub gaps_skipped: u64,
    /// Sequences inside the skipped gaps.
    pub packets_skipped: u64,
    /// Payloads that arrived behind the release point and were dropped.
    pub late_dropped: u64,
    /// Payloads dropped as duplicates.
    pub duplicates: u64,
    /// The most payloads held at once.
    pub held_max: u64,
    /// Times the buffer restarted at a stream that jumped backwards for
    /// good (see [`OrderedPayloadBuffer`]).
    pub resyncs: u64,
    /// Streams whose first payload was held because their start was
    /// unknown (see the stream start section of [`OrderedPayloadBuffer`]).
    pub startup_holds: u64,
    /// Of those, the holds that ended at their deadline rather than when
    /// the start became known.
    pub startup_timeouts: u64,
    /// Payloads taken below the lowest held one during a startup hold.
    pub startup_rebased: u64,
    /// Streams taken to start at sequence 0 although their first payload
    /// was a later sequence (at most [`ZERO_START_REACH`]).
    pub zero_starts: u64,
}

impl OrderedPayloadBuffer {
    /// Holds gaps without a deadline and fails closed past
    /// `max_pending_packets` held payloads.
    pub fn new(max_pending_packets: usize) -> Self {
        Self::with_reorder_delay(max_pending_packets, Duration::MAX)
    }

    /// Skips a gap once the first payload after it has waited
    /// `reorder_delay`, and fails closed past `max_pending_packets` held
    /// payloads when no gap is due.
    pub fn with_reorder_delay(max_pending_packets: usize, reorder_delay: Duration) -> Self {
        Self::with_policy(
            max_pending_packets,
            reorder_delay,
            OverflowPolicy::FailClosed,
        )
    }

    /// Skips a gap once the first payload after it has waited
    /// `reorder_delay`, and skips the oldest gap instead of failing when
    /// more than `max_pending_packets` are held: pushes never fail. Use it
    /// for a byte stream that should carry on past an unrecoverable loss
    /// (an MPEG-TS demuxer sees a continuity-counter jump, as with librist).
    ///
    /// The start of the stream is recovered too: the startup hold is
    /// [`DEFAULT_STARTUP_HOLD`] capped at `reorder_delay` (see the stream
    /// start section of [`OrderedPayloadBuffer`]; it matches
    /// `RecoveryTuning::default().ordered_startup_hold(reorder_delay)`).
    /// [`Self::with_startup_hold`]`(Duration::ZERO)` turns it off.
    pub fn with_deadline(max_pending_packets: usize, reorder_delay: Duration) -> Self {
        Self::with_policy(
            max_pending_packets,
            reorder_delay,
            OverflowPolicy::SkipOldestGap,
        )
        .with_startup_hold(DEFAULT_STARTUP_HOLD)
    }

    pub fn with_policy(
        max_pending_packets: usize,
        reorder_delay: Duration,
        overflow: OverflowPolicy,
    ) -> Self {
        Self {
            next: None,
            pending: BTreeMap::new(),
            max_pending_packets: max_pending_packets.max(1),
            reorder_delay,
            scaling_window: None,
            playout_age_window: None,
            stale_discards: Vec::new(),
            stale_dropped: 0,
            stale_run: 0,
            reanchor_window: None,
            overflow,
            stats: OrderedStats::default(),
            flow_buffer_start: true,
            discontinuity: false,
            late_run: 0,
            late_run_last: 0,
            startup_hold: Duration::ZERO,
            startup_until: None,
        }
    }

    /// Recovers the start of a stream as described in the stream start
    /// section of [`OrderedPayloadBuffer`], holding a first payload whose
    /// start is unknown for at most `hold` (capped at the gap deadline).
    /// Zero releases the first payload at once, whatever its sequence (the
    /// default of every constructor but [`Self::with_deadline`]).
    pub fn with_startup_hold(mut self, hold: Duration) -> Self {
        self.set_startup_hold(hold);
        self
    }

    /// See [`Self::with_startup_hold`]; applies from the next stream start.
    pub fn set_startup_hold(&mut self, hold: Duration) {
        self.startup_hold = hold;
    }

    /// The startup hold in effect: the configured hold capped at the gap
    /// deadline.
    pub fn startup_hold(&self) -> Duration {
        self.startup_hold.min(self.reorder_delay)
    }

    /// Whether the first payload is held because the start of the stream
    /// is not known yet.
    pub fn in_startup(&self) -> bool {
        self.startup_until.is_some()
    }

    /// Forgets the release point and everything held (dropped, not
    /// released); the next push starts the stream again. Counters are kept.
    /// Call it when the stream is known to restart, for example when the
    /// receiver re-creates an evicted peer.
    pub fn reset(&mut self) {
        self.next = None;
        self.pending.clear();
        self.stale_discards.clear();
        self.stale_run = 0;
        self.reanchor_window = None;
        self.late_run = 0;
        self.startup_until = None;
        self.flow_buffer_start = true;
        self.discontinuity = false;
    }

    /// Move the cursor of an established flow to a known discontinuity.
    /// Discard held packets and mark the first new release without starting a new flow.
    pub fn begin_discontinuity(&mut self, sequence: u32) {
        self.reset();
        self.next = Some(u64::from(sequence) + (1u64 << 32));
        self.flow_buffer_start = false;
        self.discontinuity = true;
        self.stats.resyncs += 1;
    }

    /// Buffer window when 101 consecutive stale releases requested a restart.
    pub fn reanchor_window(&self) -> Option<Duration> {
        self.reanchor_window
    }

    /// Restart an established flow at the first eligible original payload.
    pub fn begin_playout_reanchor(&mut self, sequence: u32) {
        self.reset();
        self.next = Some(u64::from(sequence) + (1u64 << 32));
        self.stats.resyncs += 1;
    }

    /// Inserts one arrival and returns every newly contiguous payload in wire
    /// order. Already delivered and bonded-path duplicate packets are ignored.
    ///
    /// With [`OverflowPolicy::FailClosed`] the buffer fails closed when a gap
    /// grows beyond its configured bound. Continuing by concatenating bytes
    /// across an unresolved gap would turn packet loss into silent stream
    /// corruption.
    pub fn push(
        &mut self,
        payload: ReceivedPayload,
    ) -> Result<Vec<ReceivedPayload>, OrderedPayloadBufferError> {
        self.push_at(payload, Instant::now())
    }

    pub fn push_at(
        &mut self,
        payload: ReceivedPayload,
        now: Instant,
    ) -> Result<Vec<ReceivedPayload>, OrderedPayloadBufferError> {
        let mut ready = Vec::new();
        self.push_into(payload, now, &mut ready)?;
        Ok(ready)
    }

    /// Inserts one packet with a playout deadline. The packet waits until
    /// its deadline even if the preceding packet has already been released.
    /// A missing predecessor can be recovered until this packet becomes due.
    /// The configured overflow policy still applies.
    pub fn push_timed_at(
        &mut self,
        payload: ReceivedPayload,
        arrival: Instant,
        release_at: Instant,
    ) -> Result<Vec<ReceivedPayload>, OrderedPayloadBufferError> {
        let mut ready = Vec::new();
        self.push_timed_into(payload, arrival, release_at, &mut ready)?;
        Ok(ready)
    }

    /// [`Self::push_timed_at`] appending ready payloads to a reusable buffer.
    pub fn push_timed_into(
        &mut self,
        payload: ReceivedPayload,
        arrival: Instant,
        release_at: Instant,
        out: &mut Vec<ReceivedPayload>,
    ) -> Result<OrderedPush, OrderedPayloadBufferError> {
        self.push_with_release(
            payload,
            arrival,
            Some(PlayoutDeadline::fixed(release_at, arrival)),
            out,
        )
    }

    /// [`Self::push_at`] appending to `out`, so a caller that reuses `out`
    /// allocates nothing per packet. On `Err` nothing was appended.
    pub fn push_into(
        &mut self,
        payload: ReceivedPayload,
        now: Instant,
        out: &mut Vec<ReceivedPayload>,
    ) -> Result<OrderedPush, OrderedPayloadBufferError> {
        self.push_with_release(payload, now, None, out)
    }

    /// [`Self::push_into`] with metadata for every released payload.
    pub fn push_with_metadata_into(
        &mut self,
        payload: ReceivedPayload,
        now: Instant,
        out: &mut Vec<OrderedRelease>,
    ) -> Result<OrderedPush, OrderedPayloadBufferError> {
        self.push_with_release(payload, now, None, out)
    }

    /// [`Self::push_timed_into`] with metadata for every released payload.
    pub fn push_timed_with_metadata_into(
        &mut self,
        payload: ReceivedPayload,
        arrival: Instant,
        release_at: Instant,
        out: &mut Vec<OrderedRelease>,
    ) -> Result<OrderedPush, OrderedPayloadBufferError> {
        self.push_with_release(
            payload,
            arrival,
            Some(PlayoutDeadline::fixed(release_at, arrival)),
            out,
        )
    }

    /// Queues a timed packet with its local playout clock base before the
    /// recovery window was added. Rescaling can advance contiguous playout.
    pub fn push_adjustable_with_metadata_into(
        &mut self,
        payload: ReceivedPayload,
        arrival: Instant,
        packet_time: Instant,
        release_at: Instant,
        out: &mut Vec<OrderedRelease>,
    ) -> Result<OrderedPush, OrderedPayloadBufferError> {
        let deadline = PlayoutDeadline {
            original: release_at,
            packet_time: Some(packet_time),
            arrived_at: arrival,
        };
        self.push_with_release(payload, arrival, Some(deadline), out)
    }

    /// The current recovery window while the flow resizes. The original
    /// deadline still bounds every queued packet, including gap skipping.
    pub fn set_scaling_window(&mut self, window: Option<Duration>) {
        self.scaling_window = window;
        self.playout_age_window = None;
    }

    /// Apply a receive window to timed packets. A contiguous packet can
    /// release after 110% of the window. A packet older than twice the window
    /// is dropped, including the first packet beyond a gap.
    pub fn set_playout_buffer(&mut self, state: Option<ReceiveBufferState>) {
        self.scaling_window = state
            .filter(|state| state.scaling)
            .map(|state| state.window);
        self.playout_age_window = state
            .map(|state| state.window)
            .filter(|window| !window.is_zero());
    }

    /// Wire sequences dropped by residence age in the most recent push or
    /// release operation. Read these to remove the corresponding metadata.
    pub fn stale_discards(&self) -> &[u32] {
        &self.stale_discards
    }

    /// Total queued payloads dropped by the timed residence-age limit.
    pub fn stale_dropped(&self) -> u64 {
        self.stale_dropped
    }

    fn push_with_release(
        &mut self,
        payload: ReceivedPayload,
        now: Instant,
        deadline: Option<PlayoutDeadline>,
        out: &mut impl OrderedOutput,
    ) -> Result<OrderedPush, OrderedPayloadBufferError> {
        self.stale_discards.clear();
        let before = out.len();
        if payload.duplicate {
            self.stats.duplicates += 1;
            if self.is_lowest_held(payload.sequence) {
                // The first packet again: nothing came before it.
                self.end_startup(now, out);
            }
            return Ok(Self::outcome(out.len() > before, OrderedPush::Duplicate));
        }
        let sequence = payload.sequence;
        if self.reanchor_window.is_some() {
            if payload.recovered {
                self.stats.late_dropped += 1;
                return Ok(OrderedPush::Late);
            }
            self.begin_playout_reanchor(sequence);
        }
        if self.next.is_none() {
            let key = u64::from(sequence) + (1u64 << 32);
            let hold = self.startup_hold();
            if hold.is_zero() || sequence == 0 {
                self.next = Some(key);
            } else if sequence <= ZERO_START_REACH {
                // Numbered from 0: hold behind an ordinary gap back to 0.
                self.next = Some(key - u64::from(sequence));
                self.stats.zero_starts += 1;
            } else {
                self.next = Some(key);
                self.startup_until = Some(now + hold);
                self.stats.startup_holds += 1;
            }
        }
        let payload = if self.startup_until.is_some() {
            match self.push_startup(payload, now, deadline, out)? {
                Ok(push) => return Ok(push),
                // Not part of this start: the hold is over, carry on as usual.
                Err(payload) => payload,
            }
        } else {
            payload
        };
        let pushed = self.push_after_start(payload, now, deadline, out)?;
        Ok(Self::outcome(out.len() > before, pushed))
    }

    fn outcome(released: bool, otherwise: OrderedPush) -> OrderedPush {
        if released {
            OrderedPush::Released
        } else {
            otherwise
        }
    }

    /// Whether `sequence` is the lowest held payload of a startup hold.
    fn is_lowest_held(&self, sequence: u32) -> bool {
        self.startup_until.is_some() && self.next.is_some_and(|next| next as u32 == sequence)
    }

    /// Ends the startup hold: the lowest held payload is the start, and
    /// what follows it is released up to the first gap.
    fn end_startup(&mut self, now: Instant, out: &mut impl OrderedOutput) {
        if self.startup_until.take().is_some() {
            self.drain_into(Some(now), out);
        }
    }

    /// A push while the start is unknown (`next` is the lowest held key and
    /// nothing was released). Gives the payload back when it lies too far
    /// below the lowest held one to belong to this start; the hold is then
    /// over.
    fn push_startup(
        &mut self,
        payload: ReceivedPayload,
        now: Instant,
        deadline: Option<PlayoutDeadline>,
        out: &mut impl OrderedOutput,
    ) -> Result<Result<OrderedPush, ReceivedPayload>, OrderedPayloadBufferError> {
        let before = out.len();
        let lowest = self.next.expect("a startup hold has a lowest held key");
        let sequence = payload.sequence;
        let distance = sequence.wrapping_sub(lowest as u32);
        let key = if distance < 1 << 31 {
            lowest + u64::from(distance)
        } else {
            let below = distance.wrapping_neg();
            if below > STARTUP_REACH {
                self.end_startup(now, out);
                return Ok(Err(payload));
            }
            lowest - u64::from(below)
        };
        if self.pending.contains_key(&key) {
            self.stats.duplicates += 1;
            if key == lowest {
                self.end_startup(now, out);
            }
            return Ok(Ok(Self::outcome(
                out.len() > before,
                OrderedPush::Duplicate,
            )));
        }
        let arrival = self
            .pending
            .range(key..)
            .next()
            .map_or(now, |(_, held)| held.arrival.min(now));
        self.pending.insert(
            key,
            PendingPayload {
                arrival,
                deadline,
                payload,
            },
        );
        self.stats.held_max = self.stats.held_max.max(self.pending.len() as u64);
        if key < lowest {
            self.next = Some(key);
            self.stats.startup_rebased += 1;
        }
        let lowest = self.next.unwrap_or(key);
        let lowest_sequence = lowest as u32;
        if lowest_sequence <= ZERO_START_REACH {
            // Numbered from 0: the start is known, and any gap back to 0
            // is an ordinary gap.
            if lowest_sequence > 0 {
                self.stats.zero_starts += 1;
            }
            self.next = Some(lowest - u64::from(lowest_sequence));
            self.startup_until = None;
            self.drain_into(Some(now), out);
        } else if self.pending.len() > self.max_pending_packets
            || self.startup_until.is_some_and(|until| now >= until)
        {
            if self.pending.len() <= self.max_pending_packets {
                self.stats.startup_timeouts += 1;
            }
            self.end_startup(now, out);
        }
        if self.startup_until.is_none() {
            self.bound_and_expire(key, sequence, now, out)?;
        }
        Ok(Ok(Self::outcome(out.len() > before, OrderedPush::Held)))
    }

    /// A push once the start of the stream is known.
    fn push_after_start(
        &mut self,
        payload: ReceivedPayload,
        now: Instant,
        deadline: Option<PlayoutDeadline>,
        out: &mut impl OrderedOutput,
    ) -> Result<OrderedPush, OrderedPayloadBufferError> {
        let sequence = payload.sequence;
        let mut next = *self.next.get_or_insert(u64::from(sequence) + (1u64 << 32));
        let mut distance = sequence.wrapping_sub(next as u32);
        if distance >= 1 << 31 {
            if !self.far_behind_run(sequence, distance.wrapping_neg()) {
                self.stats.late_dropped += 1;
                return Ok(OrderedPush::Late);
            }
            match self.overflow {
                OverflowPolicy::FailClosed => {
                    self.stats.late_dropped += 1;
                    return Err(OrderedPayloadBufferError {
                        next_sequence: next as u32,
                        received_sequence: sequence,
                        max_pending_packets: self.max_pending_packets,
                    });
                }
                OverflowPolicy::SkipOldestGap => {
                    self.flush_all_to(out);
                    next = u64::from(sequence) + (1u64 << 32);
                    self.next = Some(next);
                    distance = 0;
                    self.late_run = 0;
                    self.stats.resyncs += 1;
                    self.flow_buffer_start = true;
                }
            }
        } else {
            self.late_run = 0;
        }
        if distance == 0
            && self.pending.is_empty()
            && deadline.map_or(true, |deadline| {
                deadline.contiguous(self.scaling_window) <= now
            })
        {
            self.emit(payload, out);
            self.next = Some(next + 1);
            return Ok(OrderedPush::Released);
        }
        let key = next + u64::from(distance);
        if self.pending.contains_key(&key) {
            self.stats.duplicates += 1;
            return Ok(OrderedPush::Duplicate);
        }
        let arrival = self
            .pending
            .range(key..)
            .next()
            .map_or(now, |(_, held)| held.arrival.min(now));
        self.pending.insert(
            key,
            PendingPayload {
                arrival,
                deadline,
                payload,
            },
        );
        self.stats.held_max = self.stats.held_max.max(self.pending.len() as u64);

        let before = out.len();
        self.drain_into(Some(now), out);
        self.bound_and_expire(key, sequence, now, out)?;
        Ok(if out.len() > before {
            OrderedPush::Released
        } else {
            OrderedPush::Held
        })
    }

    /// After an insert at `key`: enforces the bound (releasing expired gaps
    /// first) and, when nothing was released yet by this push, releases
    /// any gap whose deadline has passed.
    fn bound_and_expire(
        &mut self,
        key: u64,
        sequence: u32,
        now: Instant,
        out: &mut impl OrderedOutput,
    ) -> Result<(), OrderedPayloadBufferError> {
        if self.reanchor_window.is_some() {
            // The stale run already made room and ended this output pass.
            return Ok(());
        }
        let before = out.len();
        if self.pending.len() > self.max_pending_packets {
            // A gap whose deadline has passed is skipped before the bound
            // decides.
            self.release_expired_to(now, out);
        }
        while self.pending.len() > self.max_pending_packets {
            match self.overflow {
                OverflowPolicy::FailClosed => {
                    // Nothing was released: a release would have shrunk
                    // `pending` back under the bound.
                    self.pending.remove(&key);
                    return Err(OrderedPayloadBufferError {
                        next_sequence: self.next.unwrap_or(key) as u32,
                        received_sequence: sequence,
                        max_pending_packets: self.max_pending_packets,
                    });
                }
                OverflowPolicy::SkipOldestGap => {
                    self.skip_to_first(None, out);
                }
            }
        }
        if out.len() == before {
            self.release_expired_to(now, out);
        }
        Ok(())
    }

    /// Counts a push `behind` sequences behind the release point toward a
    /// resync; true once the run is long enough. A push within the horizon,
    /// or one that does not step forward from the last of the run, starts
    /// it again.
    fn far_behind_run(&mut self, sequence: u32, behind: u32) -> bool {
        let horizon = RESYNC_HORIZON.max(self.max_pending_packets.min(1 << 30) as u32);
        if behind <= horizon {
            self.late_run = 0;
            return false;
        }
        let step = sequence.wrapping_sub(self.late_run_last);
        if self.late_run == 0 || step == 0 || step > horizon {
            self.late_run = 0;
        }
        self.late_run += 1;
        self.late_run_last = sequence;
        self.late_run >= RESYNC_LATE_RUN
    }

    /// Skips every gap whose first held successor has waited the reorder
    /// delay, and drains what follows each: several expired gaps go in one
    /// call. O(log n) per gap.
    pub fn release_expired(&mut self, now: Instant) -> Vec<ReceivedPayload> {
        let mut ready = Vec::new();
        self.release_expired_into(now, &mut ready);
        ready
    }

    /// [`Self::release_expired`] appending to `out`. Returns the number of
    /// sequences skipped.
    pub fn release_expired_into(&mut self, now: Instant, out: &mut Vec<ReceivedPayload>) -> u64 {
        self.stale_discards.clear();
        self.release_expired_to(now, out)
    }

    /// [`Self::release_expired_into`] with metadata for each release.
    pub fn release_expired_with_metadata_into(
        &mut self,
        now: Instant,
        out: &mut Vec<OrderedRelease>,
    ) -> u64 {
        self.stale_discards.clear();
        self.release_expired_to(now, out)
    }

    fn release_expired_to(&mut self, now: Instant, out: &mut impl OrderedOutput) -> u64 {
        let was_waiting_for_anchor = self.reanchor_window.is_some();
        if self.startup_until.is_some_and(|until| now >= until) {
            self.stats.startup_timeouts += 1;
            self.end_startup(now, out);
        } else if self.startup_until.is_none() {
            self.drain_into(Some(now), out);
        }
        let mut skipped = 0;
        while let Some(deadline) = self.next_deadline() {
            if now < deadline || (!was_waiting_for_anchor && self.reanchor_window.is_some()) {
                break;
            }
            skipped += self.skip_to_first(Some(now), out);
        }
        skipped
    }

    /// The next playout deadline, gap timeout, or end of the startup hold.
    /// Returns `None` when nothing is held or the gap delay is unbounded.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.next_deadline_with_windows(self.scaling_window, self.playout_age_window)
    }

    /// [`Self::next_deadline`] with a current window supplied by the caller.
    pub fn next_deadline_with_scaling_window(&self, window: Option<Duration>) -> Option<Instant> {
        self.next_deadline_with_windows(window, None)
    }

    /// Next deadline given the transport's current receive buffer state.
    pub fn next_deadline_with_playout_buffer(
        &self,
        state: Option<ReceiveBufferState>,
    ) -> Option<Instant> {
        let scaling = state
            .filter(|state| state.scaling)
            .map(|state| state.window);
        let age = state
            .map(|state| state.window)
            .filter(|window| !window.is_zero());
        self.next_deadline_with_windows(scaling, age)
    }

    fn next_deadline_with_windows(
        &self,
        scaling: Option<Duration>,
        age: Option<Duration>,
    ) -> Option<Instant> {
        let (&first, held) = self.pending.first_key_value()?;
        if let Some(until) = self.startup_until {
            return Some(until);
        }
        held.deadline
            .map(|deadline| deadline.ready_at(Some(first) != self.next, scaling, age))
            .or_else(|| held.arrival.checked_add(self.reorder_delay))
    }

    /// Releases everything held in order, skipping every gap (counted): for
    /// the end of a stream.
    pub fn flush_all(&mut self) -> Vec<ReceivedPayload> {
        let mut ready = Vec::new();
        self.flush_all_into(&mut ready);
        ready
    }

    pub fn flush_all_into(&mut self, out: &mut Vec<ReceivedPayload>) -> u64 {
        self.stale_discards.clear();
        self.flush_all_to(out)
    }

    /// [`Self::flush_all_into`] with metadata for each release.
    pub fn flush_all_with_metadata_into(&mut self, out: &mut Vec<OrderedRelease>) -> u64 {
        self.stale_discards.clear();
        self.flush_all_to(out)
    }

    fn flush_all_to(&mut self, out: &mut impl OrderedOutput) -> u64 {
        let mut skipped = 0;
        while !self.pending.is_empty() {
            skipped += self.skip_to_first(None, out);
        }
        skipped
    }

    /// Estimates the arrival-mode playout time of a retransmitted packet
    /// from the deadlines and sequence distances of its buffered neighbors.
    pub fn interpolated_playout_deadline(&self, sequence: u32) -> Option<Instant> {
        let next = self.next?;
        let distance = sequence.wrapping_sub(next as u32);
        let key = if distance < 1 << 31 {
            next + u64::from(distance)
        } else if self.startup_until.is_some() && distance.wrapping_neg() <= STARTUP_REACH {
            next - u64::from(distance.wrapping_neg())
        } else {
            return None;
        };
        let (&later_key, later) = self.pending.range((key + 1)..).next()?;
        let later = later.deadline?.original;
        let Some((&earlier_key, earlier)) = self.pending.range(..key).next_back() else {
            return Some(later);
        };
        let Some(earlier) = earlier
            .deadline
            .map(|deadline| deadline.original)
            .filter(|earlier| *earlier < later)
        else {
            return Some(later);
        };
        let step = (key - earlier_key) as f64 / (later_key - earlier_key) as f64;
        Some(earlier + (later - earlier).mul_f64(step))
    }

    /// Moves the release point to the first held payload and drains from
    /// there. Returns the sequences skipped.
    fn skip_to_first(&mut self, now: Option<Instant>, out: &mut impl OrderedOutput) -> u64 {
        let Some((&first, _)) = self.pending.first_key_value() else {
            return 0;
        };
        // A startup hold ends here; its lowest held key is `first`.
        self.startup_until = None;
        let next = self.next.unwrap_or(first);
        let skipped = first.saturating_sub(next);
        if skipped > 0 {
            self.stats.gaps_skipped += 1;
            self.stats.packets_skipped += skipped;
            self.discontinuity = true;
        }
        self.next = Some(first);
        self.drain_into(now, out);
        skipped
    }

    fn drain_into(&mut self, now: Option<Instant>, out: &mut impl OrderedOutput) {
        let Some(mut next) = self.next else {
            return;
        };
        while let Some(entry) = self.pending.first_entry() {
            if *entry.key() != next
                || now
                    .zip(entry.get().deadline.map(|deadline| {
                        deadline.ready_at(false, self.scaling_window, self.playout_age_window)
                    }))
                    .is_some_and(|(now, deadline)| now < deadline)
            {
                break;
            }
            let held = entry.remove();
            if now
                .zip(held.deadline)
                .is_some_and(|(now, deadline)| deadline.is_stale(now, self.playout_age_window))
            {
                self.stale_discards.push(held.payload.sequence);
                self.stale_dropped += 1;
                // The discarded sequence still advances the output cursor.
                self.discontinuity = false;
                self.stale_run += 1;
                if self.stale_run == 101 {
                    self.stale_run = 0;
                    if self.reanchor_window.is_none() {
                        self.reanchor_window = self.playout_age_window;
                        next += 1;
                        break;
                    }
                }
            } else {
                self.emit(held.payload, out);
            }
            next += 1;
        }
        self.next = Some(next);
    }

    fn emit(&mut self, payload: ReceivedPayload, out: &mut impl OrderedOutput) {
        self.stale_run = 0;
        self.stats.released += 1;
        out.push_release(OrderedRelease {
            payload,
            discontinuity: std::mem::take(&mut self.discontinuity),
            flow_buffer_start: std::mem::take(&mut self.flow_buffer_start),
        });
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Tests whether a wire sequence is still buffered. Adapters can use
    /// this to keep side metadata only for packets the buffer retained.
    pub fn holds_wire_sequence(&self, sequence: u32) -> bool {
        self.held_key(sequence)
            .is_some_and(|key| self.pending.contains_key(&key))
    }

    /// Removes a retained packet without advancing established playout.
    /// During an unknown-start hold the lowest remaining packet becomes the
    /// provisional start. Removing the last packet cancels that hold.
    pub fn discard_held_wire_sequence(&mut self, sequence: u32) -> bool {
        let Some(key) = self.held_key(sequence) else {
            return false;
        };
        if self.pending.remove(&key).is_none() {
            return false;
        }
        if self.startup_until.is_some() && self.next == Some(key) {
            self.next = self.pending.first_key_value().map(|(&first, _)| first);
            if self.next.is_none() {
                self.startup_until = None;
            }
        }
        true
    }

    fn held_key(&self, sequence: u32) -> Option<u64> {
        let next = self.next?;
        let distance = sequence.wrapping_sub(next as u32);
        (distance < 1 << 31).then_some(next + u64::from(distance))
    }

    pub fn next_sequence(&self) -> Option<u32> {
        self.next.map(|next| next as u32)
    }

    pub fn reorder_delay(&self) -> Duration {
        self.reorder_delay
    }

    pub fn overflow_policy(&self) -> OverflowPolicy {
        self.overflow
    }

    pub fn stats(&self) -> OrderedStats {
        self.stats
    }

    /// Sequences given up inside skipped gaps.
    pub fn skipped_packets(&self) -> u64 {
        self.stats.packets_skipped
    }

    pub fn gaps_skipped(&self) -> u64 {
        self.stats.gaps_skipped
    }

    /// Payloads dropped because they arrived behind the release point.
    pub fn late_dropped(&self) -> u64 {
        self.stats.late_dropped
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderedPayloadBufferError {
    pub next_sequence: u32,
    pub received_sequence: u32,
    pub max_pending_packets: usize,
}

impl fmt::Display for OrderedPayloadBufferError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "RIST reorder buffer exceeded {} packets while waiting for sequence {} (received {})",
            self.max_pending_packets, self.next_sequence, self.received_sequence
        )
    }
}

impl Error for OrderedPayloadBufferError {}

impl SenderHistory {
    pub fn new(max_packets: usize) -> Self {
        let capacity = if max_packets == 0 {
            0
        } else {
            max_packets.next_power_of_two()
        };
        Self {
            slots: vec![None; capacity],
            mask: capacity.saturating_sub(1),
            len: 0,
            retention: Duration::ZERO,
            librist_expiry: false,
            minimum_packets: capacity,
            max_packets: capacity,
            order: VecDeque::new(),
            insertion: 0,
        }
    }

    /// Tries to keep packets for at least `retention` after sending. The
    /// ring doubles when the next index bit separates a collision with a
    /// younger packet, up to `max_packets` (rounded up to a power of two)
    /// and never past
    /// [`MAX_ADDRESSABLE_HISTORY`]: a NACK names 16-bit sequences, so a
    /// packet further behind the newest cannot be requested and a larger
    /// table would only hold memory. When possible a vacant index reuses a
    /// buffer from outside the retained interval with additional headroom.
    /// Zero retention (the default) uses a fixed packet count. A history
    /// created with zero packets stays disabled.
    pub fn set_retention(&mut self, retention: Duration, max_packets: usize) {
        self.set_retention_limit(retention, max_packets.min(MAX_ADDRESSABLE_HISTORY));
    }

    pub(crate) fn set_retention_limit(&mut self, retention: Duration, max_packets: usize) {
        if self.retention.is_zero() && !retention.is_zero() {
            debug_assert!(self.order.is_empty());
            self.order.extend(self.slots.iter().filter_map(|slot| {
                slot.as_ref()
                    .map(|packet| (packet.sequence, packet.insertion))
            }));
            self.order
                .make_contiguous()
                .sort_unstable_by_key(|&(_, insertion)| insertion);
        } else if retention.is_zero() {
            self.order.clear();
        }
        self.retention = retention;
        self.librist_expiry = false;
        self.max_packets = max_packets.max(self.minimum_packets);
    }

    pub(crate) fn set_librist_retention(&mut self, retention: Duration, max_packets: usize) {
        self.set_retention_limit(retention, max_packets);
        self.librist_expiry = !retention.is_zero();
    }

    pub fn retention(&self) -> Duration {
        self.retention
    }

    pub fn insert(&mut self, sequence: u32, payload: impl Into<Vec<u8>>, now: Instant) {
        if self.slots.is_empty() {
            return;
        }
        let (index, _) = self.prepare_slot(sequence, now);
        let payload = payload.into();
        self.slots[index] = Some(SavedPacket {
            sequence,
            inserted_at: now,
            retry_count: 0,
            last_retry_at: None,
            payload_len: payload.len(),
            source_ntp: 0,
            virtual_source_port: None,
            insertion: self.insertion,
            payload,
        });
    }

    /// Stores the packet `encode` writes for `sequence` and returns it.
    /// The buffer handed to `encode` is empty but keeps the capacity of the
    /// packet the slot held before, so a warm history allocates nothing per
    /// packet. `None` (and `encode` is not called) when the history is
    /// disabled.
    pub fn insert_with(
        &mut self,
        sequence: u32,
        now: Instant,
        encode: impl FnOnce(&mut Vec<u8>),
    ) -> Option<&SavedPacket> {
        self.insert_with_media_metadata(sequence, now, 0, None, encode)
    }

    pub(crate) fn insert_with_media_metadata(
        &mut self,
        sequence: u32,
        now: Instant,
        source_ntp: u64,
        virtual_source_port: Option<NonZeroU16>,
        encode: impl FnOnce(&mut Vec<u8>),
    ) -> Option<&SavedPacket> {
        if self.slots.is_empty() {
            return None;
        }
        let (index, mut buffer) = self.prepare_slot(sequence, now);
        encode(&mut buffer);
        Some(self.slots[index].insert(SavedPacket {
            sequence,
            inserted_at: now,
            retry_count: 0,
            last_retry_at: None,
            payload_len: buffer.len(),
            source_ntp,
            virtual_source_port,
            insertion: self.insertion,
            payload: buffer,
        }))
    }

    fn prepare_slot(&mut self, sequence: u32, now: Instant) -> (usize, Vec<u8>) {
        let expired = self.librist_expiry.then(|| self.take_librist_expired(now));
        self.grow_for(sequence, now);
        let index = sequence as usize & self.mask;
        let old = self.slots[index].take();
        let mut buffer = if let Some(packet) = old {
            packet.payload
        } else {
            let recycled = match expired {
                Some(packet) => packet,
                None if !self.retention.is_zero() && self.len >= self.minimum_packets => {
                    self.take_expired(now, self.retention_with_headroom())
                }
                None => None,
            };
            self.len += 1;
            recycled.map_or_else(Vec::new, |packet| packet.payload)
        };
        buffer.clear();
        self.insertion = self.insertion.wrapping_add(1);
        if !self.retention.is_zero() {
            // Replacement can leave stale entries in the middle of the queue.
            // Its length stays bounded even when the caller repeats or jumps
            // sequence numbers while the oldest packet remains live.
            if self.order.len() == self.slots.len().saturating_mul(2) {
                self.retain_live_order();
            }
            self.order.push_back((sequence, self.insertion));
        }
        (index, buffer)
    }

    /// The pinned sender normally retires one old packet on each new send.
    /// When the oldest age exceeds 110% of the target it can retire a second.
    fn take_librist_expired(&mut self, now: Instant) -> Option<SavedPacket> {
        let oldest = self.take_expired(now, self.retention)?;
        let delay_ms = now
            .saturating_duration_since(oldest.inserted_at)
            .as_millis();
        if delay_ms * 10 > self.retention.as_millis() * 11 {
            self.take_expired(now, self.retention);
        }
        Some(oldest)
    }

    fn take_expired(&mut self, now: Instant, cutoff: Duration) -> Option<SavedPacket> {
        while let Some(&(sequence, insertion)) = self.order.front() {
            let index = sequence as usize & self.mask;
            if let Some(packet) = &self.slots[index] {
                if packet.insertion == insertion {
                    if now.saturating_duration_since(packet.inserted_at) < cutoff {
                        return None;
                    }
                    self.order.pop_front();
                    self.len -= 1;
                    return self.slots[index].take();
                }
            }
            self.order.pop_front();
        }
        None
    }

    fn retain_live_order(&mut self) {
        self.order.retain(|&(sequence, insertion)| {
            self.slots[sequence as usize & self.mask]
                .as_ref()
                .is_some_and(|packet| packet.insertion == insertion)
        });
    }

    fn retention_with_headroom(&self) -> Duration {
        self.retention.saturating_add(self.retention / 8)
    }

    fn grow_for(&mut self, sequence: u32, now: Instant) {
        let width = self.slots.len();
        if self.retention.is_zero() || width >= self.max_packets {
            return;
        }
        let Some(old) = &self.slots[sequence as usize & self.mask] else {
            return;
        };
        // Grow only if the additional index bit separates the collision.
        // A discontinuity in sequence numbering can collide even when the
        // ring is mostly empty and must not grow it by multiple orders.
        if ((old.sequence ^ sequence) as usize & width) == 0
            || now.saturating_duration_since(old.inserted_at) >= self.retention
        {
            return;
        }
        let Some(capacity) = width.checked_mul(2) else {
            return;
        };
        let mask = capacity - 1;
        let mut slots = Vec::new();
        if slots.try_reserve_exact(capacity).is_err() {
            return;
        }
        slots.resize_with(capacity, || None);
        for packet in self.slots.drain(..).flatten() {
            let index = packet.sequence as usize & mask;
            slots[index] = Some(packet);
        }
        self.slots = slots;
        self.mask = mask;
    }

    /// Reclaim excess slots after the working history has shortened. The
    /// extra headroom avoids alternating between two sizes at a steady rate.
    pub(crate) fn compact(&mut self, now: Instant) {
        let initial = self.slots.len();
        if self.retention.is_zero() || initial <= self.minimum_packets {
            return;
        }
        let cutoff = self.retention_with_headroom();
        let librist_expiry = self.librist_expiry;
        let recent = |packet: &Option<SavedPacket>| {
            packet.as_ref().is_some_and(|p| {
                librist_expiry || now.saturating_duration_since(p.inserted_at) < cutoff
            })
        };
        while self.slots.len() > self.minimum_packets {
            let half = self.slots.len() / 2;
            let (lower, upper) = self.slots.split_at_mut(half);
            if lower
                .iter()
                .zip(upper.iter())
                .any(|(a, b)| recent(a) && recent(b))
            {
                break;
            }
            for (lower, upper) in lower.iter_mut().zip(upper.iter_mut()) {
                let Some(upper) = upper.take() else {
                    continue;
                };
                if let Some(kept) = lower {
                    self.len -= 1;
                    // Keep the newer packet even if both have expired.
                    if kept.inserted_at >= upper.inserted_at {
                        continue;
                    }
                }
                *lower = Some(upper);
            }
            self.slots.truncate(half);
            self.mask = half - 1;
        }
        if self.slots.len() != initial {
            self.slots.shrink_to_fit();
            self.retain_live_order();
            self.order.shrink_to(self.slots.len().saturating_mul(2));
        }
    }

    pub fn get(&self, sequence: u32) -> Option<&SavedPacket> {
        self.slots
            .get(sequence as usize & self.mask)?
            .as_ref()
            .filter(|packet| packet.sequence == sequence)
    }

    /// Resolve a stored legacy packet after the caller mixed explicit and
    /// automatic sequence domains. The normal legacy ring is indexed by
    /// bits within the 16-bit RTP sequence field.
    pub(crate) fn stored_rtp_sequence(&self, sequence: u16) -> Option<u32> {
        self.slots
            .get(usize::from(sequence) & self.mask)?
            .as_ref()
            .filter(|packet| packet.sequence as u16 == sequence)
            .map(|packet| packet.sequence)
    }

    pub fn get_mut(&mut self, sequence: u32) -> Option<&mut SavedPacket> {
        self.slots
            .get_mut(sequence as usize & self.mask)?
            .as_mut()
            .filter(|packet| packet.sequence == sequence)
    }

    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub fn resolve_nacks(&self, sequences: impl IntoIterator<Item = u32>) -> Vec<&SavedPacket> {
        sequences
            .into_iter()
            .filter_map(|sequence| self.get(sequence))
            .collect()
    }

    pub fn take_retry(
        &mut self,
        sequence: u32,
        now: Instant,
        minimum_spacing: Duration,
        maximum_age: Duration,
        maximum_retries: u32,
    ) -> Option<SavedPacket> {
        let packet = self.get_mut(sequence)?;
        if now.saturating_duration_since(packet.inserted_at) > maximum_age
            || packet.retry_count >= maximum_retries
            || packet
                .last_retry_at
                .is_some_and(|last| now.saturating_duration_since(last) < minimum_spacing)
        {
            return None;
        }
        packet.retry_count += 1;
        packet.last_retry_at = Some(now);
        Some(packet.clone())
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverObservation {
    pub sequence: u32,
    pub duplicate: bool,
    pub recovered: bool,
    pub newly_missing: Vec<u32>,
}

/// The furthest a hole may lie behind the highest received sequence and still
/// be tracked.
///
/// NACK records carry only the low 16 bits of a sequence and the sender maps
/// them back next to its own newest sequence, so a hole more than 32767 behind
/// cannot be requested unambiguously. Holes beyond this horizon are counted in
/// [`TrackerCounters::holes_unaddressable`], never dropped silently.
pub const MAX_TRACKED_HOLE_DISTANCE: u32 = 0x7fff;

/// Upper bound of the duplicate-detection ring of a [`MissingTracker`].
pub const MAX_RECEIVER_WINDOW_PACKETS: usize = 1 << 20;

// Bound the hole records independently of the sequence space. In Advanced
// an old gap can stay addressable through many later gaps in the same window.
const MAX_TRACKED_HOLES: usize = 1 << 20;

/// Cumulative hole accounting of a [`MissingTracker`]. Every hole that is
/// opened leaves through exactly one of: recovery, expiry, the address
/// horizon, or a reset; each is counted. The counters survive
/// [`MissingTracker::reset`] and [`MissingTracker::reconfigure`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrackerCounters {
    /// Holes opened (sequences detected as missing and tracked).
    pub holes_opened: u64,
    /// Holes closed by the arrival of their packet.
    pub holes_recovered: u64,
    /// Holes still missing when they reached the recovery age.
    pub holes_expired: u64,
    /// Missing sequences more than [`MAX_TRACKED_HOLE_DISTANCE`] behind the
    /// highest sequence, or omitted to respect the per-gap or outstanding
    /// hole limit.
    pub holes_unaddressable: u64,
    /// Open holes discarded by a reset (sender SSRC change or reconfiguration).
    pub holes_reset: u64,
    /// Packets that arrived after their hole had expired or left the horizon
    /// (neither duplicates nor recoveries).
    pub late_packets: u64,
    /// Holes opened below the first sequence seen at the start of a stream
    /// (see [`MissingTracker::set_startup_window`]); also in `holes_opened`.
    pub startup_holes: u64,
    /// Packets taken below the first sequence seen at the start of a
    /// stream as its new start (not counted in `late_packets`).
    pub startup_packets: u64,
    /// Holes that reached `max_retries` NACKs and are no longer requested.
    pub retries_exhausted: u64,
    /// Holes no longer requested because a NACK could not arrive in time.
    pub nack_too_late: u64,
}

/// NACK selection policy for one pass of [`MissingTracker::take_due_nacks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NackSchedule {
    /// Delay from detection to the first NACK of a hole (the reorder buffer).
    pub initial_delay: Duration,
    /// Delay between NACKs of the same hole. Used by the compatibility wrapper
    /// [`MissingTracker::nacks_due`]; callers of the split API pass the repeat
    /// delay to [`MissingTracker::commit_nacks`] per batch.
    pub repeat_delay: Duration,
    /// Holes that already received this many NACKs are not requested again.
    pub max_retries: u32,
    /// A hole is no longer requested when less than this is left before its
    /// recovery deadline (detection + recovery age). Zero disables the check.
    pub min_time_left: Duration,
}

impl Default for NackSchedule {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(15),
            repeat_delay: Duration::from_millis(5),
            max_retries: 20,
            min_time_left: Duration::ZERO,
        }
    }
}

/// When the next NACK of a hole is due after one was sent; see
/// [`MissingTracker::commit_nacks_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NackRepeat {
    /// Delay from a NACK to the next NACK of the same hole.
    pub delay: Duration,
    /// Double the delay with every NACK of a hole: after its n-th NACK the
    /// next is due `delay x 2^(n-1)` later. Used while the RTT is unknown,
    /// so a long path is not flooded with re-requests.
    pub backoff: bool,
    /// Request every NACKed hole once more this long after the NACK (a
    /// copy, see [`MissingTracker::take_due_copies`]); it does not count
    /// as an attempt.
    pub copy_gap: Option<Duration>,
}

impl NackRepeat {
    pub fn fixed(delay: Duration) -> Self {
        Self {
            delay,
            backoff: false,
            copy_gap: None,
        }
    }

    /// The delay after the `nack_count`-th NACK of a hole (1 for the first).
    pub fn after(&self, nack_count: u32) -> Duration {
        if !self.backoff {
            return self.delay;
        }
        self.delay
            .saturating_mul(1 << nack_count.saturating_sub(1).min(16))
    }
}

/// Lifecycle of one tracked hole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoleStatus {
    /// Missing and never requested; due at detection + initial delay.
    Fresh,
    /// Missing and scheduled for a NACK at [`HoleInfo::next_nack_at`].
    Scheduled,
    /// Returned by [`MissingTracker::take_due_nacks`] and not yet committed
    /// or deferred.
    Taken,
    /// Missing, but no longer requested (retries exhausted or too late).
    Abandoned,
    /// Arrived; kept only until it reaches the front of the hole queue.
    Recovered,
}

/// A snapshot of one tracked hole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoleInfo {
    pub sequence: u32,
    pub status: HoleStatus,
    pub first_missing_at: Instant,
    pub last_nack_at: Option<Instant>,
    pub nack_count: u32,
    /// The next NACK instant of a scheduled hole.
    pub next_nack_at: Option<Instant>,
}

/// The last hole closed by an arrival, for RTT sampling (Karn: use it only
/// when `nack_count == 1` and the arrival was a retransmission).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredHole {
    pub sequence: u32,
    pub first_missing_at: Instant,
    /// When the hole's first NACK went out.
    pub first_nack_at: Option<Instant>,
    pub last_nack_at: Option<Instant>,
    pub nack_count: u32,
    pub recovered_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct Hole {
    sequence: u32,
    status: HoleStatus,
    nack_count: u32,
    first_missing_at: Instant,
    first_nack_at: Option<Instant>,
    last_nack_at: Option<Instant>,
    next_due: Instant,
    /// When the copy of the last NACK is due, if one is pending.
    copy_at: Option<Instant>,
}

/// Receiver-side loss tracker.
///
/// Holes live in a FIFO in detection order. Holes are only created when the
/// highest sequence advances, so the FIFO is sorted both by (wrapping)
/// sequence and by detection time: expiry pops from the front, and a repair
/// finds its hole by binary search. A heap orders the holes that wait for a
/// repeated (or deferred) NACK; holes that were never requested are taken in
/// FIFO order from a cursor. The cost per packet is O(1) amortised (O(log
/// holes) for a repair), a NACK pass costs O(due · log holes), and an idle
/// check ([`Self::next_nack_at`]) is O(1), independent of the bitrate or the
/// buffer length. Memory follows the actual loss, plus a 4-byte-per-slot
/// ring used only to tell duplicates from late packets.
#[derive(Debug, Clone)]
pub struct MissingTracker {
    hole_distance: u32,
    seen: Vec<u32>,
    seen_ready: bool,
    capacity: usize,
    highest: Option<u32>,
    recovery_age: Duration,
    expiration_age: Duration,
    initial_delay: Duration,
    holes: VecDeque<Hole>,
    live: usize,
    fresh: usize,
    schedule: BinaryHeap<Reverse<(Instant, u32)>>,
    copies: BinaryHeap<Reverse<(Instant, u32)>>,
    taken: Vec<u32>,
    counters: TrackerCounters,
    last_recovered: Option<RecoveredHole>,
    /// See [`Self::set_startup_window`]; zero: off.
    startup_window: Duration,
    /// While the startup window is open: the lowest sequence taken as part
    /// of the stream, and when the window closes.
    startup: Option<(u32, Instant)>,
}

impl Default for MissingTracker {
    fn default() -> Self {
        Self::with_limits(DEFAULT_RECEIVER_WINDOW_PACKETS, DEFAULT_RECOVERY_AGE)
    }
}

impl MissingTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, sequence: u32) -> ReceiverObservation {
        self.observe_at(sequence, Instant::now())
    }

    /// `window_packets` sizes the duplicate-detection ring (rounded up to a
    /// power of two, at least 2, at most [`MAX_RECEIVER_WINDOW_PACKETS`]). It
    /// no longer bounds the holes: every hole up to
    /// [`MAX_TRACKED_HOLE_DISTANCE`] behind the highest sequence is tracked.
    /// Nothing is allocated until the first packet is observed.
    pub fn with_limits(window_packets: usize, recovery_age: Duration) -> Self {
        Self {
            hole_distance: MAX_TRACKED_HOLE_DISTANCE,
            seen: Vec::new(),
            seen_ready: false,
            capacity: ring_capacity(window_packets),
            highest: None,
            recovery_age,
            expiration_age: recovery_age,
            initial_delay: NackSchedule::default().initial_delay,
            holes: VecDeque::new(),
            live: 0,
            fresh: 0,
            schedule: BinaryHeap::new(),
            copies: BinaryHeap::new(),
            taken: Vec::new(),
            counters: TrackerCounters::default(),
            last_recovered: None,
            startup_window: Duration::ZERO,
            startup: None,
        }
    }

    pub(crate) fn with_playout_limits(window_packets: usize, recovery_age: Duration) -> Self {
        let mut tracker = Self::with_limits(window_packets, recovery_age);
        tracker.expiration_age = receive_age_limit(recovery_age);
        tracker
    }

    /// Recovers the start of a stream for `window` after its first packet
    /// (zero, the default, turns it off; applies from the next stream
    /// start):
    /// - a first sequence of 1 to [`ZERO_START_REACH`] is taken as a stream
    ///   numbered from 0, and the sequences before it are holes;
    /// - while the window is open, a packet up to [`STARTUP_REACH`] below
    ///   the lowest sequence taken so far (within the duplicate ring) becomes
    ///   the new start, and the sequences between it and the old start are
    ///   holes (all of them back to 0 when it is at most
    ///   [`ZERO_START_REACH`]).
    ///
    /// These holes are requested like any other, first after the current
    /// first-NACK delay, and counted in
    /// [`TrackerCounters::startup_holes`].
    pub fn set_startup_window(&mut self, window: Duration) {
        self.startup_window = window;
    }

    pub fn startup_window(&self) -> Duration {
        self.startup_window
    }

    pub(crate) fn set_hole_distance(&mut self, hole_distance: u32) {
        if self.hole_distance != hole_distance {
            self.hole_distance = hole_distance;
            if let Some(highest) = self.highest {
                self.prune_unaddressable(highest);
            }
        }
    }

    /// Opens holes for `from..to` (wrapping, `to` excluded) except
    /// `received`, in front of every tracked hole (they all lie above
    /// `to`). They are scheduled for their first NACK after the current
    /// first-NACK delay; their detection time is kept no later than the
    /// front hole's, so the queue stays ordered by time.
    fn open_startup_holes(
        &mut self,
        from: u32,
        to: u32,
        received: Option<u32>,
        now: Instant,
        newly_missing: &mut Vec<u32>,
    ) {
        let count = to.wrapping_sub(from);
        if count == 0 || count > STARTUP_REACH + ZERO_START_REACH {
            return;
        }
        let at = self
            .holes
            .front()
            .map_or(now, |hole| hole.first_missing_at.min(now));
        let due = now + self.initial_delay;
        let first_new = newly_missing.len();
        for offset in (0..count).rev() {
            let missing = from.wrapping_add(offset);
            if Some(missing) == received {
                continue;
            }
            self.holes.push_front(Hole {
                sequence: missing,
                status: HoleStatus::Scheduled,
                nack_count: 0,
                first_missing_at: at,
                first_nack_at: None,
                last_nack_at: None,
                next_due: due,
                copy_at: None,
            });
            self.schedule.push(Reverse((due, missing)));
            newly_missing.push(missing);
        }
        let opened = newly_missing.len() - first_new;
        newly_missing[first_new..].reverse();
        self.fresh += opened;
        self.live += opened;
        self.counters.holes_opened += opened as u64;
        self.counters.startup_holes += opened as u64;
    }

    /// Discards the tracked state (counting open holes as reset) and applies
    /// new limits. Counters are kept.
    pub fn reconfigure(&mut self, window_packets: usize, recovery_age: Duration) {
        self.reset();
        let capacity = ring_capacity(window_packets);
        if capacity != self.capacity {
            self.capacity = capacity;
            self.seen = Vec::new();
        }
        self.recovery_age = recovery_age;
        self.expiration_age = recovery_age;
    }

    pub(crate) fn reconfigure_playout(&mut self, window_packets: usize, recovery_age: Duration) {
        self.reconfigure(window_packets, recovery_age);
        self.expiration_age = receive_age_limit(recovery_age);
    }

    /// Grows the duplicate-detection ring to at least `window_packets`
    /// (rounded up to a power of two, at most
    /// [`MAX_RECEIVER_WINDOW_PACKETS`]) without discarding any state; a
    /// smaller value does nothing. Returns whether it grew.
    ///
    /// What the old ring knew is kept: a sequence within its reach is
    /// seen or not as before. A sequence the old ring had already
    /// forgotten (behind it, inside the new reach) is marked seen, so it is
    /// still refused as a duplicate, as it was before the growth, unless an
    /// open hole is tracked for it (holes are looked up first).
    pub fn grow_capacity(&mut self, window_packets: usize) -> bool {
        let capacity = ring_capacity(window_packets);
        if capacity <= self.capacity {
            return false;
        }
        self.capacity = capacity;
        let Some(highest) = self.highest.filter(|_| self.seen_ready) else {
            // Nothing observed yet: the ring is laid out at the first packet.
            self.seen = Vec::new();
            self.seen_ready = false;
            return true;
        };
        let old = std::mem::take(&mut self.seen);
        let old_mask = old.len().saturating_sub(1);
        let mask = capacity - 1;
        let mut seen = vec![0u32; capacity];
        for behind in 0..capacity as u32 {
            let sequence = highest.wrapping_sub(behind);
            let tag = if (behind as usize) < old.len() {
                if old[sequence as usize & old_mask] == sequence {
                    sequence
                } else {
                    // Not seen: a tag of this slot about 2^31 away.
                    sequence ^ 0x8000_0000
                }
            } else {
                sequence
            };
            seen[sequence as usize & mask] = tag;
        }
        self.seen = seen;
        true
    }

    /// Sets the first-NACK delay used by [`Self::next_nack_at`] until the next
    /// [`Self::take_due_nacks`] call supplies one.
    pub fn set_initial_nack_delay(&mut self, delay: Duration) {
        self.initial_delay = delay;
    }

    pub fn recovery_age(&self) -> Duration {
        self.recovery_age
    }

    pub(crate) fn set_recovery_age(&mut self, duration: Duration, now: Instant) {
        self.recovery_age = duration;
        self.expiration_age = receive_age_limit(duration);
        self.expire(now);
    }

    pub fn observe_at(&mut self, sequence: u32, now: Instant) -> ReceiverObservation {
        self.ensure_seen(sequence);
        self.expire(now);
        let Some(highest) = self.highest else {
            self.highest = Some(sequence);
            self.mark_seen(sequence);
            let mut newly_missing = Vec::new();
            if !self.startup_window.is_zero() {
                let start = if (1..=ZERO_START_REACH).contains(&sequence) {
                    0
                } else {
                    sequence
                };
                self.open_startup_holes(start, sequence, None, now, &mut newly_missing);
                self.startup = Some((start, now + self.startup_window));
            }
            return observation(sequence, false, false, newly_missing);
        };

        let distance = sequence.wrapping_sub(highest);
        if distance != 0 && distance < (1 << 31) {
            let gap = distance - 1;
            let mut newly_missing = Vec::new();
            self.prune_unaddressable(sequence);
            if gap > 0 {
                let available = MAX_TRACKED_HOLES.saturating_sub(self.holes.len());
                let limit = MAX_TRACKED_HOLE_DISTANCE
                    .min(self.hole_distance)
                    .min(available as u32);
                let beyond = gap.saturating_sub(limit);
                self.counters.holes_unaddressable += u64::from(beyond);
                let first = highest.wrapping_add(1).wrapping_add(beyond);
                let count = gap - beyond;
                // Detection times must stay monotone along the queue.
                let at = self
                    .holes
                    .back()
                    .map_or(now, |hole| hole.first_missing_at.max(now));
                newly_missing.reserve_exact(count as usize);
                self.holes.reserve(count as usize);
                for offset in 0..count {
                    let missing = first.wrapping_add(offset);
                    self.holes.push_back(Hole {
                        sequence: missing,
                        status: HoleStatus::Fresh,
                        nack_count: 0,
                        first_missing_at: at,
                        first_nack_at: None,
                        last_nack_at: None,
                        next_due: at,
                        copy_at: None,
                    });
                    newly_missing.push(missing);
                }
                self.live += count as usize;
                self.counters.holes_opened += u64::from(count);
            }
            self.highest = Some(sequence);
            self.mark_seen(sequence);
            return observation(sequence, false, false, newly_missing);
        }

        let behind = highest.wrapping_sub(sequence);
        if behind <= self.hole_distance {
            if let Some(index) = self.find_hole(sequence) {
                let hole = &mut self.holes[index];
                if hole.status != HoleStatus::Recovered {
                    hole.status = HoleStatus::Recovered;
                    self.last_recovered = Some(RecoveredHole {
                        sequence,
                        first_missing_at: hole.first_missing_at,
                        first_nack_at: hole.first_nack_at,
                        last_nack_at: hole.last_nack_at,
                        nack_count: hole.nack_count,
                        recovered_at: now,
                    });
                    self.live -= 1;
                    self.counters.holes_recovered += 1;
                    if index == self.fresh {
                        self.advance_fresh();
                    }
                    self.pop_recovered_front();
                    if self.live == 0 {
                        self.schedule.clear();
                        self.copies.clear();
                    }
                    self.mark_seen(sequence);
                    return observation(sequence, false, true, Vec::new());
                }
            }
        }
        if behind as usize >= self.seen.len() {
            // Older than the duplicate-detection ring: as before, refuse it
            // as a duplicate rather than deliver data of unknown status.
            return observation(sequence, true, false, Vec::new());
        }
        if let Some((start, until)) = self.startup {
            let below = start.wrapping_sub(sequence);
            if now >= until {
                self.startup = None;
            } else if below != 0 && below <= STARTUP_REACH && behind <= self.hole_distance {
                // Below the start so far, while the start is still open:
                // the stream began earlier than the first packet seen.
                let new_start = if sequence <= ZERO_START_REACH {
                    0
                } else {
                    sequence
                };
                let mut newly_missing = Vec::new();
                self.open_startup_holes(new_start, start, Some(sequence), now, &mut newly_missing);
                self.startup = Some((new_start, until));
                self.counters.startup_packets += 1;
                self.mark_seen(sequence);
                return observation(sequence, false, false, newly_missing);
            }
        }
        let slot = sequence as usize & (self.seen.len() - 1);
        if self.seen[slot] == sequence {
            return observation(sequence, true, false, Vec::new());
        }
        self.counters.late_packets += 1;
        self.seen[slot] = sequence;
        observation(sequence, false, false, Vec::new())
    }

    /// Missing sequences, oldest first.
    pub fn missing_sequences(&self) -> impl Iterator<Item = u32> + '_ {
        self.holes
            .iter()
            .filter(|hole| hole.status != HoleStatus::Recovered)
            .map(|hole| hole.sequence)
    }

    pub fn missing_len(&self) -> usize {
        self.live
    }

    /// Size of the duplicate-detection ring.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn highest(&self) -> Option<u32> {
        self.highest
    }

    pub fn counters(&self) -> TrackerCounters {
        self.counters
    }

    pub fn last_recovered(&self) -> Option<RecoveredHole> {
        self.last_recovered
    }

    pub fn hole(&self, sequence: u32) -> Option<HoleInfo> {
        let hole = self.holes[self.find_hole(sequence)?];
        Some(HoleInfo {
            sequence: hole.sequence,
            status: hole.status,
            first_missing_at: hole.first_missing_at,
            last_nack_at: hole.last_nack_at,
            nack_count: hole.nack_count,
            next_nack_at: matches!(hole.status, HoleStatus::Scheduled).then_some(hole.next_due),
        })
    }

    pub fn reset(&mut self) {
        self.counters.holes_reset += self.live as u64;
        self.holes.clear();
        self.schedule.clear();
        self.copies.clear();
        self.taken.clear();
        self.live = 0;
        self.fresh = 0;
        self.highest = None;
        self.seen_ready = false;
        self.last_recovered = None;
        self.startup = None;
    }

    /// The earliest instant at which [`Self::take_due_nacks`] may return a
    /// sequence, or `None` when no hole waits for a NACK. O(1). It can be
    /// early (a scheduled hole recovered since), never late.
    pub fn next_nack_at(&self) -> Option<Instant> {
        if self.live == 0 {
            return None;
        }
        let scheduled = self.schedule.peek().map(|Reverse((due, _))| *due);
        let copy = self.copies.peek().map(|Reverse((due, _))| *due);
        let fresh = self
            .holes
            .get(self.fresh)
            .map(|hole| hole.first_missing_at + self.initial_delay);
        [scheduled, copy, fresh].into_iter().flatten().min()
    }

    /// Discards expired or overdue NACK copy entries up to `now` when copy
    /// transmission was skipped due to return-bandwidth or per-poll packet caps.
    pub fn discard_due_copies(&mut self, now: Instant) {
        while let Some(&Reverse((due, sequence))) = self.copies.peek() {
            if due > now {
                break;
            }
            self.copies.pop();
            if let Some(index) = self.find_hole(sequence) {
                let hole = &mut self.holes[index];
                if hole.copy_at == Some(due) {
                    hole.copy_at = None;
                }
            }
        }
    }

    /// Appends up to `limit` holes whose NACK copy is due at `now`, oldest
    /// first, and clears them: a copy is sent at most once, whether or not
    /// it reaches the wire, and never changes a hole's NACK count or
    /// schedule. Holes recovered, expired or abandoned since are skipped.
    pub fn take_due_copies(&mut self, now: Instant, limit: usize, out: &mut Vec<u32>) {
        let start = out.len();
        while out.len() - start < limit {
            let Some(&Reverse((due, sequence))) = self.copies.peek() else {
                break;
            };
            if due > now {
                break;
            }
            self.copies.pop();
            let Some(index) = self.find_hole(sequence) else {
                continue;
            };
            let hole = &mut self.holes[index];
            if hole.copy_at != Some(due) {
                continue;
            }
            hole.copy_at = None;
            if matches!(hole.status, HoleStatus::Scheduled | HoleStatus::Taken) {
                out.push(sequence);
            }
        }
        let highest = self.highest.unwrap_or(0);
        out[start..].sort_unstable_by_key(|sequence| Reverse(highest.wrapping_sub(*sequence)));
    }

    /// The instant at which the oldest open hole expires.
    pub fn next_expiry_at(&self) -> Option<Instant> {
        self.holes
            .iter()
            .find(|hole| hole.status != HoleStatus::Recovered)
            .and_then(|hole| hole.first_missing_at.checked_add(self.expiration_age))
    }

    /// Deadline of the oldest unexpired hole eligible for the next NACK pass.
    pub(crate) fn next_due_expiry_at(&self, now: Instant, age: Duration) -> Option<Instant> {
        self.holes.iter().find_map(|hole| {
            let expires = hole.first_missing_at.checked_add(age)?;
            if expires <= now {
                return None;
            }
            let due = match hole.status {
                HoleStatus::Fresh => {
                    now.saturating_duration_since(hole.first_missing_at) >= self.initial_delay
                }
                HoleStatus::Scheduled => {
                    hole.next_due <= now || hole.copy_at.is_some_and(|at| at <= now)
                }
                HoleStatus::Taken => true,
                HoleStatus::Abandoned | HoleStatus::Recovered => false,
            };
            due.then_some(expires)
        })
    }

    /// Appends up to `limit` holes that are due for a NACK at `now` to `out`,
    /// oldest first. Nothing is marked as requested here: the caller passes
    /// every returned sequence either to [`Self::commit_nacks`] (it was put on
    /// the wire) or to [`Self::defer_nacks`]. Holes taken and neither
    /// committed nor deferred are due again at the next call.
    pub fn take_due_nacks(
        &mut self,
        now: Instant,
        schedule: &NackSchedule,
        limit: usize,
        out: &mut Vec<u32>,
    ) {
        self.initial_delay = schedule.initial_delay;
        self.expire(now);
        self.restore_taken(now);
        let start = out.len();

        while out.len() - start < limit {
            let Some(&Reverse((due, sequence))) = self.schedule.peek() else {
                break;
            };
            if due > now {
                break;
            }
            self.schedule.pop();
            let Some(index) = self.find_hole(sequence) else {
                continue;
            };
            let recovery_age = self.expiration_age;
            let hole = &mut self.holes[index];
            if hole.status != HoleStatus::Scheduled || hole.next_due != due {
                continue;
            }
            if hole.nack_count >= schedule.max_retries {
                hole.status = HoleStatus::Abandoned;
                self.counters.retries_exhausted += 1;
                continue;
            }
            if too_late(hole, now, recovery_age, schedule.min_time_left) {
                hole.status = HoleStatus::Abandoned;
                self.counters.nack_too_late += 1;
                continue;
            }
            hole.status = HoleStatus::Taken;
            self.taken.push(sequence);
            out.push(sequence);
        }

        let mut index = self.fresh;
        while out.len() - start < limit && index < self.holes.len() {
            let recovery_age = self.expiration_age;
            let hole = &mut self.holes[index];
            index += 1;
            if hole.status != HoleStatus::Fresh {
                continue;
            }
            if hole.first_missing_at + schedule.initial_delay > now {
                break;
            }
            if hole.nack_count >= schedule.max_retries {
                hole.status = HoleStatus::Abandoned;
                self.counters.retries_exhausted += 1;
                continue;
            }
            if too_late(hole, now, recovery_age, schedule.min_time_left) {
                hole.status = HoleStatus::Abandoned;
                self.counters.nack_too_late += 1;
                continue;
            }
            out.push(hole.sequence);
        }
        self.advance_fresh();

        let highest = self.highest.unwrap_or(0);
        out[start..].sort_unstable_by_key(|sequence| Reverse(highest.wrapping_sub(*sequence)));
    }

    /// Records that NACKs for `sent` went on the wire at `now`; the next NACK
    /// of each is due at `now + repeat_delay`.
    pub fn commit_nacks(&mut self, sent: &[u32], now: Instant, repeat_delay: Duration) {
        self.commit_nacks_with(sent, now, NackRepeat::fixed(repeat_delay));
    }

    /// [`Self::commit_nacks`] with a per-hole repeat policy (backoff while
    /// the RTT is unknown).
    pub fn commit_nacks_with(&mut self, sent: &[u32], now: Instant, repeat: NackRepeat) {
        for &sequence in sent {
            let Some(index) = self.find_hole(sequence) else {
                continue;
            };
            let hole = &mut self.holes[index];
            if matches!(hole.status, HoleStatus::Recovered | HoleStatus::Abandoned) {
                continue;
            }
            hole.nack_count = hole.nack_count.saturating_add(1);
            hole.first_nack_at.get_or_insert(now);
            hole.last_nack_at = Some(now);
            if let Some(gap) = repeat.copy_gap {
                let copy_at = now + gap;
                hole.copy_at = Some(copy_at);
                self.copies.push(Reverse((copy_at, sequence)));
            }
            let next_due = now + repeat.after(hole.nack_count);
            hole.next_due = next_due;
            hole.status = HoleStatus::Scheduled;
            self.schedule.push(Reverse((next_due, sequence)));
        }
        self.advance_fresh();
    }

    /// Keeps `unsent` holes due, but not before `at` (for example when the
    /// return bandwidth refused their NACK). Their NACK count is unchanged.
    pub fn defer_nacks(&mut self, unsent: &[u32], at: Instant) {
        for &sequence in unsent {
            let Some(index) = self.find_hole(sequence) else {
                continue;
            };
            let hole = &mut self.holes[index];
            if matches!(hole.status, HoleStatus::Recovered | HoleStatus::Abandoned) {
                continue;
            }
            hole.next_due = at;
            hole.status = HoleStatus::Scheduled;
            self.schedule.push(Reverse((at, sequence)));
        }
        self.advance_fresh();
    }

    /// Compatibility wrapper: selects every due hole, marks it as requested
    /// at `now`, and returns the sequences newest first (the historical
    /// order). `min_retries` is accepted for source compatibility; as before,
    /// a hole is requested until it expires or reaches `max_retries`.
    pub fn nacks_due(
        &mut self,
        now: Instant,
        initial_delay: Duration,
        repeat_delay: Duration,
        _min_retries: u32,
        max_retries: u32,
    ) -> Vec<u32> {
        let schedule = NackSchedule {
            initial_delay,
            repeat_delay,
            max_retries,
            min_time_left: Duration::ZERO,
        };
        let mut due = Vec::new();
        self.take_due_nacks(now, &schedule, usize::MAX, &mut due);
        self.commit_nacks(&due, now, repeat_delay);
        due.reverse();
        due
    }

    fn ensure_seen(&mut self, first: u32) {
        if self.seen_ready {
            return;
        }
        let mask = self.capacity - 1;
        if self.seen.len() != self.capacity {
            self.seen = vec![0; self.capacity];
        }
        // Vacant tags map to their own slot but lie about 2^31 away from the
        // first sequence, so they cannot match a real arrival.
        let far = (first ^ 0x8000_0000) & !(mask as u32);
        for (index, tag) in self.seen.iter_mut().enumerate() {
            *tag = far | index as u32;
        }
        self.seen_ready = true;
    }

    fn mark_seen(&mut self, sequence: u32) {
        let mask = self.seen.len() - 1;
        self.seen[sequence as usize & mask] = sequence;
    }

    fn find_hole(&self, sequence: u32) -> Option<usize> {
        let base = self.holes.front()?.sequence;
        let key = sequence.wrapping_sub(base);
        let last = self.holes.back()?.sequence.wrapping_sub(base);
        if key > last {
            return None;
        }
        self.holes
            .binary_search_by_key(&key, |hole| hole.sequence.wrapping_sub(base))
            .ok()
    }

    fn expire(&mut self, now: Instant) {
        while let Some(front) = self.holes.front() {
            if front.status != HoleStatus::Recovered {
                if now.saturating_duration_since(front.first_missing_at) < self.expiration_age {
                    break;
                }
                self.live -= 1;
                self.counters.holes_expired += 1;
            }
            self.pop_front_hole();
        }
        self.advance_fresh();
    }

    fn prune_unaddressable(&mut self, highest: u32) {
        while let Some(front) = self.holes.front() {
            if highest.wrapping_sub(front.sequence) <= self.hole_distance {
                break;
            }
            if front.status != HoleStatus::Recovered {
                self.live -= 1;
                self.counters.holes_unaddressable += 1;
            }
            self.pop_front_hole();
        }
        self.advance_fresh();
    }

    fn pop_recovered_front(&mut self) {
        while self
            .holes
            .front()
            .is_some_and(|hole| hole.status == HoleStatus::Recovered)
        {
            self.pop_front_hole();
        }
        self.advance_fresh();
    }

    fn pop_front_hole(&mut self) {
        self.holes.pop_front();
        self.fresh = self.fresh.saturating_sub(1);
    }

    fn advance_fresh(&mut self) {
        while self
            .holes
            .get(self.fresh)
            .is_some_and(|hole| hole.status != HoleStatus::Fresh)
        {
            self.fresh += 1;
        }
    }

    /// Holes taken by an earlier pass and never committed or deferred are due
    /// again now, so a caller mistake cannot lose a hole.
    fn restore_taken(&mut self, now: Instant) {
        if self.taken.is_empty() {
            return;
        }
        let taken = std::mem::take(&mut self.taken);
        for &sequence in &taken {
            let Some(index) = self.find_hole(sequence) else {
                continue;
            };
            let hole = &mut self.holes[index];
            if hole.status == HoleStatus::Taken {
                hole.status = HoleStatus::Scheduled;
                hole.next_due = now;
                self.schedule.push(Reverse((now, sequence)));
            }
        }
        self.taken = taken;
        self.taken.clear();
    }
}

#[cfg(test)]
impl MissingTracker {
    /// Structural invariants, checked by the tests after each operation.
    fn check_invariants(&self) {
        let live = self
            .holes
            .iter()
            .filter(|hole| hole.status != HoleStatus::Recovered)
            .count();
        assert_eq!(live, self.live, "live hole count");
        if let Some(front) = self.holes.front() {
            let base = front.sequence;
            for pair in self.holes.iter().collect::<Vec<_>>().windows(2) {
                assert!(
                    pair[0].sequence.wrapping_sub(base) < pair[1].sequence.wrapping_sub(base),
                    "holes ascend"
                );
                assert!(pair[0].first_missing_at <= pair[1].first_missing_at);
            }
            let highest = self.highest.expect("holes imply a highest sequence");
            assert!(highest.wrapping_sub(base) <= self.hole_distance);
            assert_ne!(
                front.status,
                HoleStatus::Recovered,
                "front tombstones are popped"
            );
        }
        for (index, hole) in self.holes.iter().enumerate() {
            if index < self.fresh {
                assert_ne!(
                    hole.status,
                    HoleStatus::Fresh,
                    "fresh cursor skipped a hole"
                );
            }
            if hole.status == HoleStatus::Scheduled {
                assert!(
                    self.schedule
                        .iter()
                        .any(|Reverse((due, sequence))| *sequence == hole.sequence
                            && *due == hole.next_due),
                    "scheduled hole {} has a heap entry",
                    hole.sequence
                );
            }
        }
        if let Some(hole) = self.holes.get(self.fresh) {
            assert_eq!(hole.status, HoleStatus::Fresh);
        }
    }
}

fn observation(
    sequence: u32,
    duplicate: bool,
    recovered: bool,
    newly_missing: Vec<u32>,
) -> ReceiverObservation {
    ReceiverObservation {
        sequence,
        duplicate,
        recovered,
        newly_missing,
    }
}

fn ring_capacity(window_packets: usize) -> usize {
    window_packets
        .clamp(2, MAX_RECEIVER_WINDOW_PACKETS)
        .next_power_of_two()
}

fn too_late(hole: &Hole, now: Instant, recovery_age: Duration, min_time_left: Duration) -> bool {
    !min_time_left.is_zero()
        && hole
            .first_missing_at
            .checked_add(recovery_age)
            .is_some_and(|deadline| deadline.saturating_duration_since(now) < min_time_left)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(sequence: u32, value: u8) -> ReceivedPayload {
        ReceivedPayload {
            sequence,
            recovered: false,
            duplicate: false,
            newly_missing: Vec::new(),
            payload: vec![value],
        }
    }

    #[test]
    fn recovery_window_changes_preserve_the_original_gap_deadline() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(4, ms(120));
        let mut out = Vec::new();
        for (sequence, at) in [(0, now), (2, now + ms(10)), (3, now + ms(20))] {
            buffer
                .push_adjustable_with_metadata_into(
                    payload(sequence, sequence as u8),
                    at,
                    at,
                    at + ms(120),
                    &mut out,
                )
                .unwrap();
        }
        buffer.set_scaling_window(Some(ms(180)));
        assert_eq!(buffer.next_deadline(), Some(now + ms(120)));
        buffer.set_scaling_window(Some(ms(50)));
        assert_eq!(buffer.next_deadline(), Some(now + ms(50)));
        assert!(out.is_empty());
        assert_eq!(
            buffer.release_expired_with_metadata_into(now + ms(50), &mut out),
            0
        );
        assert_eq!(out[0].payload.sequence, 0);
        assert_eq!(buffer.next_deadline(), Some(now + ms(130)));
        assert_eq!(
            buffer.release_expired_with_metadata_into(now + ms(129), &mut out),
            0
        );
        assert_eq!(out.len(), 1);
        assert_eq!(
            buffer.release_expired_with_metadata_into(now + ms(130), &mut out),
            1
        );
        assert_eq!(out[1].payload.sequence, 2);
        assert!(out[1].discontinuity);
        assert_eq!(out[2].payload.sequence, 3);
        assert!(!out[2].discontinuity);
    }

    #[test]
    fn timed_playout_uses_strict_residence_limits_for_contiguous_data_and_gaps() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        let tick = Duration::from_nanos(1);
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(8, ms(100));
        let mut out = Vec::new();
        buffer.set_playout_buffer(Some(ReceiveBufferState {
            window: ms(100),
            scaling: false,
            next_update: None,
        }));

        buffer
            .push_timed_with_metadata_into(payload(0, 0), now, now + ms(900), &mut out)
            .unwrap();
        assert_eq!(buffer.next_deadline(), Some(now + ms(110) + tick));
        buffer.release_expired_with_metadata_into(now + ms(110), &mut out);
        assert!(out.is_empty());
        buffer.release_expired_with_metadata_into(now + ms(110) + tick, &mut out);
        assert_eq!(out.pop().unwrap().payload.sequence, 0);

        let gap_seen = now + ms(120);
        let arrived = now + ms(170);
        buffer
            .push_timed_with_metadata_into(payload(3, 3), gap_seen, now + ms(900), &mut out)
            .unwrap();
        buffer
            .push_timed_with_metadata_into(payload(2, 2), arrived, now + ms(900), &mut out)
            .unwrap();
        // The gap can inherit the earlier arrival for reordering, but the
        // deadline uses the held packet's own time in the queue.
        assert_eq!(buffer.next_deadline(), Some(arrived + ms(200) + tick));
        let younger = now + ms(300);
        buffer
            .push_timed_with_metadata_into(payload(4, 4), younger, now + ms(400), &mut out)
            .unwrap();
        assert_eq!(
            buffer.release_expired_with_metadata_into(arrived + ms(200), &mut out),
            0
        );
        assert!(out.is_empty());
        assert!(buffer.stale_discards().is_empty());
        assert_eq!(
            buffer.release_expired_with_metadata_into(arrived + ms(200) + tick, &mut out),
            1
        );
        assert!(out.is_empty());
        assert_eq!(buffer.stale_discards(), &[2, 3]);
        assert_eq!(buffer.next_deadline(), Some(now + ms(400)));

        buffer.release_expired_with_metadata_into(now + ms(400), &mut out);
        assert_eq!(out[0].payload.sequence, 4);
        assert!(!out[0].discontinuity);
        assert_eq!(buffer.stale_dropped(), 2);
        assert!(buffer.stale_discards().is_empty());
    }

    #[test]
    fn timed_playout_reanchors_after_a_consecutive_stale_run() {
        let start = Instant::now();
        let window = Duration::from_millis(100);
        let expired = window * 2 + Duration::from_nanos(1);
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(110, window);
        buffer.set_playout_buffer(Some(ReceiveBufferState {
            window,
            scaling: false,
            next_update: None,
        }));
        let mut out = Vec::new();
        let wave = |buffer: &mut OrderedPayloadBuffer, at, sequences, out: &mut Vec<_>| {
            for sequence in sequences {
                buffer
                    .push_timed_with_metadata_into(payload(sequence, 0), at, at + window * 4, out)
                    .unwrap();
            }
            buffer.release_expired_with_metadata_into(at + expired, out);
        };
        wave(&mut buffer, start, 0..51, &mut out);
        assert_eq!(buffer.stale_dropped(), 51);
        assert_eq!(buffer.reanchor_window(), None);
        buffer
            .push_with_metadata_into(payload(51, 1), start + expired, &mut out)
            .unwrap();
        assert_eq!(out.pop().unwrap().payload.sequence, 51);

        let at = start + expired;
        wave(&mut buffer, at, 52..152, &mut out);
        assert_eq!(buffer.reanchor_window(), None);
        assert_eq!(buffer.stale_dropped(), 151);
        let at = at + expired;
        let drain = at + expired;
        buffer
            .push_timed_with_metadata_into(payload(152, 0), at, at + window * 4, &mut out)
            .unwrap();
        buffer
            .push_timed_with_metadata_into(payload(153, 0), drain - window, drain, &mut out)
            .unwrap();
        buffer.release_expired_with_metadata_into(drain, &mut out);
        assert!(out.is_empty());
        assert_eq!(buffer.reanchor_window(), Some(window));
        assert_eq!(buffer.stale_dropped(), 152);
        assert_eq!(buffer.pending_len(), 1);

        let mut waiting = buffer.clone();
        waiting.release_expired_with_metadata_into(drain, &mut out);
        assert_eq!(out.pop().unwrap().payload.sequence, 153);
        assert_eq!(waiting.reanchor_window(), Some(window));

        let mut repair = payload(4, 1);
        repair.recovered = true;
        buffer
            .push_with_metadata_into(repair, drain, &mut out)
            .unwrap();
        assert!(out.is_empty());
        assert_eq!(buffer.reanchor_window(), Some(window));
        for sequence in [5, 6] {
            buffer
                .push_with_metadata_into(payload(sequence, 1), drain, &mut out)
                .unwrap();
        }
        assert_eq!(
            out.iter()
                .map(|block| block.payload.sequence)
                .collect::<Vec<_>>(),
            [5, 6]
        );
        assert!(out[0].flow_buffer_start);
        assert!(!out[0].discontinuity);
        assert!(!out[1].flow_buffer_start);
        assert_eq!(buffer.reanchor_window(), None);
        assert_eq!(buffer.pending_len(), 0);
    }

    #[test]
    fn tracks_gaps_and_recovery() {
        let mut tracker = MissingTracker::new();
        assert!(tracker.observe(10).newly_missing.is_empty());
        assert_eq!(tracker.observe(13).newly_missing, vec![11, 12]);
        assert_eq!(
            tracker.missing_sequences().collect::<Vec<_>>(),
            vec![11, 12]
        );
        let recovered = tracker.observe(11);
        assert!(recovered.recovered);
        assert_eq!(tracker.missing_sequences().collect::<Vec<_>>(), vec![12]);
    }

    #[test]
    fn sender_history_evicts_oldest_sequence() {
        let now = Instant::now();
        let mut history = SenderHistory::new(2);
        history.insert(1, [1], now);
        history.insert(2, [2], now);
        history.insert(3, [3], now);
        assert!(history.get(1).is_none());
        assert_eq!(history.get(2).unwrap().payload, vec![2]);
    }

    #[test]
    fn sender_history_compaction_keeps_recent_packets_across_rollover() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut history = SenderHistory::new(4);
        history.set_retention(ms(1_000), 64);
        let first = u32::MAX - 16;
        for ordinal in 0..32_u32 {
            history.insert(
                first.wrapping_add(ordinal),
                ordinal.to_be_bytes(),
                start + ms(u64::from(ordinal) * 10),
            );
        }
        assert_eq!(history.capacity(), 32);
        history.set_retention(ms(50), 64);
        history.compact(start + ms(310));
        assert_eq!(history.capacity(), 8);
        assert_eq!(history.len(), 8);
        for ordinal in 24..32_u32 {
            let packet = history.get(first.wrapping_add(ordinal)).unwrap();
            assert_eq!(packet.payload, ordinal.to_be_bytes());
        }
        assert!(history.get(first.wrapping_add(23)).is_none());
    }

    #[test]
    fn timed_sender_history_reuses_buffers_without_filling_the_ring() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut history = SenderHistory::new(8);
        history.set_retention(ms(100), 128);
        let first = u32::MAX - 250;
        let mut allocations = 0;
        for ordinal in 0..=500_u32 {
            history.insert_with(
                first.wrapping_add(ordinal),
                start + ms(u64::from(ordinal)),
                |buffer| {
                    if buffer.capacity() < 1_316 {
                        allocations += 1;
                    }
                    buffer.extend_from_slice(&[0x47; 1_312]);
                    buffer.extend_from_slice(&ordinal.to_be_bytes());
                },
            );
        }
        assert_eq!(history.capacity(), 128);
        assert_eq!(history.len(), 113);
        assert_eq!(allocations, history.len());
        assert!(history.get(first.wrapping_add(387)).is_none());
        for ordinal in 388..=500_u32 {
            let sequence = first.wrapping_add(ordinal);
            let packet = history.get(sequence).unwrap();
            assert_eq!(&packet.payload[1_312..], &ordinal.to_be_bytes());
            assert_eq!(history.stored_rtp_sequence(sequence as u16), Some(sequence));
        }
    }

    #[test]
    fn librist_history_retires_one_at_the_target_and_two_when_far_over() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut history = SenderHistory::new(8);
        history.set_librist_retention(ms(100), 32);
        for (sequence, elapsed_ms) in [0, 25, 50, 75, 99].into_iter().enumerate() {
            history.insert(sequence as u32, [0], start + ms(elapsed_ms));
        }
        assert!(history.get(0).is_some());
        history.insert(5, [5], start + ms(100));
        assert!(history.get(0).is_none());
        assert!(history.get(1).is_some());

        // Idle time alone leaves the history intact. The next send
        // retires only two packets even with more old entries remaining.
        history.compact(start + ms(300));
        assert!(history.get(1).is_some());
        history.insert(6, [6], start + ms(300));
        assert!(history.get(1).is_none());
        assert!(history.get(2).is_none());
        assert!(history.get(3).is_some());
        assert_eq!(history.get(6).unwrap().payload, [6]);
    }

    #[test]
    fn timed_history_bounds_stale_entries_and_preserves_the_packet_floor() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let mut history = SenderHistory::new(4);
        history.set_retention(ms(50), 8);
        for _ in 0..100 {
            history.insert_with(0, start, |bytes| bytes.push(1));
        }
        assert!(history.order.len() <= history.capacity() * 2);
        assert_eq!(history.len(), 1);
        for sequence in 1..4 {
            history.insert(sequence, [1], start);
        }
        history.set_retention(Duration::ZERO, 8);
        history.insert(3, [2], start + ms(300));
        history.set_retention(ms(50), 8);
        history.insert(7, [3], start + ms(310));
        assert_eq!(history.len(), 4);
        assert!(history.get(0).is_none());
        assert_eq!(history.get(3).unwrap().payload, [2]);
        assert_eq!(history.get(7).unwrap().payload, [3]);
    }

    #[test]
    fn sender_history_insert_with_reuses_the_evicted_buffer() {
        let now = Instant::now();
        let mut history = SenderHistory::new(2);
        assert!(SenderHistory::new(0)
            .insert_with(1, now, |_| panic!("disabled history must not encode"))
            .is_none());
        let stored = history
            .insert_with(1, now, |out| {
                assert!(out.is_empty());
                out.extend_from_slice(&[1; 1_400]);
            })
            .unwrap();
        assert_eq!((stored.sequence, stored.payload_len), (1, 1_400));
        let first = stored.payload.as_ptr();
        history.insert_with(2, now, |out| out.push(2));
        assert_eq!(history.len(), 2);
        // 3 takes 1's slot: same allocation, cleared before encoding.
        let stored = history
            .insert_with(3, now, |out| {
                assert!(out.is_empty());
                assert!(out.capacity() >= 1_400);
                out.extend_from_slice(&[3; 1_000]);
            })
            .unwrap();
        assert_eq!(stored.payload.as_ptr(), first);
        assert_eq!(stored.payload, vec![3; 1_000]);
        assert_eq!(stored.retry_count, 0);
        assert_eq!(history.len(), 2);
        assert!(history.get(1).is_none());
        assert_eq!(history.get(2).unwrap().payload, vec![2]);
    }

    #[test]
    fn sender_history_is_bounded_and_correct_across_u32_rollover() {
        let now = Instant::now();
        let mut history = SenderHistory::new(4);
        for sequence in [u32::MAX - 1, u32::MAX, 0, 1, 2] {
            history.insert(sequence, sequence.to_be_bytes(), now);
        }
        assert_eq!(history.capacity(), 4);
        assert!(history.get(u32::MAX - 1).is_none());
        for sequence in [u32::MAX, 0, 1, 2] {
            assert_eq!(history.get(sequence).unwrap().sequence, sequence);
        }
    }

    #[test]
    fn receiver_window_bounds_large_gaps_and_expires_missing_state() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(8, Duration::from_millis(100));
        tracker.observe_at(10, start);
        let observation = tracker.observe_at(1_000_000, start);
        // Every hole a 16-bit NACK can still address is tracked, whatever the
        // ring size; the rest of the gap is counted, not dropped silently.
        let tracked = MAX_TRACKED_HOLE_DISTANCE as usize;
        assert_eq!(observation.newly_missing.len(), tracked);
        assert_eq!(observation.newly_missing[0], 1_000_000 - tracked as u32);
        assert_eq!(*observation.newly_missing.last().unwrap(), 999_999);
        assert_eq!(tracker.capacity(), 8);
        assert_eq!(tracker.missing_len(), tracked);
        assert_eq!(
            tracker.counters().holes_unaddressable,
            999_989 - tracked as u64
        );
        tracker.check_invariants();

        tracker.observe_at(1_000_001, start + Duration::from_millis(101));
        assert_eq!(tracker.missing_len(), 0);
        assert_eq!(tracker.counters().holes_expired, tracked as u64);
        tracker.check_invariants();
    }

    #[test]
    fn missing_window_and_deadlines_cross_u32_rollover() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(8, Duration::from_secs(1));
        tracker.observe_at(u32::MAX - 1, start);
        let observation = tracker.observe_at(1, start);
        assert_eq!(observation.newly_missing, vec![u32::MAX, 0]);
        let recovered = tracker.observe_at(0, start);
        assert!(recovered.recovered);
        assert_eq!(
            tracker.missing_sequences().collect::<Vec<_>>(),
            vec![u32::MAX]
        );
    }

    #[test]
    fn ordered_payload_buffer_holds_a_gap_until_recovery() {
        let mut buffer = OrderedPayloadBuffer::new(8);

        assert_eq!(buffer.push(payload(10, 10)).unwrap(), vec![payload(10, 10)]);
        assert!(buffer.push(payload(12, 12)).unwrap().is_empty());
        assert_eq!(buffer.pending_len(), 1);
        assert_eq!(
            buffer.push(payload(11, 11)).unwrap(),
            vec![payload(11, 11), payload(12, 12)]
        );
        assert_eq!(buffer.pending_len(), 0);
        assert_eq!(buffer.next_sequence(), Some(13));
    }

    #[test]
    fn ordered_playout_spaces_contiguous_packets_and_inserts_an_on_time_repair() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(8, ms(250));
        assert!(buffer
            .push_timed_at(payload(u32::MAX, 1), start, start + ms(60))
            .unwrap()
            .is_empty());
        assert!(buffer
            .push_timed_at(payload(1, 3), start + ms(2), start + ms(80))
            .unwrap()
            .is_empty());
        assert_eq!(
            buffer.interpolated_playout_deadline(0),
            Some(start + ms(70))
        );
        assert!(buffer
            .push_timed_at(payload(0, 2), start + ms(20), start + ms(70))
            .unwrap()
            .is_empty());
        assert_eq!(buffer.next_deadline(), Some(start + ms(60)));
        assert!(buffer.release_expired(start + ms(59)).is_empty());
        assert_eq!(
            sequences(&buffer.release_expired(start + ms(60))),
            vec![u32::MAX]
        );
        assert_eq!(sequences(&buffer.release_expired(start + ms(70))), vec![0]);
        assert_eq!(sequences(&buffer.release_expired(start + ms(80))), vec![1]);
        assert_eq!(buffer.stats().packets_skipped, 0);
    }

    #[test]
    fn ordered_playout_skips_a_gap_at_its_successors_source_deadline() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(2, ms(250));
        buffer
            .push_timed_at(payload(0, 1), start, start + ms(10))
            .unwrap();
        buffer
            .push_timed_at(payload(2, 3), start + ms(2), start + ms(30))
            .unwrap();
        assert!(buffer
            .push_timed_at(payload(3, 4), start + ms(3), start + ms(50))
            .is_err());
        assert_eq!(sequences(&buffer.release_expired(start + ms(10))), vec![0]);
        assert_eq!(buffer.next_deadline(), Some(start + ms(30)));
        assert!(buffer.release_expired(start + ms(29)).is_empty());
        assert_eq!(sequences(&buffer.release_expired(start + ms(30))), vec![2]);
        assert!(buffer
            .push_timed_at(payload(1, 2), start + ms(31), start + ms(20))
            .unwrap()
            .is_empty());
        assert_eq!(buffer.stats().packets_skipped, 1);
        assert_eq!(buffer.stats().late_dropped, 1);
    }

    #[test]
    fn ordered_payload_buffer_suppresses_arrival_duplicates() {
        let mut buffer = OrderedPayloadBuffer::new(8);
        assert_eq!(buffer.push(payload(20, 20)).unwrap(), vec![payload(20, 20)]);

        let mut duplicate = payload(20, 20);
        duplicate.duplicate = true;
        assert!(buffer.push(duplicate).unwrap().is_empty());
        assert_eq!(buffer.next_sequence(), Some(21));
    }

    #[test]
    fn ordered_payload_buffer_fails_closed_at_its_bound() {
        let mut buffer = OrderedPayloadBuffer::new(2);
        assert_eq!(buffer.push(payload(30, 30)).unwrap(), vec![payload(30, 30)]);
        assert!(buffer.push(payload(32, 32)).unwrap().is_empty());
        assert!(buffer.push(payload(33, 33)).unwrap().is_empty());

        let error = buffer.push(payload(34, 34)).unwrap_err();
        assert_eq!(error.next_sequence, 31);
        assert_eq!(error.received_sequence, 34);
        assert_eq!(buffer.pending_len(), 2);
    }

    #[test]
    fn ordered_payload_buffer_releases_an_expired_gap_across_rollover() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(8, Duration::from_millis(10));
        assert_eq!(
            buffer.push_at(payload(u32::MAX, 1), start).unwrap(),
            vec![payload(u32::MAX, 1)]
        );
        assert!(buffer.push_at(payload(1, 3), start).unwrap().is_empty());
        assert_eq!(
            buffer.release_expired(start + Duration::from_millis(10)),
            vec![payload(1, 3)]
        );
        assert_eq!(buffer.next_sequence(), Some(2));
    }

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    fn sequences(payloads: &[ReceivedPayload]) -> Vec<u32> {
        payloads.iter().map(|payload| payload.sequence).collect()
    }

    fn release_flags(releases: &[OrderedRelease]) -> Vec<(u32, bool, bool)> {
        releases
            .iter()
            .map(|release| {
                (
                    release.payload.sequence,
                    release.discontinuity,
                    release.flow_buffer_start,
                )
            })
            .collect()
    }

    #[test]
    fn ordered_release_marks_each_timed_gap_once_across_rollover() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(8, ms(80));
        let mut out = Vec::new();
        buffer
            .push_timed_with_metadata_into(payload(u32::MAX, 1), start, start + ms(60), &mut out)
            .unwrap();
        for sequence in [1, 2, 4] {
            buffer
                .push_timed_with_metadata_into(
                    payload(sequence, 2),
                    start,
                    start + ms(80),
                    &mut out,
                )
                .unwrap();
        }
        assert!(out.is_empty());
        assert_eq!(
            buffer.release_expired_with_metadata_into(start + ms(60), &mut out),
            0
        );
        assert_eq!(
            buffer.release_expired_with_metadata_into(start + ms(80), &mut out),
            2
        );
        assert_eq!(
            release_flags(&out),
            vec![
                (u32::MAX, false, true),
                (1, true, false),
                (2, false, false),
                (4, true, false)
            ]
        );

        let mut late_repair = payload(0, 0);
        late_repair.recovered = true;
        assert_eq!(
            buffer.push_with_metadata_into(late_repair, start + ms(81), &mut out),
            Ok(OrderedPush::Late)
        );
        buffer
            .push_with_metadata_into(payload(5, 0), start + ms(82), &mut out)
            .unwrap();
        assert_eq!(release_flags(&out[4..]), vec![(5, false, false)]);
    }

    #[test]
    fn ordered_release_keeps_a_repaired_gap_continuous_with_legacy_callers() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(8, ms(10));
        assert_eq!(buffer.push_at(payload(10, 0), start).unwrap().len(), 1);
        assert!(buffer.push_at(payload(12, 0), start).unwrap().is_empty());
        let mut repair = payload(11, 0);
        repair.recovered = true;
        let mut out = Vec::new();
        buffer
            .push_with_metadata_into(repair, start + ms(9), &mut out)
            .unwrap();
        assert_eq!(
            release_flags(&out),
            vec![(11, false, false), (12, false, false)]
        );
        assert!(out[0].payload.recovered);

        buffer.reset();
        buffer
            .push_with_metadata_into(payload(13, 0), start + ms(9), &mut out)
            .unwrap();
        assert_eq!(release_flags(&out[2..]), vec![(13, false, true)]);
        assert_eq!(buffer.stats().released, 4);
    }

    #[test]
    fn ordered_release_distinguishes_large_forward_gap_from_restart() {
        let start = Instant::now();
        let mut buffer =
            OrderedPayloadBuffer::with_deadline(8, ms(10)).with_startup_hold(Duration::ZERO);
        let mut out = Vec::new();
        buffer
            .push_with_metadata_into(payload(0, 0), start, &mut out)
            .unwrap();
        buffer
            .push_with_metadata_into(payload(100_000, 0), start, &mut out)
            .unwrap();
        assert_eq!(
            buffer.release_expired_with_metadata_into(start + ms(10), &mut out),
            99_999
        );
        buffer
            .push_with_metadata_into(payload(100_002, 0), start + ms(11), &mut out)
            .unwrap();
        for sequence in 1..=RESYNC_LATE_RUN + 1 {
            buffer
                .push_with_metadata_into(payload(sequence, 0), start + ms(12), &mut out)
                .unwrap();
        }
        assert_eq!(
            release_flags(&out),
            vec![
                (0, false, true),
                (100_000, true, false),
                (100_002, true, false),
                (RESYNC_LATE_RUN, false, true),
                (RESYNC_LATE_RUN + 1, false, false),
            ]
        );
        assert_eq!(buffer.stats().resyncs, 1);
    }

    #[test]
    fn ordered_release_marks_initial_playout_that_skipped_an_inferred_gap() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(8, ms(10));
        let mut out = Vec::new();
        buffer
            .push_with_metadata_into(payload(2, 0), start, &mut out)
            .unwrap();
        buffer
            .push_with_metadata_into(payload(3, 0), start, &mut out)
            .unwrap();
        assert_eq!(buffer.flush_all_with_metadata_into(&mut out), 2);
        assert_eq!(
            release_flags(&out),
            vec![(2, true, true), (3, false, false)]
        );
    }

    #[test]
    fn discarded_packet_leaves_known_cursor_and_restores_unknown_minimum() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(8, ms(50));
        assert!(buffer.push_at(payload(102, 0), start).unwrap().is_empty());
        assert!(buffer.push_at(payload(100, 0), start).unwrap().is_empty());
        assert!(buffer.discard_held_wire_sequence(100));
        assert!(!buffer.discard_held_wire_sequence(100));
        assert!(buffer.in_startup());
        assert_eq!(buffer.next_sequence(), Some(102));
        assert!(buffer.discard_held_wire_sequence(102));
        assert!(!buffer.in_startup());
        assert_eq!(buffer.next_sequence(), None);
        assert_eq!(buffer.next_deadline(), None);

        let mut out = Vec::new();
        buffer
            .push_with_metadata_into(payload(0, 0), start, &mut out)
            .unwrap();
        buffer
            .push_timed_with_metadata_into(payload(1, 0), start, start + ms(10), &mut out)
            .unwrap();
        assert!(buffer.discard_held_wire_sequence(1));
        assert_eq!(buffer.next_sequence(), Some(1));
        buffer
            .push_with_metadata_into(payload(2, 0), start, &mut out)
            .unwrap();
        assert_eq!(
            buffer.release_expired_with_metadata_into(start + ms(50), &mut out),
            1
        );
        assert_eq!(
            release_flags(&out),
            vec![(0, false, true), (2, true, false)]
        );
    }

    #[test]
    fn ordered_in_order_packets_take_the_fast_path() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(4, Duration::from_millis(10))
            .with_startup_hold(Duration::ZERO);
        let mut out = Vec::new();
        for sequence in 100..110 {
            assert_eq!(
                buffer.push_into(payload(sequence, 0), start, &mut out),
                Ok(OrderedPush::Released)
            );
            assert_eq!(buffer.pending_len(), 0);
        }
        assert_eq!(sequences(&out), (100..110).collect::<Vec<_>>());
        assert_eq!(buffer.stats().released, 10);
        assert_eq!(buffer.stats().held_max, 0);
        assert_eq!(buffer.next_deadline(), None);
    }

    #[test]
    fn ordered_late_packet_after_skip_is_dropped_not_held() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(8, Duration::from_millis(10));
        buffer.push_at(payload(1, 1), start).unwrap();
        assert!(buffer.push_at(payload(3, 3), start).unwrap().is_empty());
        assert_eq!(sequences(&buffer.release_expired(start + ms(10))), vec![3]);
        assert_eq!(buffer.pending_len(), 0);
        assert_eq!(buffer.skipped_packets(), 1);
        assert_eq!(buffer.gaps_skipped(), 1);

        // The repair of 2 comes after its gap was given up.
        let mut out = Vec::new();
        assert_eq!(
            buffer.push_into(payload(2, 2), start + ms(11), &mut out),
            Ok(OrderedPush::Late)
        );
        assert!(out.is_empty());
        assert_eq!(buffer.pending_len(), 0);
        assert_eq!(buffer.late_dropped(), 1);
        assert_eq!(buffer.next_sequence(), Some(4));
        // A copy of a released packet is late as well.
        assert!(buffer
            .push_at(payload(1, 1), start + ms(12))
            .unwrap()
            .is_empty());
        assert_eq!(buffer.late_dropped(), 2);
        assert_eq!(buffer.pending_len(), 0);
    }

    /// A stream that restarts far behind the release point (a sender
    /// restart, or a receiver peer re-created after eviction) is taken up
    /// again after a run of far-behind pushes, with what was held released.
    #[test]
    fn ordered_deadline_buffer_resyncs_to_a_stream_that_jumped_back() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(64, Duration::from_millis(10))
            .with_startup_hold(Duration::ZERO);
        let mut out = Vec::new();
        buffer
            .push_into(payload(100_000, 0), start, &mut out)
            .unwrap();
        // 100_002 is held behind the gap at 100_001.
        assert_eq!(
            buffer.push_into(payload(100_002, 0), start, &mut out),
            Ok(OrderedPush::Held)
        );
        out.clear();
        let restart = 5u32;
        for sequence in restart..restart + RESYNC_LATE_RUN - 1 {
            assert_eq!(
                buffer.push_into(payload(sequence, 0), start, &mut out),
                Ok(OrderedPush::Late),
                "{sequence}"
            );
        }
        assert!(out.is_empty());
        let resync = restart + RESYNC_LATE_RUN - 1;
        assert_eq!(
            buffer.push_into(payload(resync, 0), start, &mut out),
            Ok(OrderedPush::Released)
        );
        assert_eq!(sequences(&out), vec![100_002, resync]);
        assert_eq!(buffer.next_sequence(), Some(resync + 1));
        assert_eq!(buffer.pending_len(), 0);
        let stats = buffer.stats();
        assert_eq!(stats.resyncs, 1);
        assert_eq!(stats.late_dropped, u64::from(RESYNC_LATE_RUN - 1));
        assert_eq!(stats.gaps_skipped, 1);
        // The restarted stream carries on in order.
        out.clear();
        buffer
            .push_into(payload(resync + 1, 0), start, &mut out)
            .unwrap();
        assert_eq!(sequences(&out), vec![resync + 1]);
    }

    /// Late repairs among in-order packets, a near-behind run, or far-behind
    /// pushes that do not move forward never resync.
    #[test]
    fn ordered_late_repairs_do_not_resync() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(64, Duration::from_millis(10))
            .with_startup_hold(Duration::ZERO);
        let mut out = Vec::new();
        let mut next = 200_000u32;
        buffer.push_into(payload(next, 0), start, &mut out).unwrap();
        // Far-behind arrivals interleaved with the live stream.
        for n in 0..4 * RESYNC_LATE_RUN {
            next += 1;
            buffer.push_into(payload(next, 0), start, &mut out).unwrap();
            assert_eq!(
                buffer.push_into(payload(1_000 + n, 0), start, &mut out),
                Ok(OrderedPush::Late)
            );
        }
        // A long run only just behind the release point (late repairs).
        let behind = next - 1_000;
        for sequence in behind..behind + 4 * RESYNC_LATE_RUN {
            assert_eq!(
                buffer.push_into(payload(sequence, 0), start, &mut out),
                Ok(OrderedPush::Late)
            );
        }
        // Far behind, but the same sequence over and over.
        for _ in 0..4 * RESYNC_LATE_RUN {
            assert_eq!(
                buffer.push_into(payload(7, 0), start, &mut out),
                Ok(OrderedPush::Late)
            );
        }
        assert_eq!(buffer.stats().resyncs, 0);
        assert_eq!(buffer.next_sequence(), Some(next + 1));
    }

    /// A fail-closed buffer reports the jump instead of dropping silently,
    /// and `reset` starts it again.
    #[test]
    fn ordered_fail_closed_buffer_reports_a_backward_jump_until_reset() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::new(64);
        buffer.push_at(payload(100_000, 0), start).unwrap();
        for sequence in 0..RESYNC_LATE_RUN - 1 {
            assert!(buffer
                .push_at(payload(sequence, 0), start)
                .unwrap()
                .is_empty());
        }
        let error = buffer
            .push_at(payload(RESYNC_LATE_RUN - 1, 0), start)
            .unwrap_err();
        assert_eq!(error.next_sequence, 100_001);
        assert_eq!(error.received_sequence, RESYNC_LATE_RUN - 1);
        assert!(buffer.push_at(payload(RESYNC_LATE_RUN, 0), start).is_err());
        assert_eq!(buffer.stats().resyncs, 0);

        buffer.reset();
        assert_eq!(buffer.next_sequence(), None);
        assert_eq!(
            sequences(&buffer.push_at(payload(9, 0), start).unwrap()),
            vec![9]
        );
        assert_eq!(buffer.next_sequence(), Some(10));
    }

    #[test]
    fn ordered_startup_hold_waits_for_a_lost_first_packet() {
        let start = Instant::now();
        // The first copy of 100 was lost; 101.. arrive, then the second copy.
        let mut buffer = OrderedPayloadBuffer::with_deadline(64, ms(50)).with_startup_hold(ms(5));
        let mut out = Vec::new();
        for sequence in 101..104 {
            let push = buffer
                .push_into(payload(sequence, 0), start, &mut out)
                .unwrap();
            assert_eq!(push, OrderedPush::Held);
        }
        assert!(buffer.in_startup());
        assert_eq!(buffer.next_deadline(), Some(start + ms(5)));
        buffer
            .push_into(payload(100, 0), start + ms(1), &mut out)
            .unwrap();
        // Still unknown: something may precede 100 too.
        assert!(out.is_empty());
        // The third copy says 100 was the first packet.
        let push = buffer
            .push_into(duplicate(100), start + ms(2), &mut out)
            .unwrap();
        assert_eq!(push, OrderedPush::Released);
        assert_eq!(sequences(&out), vec![100, 101, 102, 103]);
        assert_eq!(buffer.gaps_skipped(), 0);
        assert_eq!(buffer.stats().startup_rebased, 1);
        assert_eq!(buffer.stats().startup_timeouts, 0);

        // Nothing before the first packet: released after the hold, and
        // nothing is counted as skipped.
        let mut buffer = OrderedPayloadBuffer::with_deadline(64, ms(50)).with_startup_hold(ms(5));
        let mut out = Vec::new();
        buffer.push_into(payload(700, 0), start, &mut out).unwrap();
        buffer.push_into(payload(701, 0), start, &mut out).unwrap();
        assert!(buffer.release_expired(start + ms(4)).is_empty());
        assert_eq!(
            sequences(&buffer.release_expired(start + ms(5))),
            vec![700, 701]
        );
        assert_eq!(buffer.gaps_skipped(), 0);
        assert_eq!(buffer.skipped_packets(), 0);
        assert_eq!(buffer.stats().startup_timeouts, 1);
        // A real gap later is still held for the full delay and counted.
        buffer
            .push_into(payload(703, 0), start + ms(6), &mut out)
            .unwrap();
        assert_eq!(buffer.next_deadline(), Some(start + ms(56)));
        assert_eq!(
            sequences(&buffer.release_expired(start + ms(56))),
            vec![703]
        );
        assert_eq!(buffer.gaps_skipped(), 1);
        // And a packet below the start is late once the hold is over.
        assert_eq!(
            buffer.push_into(payload(699, 0), start + ms(57), &mut out),
            Ok(OrderedPush::Late)
        );

        // Without a hold the first packet goes at once, as before.
        let mut buffer =
            OrderedPayloadBuffer::with_deadline(64, ms(50)).with_startup_hold(Duration::ZERO);
        let mut out = Vec::new();
        buffer.push_into(payload(7, 0), start, &mut out).unwrap();
        assert_eq!(sequences(&out), vec![7]);
    }

    fn duplicate(sequence: u32) -> ReceivedPayload {
        ReceivedPayload {
            duplicate: true,
            ..payload(sequence, 0)
        }
    }

    /// `with_deadline` recovers the start by default: sequence 0 goes at
    /// once, a first payload at 1..=16 waits behind an ordinary gap back to
    /// 0, and the hold is capped at the gap deadline.
    #[test]
    fn ordered_default_buffer_recovers_a_stream_numbered_from_zero() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(64, ms(1_000));
        assert_eq!(buffer.startup_hold(), DEFAULT_STARTUP_HOLD);
        assert_eq!(
            OrderedPayloadBuffer::with_deadline(64, ms(10)).startup_hold(),
            ms(10)
        );
        let mut out = Vec::new();
        assert_eq!(
            buffer.push_into(payload(0, 0), start, &mut out),
            Ok(OrderedPush::Released)
        );
        assert_eq!(buffer.stats().startup_holds, 0);

        // The first five packets were lost: 5 waits for their repairs for
        // the whole gap deadline, not just the startup hold.
        let mut buffer = OrderedPayloadBuffer::with_deadline(64, ms(1_000));
        let mut out = Vec::new();
        assert_eq!(
            buffer.push_into(payload(5, 0), start, &mut out),
            Ok(OrderedPush::Held)
        );
        assert_eq!(buffer.next_sequence(), Some(0));
        assert_eq!(buffer.next_deadline(), Some(start + ms(1_000)));
        assert!(buffer.release_expired(start + ms(300)).is_empty());
        for sequence in 0..5 {
            buffer
                .push_into(payload(sequence, 0), start + ms(260), &mut out)
                .unwrap();
        }
        assert_eq!(sequences(&out), (0..6).collect::<Vec<_>>());
        assert_eq!(buffer.stats().zero_starts, 1);
        assert_eq!(buffer.gaps_skipped(), 0);
    }

    /// Reordering at the start: packets below the first one seen are taken
    /// while the hold lasts, the start is known once the lowest sequence is
    /// within the zero-start reach, and the gaps that remain are ordinary.
    #[test]
    fn ordered_startup_takes_reordered_packets_below_the_first() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(4_096, ms(120));
        let mut out = Vec::new();
        buffer.push_into(payload(263, 0), start, &mut out).unwrap();
        assert!(buffer.in_startup());
        assert_eq!(buffer.next_deadline(), Some(start + DEFAULT_STARTUP_HOLD));
        // 100..263 arrive in reverse, then 40..100 in order.
        for sequence in (100..263).rev() {
            assert_eq!(
                buffer.push_into(payload(sequence, 0), start + ms(1), &mut out),
                Ok(OrderedPush::Held)
            );
        }
        for sequence in 40..100 {
            buffer
                .push_into(payload(sequence, 0), start + ms(2), &mut out)
                .unwrap();
        }
        assert!(out.is_empty());
        assert_eq!(buffer.next_sequence(), Some(40));
        // 3 arrives: numbered from 0, the start is known; 0..3 and 4..40
        // are ordinary gaps.
        buffer
            .push_into(payload(3, 0), start + ms(3), &mut out)
            .unwrap();
        assert!(!buffer.in_startup());
        assert!(out.is_empty());
        assert_eq!(buffer.next_sequence(), Some(0));
        for sequence in (0..40).filter(|sequence| *sequence != 3) {
            buffer
                .push_into(payload(sequence, 0), start + ms(4), &mut out)
                .unwrap();
        }
        assert_eq!(sequences(&out), (0..264).collect::<Vec<_>>());
        assert_eq!(buffer.late_dropped(), 0);
        // 262..100 one by one, then 40, then 3.
        assert_eq!(buffer.stats().startup_rebased, 163 + 1 + 1);

        // Too far below the first packet: not this start, dropped late, and
        // the hold is over.
        let mut buffer = OrderedPayloadBuffer::with_deadline(4_096, ms(120));
        let mut out = Vec::new();
        buffer
            .push_into(payload(5_000, 0), start, &mut out)
            .unwrap();
        assert_eq!(
            buffer.push_into(payload(5_000 - STARTUP_REACH - 1, 0), start, &mut out),
            Ok(OrderedPush::Released)
        );
        assert_eq!(sequences(&out), vec![5_000]);
        assert_eq!(buffer.late_dropped(), 1);
    }

    /// A stream that does not start near 0 and is not reordered (a
    /// mid-stream join) is released when the hold ends; nothing is
    /// skipped, and the steady state is as without a hold.
    #[test]
    fn ordered_startup_hold_ends_at_its_deadline_for_a_mid_stream_join() {
        let start = Instant::now();
        let mut held = OrderedPayloadBuffer::with_deadline(64, ms(1_000));
        let mut plain =
            OrderedPayloadBuffer::with_deadline(64, ms(1_000)).with_startup_hold(Duration::ZERO);
        let mut out_held = Vec::new();
        let mut out_plain = Vec::new();
        for (index, sequence) in (40_000..40_100).enumerate() {
            let at = start + Duration::from_micros(index as u64 * 500);
            held.release_expired_into(at, &mut out_held);
            held.push_into(payload(sequence, 0), at, &mut out_held)
                .unwrap();
            plain
                .push_into(payload(sequence, 0), at, &mut out_plain)
                .unwrap();
            if at >= start + DEFAULT_STARTUP_HOLD {
                assert_eq!(sequences(&out_held), sequences(&out_plain), "{index}");
            } else {
                assert!(out_held.is_empty());
            }
        }
        assert_eq!(held.stats().startup_timeouts, 1);
        assert_eq!(held.gaps_skipped(), 0);
        assert_eq!(held.late_dropped(), 0);
    }

    #[test]
    fn ordered_reset_drops_what_is_held() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(8, Duration::from_millis(10))
            .with_startup_hold(Duration::ZERO);
        buffer.push_at(payload(1, 0), start).unwrap();
        assert!(buffer.push_at(payload(3, 0), start).unwrap().is_empty());
        buffer.reset();
        assert_eq!(buffer.pending_len(), 0);
        assert!(buffer.flush_all().is_empty());
        assert_eq!(
            sequences(&buffer.push_at(payload(50, 0), start).unwrap()),
            vec![50]
        );
    }

    #[test]
    fn ordered_two_expired_gaps_release_in_one_call() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(16, Duration::from_millis(10));
        buffer.push_at(payload(10, 0), start).unwrap();
        // Gaps at 11 and 14.
        assert!(buffer.push_at(payload(12, 0), start).unwrap().is_empty());
        assert!(buffer
            .push_at(payload(13, 0), start + ms(1))
            .unwrap()
            .is_empty());
        assert!(buffer
            .push_at(payload(15, 0), start + ms(2))
            .unwrap()
            .is_empty());
        assert_eq!(buffer.next_deadline(), Some(start + ms(10)));
        assert!(buffer.release_expired(start + ms(9)).is_empty());
        assert_eq!(
            sequences(&buffer.release_expired(start + ms(12))),
            vec![12, 13, 15]
        );
        assert_eq!(buffer.gaps_skipped(), 2);
        assert_eq!(buffer.skipped_packets(), 2);
        assert_eq!(buffer.pending_len(), 0);
        assert_eq!(buffer.next_sequence(), Some(16));
    }

    #[test]
    fn ordered_gap_deadline_counts_from_its_first_successor() {
        // 11 is missing; 13 arrives first, then 12 (a repair or reordering)
        // later: the gap at 11 has been open since 13 arrived.
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(8, Duration::from_millis(10));
        buffer.push_at(payload(10, 0), start).unwrap();
        assert!(buffer.push_at(payload(13, 0), start).unwrap().is_empty());
        assert!(buffer
            .push_at(payload(12, 0), start + ms(8))
            .unwrap()
            .is_empty());
        assert_eq!(buffer.next_deadline(), Some(start + ms(10)));
        assert_eq!(
            sequences(&buffer.release_expired(start + ms(10))),
            vec![12, 13]
        );
    }

    #[test]
    fn ordered_keys_cross_the_u32_rollover() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(8, Duration::from_millis(10));
        buffer.push_at(payload(u32::MAX - 1, 0), start).unwrap();
        assert!(buffer.push_at(payload(1, 0), start).unwrap().is_empty());
        assert!(buffer.push_at(payload(0, 0), start).unwrap().is_empty());
        assert_eq!(
            sequences(&buffer.push_at(payload(u32::MAX, 0), start).unwrap()),
            vec![u32::MAX, 0, 1]
        );
        assert_eq!(buffer.next_sequence(), Some(2));
        // Behind the first packet, across the boundary of the first
        // extension: late, not held.
        let mut fresh = OrderedPayloadBuffer::new(8);
        fresh.push_at(payload(0, 0), start).unwrap();
        assert!(fresh
            .push_at(payload(u32::MAX, 0), start)
            .unwrap()
            .is_empty());
        assert_eq!(fresh.late_dropped(), 1);
        assert_eq!(fresh.pending_len(), 0);
    }

    #[test]
    fn ordered_overflow_with_an_expired_gap_releases_instead_of_failing() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_reorder_delay(2, Duration::from_millis(10));
        buffer.push_at(payload(30, 0), start).unwrap();
        assert!(buffer.push_at(payload(32, 0), start).unwrap().is_empty());
        assert!(buffer.push_at(payload(33, 0), start).unwrap().is_empty());
        // The bound trips at 34, but the gap at 31 is due by then.
        assert_eq!(
            sequences(&buffer.push_at(payload(34, 0), start + ms(10)).unwrap()),
            vec![32, 33, 34]
        );
        assert_eq!(buffer.skipped_packets(), 1);
    }

    #[test]
    fn ordered_with_deadline_skips_the_oldest_gap_at_its_bound() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::with_deadline(2, Duration::from_secs(1))
            .with_startup_hold(Duration::ZERO);
        assert_eq!(buffer.overflow_policy(), OverflowPolicy::SkipOldestGap);
        buffer.push_at(payload(30, 0), start).unwrap();
        assert!(buffer.push_at(payload(32, 0), start).unwrap().is_empty());
        assert!(buffer.push_at(payload(34, 0), start).unwrap().is_empty());
        // Three held: the gap at 31 goes, 32 is released; 33 still waits.
        assert_eq!(
            sequences(&buffer.push_at(payload(35, 0), start).unwrap()),
            vec![32]
        );
        assert_eq!(buffer.pending_len(), 2);
        assert_eq!(buffer.gaps_skipped(), 1);
        for sequence in 36..1_000 {
            buffer.push_at(payload(sequence, 0), start).unwrap();
            assert!(buffer.pending_len() <= 2);
        }
        assert_eq!(buffer.skipped_packets(), 2);
    }

    #[test]
    fn ordered_flush_all_releases_in_order() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::new(8);
        buffer.push_at(payload(1, 0), start).unwrap();
        for sequence in [5, 3, 4, 8] {
            assert!(buffer
                .push_at(payload(sequence, 0), start)
                .unwrap()
                .is_empty());
        }
        assert_eq!(buffer.next_deadline(), None);
        assert_eq!(sequences(&buffer.flush_all()), vec![3, 4, 5, 8]);
        assert_eq!(buffer.skipped_packets(), 3);
        assert_eq!(buffer.gaps_skipped(), 2);
        assert_eq!(buffer.pending_len(), 0);
        assert_eq!(buffer.next_sequence(), Some(9));
    }

    #[test]
    fn ordered_duplicates_are_counted_and_dropped() {
        let start = Instant::now();
        let mut buffer = OrderedPayloadBuffer::new(8);
        buffer.push_at(payload(1, 0), start).unwrap();
        let mut out = Vec::new();
        assert_eq!(
            buffer.push_into(payload(3, 0), start, &mut out),
            Ok(OrderedPush::Held)
        );
        assert_eq!(
            buffer.push_into(payload(3, 0), start, &mut out),
            Ok(OrderedPush::Duplicate)
        );
        let mut flagged = payload(2, 0);
        flagged.duplicate = true;
        assert_eq!(
            buffer.push_into(flagged, start, &mut out),
            Ok(OrderedPush::Duplicate)
        );
        assert_eq!(buffer.stats().duplicates, 2);
        assert!(out.is_empty());
    }

    /// Every payload the buffer accepts comes out once, in strictly
    /// increasing extended order, and the skipped count fills the gaps.
    #[test]
    fn ordered_random_streams_keep_the_invariants() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..20u32 {
            let start = Instant::now();
            let mut buffer = if round % 2 == 0 {
                OrderedPayloadBuffer::with_deadline(64, Duration::from_millis(20))
            } else {
                OrderedPayloadBuffer::with_reorder_delay(4_096, Duration::from_millis(20))
            };
            let base = u32::MAX - 500 + round * 7;
            let mut out = Vec::new();
            let mut accepted = 0u64;
            let mut late = 0u64;
            let mut repairs: Vec<(u64, u32)> = Vec::new();
            for step in 0..3_000u64 {
                let now = start + Duration::from_micros(step * 100);
                let sequence = base.wrapping_add(step as u32);
                let roll = rand() % 100;
                if roll < 5 {
                    // Lost; repaired 2-40 ms later, or never.
                    if rand() % 4 != 0 {
                        repairs.push((step + 20 + rand() % 380, sequence));
                    }
                } else {
                    match buffer.push_into(payload(sequence, 0), now, &mut out) {
                        Ok(OrderedPush::Released | OrderedPush::Held) => accepted += 1,
                        Ok(OrderedPush::Late) => late += 1,
                        Ok(OrderedPush::Duplicate) => {}
                        Err(error) => panic!("{error}"),
                    }
                }
                repairs.sort_unstable();
                while repairs.first().is_some_and(|&(due, _)| due <= step) {
                    let (_, repaired) = repairs.remove(0);
                    match buffer.push_into(payload(repaired, 0), now, &mut out) {
                        Ok(OrderedPush::Released | OrderedPush::Held) => accepted += 1,
                        Ok(OrderedPush::Late) => late += 1,
                        Ok(OrderedPush::Duplicate) => {}
                        Err(error) => panic!("{error}"),
                    }
                }
                if step % 10 == 0 {
                    buffer.release_expired_into(now, &mut out);
                }
            }
            buffer.flush_all_into(&mut out);
            let stats = buffer.stats();
            assert_eq!(out.len() as u64, accepted);
            assert_eq!(stats.released, accepted);
            assert_eq!(stats.late_dropped, late);
            let first = u64::from(out[0].sequence);
            let mut previous = first;
            for released in &out[1..] {
                let distance = released.sequence.wrapping_sub(previous as u32);
                assert!((1..1 << 31).contains(&distance));
                previous += u64::from(distance);
            }
            assert_eq!(
                previous - first + 1,
                out.len() as u64 + stats.packets_skipped
            );
        }
    }

    fn schedule(initial: u64, max_retries: u32) -> NackSchedule {
        NackSchedule {
            initial_delay: ms(initial),
            repeat_delay: ms(20),
            max_retries,
            min_time_left: Duration::ZERO,
        }
    }

    fn take(
        tracker: &mut MissingTracker,
        now: Instant,
        plan: &NackSchedule,
        limit: usize,
    ) -> Vec<u32> {
        let mut out = Vec::new();
        tracker.take_due_nacks(now, plan, limit, &mut out);
        tracker.check_invariants();
        out
    }

    #[test]
    fn backoff_doubles_the_repeat_delay_per_attempt() {
        let repeat = NackRepeat {
            delay: ms(5),
            backoff: true,
            copy_gap: None,
        };
        assert_eq!(repeat.after(1), ms(5));
        assert_eq!(repeat.after(2), ms(10));
        assert_eq!(repeat.after(4), ms(40));
        assert_eq!(NackRepeat::fixed(ms(5)).after(4), ms(5));

        let t0 = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(10));
        tracker.observe_at(0, t0);
        tracker.observe_at(2, t0);
        let plan = schedule(0, 20);
        let mut at = t0;
        let mut gaps = Vec::new();
        for _ in 0..4 {
            assert_eq!(take(&mut tracker, at, &plan, 8), vec![1]);
            tracker.commit_nacks_with(&[1], at, repeat);
            tracker.check_invariants();
            let next = tracker.next_nack_at().unwrap();
            gaps.push(next - at);
            at = next;
        }
        assert_eq!(gaps, vec![ms(5), ms(10), ms(20), ms(40)]);
    }

    #[test]
    fn nack_copies_are_due_once_and_do_not_count_as_attempts() {
        let t0 = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(10));
        tracker.observe_at(0, t0);
        tracker.observe_at(3, t0);
        let plan = schedule(0, 20);
        assert_eq!(take(&mut tracker, t0, &plan, 8), vec![1, 2]);
        let repeat = NackRepeat {
            delay: ms(20),
            backoff: false,
            copy_gap: Some(ms(2)),
        };
        tracker.commit_nacks_with(&[1, 2], t0, repeat);
        assert_eq!(tracker.next_nack_at(), Some(t0 + ms(2)));
        let mut copies = Vec::new();
        tracker.take_due_copies(t0 + ms(1), 8, &mut copies);
        assert!(copies.is_empty());
        // Hole 2 is recovered before its copy is due: only 1 is copied.
        tracker.observe_at(2, t0 + ms(1));
        tracker.take_due_copies(t0 + ms(2), 8, &mut copies);
        assert_eq!(copies, vec![1]);
        tracker.check_invariants();
        assert_eq!(tracker.hole(1).unwrap().nack_count, 1);
        assert_eq!(tracker.hole(1).unwrap().next_nack_at, Some(t0 + ms(20)));
        copies.clear();
        tracker.take_due_copies(t0 + ms(3), 8, &mut copies);
        assert!(copies.is_empty(), "a copy is sent once");
        assert_eq!(tracker.next_nack_at(), Some(t0 + ms(20)));
    }

    #[test]
    fn tracker_allocates_nothing_until_the_first_packet() {
        let mut tracker = MissingTracker::with_limits(1 << 20, Duration::from_secs(1));
        assert_eq!(tracker.capacity(), 1 << 20);
        assert!(tracker.seen.is_empty());
        tracker.observe_at(5, Instant::now());
        assert_eq!(tracker.seen.len(), 1 << 20);
    }

    #[test]
    fn growing_the_ring_keeps_what_it_knew() {
        let now = Instant::now();
        let mut tracker = MissingTracker::with_limits(8, Duration::from_secs(1));
        assert!(!tracker.grow_capacity(4));
        for sequence in (0..40).filter(|sequence| *sequence != 37 && *sequence != 20) {
            tracker.observe_at(sequence, now);
        }
        // 37 and 20 are holes; 36 was seen; 3 is long forgotten.
        assert!(tracker.grow_capacity(40));
        assert_eq!(tracker.capacity(), 64);
        tracker.check_invariants();
        assert!(tracker.observe_at(36, now).duplicate);
        assert!(tracker.observe_at(37, now).recovered);
        assert!(tracker.observe_at(20, now).recovered);
        // Behind the old ring: refused as before the growth.
        assert!(tracker.observe_at(3, now).duplicate);
        // A late arrival inside the old reach that was not seen stays late.
        let mut tracker = MissingTracker::with_limits(8, Duration::from_millis(1));
        for sequence in (0..40).filter(|sequence| *sequence != 37) {
            tracker.observe_at(sequence, now);
        }
        let later = now + Duration::from_millis(5);
        tracker.observe_at(40, later); // 37 expires
        assert!(tracker.grow_capacity(64));
        let late = tracker.observe_at(37, later);
        assert!(!late.duplicate && !late.recovered);
        assert!(tracker.observe_at(37, later).duplicate);
        // Growing before the first packet only changes the size.
        let mut fresh = MissingTracker::with_limits(8, Duration::from_secs(1));
        assert!(fresh.grow_capacity(1_000));
        assert_eq!(fresh.capacity(), 1_024);
        fresh.observe_at(5, now);
        assert!(fresh.observe_at(5, now).duplicate);
    }

    #[test]
    fn a_burst_larger_than_the_ring_keeps_every_hole() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(8, Duration::from_secs(1));
        tracker.observe_at(10, start);
        assert_eq!(
            tracker.observe_at(30, start).newly_missing,
            (11..30).collect::<Vec<_>>()
        );
        assert_eq!(
            tracker.observe_at(40, start).newly_missing,
            (31..40).collect::<Vec<_>>()
        );
        assert_eq!(tracker.missing_len(), 28);
        // Slot collisions (11 and 19 share a slot of the 8-entry ring) no
        // longer drop holes.
        assert!(tracker.observe_at(11, start).recovered);
        assert!(tracker.observe_at(19, start).recovered);
        assert!(tracker.observe_at(35, start).recovered);
        assert_eq!(tracker.missing_len(), 25);
        assert_eq!(
            tracker.missing_sequences().collect::<Vec<_>>(),
            (12..19)
                .chain(20..30)
                .chain(31..35)
                .chain(36..40)
                .collect::<Vec<_>>()
        );
        assert_eq!(tracker.counters().holes_opened, 28);
        assert_eq!(tracker.counters().holes_recovered, 3);
        tracker.check_invariants();
    }

    #[test]
    fn a_full_16_bit_gap_is_tracked_and_the_horizon_is_counted() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(1024, Duration::from_secs(1));
        tracker.observe_at(0, start);
        let observation = tracker.observe_at(MAX_TRACKED_HOLE_DISTANCE + 1, start);
        assert_eq!(
            observation.newly_missing.len(),
            MAX_TRACKED_HOLE_DISTANCE as usize
        );
        assert_eq!(tracker.counters().holes_unaddressable, 0);
        // The next packet pushes the oldest hole past the 16-bit horizon.
        tracker.observe_at(MAX_TRACKED_HOLE_DISTANCE + 2, start);
        assert_eq!(tracker.counters().holes_unaddressable, 1);
        assert_eq!(
            tracker.missing_len(),
            MAX_TRACKED_HOLE_DISTANCE as usize - 1
        );
        assert_eq!(tracker.missing_sequences().next(), Some(2));
        // A repair for the far end of the horizon is still recognised.
        assert!(tracker.observe_at(2, start).recovered);
        tracker.check_invariants();
    }

    /// A stream whose first sequence seen is 1..=16 is taken to start at 0:
    /// the packets before it are holes, requested like any other.
    #[test]
    fn startup_window_takes_a_low_first_sequence_as_numbered_from_zero() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(1_024, ms(1_000));
        tracker.set_startup_window(ms(25));
        let first = tracker.observe_at(3, start);
        assert_eq!(first.newly_missing, vec![0, 1, 2]);
        tracker.check_invariants();
        assert_eq!(tracker.counters().startup_holes, 3);
        let plan = schedule(5, 10);
        assert!(take(&mut tracker, start + ms(4), &plan, 64).is_empty());
        let due = take(&mut tracker, start + ms(15), &plan, 64);
        assert_eq!(due, vec![0, 1, 2]);
        tracker.commit_nacks(&due, start + ms(15), ms(20));
        tracker.check_invariants();
        // A later hole goes behind them; repairs close them.
        assert_eq!(tracker.observe_at(5, start + ms(16)).newly_missing, vec![4]);
        assert!(tracker.observe_at(1, start + ms(270)).recovered);
        assert_eq!(
            tracker.hole(1).map(|hole| hole.status),
            Some(HoleStatus::Recovered)
        );
        assert_eq!(
            tracker.missing_sequences().collect::<Vec<_>>(),
            vec![0, 2, 4]
        );
        tracker.check_invariants();

        // Off (the default): nothing before the first packet.
        let mut tracker = MissingTracker::with_limits(1_024, ms(1_000));
        assert!(tracker.observe_at(3, start).newly_missing.is_empty());
        let late = tracker.observe_at(1, start + ms(1));
        assert!(!late.duplicate && !late.recovered);
        assert_eq!(tracker.counters().late_packets, 1);
        assert_eq!(tracker.missing_len(), 0);
    }

    /// While the startup window is open, a packet below the start becomes
    /// the new start and the sequences in between are holes; after the
    /// window, or too far below, it is late as before.
    #[test]
    fn startup_window_takes_packets_below_the_first_as_the_new_start() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(4_096, ms(1_000));
        tracker.set_startup_window(ms(25));
        assert!(tracker.observe_at(500, start).newly_missing.is_empty());
        assert_eq!(tracker.observe_at(502, start).newly_missing, vec![501]);
        // A retry-marked copy of the first packet, 10 below.
        let below = tracker.observe_at(490, start + ms(12));
        assert!(!below.duplicate && !below.recovered);
        assert_eq!(below.newly_missing, (491..500).collect::<Vec<_>>());
        tracker.check_invariants();
        // Arrivals in between close holes; a copy of 490 is a duplicate.
        assert!(tracker.observe_at(495, start + ms(13)).recovered);
        assert!(tracker.observe_at(490, start + ms(13)).duplicate);
        // Within the zero-start reach: back to 0.
        let low = tracker.observe_at(7, start + ms(14));
        assert_eq!(low.newly_missing.len(), 490 - 1);
        assert_eq!(low.newly_missing.first(), Some(&0));
        assert!(!low.newly_missing.contains(&7));
        tracker.check_invariants();
        let counters = tracker.counters();
        assert_eq!(counters.startup_packets, 2);
        assert_eq!(counters.startup_holes, 9 + 489);
        assert_eq!(counters.late_packets, 0);
        // They are requested oldest first, after the first-NACK delay.
        let plan = schedule(5, 10);
        let due = take(&mut tracker, start + ms(40), &plan, 1_024);
        assert_eq!(due.len(), 489 + 8 + 1);
        assert_eq!(due[..4], [0, 1, 2, 3]);

        // After the window: late, as before.
        let mut tracker = MissingTracker::with_limits(4_096, ms(1_000));
        tracker.set_startup_window(ms(25));
        tracker.observe_at(500, start);
        let late = tracker.observe_at(490, start + ms(25));
        assert!(late.newly_missing.is_empty());
        assert_eq!(tracker.counters().late_packets, 1);
        // Too far below: late.
        let mut tracker = MissingTracker::with_limits(4_096, ms(1_000));
        tracker.set_startup_window(ms(25));
        tracker.observe_at(5_000, start);
        let late = tracker.observe_at(5_000 - STARTUP_REACH - 1, start + ms(1));
        assert!(late.newly_missing.is_empty());
        assert_eq!(tracker.counters().late_packets, 1);
        // A reset (new sender) opens the window again.
        tracker.reset();
        assert_eq!(
            tracker.observe_at(2, start + ms(100)).newly_missing,
            vec![0, 1]
        );
        tracker.check_invariants();
    }

    #[test]
    fn a_late_packet_after_expiry_is_neither_duplicate_nor_recovered() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, ms(100));
        tracker.observe_at(1, start);
        assert_eq!(tracker.observe_at(3, start).newly_missing, vec![2]);
        tracker.observe_at(4, start + ms(101));
        assert_eq!(tracker.missing_len(), 0);
        assert_eq!(tracker.counters().holes_expired, 1);

        let late = tracker.observe_at(2, start + ms(102));
        assert!(!late.duplicate);
        assert!(!late.recovered);
        assert_eq!(tracker.counters().late_packets, 1);
        assert!(tracker.observe_at(2, start + ms(103)).duplicate);
        assert!(tracker.observe_at(4, start + ms(103)).duplicate);
        tracker.check_invariants();
    }

    #[test]
    fn take_due_nacks_is_oldest_first_and_respects_the_limit() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(4096, Duration::from_secs(1));
        // 1000 isolated holes: 1, 3, 5, ..., 1999.
        for sequence in (0..=2000).step_by(2) {
            tracker.observe_at(sequence, start);
        }
        assert_eq!(tracker.missing_len(), 1000);
        let plan = schedule(15, 20);
        assert!(take(&mut tracker, start + ms(14), &plan, 200).is_empty());

        let now = start + ms(15);
        let mut all = Vec::new();
        for _ in 0..5 {
            let batch = take(&mut tracker, now, &plan, 200);
            assert_eq!(batch.len(), 200);
            assert!(batch.windows(2).all(|pair| pair[0] < pair[1]));
            if let Some(&last) = all.last() {
                assert!(batch[0] > last);
            }
            tracker.commit_nacks(&batch, now, ms(20));
            tracker.check_invariants();
            all.extend(batch);
        }
        assert_eq!(all, (1..2000).step_by(2).collect::<Vec<_>>());
        assert!(take(&mut tracker, now, &plan, 200).is_empty());
    }

    #[test]
    fn only_committed_holes_count_as_requested() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(1));
        tracker.observe_at(0, start);
        tracker.observe_at(11, start);
        let plan = schedule(0, 20);
        let due = take(&mut tracker, start, &plan, usize::MAX);
        assert_eq!(due, (1..11).collect::<Vec<_>>());

        tracker.commit_nacks(&due[..4], start, ms(20));
        tracker.check_invariants();
        for sequence in 1..5 {
            let hole = tracker.hole(sequence).unwrap();
            assert_eq!(hole.nack_count, 1);
            assert_eq!(hole.last_nack_at, Some(start));
            assert_eq!(hole.next_nack_at, Some(start + ms(20)));
        }
        for sequence in 5..11 {
            let hole = tracker.hole(sequence).unwrap();
            assert_eq!(hole.nack_count, 0);
            assert_eq!(hole.status, HoleStatus::Fresh);
        }
        // Not committed: still due, at the same instant.
        assert_eq!(
            take(&mut tracker, start, &plan, usize::MAX),
            (5..11).collect::<Vec<_>>()
        );
    }

    #[test]
    fn deferred_holes_stay_due_from_the_deferral_instant() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(1));
        tracker.observe_at(0, start);
        tracker.observe_at(4, start);
        let plan = schedule(15, 20);
        let now = start + ms(15);
        let due = take(&mut tracker, now, &plan, usize::MAX);
        assert_eq!(due, vec![1, 2, 3]);
        tracker.defer_nacks(&due, now + ms(100));
        tracker.check_invariants();
        assert_eq!(tracker.next_nack_at(), Some(now + ms(100)));
        assert!(take(&mut tracker, now + ms(99), &plan, usize::MAX).is_empty());
        assert_eq!(
            take(&mut tracker, now + ms(100), &plan, usize::MAX),
            vec![1, 2, 3]
        );
        assert_eq!(tracker.hole(2).unwrap().nack_count, 0);
    }

    #[test]
    fn taken_holes_that_are_neither_committed_nor_deferred_come_back() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(1));
        tracker.observe_at(0, start);
        tracker.observe_at(2, start);
        let plan = schedule(0, 20);
        let due = take(&mut tracker, start, &plan, usize::MAX);
        tracker.commit_nacks(&due, start, ms(20));
        let later = start + ms(20);
        assert_eq!(take(&mut tracker, later, &plan, usize::MAX), vec![1]);
        assert_eq!(tracker.hole(1).unwrap().status, HoleStatus::Taken);
        // The caller dropped the batch: the hole is due again.
        assert_eq!(take(&mut tracker, later, &plan, usize::MAX), vec![1]);
        assert_eq!(tracker.hole(1).unwrap().nack_count, 1);
    }

    #[test]
    fn repeats_follow_the_commit_time_delay_and_stop_at_max_retries() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(1));
        tracker.observe_at(0, start);
        tracker.observe_at(2, start);
        let plan = schedule(15, 2);
        assert_eq!(tracker.next_nack_at(), Some(start + ms(15)));

        let first = start + ms(15);
        assert_eq!(take(&mut tracker, first, &plan, usize::MAX), vec![1]);
        tracker.commit_nacks(&[1], first, ms(30));
        assert_eq!(tracker.next_nack_at(), Some(first + ms(30)));
        assert!(take(&mut tracker, first + ms(29), &plan, usize::MAX).is_empty());

        let second = first + ms(30);
        assert_eq!(take(&mut tracker, second, &plan, usize::MAX), vec![1]);
        tracker.commit_nacks(&[1], second, ms(10));
        assert_eq!(tracker.hole(1).unwrap().nack_count, 2);
        assert_eq!(tracker.hole(1).unwrap().last_nack_at, Some(second));

        assert!(take(&mut tracker, second + ms(10), &plan, usize::MAX).is_empty());
        assert_eq!(tracker.counters().retries_exhausted, 1);
        assert_eq!(tracker.hole(1).unwrap().status, HoleStatus::Abandoned);
        assert_eq!(tracker.missing_len(), 1);
        assert_eq!(tracker.next_nack_at(), None);

        // An abandoned hole can still be repaired, and the repair reports
        // what an RTT estimator needs.
        let arrival = tracker.observe_at(1, second + ms(12));
        assert!(arrival.recovered);
        assert_eq!(
            tracker.last_recovered(),
            Some(RecoveredHole {
                sequence: 1,
                first_missing_at: start,
                first_nack_at: Some(start + ms(15)),
                last_nack_at: Some(second),
                nack_count: 2,
                recovered_at: second + ms(12),
            })
        );
        tracker.check_invariants();
    }

    #[test]
    fn holes_too_close_to_their_deadline_are_skipped_and_counted() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, ms(100));
        tracker.observe_at(0, start);
        tracker.observe_at(2, start);
        tracker.observe_at(4, start + ms(40));
        let plan = NackSchedule {
            min_time_left: ms(50),
            ..schedule(15, 20)
        };
        // Hole 1 was detected at +0 (deadline +100) and hole 3 at +40
        // (deadline +140): at +60 only hole 3 has 50 ms left.
        assert_eq!(
            take(&mut tracker, start + ms(60), &plan, usize::MAX),
            vec![3]
        );
        assert_eq!(tracker.counters().nack_too_late, 1);
        assert_eq!(tracker.hole(1).unwrap().status, HoleStatus::Abandoned);
        assert_eq!(tracker.missing_len(), 2);
        assert!(tracker.observe_at(1, start + ms(61)).recovered);
    }

    #[test]
    fn next_nack_at_is_idle_or_in_the_future_after_a_pass() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(1));
        tracker.set_initial_nack_delay(ms(15));
        assert_eq!(tracker.next_nack_at(), None);
        tracker.observe_at(0, start);
        tracker.observe_at(1, start);
        assert_eq!(tracker.next_nack_at(), None);
        tracker.observe_at(5, start + ms(3));
        assert_eq!(tracker.next_nack_at(), Some(start + ms(18)));
        let now = start + ms(18);
        let due = take(&mut tracker, now, &schedule(15, 20), usize::MAX);
        tracker.commit_nacks(&due, now, ms(20));
        assert!(tracker.next_nack_at().unwrap() > now);
        for sequence in 2..5 {
            tracker.observe_at(sequence, now + ms(1));
        }
        // The stale heap entries may make the hint early, never late; one
        // pass clears them.
        assert!(take(&mut tracker, now + ms(20), &schedule(15, 20), usize::MAX).is_empty());
        assert_eq!(tracker.next_nack_at(), None);
    }

    #[test]
    fn holes_and_schedule_cross_the_u32_rollover() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(16, Duration::from_secs(1));
        tracker.observe_at(u32::MAX - 3, start);
        assert_eq!(
            tracker.observe_at(2, start).newly_missing,
            vec![u32::MAX - 2, u32::MAX - 1, u32::MAX, 0, 1]
        );
        let plan = schedule(0, 20);
        let due = take(&mut tracker, start, &plan, 3);
        assert_eq!(due, vec![u32::MAX - 2, u32::MAX - 1, u32::MAX]);
        tracker.commit_nacks(&due, start, ms(20));
        assert_eq!(take(&mut tracker, start, &plan, 3), vec![0, 1]);
        tracker.commit_nacks(&[0, 1], start, ms(20));
        assert!(tracker.observe_at(u32::MAX, start).recovered);
        assert!(tracker.observe_at(0, start).recovered);
        assert_eq!(
            take(&mut tracker, start + ms(20), &plan, usize::MAX),
            vec![u32::MAX - 2, u32::MAX - 1, 1]
        );
        assert!(tracker.observe_at(0, start).duplicate);
        tracker.check_invariants();
    }

    #[test]
    fn nacks_due_wrapper_keeps_its_historical_contract() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(1));
        tracker.observe_at(0, start);
        tracker.observe_at(4, start);
        assert!(tracker
            .nacks_due(start + ms(14), ms(15), ms(20), 6, 20)
            .is_empty());
        let now = start + ms(15);
        assert_eq!(tracker.nacks_due(now, ms(15), ms(20), 6, 20), vec![3, 2, 1]);
        assert!(tracker
            .nacks_due(now + ms(19), ms(15), ms(20), 6, 20)
            .is_empty());
        assert_eq!(
            tracker.nacks_due(now + ms(20), ms(15), ms(20), 6, 20),
            vec![3, 2, 1]
        );
        assert_eq!(tracker.hole(1).unwrap().nack_count, 2);
    }

    #[test]
    fn reset_and_reconfigure_count_discarded_holes() {
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(64, Duration::from_secs(1));
        tracker.observe_at(100, start);
        tracker.observe_at(104, start);
        tracker.reset();
        assert_eq!(tracker.counters().holes_reset, 3);
        assert_eq!(tracker.missing_len(), 0);
        // After a reset the ring is re-armed around the new first sequence.
        assert!(!tracker.observe_at(7, start).duplicate);
        assert!(!tracker.observe_at(5, start).duplicate);
        tracker.observe_at(9, start);
        tracker.reconfigure(128, ms(50));
        assert_eq!(tracker.counters().holes_reset, 4);
        assert_eq!(tracker.capacity(), 128);
        assert_eq!(tracker.recovery_age(), ms(50));
        tracker.check_invariants();
    }

    /// Deterministic model check: a seeded stream with loss, bursts,
    /// reordering and duplicates, starting just below the u32 rollover, is
    /// compared with a plain set-based model of the same rules.
    #[test]
    fn tracker_matches_a_set_model_under_loss_reorder_and_duplicates() {
        use std::collections::{BTreeSet, HashSet};
        let start = Instant::now();
        let mut tracker = MissingTracker::with_limits(1 << 16, Duration::from_secs(3600));
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = u32::MAX - 5_000;
        let mut arrivals = Vec::new();
        let mut held = Vec::new();
        for offset in 0..20_000_u32 {
            let roll = next() % 1000;
            if roll < 30 {
                held.push(offset);
            } else if roll < 35 {
                continue;
            } else {
                arrivals.push(offset);
                if roll >= 990 {
                    arrivals.push(offset);
                }
            }
            if next() % 64 == 0 {
                arrivals.append(&mut held);
            }
        }
        arrivals.append(&mut held);

        let mut highest: Option<u32> = None;
        let mut missing = BTreeSet::new();
        let mut seen = HashSet::new();
        for (step, offset) in arrivals.into_iter().enumerate() {
            let sequence = base.wrapping_add(offset);
            let now = start + Duration::from_micros(step as u64);
            let got = tracker.observe_at(sequence, now);
            let mut newly = Vec::new();
            let (duplicate, recovered);
            if highest.map_or(true, |high| offset > high) {
                if let Some(high) = highest {
                    for gap in high + 1..offset {
                        missing.insert(gap);
                        newly.push(base.wrapping_add(gap));
                    }
                }
                highest = Some(offset);
                duplicate = false;
                recovered = false;
            } else if missing.remove(&offset) {
                duplicate = false;
                recovered = true;
            } else {
                duplicate = seen.contains(&offset);
                recovered = false;
            }
            seen.insert(offset);
            assert_eq!(got.duplicate, duplicate, "duplicate at {offset}");
            assert_eq!(got.recovered, recovered, "recovered at {offset}");
            assert_eq!(got.newly_missing, newly, "newly missing at {offset}");
            assert_eq!(tracker.missing_len(), missing.len());
            if step % 997 == 0 {
                assert_eq!(
                    tracker.missing_sequences().collect::<Vec<_>>(),
                    missing
                        .iter()
                        .map(|gap| base.wrapping_add(*gap))
                        .collect::<Vec<_>>()
                );
                tracker.check_invariants();
            }
        }
        assert_eq!(tracker.counters().late_packets, 0);
    }
}
