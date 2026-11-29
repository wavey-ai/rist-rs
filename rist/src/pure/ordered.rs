use std::collections::{hash_map::Entry, HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rist_core::advanced::AdvancedFlowId;
use rist_core::recovery::{OrderedPayloadBuffer, OrderedRelease};
use rist_core::OrderedPayloadBufferError;
use rist_mio::{
    PairMergeMetadata, ReceiveBufferState, ReceivePeerId, ReceiverPlayoutConfig, WireOrderInput,
    WireReceivePath,
};

use super::{pacer, pairing::OrderedPairMerge, playout, Error, ReceivedPayload, Receiver, Result};
use super::{TimingMode, VirtualPorts};

mod background;
mod fifo;
pub use background::{BackgroundReceiver, BackgroundReceiverBuilder};
pub use fifo::FifoReceiver;

const DIRECT_RECEIVE_BATCH: usize = 64;

/// The framing and sequence width that delivered a media block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiveFraming {
    Simple,
    Main,
    AdvancedDirect,
}

/// Origin of a packet's base timestamp. Correlated wall time is stored separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveTimestampClock {
    /// The raw 90 kHz RTP phase, expressed in NTP fixed-point units.
    Rtp,
    /// Source time reconstructed from the native Direct clock.
    AdvancedSource,
    /// Local arrival time on the receiver's monotonic timeline.
    Arrival,
}

/// A base packet timestamp in 64-bit NTP fixed-point units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveTimestamp {
    pub value: u64,
    pub clock: ReceiveTimestampClock,
}

/// Ordering events attached to a block when it is released.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiveFlags {
    /// At least one preceding wire sequence was skipped.
    pub discontinuity: bool,
    /// First output after the sequence queue starts or reanchors.
    pub flow_buffer_start: bool,
    /// The output FIFO dropped a block for this sequence stream while full.
    pub overflow: bool,
}

/// An ordered receive block and its delivering packet's metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedBlock {
    pub payload: ReceivedPayload,
    pub metadata: ReceiveBlockMetadata,
    pub flags: ReceiveFlags,
}

/// A complete merged block inherits the even half's metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveBlockMetadata {
    pub path: WireReceivePath,
    /// The physical peer that delivered this block.
    pub peer_id: Option<ReceivePeerId>,
    pub framing: ReceiveFraming,
    /// Receive flow ID at delivery. With a validated Advanced Direct Type 8
    /// association, this is the inner RTCP flow ID.
    pub flow_id: u32,
    /// SSRC of the delivering packet with the low bit cleared.
    pub wire_ssrc: u32,
    /// Optional Flow ID extension carried by the Advanced Direct header.
    pub advanced_flow_id: Option<AdvancedFlowId>,
    /// Main virtual ports, effective Direct ports, or the UDP ports in Simple.
    pub virtual_ports: Option<VirtualPorts>,
    /// The 16- or 32-bit sequence received on the wire.
    pub wire_sequence: u32,
    /// The wire sequence as reported by librist, halved for a merged pair.
    pub sequence: u64,
    pub timestamp: ReceiveTimestamp,
    /// Correlated capture wall time for realtime playout, when available.
    pub capture_ntp: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SequenceSource {
    Main { epoch: u64, bonded: bool },
    Bond(u64),
    Session(u64),
    Path(SocketAddr, SocketAddr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SequenceStream {
    source: SequenceSource,
    fallback_flow_id: Option<u32>,
    framing: ReceiveFraming,
}

impl SequenceStream {
    fn new(input: &WireOrderInput, simple: bool) -> Self {
        let uses_main_epoch = !simple && input.receive_epoch != 0;
        Self {
            source: if uses_main_epoch {
                SequenceSource::Main {
                    epoch: input.receive_epoch,
                    bonded: input.path.bonded,
                }
            } else if input.path.bonded {
                SequenceSource::Bond(input.receive_epoch)
            } else if input.receive_epoch != 0 {
                SequenceSource::Session(input.receive_epoch)
            } else {
                SequenceSource::Path(input.path.local, input.path.remote)
            },
            fallback_flow_id: (!uses_main_epoch).then_some(input.logical_flow_id),
            framing: if input.advanced_media.is_some() {
                ReceiveFraming::AdvancedDirect
            } else if simple {
                ReceiveFraming::Simple
            } else {
                ReceiveFraming::Main
            },
        }
    }

    fn flow_id(self, receiver: &Receiver) -> Option<u32> {
        match (self.source, receiver) {
            (SequenceSource::Main { epoch, bonded }, Receiver::Main(receiver)) => {
                if self.framing == ReceiveFraming::AdvancedDirect {
                    receiver.reported_receive_flow_id_for_epoch(epoch, bonded)
                } else {
                    receiver.receive_flow_id_for_epoch(epoch, bonded)
                }
            }
            _ => self.fallback_flow_id,
        }
    }

    fn transport_activity(self, receiver: &Receiver) -> Option<bool> {
        matches!(self.source, SequenceSource::Main { .. }).then(|| self.flow_id(receiver).is_some())
    }

    fn is_active(self, receiver: &Receiver) -> bool {
        self.transport_activity(receiver).unwrap_or(true)
    }

    fn buffer_state(
        self,
        receiver: &Receiver,
        path: WireReceivePath,
        now: Instant,
    ) -> Option<ReceiveBufferState> {
        match (self.source, receiver) {
            (SequenceSource::Main { epoch, .. }, Receiver::Main(receiver)) => {
                receiver.negotiated_playout_buffer_state(path, epoch, now)
            }
            (SequenceSource::Bond(epoch), Receiver::Simple(receiver)) => {
                receiver.bonded_playout_buffer_state(self.fallback_flow_id?, epoch)
            }
            (SequenceSource::Session(epoch), Receiver::Simple(receiver)) => {
                receiver.source_playout_buffer_state(path, self.fallback_flow_id?, epoch)
            }
            (SequenceSource::Path(..), Receiver::Simple(receiver)) => {
                receiver.source_playout_buffer_state(path, self.fallback_flow_id?, 0)
            }
            _ => None,
        }
    }

    fn has_live_output(self, receiver: &Receiver, streams: &HashMap<Self, Stream>) -> bool {
        self.live_output_flow_id(receiver, streams).is_some()
    }

    fn live_output_flow_id(
        self,
        receiver: &Receiver,
        streams: &HashMap<Self, Stream>,
    ) -> Option<u32> {
        self.flow_id(receiver).filter(|_| {
            matches!(self.source, SequenceSource::Main { .. }) || streams.contains_key(&self)
        })
    }
}

type HeldMetadata = (ReceiveBlockMetadata, Option<PairMergeMetadata>);

struct ReadyBlock {
    stream: SequenceStream,
    at: Instant,
    block: ReceivedBlock,
}

impl ReadyBlock {
    fn is_active(&self, receiver: &Receiver, streams: &HashMap<SequenceStream, Stream>) -> bool {
        self.stream.has_live_output(receiver, streams)
    }
}

struct Stream {
    ordering: OrderedPayloadBuffer,
    metadata: HashMap<u32, HeldMetadata>,
    pairing: OrderedPairMerge,
    clocks: playout::RtpClocks,
    path: WireReceivePath,
    last_packet_at: Instant,
    timing_mode: TimingMode,
    transport_reanchor_armed: bool,
}

impl Stream {
    fn new(
        capacity: usize,
        reorder_delay: Duration,
        startup_hold: Duration,
        path: WireReceivePath,
        now: Instant,
    ) -> Self {
        let ordering = OrderedPayloadBuffer::with_reorder_delay(capacity, reorder_delay)
            .with_startup_hold(startup_hold);
        Self {
            ordering,
            metadata: HashMap::new(),
            pairing: OrderedPairMerge::default(),
            clocks: playout::RtpClocks::default(),
            path,
            last_packet_at: now,
            timing_mode: TimingMode::Source,
            transport_reanchor_armed: false,
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.ordering
            .next_deadline()
            .into_iter()
            .chain(self.pairing.next_deadline())
            .min()
    }

    fn pending_len(&self) -> usize {
        self.ordering.pending_len() + usize::from(self.pairing.is_waiting())
    }

    fn enqueue_released(
        &mut self,
        key: SequenceStream,
        now: Instant,
        released: &mut Vec<OrderedRelease>,
        ready: &mut VecDeque<ReadyBlock>,
    ) {
        for sequence in self.ordering.stale_discards() {
            self.metadata.remove(sequence);
        }
        for release in released.drain(..) {
            let (metadata, pair) = self
                .metadata
                .remove(&release.payload.sequence)
                .expect("every retained packet carries its own metadata");
            let block = ReceivedBlock {
                payload: release.payload,
                metadata,
                flags: ReceiveFlags {
                    discontinuity: release.discontinuity,
                    flow_buffer_start: release.flow_buffer_start,
                    overflow: false,
                },
            };
            ready.extend(
                self.pairing
                    .push_ordered(block, pair)
                    .into_iter()
                    .flatten()
                    .map(|block| ReadyBlock {
                        stream: key,
                        at: now,
                        block,
                    }),
            );
        }
        if let Some(block) = self.pairing.release_expired(now) {
            ready.push_back(ReadyBlock {
                stream: key,
                at: now,
                block,
            });
        }
    }
}

/// Deadline-aware ordered adapter for a pure packet receiver.
pub struct OrderedReceiver {
    receiver: Receiver,
    streams: HashMap<SequenceStream, Stream>,
    pending: usize,
    released: Vec<OrderedRelease>,
    ready: VecDeque<ReadyBlock>,
    capacity: usize,
    reorder_delay: Duration,
    startup_hold: Duration,
    pacer: Option<pacer::Pacer>,
    playout: Option<ReceiverPlayoutConfig>,
    advanced_playout_delay: Option<Duration>,
    arrival_clock: (Instant, u64),
    reanchor_waiting: bool,
}

impl OrderedReceiver {
    pub(super) fn new(receiver: Receiver, capacity: usize, reorder_delay: Duration) -> Self {
        let (merges_pairs, playout, tuning) = match &receiver {
            Receiver::Simple(receiver) => (
                receiver.merges_pairs(),
                receiver.playout_config(),
                receiver.recovery_tuning(),
            ),
            Receiver::Main(receiver) => (
                receiver.merges_pairs(),
                receiver.playout_config(),
                receiver.recovery_tuning(),
            ),
        };
        let startup_hold = if merges_pairs && tuning.startup_recovery {
            rist_core::recovery::DEFAULT_STARTUP_HOLD
        } else {
            Duration::ZERO
        };
        Self {
            receiver,
            streams: HashMap::new(),
            pending: 0,
            released: Vec::new(),
            ready: VecDeque::new(),
            capacity: capacity.max(1),
            reorder_delay,
            startup_hold,
            pacer: None,
            playout,
            advanced_playout_delay: None,
            arrival_clock: playout::arrival_clock(),
            reanchor_waiting: false,
        }
    }

    /// Override the recovery buffer for native Advanced packets. Direct
    /// playout uses the reconstructed source timeline or realtime when
    /// configured. Main fallback retains its configured timing and buffer.
    pub fn with_advanced_playout(mut self, recovery_buffer: Duration) -> Result<Self> {
        if Instant::now()
            .checked_add(recovery_buffer.saturating_mul(2))
            .is_none()
        {
            return Err(Error::InvalidAdvancedPlayoutDelay);
        }
        self.advanced_playout_delay = Some(recovery_buffer);
        Ok(self)
    }

    /// Pace ordered output at the measured payload bitrate. The jitter
    /// ceiling sets the maximum additional hold to twice that duration, with
    /// a one millisecond floor.
    pub fn with_cbr_output(mut self, max_output_jitter: Duration) -> Self {
        self.pacer = Some(pacer::Pacer::new(max_output_jitter));
        self
    }

    /// Next time to poll for buffered output in the absence of network input.
    pub fn next_output_deadline(&self) -> Option<Instant> {
        let now = Instant::now();
        let mut active = self
            .ready
            .iter()
            .filter(|ready| ready.is_active(&self.receiver, &self.streams));
        let ready = active.next().map(|ready| {
            self.pacer
                .as_ref()
                .map_or(ready.at, |pacer| pacer.deadline(ready.at))
        });
        if self.ready.len() >= self.capacity
            && ready.is_some()
            && active.take(self.capacity - 1).count() == self.capacity - 1
        {
            return ready;
        }
        ready
            .into_iter()
            .chain(self.streams.iter().filter_map(|(&key, stream)| {
                if !key.is_active(&self.receiver) || stream.pending_len() == 0 {
                    return None;
                }
                let state = self.playout_buffer_state(key, stream.path, now);
                stream
                    .ordering
                    .next_deadline_with_playout_buffer(state)
                    .into_iter()
                    .chain(stream.pairing.next_deadline())
                    .chain(state.and_then(|state| state.next_update))
                    .min()
            }))
            .min()
    }

    /// Next ordered output or receive-flow expiration deadline.
    pub fn next_timeout(&self) -> Option<Instant> {
        let flow_expiry = match &self.receiver {
            Receiver::Main(receiver) => receiver.next_receive_flow_expiry(),
            Receiver::Simple(_) => None,
        };
        self.next_output_deadline()
            .into_iter()
            .chain(flow_expiry)
            .min()
    }

    /// Add an application FIFO with the given ring size for each active sequence stream.
    pub fn with_output_fifo(self, size: u32) -> Result<FifoReceiver> {
        FifoReceiver::new(self, size)
    }

    /// Configure background delivery. The default FIFO ring has 1,024
    /// slots per sequence stream, including one reserved slot.
    pub fn background(self) -> BackgroundReceiverBuilder {
        BackgroundReceiverBuilder::with_default_fifo(self)
    }

    pub fn recv(&mut self, buf: &mut [u8]) -> Result<Option<ReceivedPayload>> {
        Ok(self.recv_block(buf)?.map(|block| block.payload))
    }

    /// Read an ordered block with wire, capture, and delivery metadata.
    /// A gap in one sequence stream does not block independent streams.
    /// Consumes up to 64 inputs that are available immediately while looking
    /// for a block to release.
    pub fn recv_block(&mut self, buf: &mut [u8]) -> Result<Option<ReceivedBlock>> {
        for _ in 0..DIRECT_RECEIVE_BATCH {
            let (ready, progressed) = self.poll_output(buf)?;
            if let Some(ready) = ready {
                return Ok(Some(ready.block));
            }
            if !progressed {
                break;
            }
        }
        Ok(None)
    }

    fn expire_receive_flows(&mut self, now: Instant) {
        let Receiver::Main(receiver) = &mut self.receiver else {
            return;
        };
        if receiver.expire_receive_flows(now) != 0 {
            self.prune_inactive_streams();
        }
    }

    fn prune_inactive_streams(&mut self) {
        let receiver = &self.receiver;
        self.streams.retain(|key, stream| {
            let active = key.is_active(receiver);
            if !active {
                self.pending -= stream.pending_len();
            }
            active
        });
        self.ready
            .retain(|ready| ready.is_active(receiver, &self.streams));
    }

    /// Return the next block and whether a packet or block was processed.
    fn poll_output(&mut self, buf: &mut [u8]) -> Result<(Option<ReadyBlock>, bool)> {
        self.poll_output_inner(buf, false)
    }

    fn poll_output_inner(
        &mut self,
        buf: &mut [u8],
        single_datagram: bool,
    ) -> Result<(Option<ReadyBlock>, bool)> {
        let now = Instant::now();
        self.expire_receive_flows(now);
        if let Some(block) = self.take_ready_entry(now) {
            return Ok((Some(block), true));
        }
        if self.ready_full() {
            return Ok((None, false));
        }
        if self.advanced_playout_delay.is_some() || self.playout.is_some() {
            self.release_due(now);
            if let Some(block) = self.take_ready_entry(now) {
                return Ok((Some(block), true));
            }
            if self.ready_full() {
                return Ok((None, false));
            }
        }
        self.arm_playout_reanchors();
        let (input, processed_input) = if single_datagram {
            match &mut self.receiver {
                Receiver::Simple(receiver) => {
                    receiver.try_recv_payload_for_ordering_with_progress(buf)?
                }
                Receiver::Main(receiver) => {
                    receiver.try_recv_payload_for_ordering_with_progress(buf)?
                }
            }
        } else {
            let input = self.receiver.read_ordering_input(buf)?;
            let received = input.is_some();
            (input, received)
        };
        if let Some(input) = input {
            self.push(input, now)?;
            if self.streams.len() > 1 {
                self.release_due(now);
            }
        } else {
            self.release_due(now);
        }
        let block = self.take_ready_entry(now);
        let progressed = processed_input || block.is_some();
        Ok((block, progressed))
    }

    fn arm_playout_reanchors(&mut self) {
        if !std::mem::take(&mut self.reanchor_waiting) {
            return;
        }
        for (&key, stream) in &mut self.streams {
            let Some(window) = stream.ordering.reanchor_window() else {
                continue;
            };
            if stream.transport_reanchor_armed {
                continue;
            }
            let uses_source_clock = stream.timing_mode != TimingMode::Arrival;
            stream.transport_reanchor_armed = match (&mut self.receiver, key.source) {
                (Receiver::Main(receiver), SequenceSource::Main { epoch, bonded }) => {
                    receiver.request_playout_reanchor(epoch, bonded, window, uses_source_clock)
                }
                (Receiver::Simple(receiver), source) => {
                    let epoch = match source {
                        SequenceSource::Bond(epoch) | SequenceSource::Session(epoch) => epoch,
                        _ => 0,
                    };
                    receiver.request_playout_reanchor(
                        stream.path,
                        key.fallback_flow_id
                            .expect("Simple streams store a flow ID"),
                        epoch,
                        window,
                        uses_source_clock,
                    )
                }
                _ => false,
            };
        }
    }

    fn push(&mut self, input: WireOrderInput, now: Instant) -> Result<()> {
        let key = SequenceStream::new(&input, matches!(self.receiver, Receiver::Simple(_)));
        self.update_stream_path(key, input.path);
        if self.pending >= self.capacity && self.streams.len() > 1 {
            self.release_due_except(now, Some(key));
        }
        let maximum_streams = self.capacity.max(rist_mio::DEFAULT_MAIN_PEER_CAPACITY);
        if self.streams.len() >= maximum_streams && !self.streams.contains_key(&key) {
            self.prune_inactive_streams();
            let idle = match &self.receiver {
                Receiver::Main(receiver) => receiver.session_config(),
                Receiver::Simple(_) => rist_core::MainSessionConfig::default(),
            }
            .session_timeout;
            self.streams.retain(|key, stream| {
                stream.pending_len() != 0
                    || now.saturating_duration_since(stream.last_packet_at) < idle
                    || self.ready.iter().any(|ready| ready.stream == *key)
            });
        }
        let full = self.streams.len() >= maximum_streams;
        let buffer_state = self.playout_buffer_state(key, input.path, now);
        let stream = match self.streams.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if !full => entry.insert(Stream::new(
                self.capacity,
                self.reorder_delay,
                self.startup_hold,
                input.path,
                now,
            )),
            Entry::Vacant(_) => {
                return Err(Error::OrderedStreamCapacity {
                    maximum: maximum_streams,
                })
            }
        };
        stream.last_packet_at = now;
        stream.ordering.set_playout_buffer(buffer_state);
        let sequence = input.payload.sequence;
        if stream.ordering.reanchor_window().is_some() {
            if input.payload.duplicate || input.payload.recovered {
                return Ok(());
            }
            self.pending -= stream.pending_len();
            stream.ordering.begin_playout_reanchor(sequence);
            stream.metadata.clear();
            stream.pairing = OrderedPairMerge::default();
            stream.clocks.reset_source();
            stream.transport_reanchor_armed = false;
        } else if input.sequence_discontinuity {
            self.pending -= stream.pending_len();
            // An odd split half can arrive before its even half on a sibling leg.
            let first = if input.pair_merge.is_some() {
                sequence & !1
            } else {
                sequence
            };
            stream.ordering.begin_discontinuity(first);
            stream.metadata.clear();
            stream.pairing = OrderedPairMerge::default();
        }
        // A rejected packet cannot change a still-open startup hold. A
        // duplicate can end it without consuming a slot.
        if self.pending >= self.capacity
            && !input.payload.duplicate
            && stream.ordering.in_startup()
            && !stream.ordering.holds_wire_sequence(sequence)
            && stream
                .ordering
                .next_deadline()
                .is_some_and(|deadline| deadline > now)
        {
            return Err(OrderedPayloadBufferError {
                next_sequence: stream.ordering.next_sequence().unwrap_or(sequence),
                received_sequence: sequence,
                max_pending_packets: self.capacity,
            }
            .into());
        }

        let advanced_override = input.advanced_media.and(self.advanced_playout_delay);
        let buffer = buffer_state.map(|state| state.window);
        let receiver_mode = self.playout.map(|config| config.mode);
        let (mixed_mode, path_mode) = match &self.receiver {
            Receiver::Main(receiver) => (
                receiver.mixed_bond_playout_mode(&input),
                receiver.path_playout_mode(input.path.local),
            ),
            Receiver::Simple(receiver) => (
                receiver.mixed_bond_playout_mode(&input),
                receiver.path_playout_mode(input.path.local),
            ),
        };
        let mode = mixed_mode.unwrap_or(match (receiver_mode, path_mode, advanced_override) {
            (Some(TimingMode::Rtc), _, _) => TimingMode::Rtc,
            (_, Some(mode), _) => mode,
            (Some(TimingMode::Arrival), None, None) => TimingMode::Arrival,
            _ => TimingMode::Source,
        });
        if !input.payload.duplicate && !input.payload.recovered {
            stream.timing_mode = mode;
        }
        let timing = playout::packet_timing(
            &input,
            &mut stream.clocks,
            &stream.ordering,
            mode,
            buffer,
            self.arrival_clock,
            now,
        )?;
        let wire_sequence = input
            .advanced_media
            .map_or(u32::from(sequence as u16), |media| media.header.sequence);
        let metadata = ReceiveBlockMetadata {
            path: input.path,
            peer_id: input.peer_id,
            framing: key.framing,
            flow_id: input.logical_flow_id,
            wire_ssrc: input.ssrc,
            advanced_flow_id: input.advanced_flow_id,
            virtual_ports: input.virtual_ports.or_else(|| {
                (key.framing == ReceiveFraming::Simple).then_some(VirtualPorts {
                    src: input.path.remote.port(),
                    dst: input.path.local.port(),
                })
            }),
            wire_sequence,
            sequence: u64::from(wire_sequence),
            timestamp: timing.timestamp,
            capture_ntp: timing.capture_ntp,
        };
        let remembered = if input.payload.duplicate {
            false
        } else {
            match stream.metadata.entry(sequence) {
                Entry::Occupied(_) => false,
                Entry::Vacant(entry) => {
                    entry.insert((metadata, input.pair_merge));
                    true
                }
            }
        };

        if let Some(pacer) = self.pacer.as_mut() {
            if !input.payload.duplicate && !input.payload.recovered {
                pacer.observe(input.payload.payload.len(), now);
            }
        }
        self.pending -= stream.pending_len();
        let mut outcome = match (timing.deadline, timing.packet_time) {
            (Some(deadline), Some(packet_time)) if advanced_override.is_none() => {
                stream.ordering.push_adjustable_with_metadata_into(
                    input.payload,
                    timing.arrived_at,
                    packet_time,
                    deadline,
                    &mut self.released,
                )
            }
            (Some(deadline), _) => stream.ordering.push_timed_with_metadata_into(
                input.payload,
                timing.arrived_at,
                deadline,
                &mut self.released,
            ),
            (None, _) => {
                stream
                    .ordering
                    .push_with_metadata_into(input.payload, now, &mut self.released)
            }
        };
        stream.enqueue_released(key, now, &mut self.released, &mut self.ready);
        self.reanchor_waiting |=
            !stream.transport_reanchor_armed && stream.ordering.reanchor_window().is_some();
        if self.pending + stream.pending_len() > self.capacity
            && remembered
            && stream.ordering.discard_held_wire_sequence(sequence)
        {
            outcome = Err(OrderedPayloadBufferError {
                next_sequence: stream.ordering.next_sequence().unwrap_or(sequence),
                received_sequence: sequence,
                max_pending_packets: self.capacity,
            });
        }
        if self.pending + stream.pending_len() > self.capacity {
            // Emit the half intact when there is no room to wait for its partner.
            if let Some(block) = stream.pairing.take_waiting() {
                self.ready.push_back(ReadyBlock {
                    stream: key,
                    at: now,
                    block,
                });
            }
        }
        self.pending += stream.pending_len();
        debug_assert!(self.pending <= self.capacity);
        if remembered && !stream.ordering.holds_wire_sequence(sequence) {
            stream.metadata.remove(&sequence);
        }
        outcome?;
        Ok(())
    }

    fn update_stream_path(&mut self, key: SequenceStream, path: WireReceivePath) {
        if self
            .streams
            .get(&key)
            .is_some_and(|stream| path.bonded || stream.path == path)
        {
            return;
        }
        let pending = &mut self.pending;
        let receiver = &self.receiver;
        self.streams.retain(|previous, stream| {
            let active = previous.transport_activity(receiver);
            if active == Some(false) {
                *pending -= stream.pending_len();
                return false;
            }
            if previous.source == key.source {
                // A transport can move an authenticated session to a new
                // tuple. Its clock and ordering history go with it.
                if matches!(
                    key.source,
                    SequenceSource::Session(_) | SequenceSource::Main { bonded: false, .. }
                ) {
                    stream.path = path;
                }
                return true;
            }
            if active.is_none()
                && previous.fallback_flow_id == key.fallback_flow_id
                && ((path.bonded && stream.path.bonded) || stream.path == path)
            {
                // Pending packets and pair halves belong to the retired session.
                *pending -= stream.pending_len();
                return false;
            }
            true
        });
    }

    fn release_due(&mut self, now: Instant) {
        self.release_due_except(now, None);
    }

    fn playout_buffer_state(
        &self,
        key: SequenceStream,
        path: WireReceivePath,
        now: Instant,
    ) -> Option<ReceiveBufferState> {
        playout_buffer_state(
            &self.receiver,
            self.playout,
            self.advanced_playout_delay,
            key,
            path,
            now,
        )
    }

    fn release_due_except(&mut self, now: Instant, excluded: Option<SequenceStream>) {
        if self.pending == 0 {
            return;
        }
        let source = &self.receiver;
        let playout = self.playout;
        let advanced_playout_delay = self.advanced_playout_delay;
        self.streams.retain(|&key, stream| {
            if !key.is_active(source) {
                self.pending -= stream.pending_len();
                return false;
            }
            if self.ready.len() < self.capacity && excluded != Some(key) {
                let state = playout_buffer_state(
                    source,
                    playout,
                    advanced_playout_delay,
                    key,
                    stream.path,
                    now,
                );
                stream.ordering.set_playout_buffer(state);
                if !stream
                    .next_deadline()
                    .is_some_and(|deadline| deadline <= now)
                {
                    return true;
                }
                self.pending -= stream.pending_len();
                stream
                    .ordering
                    .release_expired_with_metadata_into(now, &mut self.released);
                stream.enqueue_released(key, now, &mut self.released, &mut self.ready);
                self.reanchor_waiting |=
                    !stream.transport_reanchor_armed && stream.ordering.reanchor_window().is_some();
                self.pending += stream.pending_len();
            }
            true
        });
    }

    fn take_ready_entry(&mut self, now: Instant) -> Option<ReadyBlock> {
        loop {
            let ready = self.ready.front()?;
            let Some(flow_id) = ready
                .stream
                .live_output_flow_id(&self.receiver, &self.streams)
            else {
                self.ready.pop_front();
                continue;
            };
            if let Some(pacer) = self.pacer.as_mut() {
                if now < pacer.deadline(ready.at) {
                    return None;
                }
                pacer.release(ready.block.payload.payload.len(), now);
            }
            let mut ready = self.ready.pop_front()?;
            ready.block.metadata.flow_id = flow_id;
            return Some(ready);
        }
    }

    #[cfg(test)]
    fn take_ready(&mut self, now: Instant) -> Option<ReceivedBlock> {
        self.take_ready_entry(now).map(|ready| ready.block)
    }

    fn ready_full(&mut self) -> bool {
        if self.ready.len() >= self.capacity {
            self.ready
                .retain(|ready| ready.is_active(&self.receiver, &self.streams));
        }
        self.ready.len() >= self.capacity
    }

    pub fn receiver(&self) -> &Receiver {
        &self.receiver
    }

    pub fn receiver_mut(&mut self) -> &mut Receiver {
        &mut self.receiver
    }

    #[cfg(test)]
    pub(super) fn pending_len(&self) -> usize {
        self.pending
    }

    #[cfg(test)]
    pub(super) fn playout_config(&self) -> Option<ReceiverPlayoutConfig> {
        self.playout
    }

    #[cfg(test)]
    pub(super) fn release_at(&mut self, now: Instant) -> Vec<ReceivedPayload> {
        self.release_due(now);
        self.ready
            .drain(..)
            .filter(|ready| ready.is_active(&self.receiver, &self.streams))
            .map(|ready| ready.block.payload)
            .collect()
    }
}

fn playout_buffer_state(
    receiver: &Receiver,
    playout: Option<ReceiverPlayoutConfig>,
    advanced_playout_delay: Option<Duration>,
    key: SequenceStream,
    path: WireReceivePath,
    now: Instant,
) -> Option<ReceiveBufferState> {
    let fixed = |window| ReceiveBufferState {
        window,
        scaling: false,
        next_update: None,
    };
    advanced_playout_delay
        .filter(|_| key.framing == ReceiveFraming::AdvancedDirect)
        .map(fixed)
        .or_else(|| key.buffer_state(receiver, path, now))
        .or_else(|| playout.map(|config| fixed(config.buffer)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receiver_tuning_reaches_the_ordered_merge_startup() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let now = Instant::now();
        let gap = Duration::from_millis(100);
        let builder = Receiver::builder(super::super::Profile::Main)
            .local_addr(local)
            .merge_mode(super::super::MergeMode::Pairs);
        let mut default = builder.clone().bind().unwrap().into_ordered(2, gap);
        let mut compatible = builder
            .recovery_tuning(rist_core::RecoveryTuning::librist_like())
            .bind()
            .unwrap()
            .into_ordered(2, gap);
        default.push(input(42, 100), now).unwrap();
        compatible.push(input(42, 100), now).unwrap();
        assert!(default.release_at(now).is_empty());
        assert_eq!(compatible.release_at(now)[0].sequence, 100);
        assert_eq!(
            default.release_at(now + rist_core::recovery::DEFAULT_STARTUP_HOLD)[0].sequence,
            100
        );
    }

    #[test]
    fn retained_packet_limit_is_shared_across_ssrcs() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let now = Instant::now();
        let buffer = Duration::from_secs(1);
        let mut receiver = Receiver::bind(super::super::Profile::Main, local, 42)
            .unwrap()
            .into_ordered(2, buffer);
        receiver.playout = Some(ReceiverPlayoutConfig {
            mode: TimingMode::Arrival,
            buffer,
        });

        receiver.push(input(42, 9), now).unwrap();
        receiver.push(input(84, 9), now).unwrap();
        assert!(matches!(
            receiver.push(input(126, 9), now),
            Err(Error::OrderedOutput(_))
        ));
        assert_eq!(receiver.pending_len(), 2);
        let mut payloads: Vec<_> = receiver
            .release_at(now + buffer)
            .into_iter()
            .map(|packet| packet.payload[0])
            .collect();
        payloads.sort_unstable();
        assert_eq!(payloads, [42, 84]);
        assert_eq!(receiver.pending_len(), 0);
    }

    #[test]
    fn stale_playout_discard_releases_the_pending_slot_and_metadata() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let now = Instant::now();
        let ms = Duration::from_millis;
        let mut receiver = Receiver::bind(super::super::Profile::Main, local, 42)
            .unwrap()
            .into_ordered(1, ms(100));
        receiver.playout = Some(ReceiverPlayoutConfig {
            mode: TimingMode::Source,
            buffer: ms(100),
        });
        let media = |sequence, timestamp, arrived_at| {
            let mut input = input(42, sequence);
            input.rtp_media = Some(rist_mio::RtpMediaMetadata {
                flow_id: 42,
                timestamp,
                virtual_ports: VirtualPorts::default(),
                bonded: false,
                arrived_at,
            });
            input
        };

        receiver.push(media(0, 90_000, now), now).unwrap();
        assert_eq!(receiver.release_at(now + ms(100))[0].sequence, 0);

        let arrived = now + ms(130);
        receiver.push(media(2, 148_500, arrived), arrived).unwrap();
        assert_eq!(receiver.pending_len(), 1);
        assert!(receiver.release_at(arrived + ms(200)).is_empty());
        assert!(receiver.release_at(arrived + ms(201)).is_empty());
        assert_eq!(receiver.pending_len(), 0);
        assert!(receiver
            .streams
            .values()
            .all(|stream| stream.metadata.is_empty()));

        let next = now + ms(350);
        receiver.push(media(3, 121_500, next), next).unwrap();
        receiver.release_due(next + ms(100));
        let block = receiver.take_ready(next + ms(100)).unwrap();
        assert_eq!(block.payload.sequence, 3);
        assert_eq!(block.flags, ReceiveFlags::default());
    }

    #[test]
    fn stale_playout_reanchors_main_transport_and_retains_the_receive_epoch() {
        use std::net::UdpSocket;

        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let receiver = Receiver::bind(super::super::Profile::Main, local, 42).unwrap();
        let listener = receiver.local_addr().unwrap();
        let ms = Duration::from_millis;
        let mut receiver = receiver.into_ordered(128, ms(100));
        receiver.playout = Some(ReceiverPlayoutConfig {
            mode: TimingMode::Source,
            buffer: ms(100),
        });
        let socket = UdpSocket::bind(local).unwrap();
        let start = Instant::now();
        let mut sender = rist_core::MainSenderCore::new(42, 128);
        let mut send = |receiver: &mut OrderedReceiver, sequence, seconds: u64, at| {
            sender.set_next_rtp_sequence(sequence);
            let packet = sender.send_payload(b"media", seconds << 32, Instant::now());
            socket.send_to(&packet.bytes, listener).unwrap();
            let mut scratch = [0; 1500];
            let until = Instant::now() + Duration::from_secs(1);
            loop {
                if let Some(mut input) =
                    receiver.receiver.read_ordering_input(&mut scratch).unwrap()
                {
                    input.rtp_media.as_mut().unwrap().arrived_at = at;
                    return input;
                }
                assert!(Instant::now() < until, "test datagram did not arrive");
                std::thread::yield_now();
            }
        };

        let first = send(&mut receiver, 100, 10, start);
        let epoch = first.receive_epoch;
        receiver.push(first, start).unwrap();
        assert_eq!(receiver.release_at(start + ms(100))[0].sequence, 100);
        let old_arrival = start + ms(200);
        for sequence in 102..=202 {
            let old = send(&mut receiver, sequence, 11, old_arrival);
            receiver.push(old, old_arrival).unwrap();
        }
        assert_eq!(receiver.pending_len(), 101);
        let drained = old_arrival + ms(201);
        assert!(receiver.release_at(drained).is_empty());
        assert_eq!(receiver.pending_len(), 0);
        receiver.arm_playout_reanchors();

        let too_old = send(&mut receiver, 7, 10, drained);
        assert!(too_old.payload.duplicate);
        receiver.push(too_old, drained).unwrap();
        let fresh = send(&mut receiver, 8, 12, drained);
        assert_eq!(fresh.receive_epoch, epoch);
        assert_eq!(fresh.payload.sequence, 8);
        assert!(fresh.payload.newly_missing.is_empty());
        receiver.push(fresh, drained).unwrap();
        receiver.release_due(drained + ms(100));
        let block = receiver.take_ready(drained + ms(100)).unwrap();
        assert_eq!(block.payload.sequence, 8);
        assert!(block.flags.flow_buffer_start);
        assert!(!block.flags.discontinuity);
    }

    fn input(ssrc: u32, sequence: u32) -> WireOrderInput {
        let remote = SocketAddr::from(([127, 0, 0, 1], 5000));
        WireOrderInput {
            from: remote,
            peer_id: None,
            path: WireReceivePath {
                local: SocketAddr::from(([127, 0, 0, 1], 5002)),
                remote,
                bonded: false,
            },
            receive_epoch: 0,
            sequence_discontinuity: false,
            ssrc,
            logical_flow_id: ssrc,
            virtual_ports: None,
            advanced_flow_id: None,
            payload: ReceivedPayload {
                sequence,
                recovered: false,
                duplicate: false,
                newly_missing: Vec::new(),
                payload: vec![ssrc as u8],
            },
            pair_merge: None,
            rtp_media: None,
            advanced_media: None,
            advanced_capture_ntp: None,
            sender_report: None,
            sender_report_association: None,
        }
    }

    #[test]
    fn another_streams_due_gap_can_free_the_last_slot() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let now = Instant::now();
        let gap = Duration::from_millis(60);
        let mut receiver = Receiver::bind(super::super::Profile::Main, local, 42)
            .unwrap()
            .into_ordered(1, gap);
        receiver.push(input(42, 10), now).unwrap();
        receiver.push(input(84, 10), now).unwrap();
        receiver.ready.clear();
        receiver.push(input(84, 12), now).unwrap();
        receiver.push(input(42, 12), now + gap).unwrap();
        assert_eq!(receiver.pending_len(), 1);
        let ready = receiver.take_ready(now + gap).unwrap();
        assert_eq!(ready.metadata.flow_id, 84);
        assert!(ready.flags.discontinuity);
    }

    #[test]
    fn sequence_discontinuity_rebases_only_the_affected_stream() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let now = Instant::now();
        let mut receiver = Receiver::bind(super::super::Profile::Main, local, 42)
            .unwrap()
            .into_ordered(2, Duration::from_secs(1));
        for (flow, sequence) in [(42, 1095), (84, 10)] {
            receiver.push(input(flow, sequence), now).unwrap();
            assert!(receiver.take_ready(now).unwrap().flags.flow_buffer_start);
        }
        receiver.push(input(42, 1097), now).unwrap();
        receiver.push(input(84, 12), now).unwrap();
        assert_eq!(receiver.pending_len(), 2);

        let mut restarted = input(42, 65_541);
        restarted.sequence_discontinuity = true;
        receiver.push(restarted, now).unwrap();
        assert_eq!(receiver.pending_len(), 1);
        let block = receiver.take_ready(now).unwrap();
        assert_eq!(block.metadata.sequence, 5);
        assert!(block.flags.discontinuity);
        assert!(!block.flags.flow_buffer_start);

        receiver.push(input(84, 11), now).unwrap();
        for sequence in [11, 12] {
            let block = receiver.take_ready(now).unwrap();
            assert_eq!(block.metadata.flow_id, 84);
            assert_eq!(block.metadata.sequence, sequence);
            assert_eq!(block.flags, ReceiveFlags::default());
        }
        assert_eq!(receiver.pending_len(), 0);
        assert!(receiver.next_output_deadline().is_none());
    }

    #[test]
    fn rejecting_an_input_does_not_rebase_an_existing_startup_hold() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let now = Instant::now();
        let mut receiver = Receiver::builder(super::super::Profile::Main)
            .local_addr(local)
            .merge_mode(super::super::MergeMode::Pairs)
            .bind()
            .unwrap()
            .into_ordered(2, Duration::from_millis(100));
        receiver.push(input(42, 100), now).unwrap();
        receiver.push(input(84, 100), now).unwrap();
        assert!(matches!(
            receiver.push(input(42, 1), now + Duration::from_millis(1)),
            Err(Error::OrderedOutput(_))
        ));
        let at = now + rist_core::recovery::DEFAULT_STARTUP_HOLD;
        let blocks = receiver.release_at(at);
        assert_eq!(blocks.len(), 2);
        assert!(blocks.iter().all(|packet| packet.sequence == 100));
    }

    #[test]
    fn a_moved_session_keeps_its_ordering_state_when_the_old_tuple_is_reused() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let now = Instant::now();
        let mut receiver = Receiver::bind(super::super::Profile::Simple, local, 42)
            .unwrap()
            .into_ordered(8, Duration::from_secs(1));
        let mut first = input(42, 100);
        first.receive_epoch = 1;
        receiver.push(first, now).unwrap();
        assert!(receiver.take_ready(now).unwrap().flags.flow_buffer_start);

        let original = input(42, 0).path.remote;
        let new_path = SocketAddr::from(([127, 0, 0, 1], 5001));
        let move_input = |sequence| {
            let mut moved = input(42, sequence);
            moved.from = new_path;
            moved.path.remote = new_path;
            moved.receive_epoch = 1;
            moved
        };
        receiver.push(move_input(102), now).unwrap();
        assert_eq!(receiver.pending_len(), 1);

        let mut restarted = input(42, 0);
        restarted.receive_epoch = 2;
        receiver.push(restarted, now).unwrap();
        let fresh = receiver.take_ready(now).unwrap();
        assert!(fresh.flags.flow_buffer_start);
        assert_eq!(fresh.metadata.path.remote, original);
        assert_eq!(receiver.pending_len(), 1);

        receiver.push(move_input(101), now).unwrap();
        for sequence in [101, 102] {
            let block = receiver.take_ready(now).unwrap();
            assert_eq!(block.payload.sequence, sequence);
            assert_eq!(block.metadata.path.remote, new_path);
            assert!(!block.flags.flow_buffer_start);
            assert!(!block.flags.discontinuity);
        }
        assert_eq!(receiver.pending_len(), 0);
    }

    #[test]
    fn ready_media_keeps_a_live_main_epoch_when_tuple_metadata_is_outdated() {
        use std::net::UdpSocket;

        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let receiver = Receiver::bind(super::super::Profile::Main, local, 42).unwrap();
        let listener = receiver.local_addr().unwrap();
        let mut receiver = receiver.into_ordered(8, Duration::from_secs(1));
        let old = UdpSocket::bind(local).unwrap();
        let new = UdpSocket::bind(local).unwrap();
        let mut sender = rist_core::MainSenderCore::new(42, 16);

        let mut read_wire = |receiver: &mut OrderedReceiver, socket: &UdpSocket, sequence: u32| {
            sender.set_next_rtp_sequence(sequence);
            let packet = sender.send_payload(b"media", 0, Instant::now());
            socket.send_to(&packet.bytes, listener).unwrap();
            let until = Instant::now() + Duration::from_secs(1);
            let mut scratch = [0; 1500];
            loop {
                if let Some(input) = receiver.receiver.read_ordering_input(&mut scratch).unwrap() {
                    return input;
                }
                assert!(Instant::now() < until, "test datagram did not arrive");
                std::thread::yield_now();
            }
        };

        let first = read_wire(&mut receiver, &old, 100);
        let old_path = first.path;
        let now = Instant::now();
        receiver.push(first, now).unwrap();
        assert!(receiver.take_ready(now).unwrap().flags.flow_buffer_start);
        let held = read_wire(&mut receiver, &old, 102);
        receiver.push(held, now).unwrap();

        // Model tuple reuse before the adapter has seen media following a
        // transport-side authenticated migration. Both epochs are live.
        let mut replacement = read_wire(&mut receiver, &new, 0);
        replacement.path = old_path;
        receiver.push(replacement, now).unwrap();
        assert_eq!(receiver.take_ready(now).unwrap().payload.sequence, 0);
        assert_eq!(receiver.pending_len(), 1);

        let mut resumed = read_wire(&mut receiver, &old, 101);
        resumed.path.remote = new.local_addr().unwrap();
        receiver.push(resumed, now).unwrap();
        for sequence in [101, 102] {
            let block = receiver.take_ready(now).unwrap();
            assert_eq!(block.payload.sequence, sequence);
            assert!(!block.flags.flow_buffer_start);
        }
    }
}
