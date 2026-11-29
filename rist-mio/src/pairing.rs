use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rist_core::advanced::{AdvancedFlowId, AdvancedHeader};
use rist_core::packet::rtcp::SenderReport;
use rist_core::packet::rtp::RtpHeader;
use rist_core::{MergeMode, PayloadPairMerger, ReceivedPayload, VirtualPorts};

use super::advanced::AdvancedMediaTiming;
use super::{
    ReceivePeerId, RtpMediaMetadata, WireOrderInput, WireReceivePath, WireRtpClockAssociation,
};

#[derive(Debug, Clone, Copy, Eq)]
struct Flow {
    source: PairSource,
    flow_id: u32,
    wire_ssrc: u32,
    ports: Option<VirtualPorts>,
    domain: PairDomain,
}

impl PartialEq for Flow {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
            && self.wire_ssrc == other.wire_ssrc
            && self.ports == other.ports
            && self.domain == other.domain
    }
}

impl Flow {
    fn rtp(source: PairSource, ssrc: u32, ports: Option<VirtualPorts>) -> Self {
        Self {
            source,
            flow_id: ssrc & !1,
            wire_ssrc: ssrc & !1,
            ports,
            domain: PairDomain::Rtp,
        }
    }

    fn advanced(source: PairSource, header: AdvancedHeader, flow_id: u32) -> Self {
        Self {
            source,
            flow_id,
            wire_ssrc: header.ssrc & !1,
            ports: header.flow_id.map(|flow| VirtualPorts {
                src: flow.inner(),
                dst: flow.outer(),
            }),
            domain: PairDomain::Advanced(header.flow_id),
        }
    }

    fn rtp_media(self, timestamp: u32, arrived_at: Instant) -> RtpMediaMetadata {
        RtpMediaMetadata {
            flow_id: self.flow_id,
            timestamp,
            virtual_ports: self.ports.unwrap_or(VirtualPorts { src: 0, dst: 0 }),
            bonded: self.source.path.bonded,
            arrived_at,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairDomain {
    Rtp,
    Advanced(Option<AdvancedFlowId>),
}

#[derive(Debug, Clone, Copy, Eq)]
struct PendingFlow {
    flow: Flow,
    advanced_media: Option<AdvancedMediaTiming>,
    sequence_discontinuity: bool,
}

impl PartialEq for PendingFlow {
    fn eq(&self, other: &Self) -> bool {
        self.flow == other.flow
    }
}

/// A packet's physical source and its membership in the receiver's bond.
#[derive(Debug, Clone, Copy, Eq)]
pub(crate) struct PairSource {
    pub(crate) path: WireReceivePath,
    pub(crate) listener: usize,
    pub(crate) receive_epoch: u64,
    pub(crate) peer_id: Option<ReceivePeerId>,
}

impl PartialEq for PairSource {
    fn eq(&self, other: &Self) -> bool {
        self.receive_epoch == other.receive_epoch
            && self.path.bonded == other.path.bonded
            && (self.path.bonded
                || self.receive_epoch != 0
                || (self.path.remote == other.path.remote && self.listener == other.listener))
    }
}

/// Pairing metadata for a packet before its wire sequence is renumbered.
#[derive(Debug, Clone, Copy)]
pub struct PairMergeMetadata {
    flow: Flow,
    timestamp: u32,
    arrived_at: Instant,
    hold: Duration,
}

impl PairMergeMetadata {
    pub(crate) fn source(self) -> PairSource {
        self.flow.source
    }

    pub fn deadline(self) -> Option<Instant> {
        self.arrived_at.checked_add(self.hold)
    }

    pub fn can_pair_with(self, other: Self) -> bool {
        let elapsed = self.arrived_at.max(other.arrived_at) - self.arrived_at.min(other.arrived_at);
        self.flow == other.flow
            && self.timestamp == other.timestamp
            && elapsed <= self.hold.min(other.hold)
    }
}

pub(crate) enum PairOutput<'a> {
    Arrival,
    ArrivalDiscontinuity,
    Wire(&'a mut WireOrderMetadata),
}

pub(crate) enum RtpClockReference {
    NotRequired,
    Required(Option<SenderReport>),
}

#[derive(Default)]
pub(crate) struct WireOrderMetadata {
    pair_merge: Option<PairMergeMetadata>,
    flow: Option<Flow>,
    sequence_discontinuity: bool,
    rtp_media: Option<RtpMediaMetadata>,
    advanced_media: Option<AdvancedMediaTiming>,
    use_rtc: bool,
    sender_report: Option<SenderReport>,
    sender_report_association: Option<WireRtpClockAssociation>,
}

impl WireOrderMetadata {
    pub(crate) fn new(use_rtc: bool) -> Self {
        Self {
            use_rtc,
            ..Self::default()
        }
    }

    pub(crate) fn into_input(self, payload: ReceivedPayload) -> WireOrderInput {
        let flow = self.flow.expect("ordered output captured the media's flow");
        WireOrderInput {
            path: flow.source.path,
            from: flow.source.path.remote,
            peer_id: flow.source.peer_id,
            receive_epoch: flow.source.receive_epoch,
            sequence_discontinuity: self.sequence_discontinuity,
            ssrc: flow.wire_ssrc,
            logical_flow_id: flow.flow_id,
            virtual_ports: self
                .advanced_media
                .map(|timing| timing.virtual_ports)
                .or(flow.ports),
            advanced_flow_id: match flow.domain {
                PairDomain::Rtp => None,
                PairDomain::Advanced(flow_id) => flow_id,
            },
            payload,
            pair_merge: self.pair_merge,
            rtp_media: self.rtp_media,
            advanced_media: self.advanced_media.map(|timing| timing.media),
            advanced_capture_ntp: self.advanced_media.and_then(|timing| timing.capture_ntp),
            sender_report: self.sender_report,
            sender_report_association: self.sender_report_association,
        }
    }
}

impl PairOutput<'_> {
    pub(crate) fn uses_rtc(&self) -> bool {
        matches!(self, Self::Wire(metadata) if metadata.use_rtc)
    }

    pub(crate) fn set_sequence_discontinuity(&mut self) {
        match self {
            Self::Wire(metadata) => metadata.sequence_discontinuity = true,
            Self::Arrival | Self::ArrivalDiscontinuity => *self = Self::ArrivalDiscontinuity,
        }
    }

    pub(crate) fn set_receive_source(&mut self, source: PairSource) {
        if let Self::Wire(metadata) = self {
            if let Some(flow) = &mut metadata.flow {
                flow.source = source;
            }
        }
    }

    pub(crate) fn capture_rtp(
        &mut self,
        source: PairSource,
        ports: Option<VirtualPorts>,
        packet: &[u8],
        sender_report: impl FnOnce(u32) -> Option<SenderReport>,
    ) -> io::Result<bool> {
        self.capture_rtp_with_clock(source, ports, packet, |flow, legacy_rtc| {
            if legacy_rtc {
                RtpClockReference::Required(sender_report(flow))
            } else {
                RtpClockReference::NotRequired
            }
        })
    }

    pub(crate) fn capture_rtp_with_clock(
        &mut self,
        source: PairSource,
        ports: Option<VirtualPorts>,
        packet: &[u8],
        clock: impl FnOnce(u32, bool) -> RtpClockReference,
    ) -> io::Result<bool> {
        if let Self::Wire(metadata) = self {
            let (header, _) = RtpHeader::decode(packet).map_err(super::core_to_io_error)?;
            let flow = Flow::rtp(source, header.ssrc, ports);
            metadata.sender_report = match clock(flow.flow_id, metadata.use_rtc) {
                RtpClockReference::NotRequired => None,
                RtpClockReference::Required(Some(report)) => Some(report),
                RtpClockReference::Required(None) => return Ok(false),
            };
            metadata.flow = Some(flow);
            metadata.rtp_media = Some(flow.rtp_media(header.timestamp, Instant::now()));
        }
        Ok(true)
    }

    pub(crate) fn capture_simple_rtc(
        &mut self,
        source: PairSource,
        header: RtpHeader,
        now: Instant,
        report: SenderReport,
        association: WireRtpClockAssociation,
    ) {
        if let Self::Wire(metadata) = self {
            let flow = Flow::rtp(source, header.ssrc, None);
            metadata.flow = Some(flow);
            metadata.rtp_media = Some(flow.rtp_media(header.timestamp, now));
            metadata.sender_report = Some(report);
            metadata.sender_report_association = Some(association);
        }
    }

    pub(crate) fn capture_advanced(&mut self, source: PairSource, timing: AdvancedMediaTiming) {
        if let Self::Wire(metadata) = self {
            metadata.flow = Some(Flow::advanced(
                source,
                timing.media.header,
                timing.logical_flow_id,
            ));
            metadata.advanced_media = Some(timing);
        }
    }
}

pub(crate) struct ReceiverPairMerge {
    mode: MergeMode,
    pending: PayloadPairMerger<PendingFlow>,
    hold: Duration,
}

impl ReceiverPairMerge {
    pub(crate) fn new(mode: MergeMode, hold: Duration) -> Option<Self> {
        (mode != MergeMode::Off).then(|| Self {
            mode,
            pending: PayloadPairMerger::new(hold),
            hold,
        })
    }

    pub(crate) fn push(
        &mut self,
        source: PairSource,
        ports: Option<VirtualPorts>,
        rtp: &[u8],
        payload: ReceivedPayload,
        pair_split_advertised: bool,
        output: PairOutput<'_>,
    ) -> io::Result<Option<(SocketAddr, ReceivedPayload)>> {
        if !self.mode.enabled(pair_split_advertised) {
            return Ok(Some((source.path.remote, payload)));
        }
        let (flow, timestamp, arrived_at) = if let PairOutput::Wire(metadata) = &output {
            let timing = metadata
                .rtp_media
                .expect("the wire output captured RTP timing");
            (
                metadata
                    .flow
                    .expect("the wire output captured the RTP flow"),
                timing.timestamp,
                timing.arrived_at,
            )
        } else {
            let (header, _) = RtpHeader::decode(rtp).map_err(super::core_to_io_error)?;
            (
                Flow::rtp(source, header.ssrc, ports),
                header.timestamp,
                Instant::now(),
            )
        };
        Ok(self.push_pair_input(
            PendingFlow {
                flow,
                advanced_media: None,
                sequence_discontinuity: matches!(&output, PairOutput::ArrivalDiscontinuity),
            },
            payload,
            timestamp,
            arrived_at,
            output,
        ))
    }

    pub(crate) fn push_advanced(
        &mut self,
        source: PairSource,
        timing: AdvancedMediaTiming,
        payload: ReceivedPayload,
        pair_split_advertised: bool,
        output: PairOutput<'_>,
    ) -> Option<(SocketAddr, ReceivedPayload)> {
        if !self.mode.enabled(pair_split_advertised) {
            return Some((source.path.remote, payload));
        }
        let header = timing.media.header;
        let flow = Flow::advanced(source, header, timing.logical_flow_id);
        self.push_pair_input(
            PendingFlow {
                flow,
                advanced_media: Some(timing),
                sequence_discontinuity: matches!(&output, PairOutput::ArrivalDiscontinuity),
            },
            payload,
            header.timestamp,
            timing.media.arrived_at,
            output,
        )
    }

    fn push_pair_input(
        &mut self,
        pending: PendingFlow,
        payload: ReceivedPayload,
        timestamp: u32,
        arrived_at: Instant,
        output: PairOutput<'_>,
    ) -> Option<(SocketAddr, ReceivedPayload)> {
        if let PairOutput::Wire(metadata) = output {
            metadata.pair_merge = Some(PairMergeMetadata {
                flow: pending.flow,
                timestamp,
                arrived_at,
                hold: self.hold,
            });
            return Some((pending.flow.source.path.remote, payload));
        }
        self.pending
            .push(pending, payload, timestamp, arrived_at)
            .map(|(pending, payload)| (pending.flow.source.path.remote, payload))
    }

    pub(crate) fn take_pending_wire(&mut self) -> Option<super::WireOrderInput> {
        let (
            PendingFlow {
                flow,
                advanced_media,
                sequence_discontinuity,
            },
            payload,
            timestamp,
            arrived_at,
        ) = self.pending.pop_unpaired()?;
        let metadata = WireOrderMetadata {
            flow: Some(flow),
            sequence_discontinuity,
            pair_merge: Some(PairMergeMetadata {
                flow,
                timestamp,
                arrived_at,
                hold: self.hold,
            }),
            rtp_media: matches!(flow.domain, PairDomain::Rtp)
                .then(|| flow.rtp_media(timestamp, arrived_at)),
            advanced_media,
            ..WireOrderMetadata::default()
        };
        Some(metadata.into_input(payload))
    }

    pub(crate) fn release_expired(
        &mut self,
        now: Instant,
    ) -> Option<(SocketAddr, ReceivedPayload)> {
        self.pending
            .release_expired(now)
            .map(|(pending, payload)| (pending.flow.source.path.remote, payload))
    }

    pub(crate) fn next_timeout(&self) -> Option<Instant> {
        self.pending.next_timeout()
    }

    pub(crate) fn retain_epochs(&mut self, mut active: impl FnMut(u64, bool) -> bool) {
        self.pending.retain_flows(|pending| {
            let flow = pending.flow;
            active(flow.source.receive_epoch, flow.source.path.bonded)
        });
    }

    pub(crate) fn discard_rtp_flow(&mut self, receive_epoch: u64) {
        self.discard_flow(receive_epoch, false);
    }

    pub(crate) fn discard_advanced_flow(&mut self, receive_epoch: u64) {
        self.discard_flow(receive_epoch, true);
    }

    fn discard_flow(&mut self, receive_epoch: u64, direct: bool) {
        self.pending.retain_flows(|pending| {
            let flow = pending.flow;
            matches!(flow.domain, PairDomain::Advanced(_)) != direct
                || flow.source.receive_epoch != receive_epoch
        });
    }
}
