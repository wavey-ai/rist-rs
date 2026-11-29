use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rist_core::packet::rtcp::{decode_compound, Echo, EchoKind, RtcpPacket, SenderReport};
use rist_core::packet::rtp::{RtpHeader, RtpPacket, RTP_PAYLOAD_TYPE_MPEGTS};
use rist_core::simple::RtcpIntervals;
use rist_core::time::ntp_now;
use rist_core::{
    CongestionControlMode, MainSessionConfig, ReceivedPayload, RecoveryConfig, RecoveryTuning,
    SimpleReceiverCore,
};

use super::simple_receive_bond::SimpleBondAddr;
use super::simple_rtc_association::{
    same_rtc_host, validated_rtc_report, SimpleRtcAssociations, SimpleRtcMatch,
};
use super::{
    core_to_io_error, simple_rtcp_addr, simple_rtp_addr, MainReceiverPeerConfig, ReceivePeerId,
    DEFAULT_MAIN_PEER_CAPACITY,
};

type StreamKey = (SocketAddr, u32);

// Allow four default sender report intervals before reclaiming an idle flow.
const IDLE_LIMIT: Duration = Duration::from_secs(4);

pub(super) fn scoped_rtcp_intervals(session: MainSessionConfig) -> RtcpIntervals {
    let interval = session.keepalive_interval.max(Duration::from_millis(1));
    RtcpIntervals {
        report: interval,
        echo: interval,
        ..RtcpIntervals::default()
    }
}

pub(super) fn peer_idle_limit(
    config: Option<&MainReceiverPeerConfig>,
    default_recovery_age: Duration,
) -> Duration {
    let max_recovery = config
        .and_then(|config| config.recovery.as_ref())
        .map_or(default_recovery_age, |(recovery, _)| recovery.length_max);
    let session = config
        .and_then(|config| config.session)
        .map_or(IDLE_LIMIT, |session| {
            session
                .session_timeout
                .max(session.keepalive_interval.saturating_mul(4))
        });
    session.max(max_recovery.saturating_mul(2))
}

pub(super) fn merge_peer_options(
    stored: &mut MainReceiverPeerConfig,
    supplied: &MainReceiverPeerConfig,
) {
    if supplied.recovery.is_some() {
        stored.recovery.clone_from(&supplied.recovery);
    }
    if supplied.session.is_some() {
        stored.session = supplied.session;
    }
    if supplied.cname.is_some() {
        stored.cname.clone_from(&supplied.cname);
    }
}

pub(super) fn apply_peer_options(core: &mut SimpleReceiverCore, config: &MainReceiverPeerConfig) {
    if let Some((recovery, congestion)) = &config.recovery {
        core.set_recovery_config(recovery.clone(), *congestion);
    }
    if let Some(session) = config.session {
        core.set_rtcp_intervals(scoped_rtcp_intervals(session));
    }
    if let Some(cname) = &config.cname {
        core.set_cname(cname.as_str());
    }
}

struct Stream {
    core: SimpleReceiverCore,
    peer_id: ReceivePeerId,
    receive_epoch: u64,
    last_media: Instant,
    last_control: Option<Instant>,
    rtcp: Option<SocketAddr>,
    rtc_inferred: Option<u64>,
    idle_limit: Duration,
}

impl Stream {
    fn last_activity(&self) -> Instant {
        self.last_control
            .map_or(self.last_media, |at| at.max(self.last_media))
    }

    fn is_live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_activity()) < self.idle_limit
    }

    fn receive_control(&mut self, rtcp: SocketAddr, now: Instant) {
        if self.rtcp != Some(rtcp) {
            self.core.reset_rtcp_path(now);
            self.rtcp = Some(rtcp);
        }
        self.last_control = Some(now);
    }
}

#[derive(Clone, Copy)]
struct PendingReport {
    report: SenderReport,
    received_at: Instant,
    received_ntp: u64,
    lifetime: Duration,
}

pub(super) struct SimpleReceiverSessions {
    streams: HashMap<StreamKey, Stream>,
    pending_reports: HashMap<StreamKey, PendingReport>,
    source_rtcp: HashMap<SocketAddr, SocketAddr>,
    peer_options: HashMap<SocketAddr, MainReceiverPeerConfig>,
    rtc: SimpleRtcAssociations,
    last: Option<StreamKey>,
    recovery_length_max: Duration,
    last_receive_epoch: u64,
}

impl Default for SimpleReceiverSessions {
    fn default() -> Self {
        Self {
            streams: HashMap::new(),
            pending_reports: HashMap::new(),
            source_rtcp: HashMap::new(),
            peer_options: HashMap::new(),
            rtc: SimpleRtcAssociations::default(),
            last: None,
            recovery_length_max: RecoveryConfig::default().length_max,
            last_receive_epoch: 0,
        }
    }
}

impl SimpleReceiverSessions {
    pub(super) fn peer_configuration(&self, peer: SocketAddr) -> Option<&MainReceiverPeerConfig> {
        self.peer_options.get(&peer)
    }

    pub(super) fn peer_configurations(
        &self,
    ) -> impl Iterator<Item = (SocketAddr, &MainReceiverPeerConfig)> {
        self.peer_options
            .iter()
            .map(|(&peer, options)| (peer, options))
    }

    pub(super) fn owns_flow(&self, peer: SocketAddr, flow: u32, epoch: u64) -> bool {
        self.streams
            .get(&(peer, flow))
            .is_some_and(|stream| stream.receive_epoch == epoch)
    }

    pub(super) fn configure_peer(
        &mut self,
        peer: SocketAddr,
        options: MainReceiverPeerConfig,
    ) -> io::Result<()> {
        if self.peer_options.len() >= DEFAULT_MAIN_PEER_CAPACITY
            && !self.peer_options.contains_key(&peer)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receiver peer options capacity reached",
            ));
        }
        let stored = self.peer_options.entry(peer).or_default();
        merge_peer_options(stored, &options);
        let idle_limit = peer_idle_limit(Some(stored), self.recovery_length_max);
        for (&(source, _), stream) in &mut self.streams {
            if source == peer {
                apply_peer_options(&mut stream.core, &options);
                stream.idle_limit = idle_limit;
            }
        }
        Ok(())
    }

    fn idle_limit_for_source(&self, peer: SocketAddr) -> Duration {
        peer_idle_limit(self.peer_options.get(&peer), self.recovery_length_max)
    }

    fn source_for_control(&self, control: SocketAddr) -> Option<SocketAddr> {
        self.configured_rtp(control).or_else(|| {
            simple_rtp_addr(control)
                .ok()
                .filter(|&source| self.expected_rtcp(source) == Some(control))
        })
    }

    fn idle_limit_for_control(&self, control: SocketAddr) -> Duration {
        if let Some(source) = self
            .source_for_control(control)
            .filter(|source| self.peer_options.contains_key(source))
        {
            return self.idle_limit_for_source(source);
        }
        // A nonadjacent report may be considered for a known source on the
        // same host once media establishes a unique correlation.
        self.peer_options
            .keys()
            .filter(|&&source| same_rtc_host(source, control))
            .map(|&source| self.idle_limit_for_source(source))
            .fold(
                peer_idle_limit(None, self.recovery_length_max),
                Duration::max,
            )
    }

    pub(super) fn address_for_peer(&self, peer_id: ReceivePeerId) -> Option<SocketAddr> {
        self.streams
            .iter()
            .find_map(|(&(source, _), stream)| (stream.peer_id == peer_id).then_some(source))
    }

    pub(super) fn request_playout_reanchor(
        &mut self,
        source: SocketAddr,
        flow: u32,
        epoch: u64,
        window: Duration,
        uses_source_clock: bool,
    ) -> bool {
        let Some(stream) = self
            .streams
            .get_mut(&(source, flow))
            .filter(|stream| stream.receive_epoch == epoch)
        else {
            return false;
        };
        stream
            .core
            .request_playout_reanchor(window, uses_source_clock);
        true
    }

    pub(super) fn configured_sources(
        &self,
    ) -> impl ExactSizeIterator<Item = (SocketAddr, SocketAddr)> + Clone + '_ {
        self.source_rtcp.iter().map(|(&rtp, &rtcp)| (rtp, rtcp))
    }

    pub(super) fn configured_rtcp(&self, rtp: SocketAddr) -> Option<SocketAddr> {
        self.source_rtcp.get(&rtp).copied()
    }

    pub(super) fn configured_rtp(&self, rtcp: SocketAddr) -> Option<SocketAddr> {
        self.source_rtcp
            .iter()
            .find_map(|(&rtp, &control)| (control == rtcp).then_some(rtp))
    }

    fn expected_rtcp(&self, rtp: SocketAddr) -> Option<SocketAddr> {
        self.configured_rtcp(rtp).or_else(|| {
            simple_rtcp_addr(rtp)
                .ok()
                .filter(|&rtcp| self.configured_rtp(rtcp).is_none())
        })
    }

    pub(super) fn configure_source_rtcp(
        &mut self,
        rtp: SocketAddr,
        rtcp: SocketAddr,
        now: Instant,
    ) -> io::Result<()> {
        if self.configured_rtp(rtcp).is_some_and(|other| other != rtp)
            || (self.source_rtcp.len() >= DEFAULT_MAIN_PEER_CAPACITY
                && !self.source_rtcp.contains_key(&rtp))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple control tuple is already assigned or source capacity is full",
            ));
        }
        self.source_rtcp.insert(rtp, rtcp);
        self.rtc.invalidate_inferences();
        let configured = &self.source_rtcp;
        for (&(source, _), stream) in &mut self.streams {
            let target = if source == rtp {
                Some(rtcp)
            } else if stream.rtcp == Some(rtcp) {
                simple_rtcp_addr(source)
                    .ok()
                    .filter(|target| !configured.values().any(|address| address == target))
            } else {
                continue;
            };
            if stream.rtcp != target {
                stream.rtcp = target;
                stream.last_control = None;
                stream.core.reset_rtcp_path(now);
            }
        }
        self.revoke_rtc_routes(now);
        Ok(())
    }

    pub(super) fn accept_rtp(
        &mut self,
        source: SocketAddr,
        raw: &[u8],
        now: Instant,
        template: &SimpleReceiverCore,
        rtc_only: bool,
    ) -> io::Result<Option<(u64, ReceivePeerId, ReceivedPayload)>> {
        let packet = RtpPacket::decode(raw).map_err(core_to_io_error)?;
        if packet.header.payload_type != RTP_PAYLOAD_TYPE_MPEGTS {
            return Err(core_to_io_error(
                rist_core::Error::UnsupportedRtpPayloadType(packet.header.payload_type),
            ));
        }
        let key = (source, packet.header.ssrc & !1);
        let live = self
            .streams
            .get(&key)
            .is_some_and(|stream| stream.is_live(now));
        if !live {
            self.prune(now);
            if self.streams.len() >= DEFAULT_MAIN_PEER_CAPACITY {
                return Ok(None);
            }
            let mut peer_id = None;
            for (&other, stream) in &mut self.streams {
                if other.0 == source {
                    peer_id = Some(stream.peer_id);
                }
                if same_flow_at_ip(other, key) && !self.source_rtcp.contains_key(&other.0) {
                    let canonical = simple_rtcp_addr(other.0).ok().filter(|target| {
                        !self
                            .source_rtcp
                            .values()
                            .any(|configured| configured == target)
                    });
                    if stream.rtcp != canonical {
                        // A guessed control route cannot identify one of
                        // several sources sharing this IP and SSRC.
                        stream.rtcp = canonical;
                        stream.last_control = None;
                        stream.core.reset_rtcp_path(now);
                    }
                }
            }
            self.last_receive_epoch = self.last_receive_epoch.wrapping_add(1);
            let mut core = template.fresh_for_flow(key.1);
            if let Some(options) = self.peer_options.get(&source) {
                apply_peer_options(&mut core, options);
            }
            self.streams.insert(
                key,
                Stream {
                    core,
                    peer_id: peer_id.unwrap_or_else(ReceivePeerId::allocate),
                    receive_epoch: self.last_receive_epoch,
                    last_media: now,
                    last_control: None,
                    rtcp: self.expected_rtcp(source),
                    rtc_inferred: None,
                    idle_limit: self.idle_limit_for_source(source),
                },
            );
        }
        let pending = if rtc_only {
            None
        } else {
            self.pending_report(key, now)
        };
        let stream = self.streams.get_mut(&key).expect("live receive stream");
        if let Some((rtcp, pending)) = pending {
            self.pending_reports.remove(&(rtcp, key.1));
            stream.receive_control(rtcp, pending.received_at);
            stream.core.handle_rtcp_packets(
                [RtcpPacket::SenderReport(pending.report)],
                pending.received_ntp,
            );
        }
        let payload = stream
            .core
            .accept_rtp_packet_at(packet, now)
            .map_err(core_to_io_error)?;
        stream.last_media = now;
        self.last = Some(key);
        Ok(Some((stream.receive_epoch, stream.peer_id, payload)))
    }

    fn sender_report(&self, source: SocketAddr, ssrc: u32, now: Instant) -> Option<SenderReport> {
        let key = (source, ssrc);
        // A sender report for absolute playout must use the consecutive
        // RTP/RTCP pair or the explicitly configured control address.
        let rtcp = self.expected_rtcp(source)?;
        self.streams
            .get(&key)
            .filter(|stream| stream.rtcp == Some(rtcp) && stream.is_live(now))
            .and_then(|stream| stream.core.sender_report())
            .or_else(|| {
                let pending = self.pending_reports.get(&(rtcp, ssrc))?;
                (now.saturating_duration_since(pending.received_at)
                    < pending.lifetime.min(self.idle_limit_for_source(source)))
                .then_some(pending.report)
            })
    }

    pub(super) fn rtc_sender_report(
        &mut self,
        source: SimpleBondAddr,
        header: RtpHeader,
        now: Instant,
        buffer: Duration,
    ) -> Option<SimpleRtcMatch> {
        let lifetime = self.idle_limit_for_source(source.remote);
        self.rtc.observe_original(source, header, now, lifetime);
        self.current_rtc_sender_report(source, header.ssrc & !1, now, buffer)
    }

    pub(super) fn current_rtc_sender_report(
        &mut self,
        source: SimpleBondAddr,
        ssrc: u32,
        now: Instant,
        buffer: Duration,
    ) -> Option<SimpleRtcMatch> {
        let lifetime = self.idle_limit_for_source(source.remote);
        let buffer = self
            .peer_options
            .get(&source.remote)
            .and_then(|config| config.recovery.as_ref())
            .map_or(buffer, |(config, _)| {
                config.length_min + config.length_max.saturating_sub(config.length_min) / 2
            });
        let exact = self.expected_rtcp(source.remote).and_then(|remote| {
            let control = SimpleBondAddr { remote, ..source };
            self.rtc
                .report_from(control, ssrc, now, lifetime)
                .or_else(|| self.sender_report(source.remote, ssrc, now))
                .map(|report| (control, report))
        });
        let matched = if let Some((control, report)) = exact {
            Some(self.rtc.exact(source, control, report, now))
        } else {
            let configured = &self.source_rtcp;
            let streams = &self.streams;
            let key = (source.remote, ssrc);
            let unique_media = !streams.iter().any(|(&other, stream)| {
                other != key && same_flow_at_ip(other, key) && stream.is_live(now)
            });
            self.rtc
                .matched(source, ssrc, now, lifetime, buffer, |control| {
                    unique_media
                        && !configured.contains_key(&source.remote)
                        && !configured.values().any(|&rtcp| rtcp == control.remote)
                })
        };
        self.revoke_rtc_routes(now);
        matched
    }

    pub(super) fn adopt_rtc_report(
        &mut self,
        source: SimpleBondAddr,
        ssrc: u32,
        matched: SimpleRtcMatch,
        now: Instant,
    ) {
        let Some(stream) = self.streams.get_mut(&(source.remote, ssrc & !1)) else {
            return;
        };
        stream.rtc_inferred = (matched.revision != 0).then_some(matched.revision);
        self.pending_reports
            .remove(&(matched.control.remote, ssrc & !1));
        if stream.rtcp == Some(matched.control.remote)
            && stream.core.sender_report() == Some(matched.report)
        {
            return;
        }
        let previous = stream
            .last_control
            .filter(|_| stream.rtcp == Some(matched.control.remote));
        stream.receive_control(matched.control.remote, now);
        stream.last_control =
            Some(previous.map_or(matched.arrived_at, |last| last.max(matched.arrived_at)));
        stream.core.handle_rtcp_packets(
            [RtcpPacket::SenderReport(matched.report)],
            matched.arrived_ntp,
        );
    }

    fn revoke_rtc_routes(&mut self, now: Instant) {
        for (&(remote, ssrc), stream) in &mut self.streams {
            let Some(revision) = stream.rtc_inferred else {
                continue;
            };
            let source = SimpleBondAddr {
                listener: 0,
                remote,
            };
            if self.rtc.inferred_is_current(source, ssrc, revision, now) {
                continue;
            }
            stream.rtc_inferred = None;
            let expected = self.source_rtcp.get(&remote).copied().or_else(|| {
                simple_rtcp_addr(remote).ok().filter(|target| {
                    !self.source_rtcp.values().any(|known| known == target)
                        && self
                            .rtc
                            .report_from(
                                SimpleBondAddr {
                                    remote: *target,
                                    ..source
                                },
                                ssrc,
                                now,
                                stream.idle_limit,
                            )
                            .is_some()
                })
            });
            if stream.rtcp != expected {
                stream.rtcp = expected;
                stream.last_control = None;
                stream.core.reset_rtcp_path(now);
            }
        }
    }

    fn pending_report(&self, key: StreamKey, now: Instant) -> Option<(SocketAddr, PendingReport)> {
        if self.pending_reports.is_empty() {
            return None;
        }
        let current = |pending: &&PendingReport| {
            now.saturating_duration_since(pending.received_at)
                < pending.lifetime.min(self.idle_limit_for_source(key.0))
        };
        if let Some(rtcp) = self.expected_rtcp(key.0) {
            if let Some(&pending) = self.pending_reports.get(&(rtcp, key.1)).filter(current) {
                return Some((rtcp, pending));
            }
        }
        if self.source_rtcp.contains_key(&key.0) {
            return None;
        }
        if self.streams.iter().any(|(other, stream)| {
            same_flow_at_ip(*other, key)
                && (*other != key
                    || stream.last_control.is_some_and(|last| {
                        now.saturating_duration_since(last) < stream.idle_limit
                    }))
        }) {
            return None;
        }
        unique(
            self.pending_reports
                .iter()
                .filter_map(|(&source, pending)| {
                    let reserved = simple_rtp_addr(source.0)
                        .is_ok_and(|rtp| self.streams.contains_key(&(rtp, key.1)) && rtp != key.0);
                    (!reserved
                        && self.configured_rtp(source.0).is_none()
                        && same_flow_at_ip(source, key)
                        && current(&pending))
                    .then_some((source.0, *pending))
                }),
        )
    }

    pub(super) fn handle_rtcp(
        &mut self,
        source: SocketAddr,
        raw: &[u8],
        now: Instant,
        template: &SimpleReceiverCore,
        rtc_only: bool,
    ) -> io::Result<Vec<Vec<u8>>> {
        let packets = decode_compound(raw).map_err(core_to_io_error)?;
        let now_ntp = ntp_now();
        let lifetime = self.idle_limit_for_control(source);
        let mut reports = packets.iter().filter_map(|packet| match packet {
            RtcpPacket::SenderReport(report) => Some(*report),
            _ => None,
        });
        let report = reports.next();
        let mixed =
            report.is_some_and(|first| reports.any(|other| (first.ssrc ^ other.ssrc) & !1 != 0));
        if !mixed {
            let control = SimpleBondAddr {
                listener: 0,
                remote: source,
            };
            if let Some(report) = validated_rtc_report(&packets) {
                self.rtc.observe_report(control, report, now, lifetime);
                self.revoke_rtc_routes(now);
            } else if let Some(report) = report {
                self.rtc
                    .observe_exact_report(control, report, now, lifetime);
            }
            let hint = report.map(|report| report.ssrc & !1).or_else(|| {
                packets.iter().find_map(|packet| match *packet {
                    RtcpPacket::SourceDescription { ssrc, .. }
                    | RtcpPacket::EmptyReceiverReport { ssrc } => Some(ssrc & !1),
                    RtcpPacket::ReceiverReport(report) => Some(report.ssrc & !1),
                    _ => None,
                })
            });
            if let Some(key) = self.control_stream(source, hint, report.is_some(), now, rtc_only) {
                let stream = self.streams.get_mut(&key).expect("checked receive stream");
                stream.receive_control(source, now);
                self.pending_reports.remove(&(source, key.1));
                return Ok(stream.core.handle_rtcp_packets(packets, now_ntp).0);
            }
            if let Some(report) = report {
                let key = (source, report.ssrc & !1);
                if self.pending_reports.len() >= DEFAULT_MAIN_PEER_CAPACITY
                    && !self.pending_reports.contains_key(&key)
                {
                    if let Some(oldest) = self
                        .pending_reports
                        .iter()
                        .min_by_key(|(key, report)| (report.received_at, **key))
                        .map(|(key, _)| *key)
                    {
                        self.pending_reports.remove(&oldest);
                    }
                }
                self.pending_reports.insert(
                    key,
                    PendingReport {
                        report,
                        received_at: now,
                        received_ntp: now_ntp,
                        lifetime,
                    },
                );
            }
        }
        let cname = self
            .source_for_control(source)
            .and_then(|source| self.peer_options.get(&source))
            .and_then(|options| options.cname.as_deref());
        Ok(packets
            .into_iter()
            .filter_map(|packet| {
                let RtcpPacket::Echo(Echo {
                    ssrc,
                    ntp_timestamp,
                    kind: EchoKind::Request,
                }) = packet
                else {
                    return None;
                };
                Some(match cname {
                    Some(cname) => {
                        template.build_echo_response_with_cname(ssrc, ntp_timestamp, now_ntp, cname)
                    }
                    None => template.build_echo_response(ssrc, ntp_timestamp, now_ntp),
                })
            })
            .collect())
    }

    fn control_stream(
        &self,
        rtcp: SocketAddr,
        hint: Option<u32>,
        has_report: bool,
        now: Instant,
        rtc_only: bool,
    ) -> Option<StreamKey> {
        let live = |stream: &Stream| stream.is_live(now);
        if let Some(rtp) = self.configured_rtp(rtcp) {
            if let Some(ssrc) = hint {
                let key = (rtp, ssrc);
                return self.streams.get(&key).is_some_and(live).then_some(key);
            }
            return unique(
                self.streams
                    .iter()
                    .filter_map(|(&key, stream)| (key.0 == rtp && live(stream)).then_some(key)),
            );
        }
        if let (Ok(rtp), Some(ssrc)) = (simple_rtp_addr(rtcp), hint) {
            let key = (rtp, ssrc);
            if !self.source_rtcp.contains_key(&rtp) && self.streams.get(&key).is_some_and(live) {
                return Some(key);
            }
        }
        let routed = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.rtcp == Some(rtcp) && live(stream));
        if let Some(key) = unique(
            routed
                .clone()
                .filter_map(|(&key, _)| (hint == Some(key.1)).then_some(key)),
        ) {
            return Some(key);
        }
        if !has_report {
            return unique(routed.map(|(&key, _)| key));
        }
        if rtc_only {
            return None;
        }
        // librist can bind RTP and RTCP to independent source ports. An SR
        // can identify a nonadjacent feedback route when the source IP and
        // SSRC match one live stream and no other RTP source owns that route.
        let ssrc = hint?;
        let (key, stream) = unique(self.streams.iter().filter(|(key, stream)| {
            same_flow_at_ip(**key, (rtcp, ssrc))
                && live(stream)
                && !self.source_rtcp.contains_key(&key.0)
        }))?;
        (routed.map(|(other, _)| other.0).all(|peer| peer == key.0)
            && stream.last_control.map_or(true, |last| {
                now.saturating_duration_since(last) >= stream.idle_limit
            }))
        .then_some(*key)
    }

    fn prune(&mut self, now: Instant) {
        self.revoke_rtc_routes(now);
        self.streams.retain(|_, stream| stream.is_live(now));
        self.pending_reports.retain(|_, report| {
            now.saturating_duration_since(report.received_at) < report.lifetime
        });
        if self
            .last
            .is_some_and(|key| !self.streams.contains_key(&key))
        {
            self.last = self
                .streams
                .iter()
                .max_by_key(|(key, stream)| (stream.last_media, **key))
                .map(|(key, _)| *key);
        }
    }

    pub(super) fn forget_peer(&mut self, peer: SocketAddr) {
        self.rtc.forget_source(SimpleBondAddr {
            listener: 0,
            remote: peer,
        });
        self.source_rtcp.remove(&peer);
        self.peer_options.remove(&peer);
        self.rtc.invalidate_inferences();
        self.streams.retain(|(rtp, _), _| *rtp != peer);
        self.pending_reports
            .retain(|(rtcp, _), _| simple_rtp_addr(*rtcp).ok() != Some(peer));
        self.prune(Instant::now());
    }

    pub(super) fn clear(&mut self) {
        self.streams.clear();
        self.pending_reports.clear();
        self.source_rtcp.clear();
        self.peer_options.clear();
        self.rtc = SimpleRtcAssociations::default();
        self.last = None;
    }

    pub(super) fn set_recovery_config(
        &mut self,
        config: &RecoveryConfig,
        congestion: CongestionControlMode,
    ) {
        self.recovery_length_max = config.length_max;
        for (&(source, _), stream) in &mut self.streams {
            let options = self.peer_options.get(&source);
            if !options.is_some_and(|options| options.recovery.is_some()) {
                stream.core.set_recovery_config(config.clone(), congestion);
            }
            stream.idle_limit = peer_idle_limit(options, self.recovery_length_max);
        }
    }

    pub(super) fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        for stream in self.streams.values_mut() {
            stream.core.set_recovery_tuning(tuning);
        }
    }

    pub(super) fn next_timeout(&self) -> Option<Instant> {
        self.streams
            .values()
            .flat_map(|stream| {
                [
                    stream
                        .rtcp
                        .map(|_| stream.core.next_poll_at().unwrap_or(stream.last_media)),
                    stream.last_activity().checked_add(stream.idle_limit),
                ]
            })
            .flatten()
            .min()
    }

    pub(super) fn poll(
        &mut self,
        now: Instant,
        now_ntp: u64,
        mut send: impl FnMut(SocketAddr, &[u8]) -> bool,
    ) {
        self.prune(now);
        let max_packets =
            (rist_core::simple::MAX_NACK_PACKETS_PER_POLL / self.streams.len().max(1)).max(1);
        for stream in self.streams.values_mut() {
            if let Some(rtcp) = stream.rtcp {
                if !stream.core.next_poll_at().is_some_and(|due| due > now) {
                    stream
                        .core
                        .poll_rtcp_with(now, now_ntp, max_packets, |packet| send(rtcp, packet));
                }
            }
        }
    }

    pub(super) fn latest_peer(&self) -> Option<SocketAddr> {
        self.last.map(|(peer, _)| peer)
    }

    pub(super) fn latest_control(&self) -> Option<SocketAddr> {
        let key = self.last?;
        let stream = self.streams.get(&key)?;
        if stream.rtc_inferred.is_some_and(|revision| {
            !self.rtc.inferred_is_current(
                SimpleBondAddr {
                    listener: 0,
                    remote: key.0,
                },
                key.1,
                revision,
                Instant::now(),
            )
        }) {
            return None;
        }
        stream.rtcp
    }

    pub(super) fn latest(&self) -> Option<&SimpleReceiverCore> {
        self.streams.get(&self.last?).map(|stream| &stream.core)
    }

    pub(super) fn latest_mut(&mut self) -> Option<&mut SimpleReceiverCore> {
        self.streams
            .get_mut(&self.last?)
            .map(|stream| &mut stream.core)
    }

    pub(super) fn flow(&self, peer: SocketAddr, ssrc: u32) -> Option<&SimpleReceiverCore> {
        self.streams.get(&(peer, ssrc)).map(|stream| &stream.core)
    }

    pub(super) fn feedback_to(&mut self, peer: SocketAddr) -> Option<(SocketAddr, Vec<u8>)> {
        self.revoke_rtc_routes(Instant::now());
        let stream = self
            .streams
            .iter_mut()
            .filter(|((source, _), _)| *source == peer)
            .max_by_key(|(key, stream)| (stream.last_media, **key))?
            .1;
        Some((stream.rtcp?, stream.core.build_feedback_and_record()))
    }
}

fn same_flow_at_ip(first: StreamKey, other: StreamKey) -> bool {
    first.1 == other.1 && same_rtc_host(first.0, other.0)
}

fn unique<T>(mut candidates: impl Iterator<Item = T>) -> Option<T> {
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rist_core::packet::rtcp::{encode_sdes_cname, encode_sender_report, NackMode};
    use rist_core::packet::rtp::encode_packet;

    const FLOW: u32 = 42;
    const BUFFER: Duration = Duration::from_millis(100);

    fn path(port: u16) -> SimpleBondAddr {
        SimpleBondAddr {
            listener: 0,
            remote: ([127, 0, 0, 1], port).into(),
        }
    }

    fn template() -> SimpleReceiverCore {
        SimpleReceiverCore::new(FLOW, "receiver", NackMode::Range)
    }

    fn header(sequence: u16, millis: u32) -> RtpHeader {
        RtpHeader::new_mpegts(sequence, 100_000 + millis * 90, FLOW)
    }

    #[test]
    fn expired_simple_peer_id_is_not_reused_on_the_same_tuple() {
        let mut sessions = SimpleReceiverSessions::default();
        let source = path(5200).remote;
        let template = template();
        let at = Instant::now();
        let receive = |sessions: &mut SimpleReceiverSessions, now| {
            sessions
                .accept_rtp(
                    source,
                    &encode_packet(header(100, 0), b"media"),
                    now,
                    &template,
                    false,
                )
                .unwrap()
                .unwrap()
                .1
        };
        let old = receive(&mut sessions, at);
        assert_eq!(sessions.address_for_peer(old), Some(source));
        let expires = at + sessions.idle_limit_for_source(source);
        sessions.prune(expires);
        assert_eq!(sessions.address_for_peer(old), None);
        let replacement = receive(&mut sessions, expires);
        assert_ne!(old, replacement);
        assert_eq!(sessions.address_for_peer(replacement), Some(source));
    }

    fn input_report(
        sessions: &mut SimpleReceiverSessions,
        control: SimpleBondAddr,
        now: Instant,
        timestamp: u32,
        cname: Option<&str>,
    ) {
        let mut raw = Vec::new();
        encode_sender_report(
            SenderReport {
                ssrc: FLOW,
                ntp_timestamp: 1 << 32,
                rtp_timestamp: timestamp,
                sender_packets: 0,
                sender_bytes: 0,
            },
            &mut raw,
        );
        if let Some(cname) = cname {
            encode_sdes_cname(FLOW, cname, &mut raw);
        }
        sessions
            .handle_rtcp(control.remote, &raw, now, &template(), true)
            .unwrap();
    }

    #[test]
    fn independent_rtc_ports_match_with_either_packet_order() {
        let source = path(41001);
        let control = path(43000);
        for report_first in [false, true] {
            let mut sessions = SimpleReceiverSessions::default();
            let now = Instant::now();
            let middle = now + Duration::from_millis(10);
            if report_first {
                input_report(
                    &mut sessions,
                    control,
                    now,
                    header(0, 0).timestamp,
                    Some("source"),
                );
            } else {
                assert!(sessions
                    .rtc_sender_report(source, header(0, 0), now, BUFFER)
                    .is_none());
                input_report(
                    &mut sessions,
                    control,
                    middle,
                    header(0, 10).timestamp,
                    Some("source"),
                );
            }
            let matches = sessions
                .rtc_sender_report(
                    source,
                    header(1, 20),
                    now + Duration::from_millis(20),
                    BUFFER,
                )
                .unwrap();
            assert_eq!(matches.control, control);
            assert_ne!(matches.revision, 0);
        }
    }

    #[test]
    fn competing_rtcp_report_revokes_inferred_feedback_before_more_media() {
        let mut sessions = SimpleReceiverSessions::default();
        let source = path(41001);
        let control = path(43000);
        let now = Instant::now();
        input_report(
            &mut sessions,
            control,
            now,
            header(100, 0).timestamp,
            Some("source"),
        );
        for (seq, millis) in [(100, 1), (102, 2)] {
            let arrived = now + Duration::from_millis(millis.into());
            let media = header(seq, millis);
            let matches = sessions
                .rtc_sender_report(source, media, arrived, BUFFER)
                .unwrap();
            sessions
                .accept_rtp(
                    source.remote,
                    &encode_packet(media, b"media"),
                    arrived,
                    &template(),
                    true,
                )
                .unwrap();
            sessions.adopt_rtc_report(source, FLOW, matches, arrived);
        }
        let revision = sessions.streams[&(source.remote, FLOW)]
            .rtc_inferred
            .unwrap();
        let next_report = now + Duration::from_millis(3);
        input_report(
            &mut sessions,
            control,
            next_report,
            header(0, 3).timestamp,
            Some("source"),
        );
        assert_eq!(
            sessions
                .current_rtc_sender_report(source, FLOW, next_report, BUFFER)
                .unwrap()
                .revision,
            revision
        );
        assert_eq!(sessions.latest_control(), Some(control.remote));

        let competitor = now + Duration::from_millis(4);
        input_report(
            &mut sessions,
            path(43002),
            competitor,
            header(0, 4).timestamp,
            Some("other"),
        );
        assert_eq!(sessions.latest_control(), None);
        assert!(sessions
            .current_rtc_sender_report(source, FLOW, competitor, BUFFER)
            .is_none());
        sessions.poll(now + Duration::from_millis(50), 0, |_, _| {
            panic!("revoked RTCP route")
        });
        assert_eq!(sessions.latest().unwrap().missing_sequences(), [101]);
    }

    #[test]
    fn ambiguous_observed_media_does_not_bind_but_exact_routes_win() {
        let mut sessions = SimpleReceiverSessions::default();
        let a = path(41001);
        let b = path(41020);
        let now = Instant::now();
        for source in [a, b] {
            assert!(sessions
                .rtc_sender_report(source, header(0, 0), now, BUFFER)
                .is_none());
        }
        input_report(
            &mut sessions,
            path(43000),
            now,
            header(0, 0).timestamp,
            Some("source"),
        );
        for source in [a, b] {
            assert!(sessions
                .current_rtc_sender_report(source, FLOW, now, BUFFER)
                .is_none());
        }

        let b_control = path(41021);
        input_report(&mut sessions, b_control, now, header(0, 0).timestamp, None);
        let canonical = sessions
            .current_rtc_sender_report(b, FLOW, now, BUFFER)
            .unwrap();
        assert_eq!(canonical.control, b_control);
        assert_eq!(canonical.revision, 0);
        let a_control = path(43202);
        sessions
            .configure_source_rtcp(a.remote, a_control.remote, now)
            .unwrap();
        input_report(&mut sessions, a_control, now, header(0, 0).timestamp, None);
        let manual = sessions
            .current_rtc_sender_report(a, FLOW, now, BUFFER)
            .unwrap();
        assert_eq!(manual.control, a_control);
        assert_eq!(manual.revision, 0);
    }

    #[test]
    fn inferred_rtc_rejects_unvalidated_or_implausible_reports_and_revises_after_expiry() {
        let mut sessions = SimpleReceiverSessions::default();
        let source = path(41001);
        let control = path(43000);
        let now = Instant::now();
        input_report(&mut sessions, control, now, header(0, 0).timestamp, None);
        assert!(sessions
            .rtc_sender_report(source, header(0, 0), now, BUFFER)
            .is_none());
        input_report(
            &mut sessions,
            control,
            now,
            header(0, 5_000).timestamp,
            Some("source"),
        );
        assert!(sessions
            .current_rtc_sender_report(source, FLOW, now, BUFFER)
            .is_none());
        input_report(
            &mut sessions,
            control,
            now,
            header(0, 0).timestamp,
            Some("source"),
        );
        let first = sessions
            .current_rtc_sender_report(source, FLOW, now, BUFFER)
            .unwrap();
        let later = now + IDLE_LIMIT;
        input_report(
            &mut sessions,
            control,
            later,
            header(0, 4_000).timestamp,
            Some("source"),
        );
        let next = sessions
            .rtc_sender_report(source, header(1, 4_000), later, BUFFER)
            .unwrap();
        assert_ne!(first.revision, next.revision);
    }
}
