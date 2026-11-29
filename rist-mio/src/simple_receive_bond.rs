use super::simple_receive_sessions::{
    apply_peer_options, merge_peer_options, scoped_rtcp_intervals,
};
use super::simple_rtc_association::{
    same_rtc_host, unambiguous_rtc_report, validated_rtc_report, SimpleRtcAssociations,
    SimpleRtcMatch,
};
use super::{
    core_to_io_error, rtcp_reports_match_flow, simple_rtcp_addr, simple_rtp_addr,
    MainReceiverPeerConfig, ReceiveBufferState, ReceivePeerId, DEFAULT_MAIN_PEER_CAPACITY,
};
use rist_core::packet::rtcp::{
    decode_compound, encode_sender_report, Echo, EchoKind, RtcpPacket, SenderReport,
};
use rist_core::packet::rtp::{RtpHeader, RtpPacket, RTP_PAYLOAD_TYPE_MPEGTS};
use rist_core::simple::{RtcpIntervals, DEFAULT_RTCP_ECHO_INTERVAL};
use rist_core::time::ntp_now;
use rist_core::{
    CongestionControlMode, MainSessionConfig, ReceivedPayload, ReceiverStats, RecoveryConfig,
    RecoveryTuning, SimpleReceiverCore,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct SimpleBondAddr {
    pub(super) listener: usize,
    pub(super) remote: SocketAddr,
}

/// Settings for one RTP/RTCP socket pair in a Simple receive bond.
#[derive(Debug, Clone, Default)]
pub struct SimpleReceiverBondPathConfig {
    /// An exact RTP peer for a caller, or `None` for a passive path.
    pub remote: Option<SocketAddr>,
    /// Optional exact caller RTCP peer. The next UDP port is the default.
    pub remote_rtcp: Option<SocketAddr>,
    pub recovery_priority: u32,
    pub recovery: Option<(RecoveryConfig, CongestionControlMode)>,
    pub session: Option<MainSessionConfig>,
    pub cname: Option<String>,
}

struct Leg {
    peer_id: ReceivePeerId,
    rtcp: Option<SocketAddr>,
    fixed: bool,
    last_rtcp_activity: Option<Instant>,
    priority: u32,
    session: MainSessionConfig,
    session_is_scoped: bool,
    recovery: Option<(RecoveryConfig, CongestionControlMode)>,
    cname: Option<String>,
    next_caller_probe: Option<Instant>,
    flow_id: Option<u32>,
    last_activity: Option<Instant>,
    control: SimpleReceiverCore,
    sender_report: Option<TimedSenderReport>,
    inferred_rtc_revision: Option<u64>,
}

impl Leg {
    fn new(rtp: SocketAddr, priority: u32, fixed: bool, template: &SimpleReceiverCore) -> Self {
        Self {
            peer_id: ReceivePeerId::allocate(),
            rtcp: simple_rtcp_addr(rtp).ok(),
            fixed,
            last_rtcp_activity: None,
            priority,
            session: MainSessionConfig {
                keepalive_interval: DEFAULT_RTCP_ECHO_INTERVAL,
                ..MainSessionConfig::default()
            },
            session_is_scoped: false,
            recovery: None,
            cname: None,
            next_caller_probe: None,
            flow_id: None,
            last_activity: None,
            control: template.fresh_for_flow(0),
            sender_report: None,
            inferred_rtc_revision: None,
        }
    }

    fn configure_path(&mut self, config: &SimpleReceiverBondPathConfig) {
        self.recovery.clone_from(&config.recovery);
        self.cname.clone_from(&config.cname);
        if let Some(session) = config.session {
            self.session = session;
            self.session_is_scoped = true;
        }
        self.configure_control();
    }

    fn configure_peer_options(&mut self, options: &MainReceiverPeerConfig) {
        if options.recovery.is_some() {
            self.recovery.clone_from(&options.recovery);
        }
        if let Some(session) = options.session {
            self.session = session;
            self.session_is_scoped = true;
        }
        if options.cname.is_some() {
            self.cname.clone_from(&options.cname);
        }
        apply_peer_options(&mut self.control, options);
    }

    fn configure_control(&mut self) {
        if let Some((config, congestion)) = &self.recovery {
            self.control
                .set_recovery_config(config.clone(), *congestion);
        }
        if let Some(cname) = &self.cname {
            self.control.set_cname(cname.as_str());
        }
        let intervals = if self.session_is_scoped {
            scoped_rtcp_intervals(self.session)
        } else {
            RtcpIntervals::default()
        };
        self.control.set_rtcp_intervals(intervals);
    }

    fn silence_limit(&self, buffer: Duration) -> Duration {
        let buffer = self.buffer_midpoint(buffer);
        self.session
            .session_timeout
            .max(self.session.keepalive_interval.saturating_mul(4))
            .max(buffer.saturating_mul(2))
    }

    fn buffer_midpoint(&self, inherited: Duration) -> Duration {
        self.recovery
            .as_ref()
            .map_or(inherited, |(config, _)| recovery_midpoint(config))
    }

    fn variable_buffer(&self, inherited: bool) -> bool {
        self.recovery.as_ref().map_or(inherited, |(config, _)| {
            config.length_min < config.length_max
        })
    }

    fn timed_out(&self, now: Instant, buffer: Duration) -> bool {
        self.last_activity
            .is_some_and(|last| now.saturating_duration_since(last) >= self.silence_limit(buffer))
    }

    fn control_is_live(&self, now: Instant, buffer: Duration) -> bool {
        self.fixed
            || self.last_rtcp_activity.is_some_and(|last| {
                now.saturating_duration_since(last) < self.silence_limit(buffer)
            })
    }

    fn bind_control(&mut self, remote: SocketAddr, now: Instant) {
        if self.rtcp != Some(remote) {
            self.control.reset_rtcp_path(now);
            self.sender_report = None;
            self.inferred_rtc_revision = None;
            self.rtcp = Some(remote);
        }
        self.last_rtcp_activity = Some(now);
    }
}

fn recovery_midpoint(config: &RecoveryConfig) -> Duration {
    config
        .length_min
        .saturating_add(config.length_max.saturating_sub(config.length_min) / 2)
}

struct PendingControl {
    flow: u32,
    sender_report: Option<TimedSenderReport>,
    arrived_at: Instant,
}

#[derive(Clone, Copy)]
struct TimedSenderReport {
    report: SenderReport,
    arrived_ntp: u64,
}

const BUFFER_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const BUFFER_CHANGE_THRESHOLD: Duration = Duration::from_millis(15);
const BUFFER_RAMP_STEPS: u32 = 100;
const BUFFER_RAMP_COOLDOWN: Duration = Duration::from_secs(2);

#[derive(Clone, Copy)]
enum BufferAdjustment {
    Sample { at: Instant, scaling: bool },
    Ramp(BufferRamp),
}

impl BufferAdjustment {
    fn deadline(self) -> Instant {
        match self {
            Self::Sample { at, .. } => at,
            Self::Ramp(ramp) => ramp.next_step,
        }
    }

    fn scaling(self) -> bool {
        match self {
            Self::Sample { scaling, .. } => scaling,
            Self::Ramp(_) => true,
        }
    }
}

#[derive(Clone, Copy)]
struct BufferRamp {
    target: Duration,
    step: Duration,
    interval: Duration,
    next_step: Instant,
    steps_left: u32,
}

struct Flow {
    core: SimpleReceiverCore,
    receive_epoch: u64,
    playout_buffer: Option<Duration>,
    created_at: Instant,
    buffer_adjustment: Option<BufferAdjustment>,
}

impl Flow {
    fn sample_buffer(&mut self, now: Instant, target: Duration) {
        let current = self.core.recovery_age();
        let difference = current.max(target) - current.min(target);
        if difference <= BUFFER_CHANGE_THRESHOLD {
            self.buffer_adjustment = Some(BufferAdjustment::Sample {
                at: now + BUFFER_SAMPLE_INTERVAL,
                scaling: false,
            });
            return;
        }
        // librist spreads the change over 100 steps, each eight times the
        // step size apart (rist-common.c:4518–4545).
        let step = difference / BUFFER_RAMP_STEPS;
        let interval = step * 8;
        let Some(next_step) = now.checked_add(interval) else {
            self.buffer_adjustment = Some(BufferAdjustment::Sample {
                at: now + BUFFER_SAMPLE_INTERVAL,
                scaling: false,
            });
            return;
        };
        self.buffer_adjustment = Some(BufferAdjustment::Ramp(BufferRamp {
            target,
            step,
            interval,
            next_step,
            steps_left: BUFFER_RAMP_STEPS,
        }));
    }

    fn advance_buffer(&mut self, now: Instant, mut ramp: BufferRamp) {
        let passed = now.saturating_duration_since(ramp.next_step).as_nanos();
        let steps = (passed / ramp.interval.as_nanos() + 1).min(u128::from(ramp.steps_left)) as u32;
        ramp.steps_left -= steps;
        let current = self.core.recovery_age();
        let window = if ramp.steps_left == 0 {
            self.buffer_adjustment = Some(BufferAdjustment::Sample {
                at: now + BUFFER_RAMP_COOLDOWN,
                scaling: true,
            });
            ramp.target
        } else {
            self.buffer_adjustment = ramp
                .next_step
                .checked_add(ramp.interval.saturating_mul(steps))
                .map(|next_step| BufferAdjustment::Ramp(BufferRamp { next_step, ..ramp }));
            let delta = ramp.step * steps;
            if ramp.target > current {
                current.saturating_add(delta).min(ramp.target)
            } else {
                current.saturating_sub(delta).max(ramp.target)
            }
        };
        self.core.set_recovery_age(window, now);
        self.playout_buffer = Some(window);
    }
}

pub(super) struct SimpleReceiverBond {
    paths: HashMap<usize, SimpleReceiverBondPathConfig>,
    peer_options: HashMap<SimpleBondAddr, MainReceiverPeerConfig>,
    legs: HashMap<SimpleBondAddr, Leg>,
    pending_control: HashMap<SimpleBondAddr, PendingControl>,
    // Only accepted RTP opens a flow. Its last leg releases it.
    flows: BTreeMap<u32, Flow>,
    recovery_buffer: Duration,
    variable_recovery: bool,
    last_receive_epoch: u64,
    rtc: SimpleRtcAssociations,
}

impl Default for SimpleReceiverBond {
    fn default() -> Self {
        Self {
            paths: HashMap::new(),
            peer_options: HashMap::new(),
            legs: HashMap::new(),
            pending_control: HashMap::new(),
            flows: BTreeMap::new(),
            recovery_buffer: recovery_midpoint(&RecoveryConfig::default()),
            variable_recovery: false,
            last_receive_epoch: 0,
            rtc: SimpleRtcAssociations::default(),
        }
    }
}

impl SimpleReceiverBond {
    pub(super) fn configure_path(
        &mut self,
        index: usize,
        config: SimpleReceiverBondPathConfig,
        template: &SimpleReceiverCore,
    ) -> io::Result<()> {
        if let Some(remote) = config.remote {
            let rtcp = config.remote_rtcp.expect("resolved caller RTCP tuple");
            let peer = SimpleBondAddr {
                listener: index,
                remote,
            };
            self.add_peer(peer, rtcp, config.recovery_priority, template)?;
            let leg = self.legs.get_mut(&peer).expect("configured caller leg");
            leg.control = template.fresh_for_flow(template.stats().flow_id);
            leg.configure_path(&config);
            if let Some(options) = self.peer_options.get(&peer) {
                leg.configure_peer_options(options);
            }
            leg.next_caller_probe = Some(Instant::now());
        } else {
            for (path, leg) in &mut self.legs {
                if path.listener == index {
                    leg.configure_path(&config);
                    if let Some(options) = self.peer_options.get(path) {
                        leg.configure_peer_options(options);
                    }
                }
            }
        }
        self.paths.insert(index, config);
        Ok(())
    }

    pub(super) fn path_configured(&self, index: usize) -> bool {
        self.paths.contains_key(&index)
    }

    pub(super) fn caller_remote(&self, index: usize, control: bool) -> Option<SocketAddr> {
        let config = self.paths.get(&index)?;
        if control {
            config.remote_rtcp
        } else {
            config.remote
        }
    }

    pub(super) fn has_legs_on(&self, index: usize) -> bool {
        self.legs.keys().any(|path| path.listener == index)
    }

    pub(super) fn check_caller_capacity(&self, predecessor_legs: usize) -> io::Result<()> {
        if self.legs.len().saturating_add(predecessor_legs) >= DEFAULT_MAIN_PEER_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receiver bond peer capacity reached",
            ));
        }
        Ok(())
    }

    pub(super) fn add_primary_sources(
        &mut self,
        sources: impl ExactSizeIterator<Item = (SocketAddr, SocketAddr)> + Clone,
        priority: u32,
        template: &SimpleReceiverCore,
    ) -> io::Result<()> {
        if self.legs.len().saturating_add(sources.len()) > DEFAULT_MAIN_PEER_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receiver bond peer capacity reached",
            ));
        }
        let sources = sources.map(|(remote, rtcp)| {
            (
                SimpleBondAddr {
                    listener: 0,
                    remote,
                },
                rtcp,
            )
        });
        for (peer, rtcp) in sources.clone() {
            self.check_control_owner(peer, rtcp)?;
        }
        for (peer, rtcp) in sources {
            self.add_peer(peer, rtcp, priority, template)?;
        }
        Ok(())
    }

    pub(super) fn add_peer(
        &mut self,
        peer: SimpleBondAddr,
        rtcp: SocketAddr,
        priority: u32,
        template: &SimpleReceiverCore,
    ) -> io::Result<()> {
        if self.legs.len() >= DEFAULT_MAIN_PEER_CAPACITY && !self.legs.contains_key(&peer) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receiver bond peer capacity reached",
            ));
        }
        self.check_control_owner(peer, rtcp)?;
        let config = self.paths.get(&peer.listener);
        let options = self.peer_options.get(&peer);
        let leg = self.legs.entry(peer).or_insert_with(|| {
            let mut leg = Leg::new(peer.remote, priority, true, template);
            if let Some(config) = config {
                leg.configure_path(config);
            }
            if let Some(options) = options {
                leg.configure_peer_options(options);
            }
            leg
        });
        leg.priority = priority;
        leg.bind_control(rtcp, Instant::now());
        leg.fixed = true;
        self.rtc.invalidate_inferences();
        Ok(())
    }

    pub(super) fn configure_source_rtcp(
        &mut self,
        peer: SimpleBondAddr,
        rtcp: SocketAddr,
        now: Instant,
    ) -> io::Result<()> {
        self.check_control_owner(peer, rtcp)?;
        let leg = self
            .legs
            .get_mut(&peer)
            .expect("source belongs to the bond");
        if leg.rtcp != Some(rtcp) {
            leg.bind_control(rtcp, now);
        }
        leg.fixed = true;
        if let Some(config) = self.paths.get_mut(&peer.listener) {
            if config.remote == Some(peer.remote) {
                config.remote_rtcp = Some(rtcp);
            }
        }
        self.rtc.invalidate_inferences();
        Ok(())
    }

    pub(super) fn control_peer(&self, source: SimpleBondAddr) -> Option<SimpleBondAddr> {
        self.legs.iter().find_map(|(path, leg)| {
            (path.listener == source.listener && leg.rtcp == Some(source.remote)).then_some(*path)
        })
    }

    fn check_control_owner(&self, peer: SimpleBondAddr, rtcp: SocketAddr) -> io::Result<()> {
        if self
            .control_peer(SimpleBondAddr {
                remote: rtcp,
                ..peer
            })
            .is_some_and(|path| path != peer)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple control tuple is already assigned on this listener",
            ));
        }
        Ok(())
    }

    pub(super) fn contains(&self, peer: SimpleBondAddr) -> bool {
        self.legs.contains_key(&peer)
    }

    pub(super) fn fixed_rtcp(&self, peer: SimpleBondAddr) -> Option<SocketAddr> {
        self.legs.get(&peer).filter(|leg| leg.fixed)?.rtcp
    }

    pub(super) fn set_listener_priority(&mut self, listener: usize, priority: u32) {
        for (path, leg) in &mut self.legs {
            if path.listener == listener && !leg.fixed {
                leg.priority = priority;
            }
        }
    }

    pub(super) fn configure_peer(
        &mut self,
        peer: SimpleBondAddr,
        recovery: Option<(RecoveryConfig, CongestionControlMode)>,
        session: Option<MainSessionConfig>,
    ) -> io::Result<()> {
        let leg = self.legs.get_mut(&peer).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Simple receiver bond peer is not configured",
            )
        })?;
        leg.recovery = recovery;
        if let Some((config, congestion)) = &leg.recovery {
            leg.control.set_recovery_config(config.clone(), *congestion);
        }
        if let Some(session) = session {
            leg.session = session;
            leg.session_is_scoped = true;
            leg.control
                .set_rtcp_intervals(scoped_rtcp_intervals(session));
        }
        Ok(())
    }

    pub(super) fn configure_peer_options(
        &mut self,
        peer: SimpleBondAddr,
        options: &MainReceiverPeerConfig,
    ) -> io::Result<()> {
        self.check_peer_options_capacity(std::iter::once(peer))?;
        merge_peer_options(self.peer_options.entry(peer).or_default(), options);
        if let Some(leg) = self.legs.get_mut(&peer) {
            leg.configure_peer_options(options);
        }
        Ok(())
    }

    pub(super) fn peer_configuration(
        &self,
        peer: SimpleBondAddr,
    ) -> Option<&MainReceiverPeerConfig> {
        self.peer_options.get(&peer)
    }

    fn scoped_source_for_control(&self, control: SimpleBondAddr) -> Option<SimpleBondAddr> {
        let remote = simple_rtp_addr(control.remote).ok()?;
        let source = SimpleBondAddr { remote, ..control };
        self.peer_options.contains_key(&source).then_some(source)
    }

    pub(super) fn check_peer_options_capacity(
        &self,
        peers: impl Iterator<Item = SimpleBondAddr>,
    ) -> io::Result<()> {
        let additions = peers
            .filter(|peer| !self.peer_options.contains_key(peer))
            .count();
        if self.peer_options.len() + additions > DEFAULT_MAIN_PEER_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receiver bond peer options capacity reached",
            ));
        }
        Ok(())
    }

    pub(super) fn accept_rtp(
        &mut self,
        source: SimpleBondAddr,
        raw: &[u8],
        now: Instant,
        template: &SimpleReceiverCore,
        discover: Option<u32>,
        rtc_only: bool,
    ) -> io::Result<Option<(u32, u64, ReceivePeerId, ReceivedPayload)>> {
        let packet = RtpPacket::decode(raw).map_err(core_to_io_error)?;
        if packet.header.payload_type != RTP_PAYLOAD_TYPE_MPEGTS {
            return Err(core_to_io_error(
                rist_core::Error::UnsupportedRtpPayloadType(packet.header.payload_type),
            ));
        }
        let flow_id = packet.header.ssrc & !1;
        let retry = packet.header.ssrc & 1 != 0;
        let new_leg = !self.legs.contains_key(&source);
        if new_leg {
            let Some(priority) = discover else {
                return Ok(None);
            };
            if self.legs.len() >= DEFAULT_MAIN_PEER_CAPACITY {
                let Some(old) = self
                    .legs
                    .iter()
                    .filter(|(_, leg)| !leg.fixed && leg.timed_out(now, self.recovery_buffer))
                    .min_by_key(|(_, leg)| leg.last_activity)
                    .map(|(path, _)| *path)
                else {
                    return Ok(None);
                };
                if let Some(retired) = self.legs.remove(&old).and_then(|leg| leg.flow_id) {
                    self.retire_unused_flow(retired);
                }
                self.rtc.forget_source(old);
            }
            let mut leg = Leg::new(source.remote, priority, false, template);
            if let Some(config) = self.paths.get(&source.listener) {
                leg.configure_path(config);
            }
            if let Some(options) = self.peer_options.get(&source) {
                leg.configure_peer_options(options);
            }
            if leg.rtcp.is_some_and(|remote| {
                self.control_peer(SimpleBondAddr { remote, ..source })
                    .is_some()
            }) {
                leg.rtcp = None;
            }
            self.legs.insert(source, leg);
        }
        if !self.legs.get(&source).is_some_and(|leg| {
            leg.flow_id == Some(flow_id) && !leg.timed_out(now, self.recovery_buffer)
        }) {
            self.expire_inactive_flow(flow_id, now);
        }
        let scoped_recovery = self.paths.contains_key(&source.listener)
            || self
                .peer_options
                .get(&source)
                .is_some_and(|options| options.recovery.is_some());
        let payload = match self.flows.entry(flow_id) {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let flow = entry.get_mut();
                flow.core
                    .accept_rtp_packet_at(packet, now)
                    .map(|payload| (flow.receive_epoch, payload))
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                let mut flow = template.fresh_for_flow(flow_id);
                let playout_buffer = self.legs[&source]
                    .recovery
                    .as_ref()
                    .filter(|_| scoped_recovery)
                    .map(|(recovery, congestion)| {
                        flow.set_recovery_config(recovery.clone(), *congestion);
                        recovery_midpoint(recovery)
                    });
                flow.accept_rtp_packet_at(packet, now).map(|payload| {
                    self.last_receive_epoch = self.last_receive_epoch.wrapping_add(1);
                    entry.insert(Flow {
                        core: flow,
                        receive_epoch: self.last_receive_epoch,
                        playout_buffer,
                        created_at: now,
                        buffer_adjustment: None,
                    });
                    (self.last_receive_epoch, payload)
                })
            }
        };
        let (receive_epoch, payload) = match payload {
            Ok(payload) => payload,
            Err(error) => {
                if new_leg {
                    self.legs.remove(&source);
                }
                return Err(core_to_io_error(error));
            }
        };
        let pending = (!rtc_only)
            .then(|| self.pending_route(source, flow_id, now))
            .flatten();
        let pending = pending.and_then(|rtcp| {
            self.pending_control
                .remove(&rtcp)
                .map(|pending| (rtcp, pending))
        });
        let leg = self
            .legs
            .get_mut(&source)
            .expect("source is a configured bonded peer");
        let learned_control = pending.is_some();
        if let Some((rtcp, pending)) = pending {
            leg.bind_control(rtcp.remote, pending.arrived_at);
            leg.sender_report = pending.sender_report;
        }
        let prior_flow = leg.flow_id.replace(flow_id);
        if prior_flow != Some(flow_id) {
            leg.control = template.fresh_for_flow(flow_id);
            leg.configure_control();
        }
        if learned_control || prior_flow != Some(flow_id) {
            if let Some(timed) = leg
                .sender_report
                .filter(|timed| timed.report.ssrc & !1 == flow_id)
            {
                let mut report = Vec::new();
                encode_sender_report(timed.report, &mut report);
                let _ = leg.control.handle_rtcp_at(&report, timed.arrived_ntp);
            }
        }
        leg.control.note_bonded_payload(&payload, retry, now);
        leg.last_activity = Some(now);
        let peer_id = leg.peer_id;
        let enable_scaling = scoped_recovery && leg.variable_buffer(self.variable_recovery);
        if enable_scaling {
            let flow = self.flows.get_mut(&flow_id).expect("accepted receive flow");
            if flow.buffer_adjustment.is_none() {
                flow.playout_buffer = Some(flow.core.recovery_age());
                flow.buffer_adjustment = Some(BufferAdjustment::Sample {
                    at: flow.created_at + BUFFER_SAMPLE_INTERVAL,
                    scaling: false,
                });
            }
        }
        if let Some(retired) = prior_flow.filter(|&prior| prior != flow_id) {
            self.retire_unused_flow(retired);
        }
        Ok(Some((flow_id, receive_epoch, peer_id, payload)))
    }

    fn expire_inactive_flow(&mut self, flow: u32, now: Instant) {
        if !self.flows.contains_key(&flow)
            || self
                .legs
                .values()
                .any(|leg| leg.flow_id == Some(flow) && !leg.timed_out(now, self.recovery_buffer))
        {
            return;
        }
        self.flows.remove(&flow);
        for leg in self
            .legs
            .values_mut()
            .filter(|leg| leg.flow_id == Some(flow))
        {
            leg.flow_id = None;
            leg.sender_report = None;
            leg.last_rtcp_activity = None;
            leg.inferred_rtc_revision = None;
            leg.control.reset_rtcp_path(now);
        }
    }

    fn retire_unused_flow(&mut self, flow: u32) {
        if !self.legs.values().any(|leg| leg.flow_id == Some(flow)) {
            self.flows.remove(&flow);
        }
    }

    fn pending_route(
        &self,
        source: SimpleBondAddr,
        flow: u32,
        now: Instant,
    ) -> Option<SimpleBondAddr> {
        if self.pending_control.is_empty() {
            return None;
        }
        let leg = self.legs.get(&source);
        if leg.is_some_and(|leg| leg.control_is_live(now, self.recovery_buffer)) {
            return None;
        }
        let timeout = leg.map_or_else(
            || {
                MainSessionConfig::default()
                    .session_timeout
                    .max(self.recovery_buffer.saturating_mul(2))
            },
            |leg| leg.silence_limit(self.recovery_buffer),
        );
        let exact = simple_rtcp_addr(source.remote).ok();
        let mut candidates = self
            .pending_control
            .iter()
            .filter(|(rtcp, pending)| {
                rtcp.listener == source.listener
                    && same_rtc_host(rtcp.remote, source.remote)
                    && pending.flow == flow
                    && now.saturating_duration_since(pending.arrived_at) < timeout
                    && self
                        .control_peer(**rtcp)
                        .map_or(true, |owner| owner == source)
                    && self
                        .scoped_source_for_control(**rtcp)
                        .map_or(true, |owner| owner == source)
                    && leg
                        .and_then(|leg| leg.last_rtcp_activity)
                        .map_or(true, |previous| {
                            pending.arrived_at.saturating_duration_since(previous) >= timeout
                        })
            })
            .map(|(rtcp, _)| *rtcp);
        if let Some(exact) = candidates.clone().find(|rtcp| Some(rtcp.remote) == exact) {
            return Some(exact);
        }
        if self.legs.iter().any(|(path, leg)| {
            *path != source
                && path.listener == source.listener
                && same_rtc_host(path.remote, source.remote)
                && leg.flow_id == Some(flow)
                && !leg.timed_out(now, self.recovery_buffer)
        }) {
            return None;
        }
        let candidate = candidates.next()?;
        candidates.next().is_none().then_some(candidate)
    }

    pub(super) fn handle_rtcp(
        &mut self,
        source: SimpleBondAddr,
        packet: &[u8],
        discover: bool,
        template: &SimpleReceiverCore,
        now: Instant,
        rtc_only: bool,
    ) -> io::Result<Option<Vec<Vec<u8>>>> {
        if rtc_only {
            return self.handle_clock_rtcp(source, packet, discover, now);
        }
        let exact = self.control_peer(source);
        let mut report = None;
        let mut flow = None;
        let mut echo_request = false;
        if exact.is_none() && discover {
            for item in decode_compound(packet).map_err(core_to_io_error)? {
                match item {
                    RtcpPacket::SenderReport(value) => report = Some(value),
                    RtcpPacket::SourceDescription { ssrc, .. } => flow = Some(ssrc & !1),
                    RtcpPacket::Echo(Echo {
                        kind: EchoKind::Request,
                        ..
                    }) => echo_request = true,
                    _ => {}
                }
            }
            if let Some(report) = report {
                flow = Some(report.ssrc & !1);
            }
        }
        let scoped_source = self.scoped_source_for_control(source);
        let rtp = if exact.is_some() {
            exact
        } else if scoped_source.is_some() {
            None
        } else {
            let mut candidates = self.legs.iter().filter(|(path, leg)| {
                path.listener == source.listener
                    && same_rtc_host(path.remote, source.remote)
                    && flow.is_some_and(|flow| leg.flow_id == Some(flow))
                    && !leg.timed_out(now, self.recovery_buffer)
            });
            if let Some((path, leg)) = candidates.next() {
                // An unsolicited report does not reserve a replacement while
                // the existing RTCP address is live or the match is ambiguous.
                if leg.control_is_live(now, self.recovery_buffer) || candidates.next().is_some() {
                    return Ok(None);
                }
                Some(*path)
            } else {
                None
            }
        };
        let Some(rtp) = rtp else {
            if let Some(flow) = flow {
                if self.pending_control.len() >= DEFAULT_MAIN_PEER_CAPACITY
                    && !self.pending_control.contains_key(&source)
                {
                    if let Some(old) = self
                        .pending_control
                        .iter()
                        .min_by_key(|(_, pending)| pending.arrived_at)
                        .map(|(path, _)| *path)
                    {
                        self.pending_control.remove(&old);
                    }
                }
                let sender_report = report
                    .map(|report| TimedSenderReport {
                        report,
                        arrived_ntp: ntp_now(),
                    })
                    .or_else(|| {
                        self.pending_control
                            .get(&source)
                            .filter(|old| old.flow == flow)?
                            .sender_report
                    });
                self.pending_control.insert(
                    source,
                    PendingControl {
                        flow,
                        sender_report,
                        arrived_at: now,
                    },
                );
                if !echo_request {
                    return Ok(Some(Vec::new()));
                }
                let mut control = template.fresh_for_flow(flow);
                if let Some(cname) = scoped_source
                    .and_then(|source| self.peer_options.get(&source)?.cname.as_deref())
                    .or_else(|| self.paths.get(&source.listener)?.cname.as_deref())
                {
                    control.set_cname(cname);
                }
                return control
                    .handle_rtcp(packet)
                    .map(Some)
                    .map_err(core_to_io_error);
            }
            return Ok(None);
        };
        let packets = decode_compound(packet).map_err(core_to_io_error)?;
        Ok(Some(self.apply_rtcp_to_leg(rtp, source, packets, now)))
    }

    fn apply_rtcp_to_leg(
        &mut self,
        rtp: SimpleBondAddr,
        source: SimpleBondAddr,
        packets: Vec<RtcpPacket>,
        now: Instant,
    ) -> Vec<Vec<u8>> {
        let leg = self
            .legs
            .get_mut(&rtp)
            .expect("RTCP address maps to a configured leg");
        if leg.rtcp != Some(source.remote) {
            // A different tuple is selected only after parsing its compound
            // report and matching that reported flow to one unambiguous leg.
            leg.bind_control(source.remote, now);
        }
        let now_ntp = ntp_now();
        let (responses, report) = leg.control.handle_rtcp_packets(packets, now_ntp);
        if let Some(flow) = leg
            .flow_id
            .filter(|_| leg.timed_out(now, self.recovery_buffer))
        {
            self.expire_inactive_flow(flow, now);
        }
        let leg = self.legs.get_mut(&rtp).expect("identified RTCP leg");
        if let Some(report) = report {
            leg.sender_report = Some(TimedSenderReport {
                report,
                arrived_ntp: now_ntp,
            });
        }
        leg.last_rtcp_activity = Some(now);
        leg.last_activity = Some(now);
        responses
    }

    fn handle_clock_rtcp(
        &mut self,
        control: SimpleBondAddr,
        packet: &[u8],
        discover: bool,
        now: Instant,
    ) -> io::Result<Option<Vec<Vec<u8>>>> {
        let owner = self.control_peer(control);
        if owner.is_none() && !discover {
            return Ok(None);
        }
        let canonical = simple_rtp_addr(control.remote)
            .ok()
            .map(|remote| SimpleBondAddr { remote, ..control });
        let fixed = owner.filter(|path| self.legs[path].fixed);
        let packets = match decode_compound(packet) {
            Ok(packets) => packets,
            Err(error) if fixed.is_some() || owner.is_some_and(|path| Some(path) == canonical) => {
                return Err(core_to_io_error(error));
            }
            Err(_) => return Ok(None),
        };
        let report = unambiguous_rtc_report(&packets);
        let validated = validated_rtc_report(&packets);
        let adjacent = canonical.filter(|path| {
            self.legs.get(path).is_some_and(|leg| {
                !leg.fixed
                    && report.map_or(true, |report| {
                        leg.flow_id.map_or(true, |flow| flow == report.ssrc & !1)
                    })
            })
        });
        let lifetime = self.rtc_lifetime(fixed.or(adjacent).or(owner).or(canonical));
        if let Some(report) = validated {
            self.rtc.observe_report(control, report, now, lifetime);
        } else if let Some(report) = report {
            self.rtc
                .observe_exact_report(control, report, now, lifetime);
        }
        let rtp = fixed.or(adjacent).or_else(|| {
            owner.filter(|path| {
                let leg = &self.legs[path];
                leg.flow_id
                    .zip(leg.inferred_rtc_revision)
                    .is_some_and(|(flow, revision)| {
                        self.rtc.inferred_is_current(*path, flow, revision, now)
                            && rtcp_reports_match_flow(&packets, flow)
                    })
            })
        });
        if let Some(rtp) = rtp {
            self.release_inferred_owner(control, rtp, now);
            return Ok(Some(self.apply_rtcp_to_leg(rtp, control, packets, now)));
        }
        // A report can be considered for RTC before media appears. It
        // cannot update feedback routing or solicit a response yet.
        Ok(report.is_some().then(Vec::new))
    }

    fn release_inferred_owner(
        &mut self,
        control: SimpleBondAddr,
        next: SimpleBondAddr,
        now: Instant,
    ) {
        if let Some(previous) = self.control_peer(control).filter(|path| *path != next) {
            let leg = self
                .legs
                .get_mut(&previous)
                .expect("active control has an owner");
            if !leg.fixed {
                leg.rtcp = None;
                leg.last_rtcp_activity = None;
                leg.sender_report = None;
                leg.inferred_rtc_revision = None;
                leg.control.reset_rtcp_path(now);
            }
        }
    }

    pub(super) fn set_recovery_config(
        &mut self,
        config: &RecoveryConfig,
        congestion: CongestionControlMode,
    ) {
        self.recovery_buffer = recovery_midpoint(config);
        self.variable_recovery = config.length_min < config.length_max;
        for flow in self.flows.values_mut() {
            flow.core.set_recovery_config(config.clone(), congestion);
            if let Some(window) = flow.playout_buffer {
                flow.core.set_recovery_age(window, Instant::now());
            }
        }
        for leg in self.legs.values_mut().filter(|leg| leg.recovery.is_none()) {
            leg.control.set_recovery_config(config.clone(), congestion);
        }
    }

    pub(super) fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        for flow in self.flows.values_mut() {
            flow.core.set_recovery_tuning(tuning);
        }
        for leg in self.legs.values_mut() {
            leg.control.set_recovery_tuning(tuning);
        }
    }

    pub(super) fn next_timeout(&self) -> Option<Instant> {
        self.legs
            .values()
            .filter(|leg| leg.rtcp.is_some())
            .flat_map(
                |leg| match leg.flow_id.and_then(|flow| self.flows.get(&flow)) {
                    Some(flow) => [leg.control.next_poll_at(), flow.core.next_nack_at()],
                    None => [leg.next_caller_probe, None],
                },
            )
            .flatten()
            .chain(
                self.flows
                    .values()
                    .filter_map(|flow| flow.buffer_adjustment.map(BufferAdjustment::deadline)),
            )
            .min()
    }

    fn adjust_buffers(&mut self, now: Instant) {
        for (&flow_id, flow) in &mut self.flows {
            let Some(adjustment) = flow.buffer_adjustment else {
                continue;
            };
            if now < adjustment.deadline() {
                continue;
            }
            match adjustment {
                BufferAdjustment::Sample { .. } => {
                    let target = self
                        .legs
                        .values()
                        .filter(|leg| {
                            leg.flow_id == Some(flow_id)
                                && !leg.timed_out(now, self.recovery_buffer)
                        })
                        .map(|leg| leg.buffer_midpoint(self.recovery_buffer))
                        .max();
                    if let Some(target) = target {
                        flow.sample_buffer(now, target);
                    } else {
                        flow.buffer_adjustment = None;
                    }
                }
                BufferAdjustment::Ramp(ramp) => flow.advance_buffer(now, ramp),
            }
        }
    }

    pub(super) fn poll(
        &mut self,
        now: Instant,
        now_ntp: u64,
        mut send: impl FnMut(SimpleBondAddr, &[u8]) -> bool,
    ) {
        self.adjust_buffers(now);
        for (path, leg) in &mut self.legs {
            let Some(remote) = leg.rtcp else { continue };
            let target = SimpleBondAddr { remote, ..*path };
            if let Some(flow) = leg.flow_id.and_then(|flow| self.flows.get(&flow)) {
                leg.control
                    .poll_bonded_control(&flow.core, now, now_ntp, |packet| send(target, packet));
            } else if leg.next_caller_probe.is_some_and(|due| now >= due) {
                let interval = leg.session.keepalive_interval.max(Duration::from_millis(1));
                leg.next_caller_probe = Some(now + interval);
                send(target, &leg.control.build_feedback_and_record_at(now_ntp));
            }
        }
        for (&flow_id, flow) in &mut self.flows {
            if let Some((target, source)) =
                choose_leg(&self.legs, flow_id, now, self.recovery_buffer)
            {
                let leg = self.legs.get_mut(&source).expect("selected leg");
                flow.core.poll_bonded_nacks_recording_leg(
                    &mut leg.control,
                    now,
                    now_ntp,
                    |packet| send(target, packet),
                );
            }
        }
    }

    pub(super) fn flow(&self, flow: u32) -> Option<&SimpleReceiverCore> {
        self.flows.get(&flow).map(|flow| &flow.core)
    }

    pub(super) fn playout_buffer(&self, flow: u32, epoch: u64) -> Option<Duration> {
        self.playout_buffer_state(flow, epoch)
            .map(|state| state.window)
    }

    pub(super) fn address_for_peer(&self, peer_id: ReceivePeerId) -> Option<SimpleBondAddr> {
        self.legs
            .iter()
            .find_map(|(&path, leg)| (leg.peer_id == peer_id).then_some(path))
    }

    pub(super) fn request_playout_reanchor(
        &mut self,
        flow: u32,
        epoch: u64,
        window: Duration,
        uses_source_clock: bool,
    ) -> bool {
        let Some(flow) = self
            .flows
            .get_mut(&flow)
            .filter(|flow| flow.receive_epoch == epoch)
        else {
            return false;
        };
        flow.core
            .request_playout_reanchor(window, uses_source_clock);
        true
    }

    pub(super) fn playout_buffer_state(&self, flow: u32, epoch: u64) -> Option<ReceiveBufferState> {
        let flow = self.flows.get(&flow)?;
        let window = flow
            .playout_buffer
            .filter(|_| flow.receive_epoch == epoch)?;
        Some(ReceiveBufferState {
            window,
            scaling: flow
                .buffer_adjustment
                .is_some_and(BufferAdjustment::scaling),
            next_update: None,
        })
    }

    fn path_buffer(&self, source: SimpleBondAddr) -> Option<Duration> {
        self.legs
            .get(&source)
            .and_then(|leg| leg.recovery.as_ref())
            .or_else(|| self.peer_options.get(&source)?.recovery.as_ref())
            .or_else(|| self.paths.get(&source.listener)?.recovery.as_ref())
            .map(|(config, _)| recovery_midpoint(config))
    }

    fn rtc_lifetime(&self, path: Option<SimpleBondAddr>) -> Duration {
        if let Some(leg) = path.and_then(|path| self.legs.get(&path)) {
            return leg.silence_limit(self.recovery_buffer);
        }
        let session = path.and_then(|path| {
            self.peer_options
                .get(&path)
                .and_then(|options| options.session)
                .or_else(|| self.paths.get(&path.listener)?.session)
        });
        let buffer = path
            .and_then(|path| self.path_buffer(path))
            .unwrap_or(self.recovery_buffer);
        session
            .map_or(MainSessionConfig::default().session_timeout, |session| {
                session
                    .session_timeout
                    .max(session.keepalive_interval.saturating_mul(4))
            })
            .max(buffer.saturating_mul(2))
    }

    pub(super) fn rtc_sender_report(
        &mut self,
        source: SimpleBondAddr,
        flow: u32,
        original: Option<RtpHeader>,
        now: Instant,
        buffer: Option<Duration>,
    ) -> Option<SimpleRtcMatch> {
        let lifetime = self.rtc_lifetime(Some(source));
        if let Some(header) = original {
            self.rtc.observe_original(source, header, now, lifetime);
        }
        let fixed = self.fixed_rtcp(source);
        let exact = fixed
            .or_else(|| simple_rtcp_addr(source.remote).ok())
            .map(|remote| SimpleBondAddr { remote, ..source });
        if let Some(control) = exact.filter(|control| {
            !self
                .control_peer(*control)
                .is_some_and(|owner| owner != source && self.legs[&owner].fixed)
        }) {
            let report = self
                .rtc
                .report_from(control, flow, now, lifetime)
                .or_else(|| {
                    let leg = self.legs.get(&source)?;
                    (leg.rtcp == Some(control.remote)
                        && leg
                            .last_rtcp_activity
                            .is_some_and(|at| now.saturating_duration_since(at) < lifetime))
                    .then_some(leg.sender_report?)
                    .map(|timed| timed.report)
                    .filter(|report| report.ssrc & !1 == flow)
                })
                .or_else(|| {
                    let pending = self.pending_control.get(&control)?;
                    (pending.flow == flow
                        && now.saturating_duration_since(pending.arrived_at) < lifetime)
                        .then_some(pending.sender_report?)
                        .map(|timed| timed.report)
                });
            if let Some(report) = report {
                return Some(self.rtc.exact(source, control, report, now));
            }
        }
        if fixed.is_some() {
            return None;
        }
        let buffer = self
            .path_buffer(source)
            .or(buffer)
            .unwrap_or(self.recovery_buffer);
        let sibling = self.legs.iter().any(|(&path, leg)| {
            path != source
                && path.listener == source.listener
                && same_rtc_host(path.remote, source.remote)
                && leg.flow_id == Some(flow)
                && !leg.timed_out(now, self.recovery_buffer)
        });
        let legs = &self.legs;
        self.rtc
            .matched(source, flow, now, lifetime, buffer, |control| {
                !sibling
                    && !legs.iter().any(|(&path, leg)| {
                        path != source
                            && path.listener == control.listener
                            && leg.rtcp == Some(control.remote)
                            && leg.control_is_live(now, self.recovery_buffer)
                    })
            })
    }

    pub(super) fn adopt_rtc_report(
        &mut self,
        source: SimpleBondAddr,
        flow: u32,
        matched: SimpleRtcMatch,
        now: Instant,
    ) {
        self.release_inferred_owner(matched.control, source, now);
        let leg = self
            .legs
            .get_mut(&source)
            .expect("the clocked RTP leg was just admitted");
        debug_assert_eq!(leg.flow_id, Some(flow));
        if leg.rtcp != Some(matched.control.remote)
            || !leg
                .sender_report
                .is_some_and(|old| old.report == matched.report)
        {
            leg.bind_control(matched.control.remote, matched.arrived_at);
            leg.control.handle_rtcp_packets(
                [RtcpPacket::SenderReport(matched.report)],
                matched.arrived_ntp,
            );
            leg.sender_report = Some(TimedSenderReport {
                report: matched.report,
                arrived_ntp: matched.arrived_ntp,
            });
        }
        leg.inferred_rtc_revision = (matched.revision != 0).then_some(matched.revision);
    }

    pub(super) fn flow_mut(&mut self, flow: u32) -> Option<&mut SimpleReceiverCore> {
        self.flows.get_mut(&flow).map(|flow| &mut flow.core)
    }

    pub(super) fn peer_stats(&self, peer: SimpleBondAddr) -> Option<ReceiverStats> {
        let leg = self.legs.get(&peer)?;
        leg.flow_id.map(|_| leg.control.stats())
    }

    #[cfg(test)]
    fn feedback_target(&self, flow: u32, now: Instant) -> Option<SimpleBondAddr> {
        choose_leg(&self.legs, flow, now, self.recovery_buffer).map(|(target, _)| target)
    }

    pub(super) fn feedback_for_flow(
        &mut self,
        flow: u32,
        now: Instant,
    ) -> Option<(SimpleBondAddr, Vec<u8>)> {
        let (target, source) = choose_leg(&self.legs, flow, now, self.recovery_buffer)?;
        let leg = &self.legs[&source];
        let feedback = self
            .flows
            .get_mut(&flow)?
            .core
            .build_bonded_feedback_via(&leg.control);
        Some((target, feedback))
    }

    pub(super) fn feedback_to(
        &mut self,
        peer: SimpleBondAddr,
    ) -> io::Result<(SimpleBondAddr, Vec<u8>)> {
        let leg = self.legs.get(&peer).expect("configured bonded leg");
        let remote = leg.rtcp.ok_or_else(super::no_remote_peer_error)?;
        let flow = leg
            .flow_id
            .and_then(|flow| self.flows.get_mut(&flow))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "Simple receiver bond has no media from this peer",
                )
            })?;
        Ok((
            SimpleBondAddr {
                listener: peer.listener,
                remote,
            },
            flow.core.build_bonded_feedback_via(&leg.control),
        ))
    }
}

fn choose_leg(
    legs: &HashMap<SimpleBondAddr, Leg>,
    flow: u32,
    now: Instant,
    recovery_buffer: Duration,
) -> Option<(SimpleBondAddr, SimpleBondAddr)> {
    legs.iter()
        .filter_map(|(path, leg)| {
            let remote = leg.rtcp?;
            (leg.flow_id == Some(flow)).then_some((
                SimpleBondAddr {
                    listener: path.listener,
                    remote,
                },
                *path,
                leg,
            ))
        })
        .min_by_key(|(target, _, leg)| {
            (
                leg.timed_out(now, recovery_buffer),
                !leg.control_is_live(now, recovery_buffer),
                Reverse(leg.priority),
                leg.control.rtt().last_micros().unwrap_or(u64::MAX),
                *target,
            )
        })
        .map(|(target, source, _)| (target, source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rist_core::packet::rtcp::{
        decode_nacks_from_compound, encode_echo, encode_sdes_cname, NackMode,
    };
    use rist_core::packet::rtp::{encode_packet, RtpHeader};

    #[test]
    fn discovered_ipv6_control_stays_on_its_link_local_scope() {
        use std::net::{Ipv6Addr, SocketAddrV6};

        let flow = 42;
        let address = "fe80::1".parse::<Ipv6Addr>().unwrap();
        let path = |port, scope_id| SimpleBondAddr {
            listener: 0,
            remote: SocketAddrV6::new(address, port, 0, scope_id).into(),
        };
        let media = [path(40_000, 2), path(40_000, 3)];
        let control = [path(40_101, 2), path(40_101, 3)];
        let template = SimpleReceiverCore::new(flow, "bond", NackMode::Range);
        let mut bond = SimpleReceiverBond::default();
        let now = Instant::now();
        let mut report = Vec::new();
        encode_sdes_cname(flow, "source", &mut report);
        let input = |sequence| encode_packet(RtpHeader::new_mpegts(sequence, 10, flow), b"media");

        // The second interface reports first. Its RTCP must stay available
        // for the RTP source on that interface.
        assert!(bond
            .handle_rtcp(control[1], &report, true, &template, now, false)
            .unwrap()
            .is_some());
        assert!(bond
            .accept_rtp(media[0], &input(0), now, &template, Some(1), false)
            .unwrap()
            .is_some());
        assert_eq!(bond.control_peer(control[1]), None);
        assert!(bond
            .handle_rtcp(control[0], &report, true, &template, now, false)
            .unwrap()
            .is_some());
        assert_eq!(bond.control_peer(control[0]), Some(media[0]));

        // The first interface's live source cannot veto discovery on the
        // second interface when the address and SSRC are otherwise equal.
        assert!(bond
            .handle_rtcp(control[1], &report, true, &template, now, false)
            .unwrap()
            .is_some());
        assert!(bond
            .accept_rtp(media[1], &input(1), now, &template, Some(1), false)
            .unwrap()
            .is_some());
        assert_eq!(bond.control_peer(control[0]), Some(media[0]));
        assert_eq!(bond.control_peer(control[1]), Some(media[1]));
    }

    #[test]
    fn discovered_sources_share_repairs_but_use_exact_leg_options_and_stats() {
        let (flow, ms) = (42, Duration::from_millis);
        let primary = SimpleBondAddr {
            listener: 0,
            remote: ([127, 0, 0, 1], 40_000).into(),
        };
        let standby = SimpleBondAddr {
            listener: 1,
            ..primary
        };
        let control = |path: SimpleBondAddr| SimpleBondAddr {
            remote: simple_rtcp_addr(path.remote).unwrap(),
            ..path
        };
        let recovery = |window| {
            (
                RecoveryConfig {
                    length_min: ms(window),
                    length_max: ms(window),
                    reorder_buffer: ms(2),
                    ..Default::default()
                },
                CongestionControlMode::Normal,
            )
        };
        let session = |timeout| MainSessionConfig {
            session_timeout: ms(timeout),
            keepalive_interval: ms(20),
        };
        let template = SimpleReceiverCore::new(flow, "bond", NackMode::Range).with_recovery_tuning(
            RecoveryTuning {
                measure_rtt: false,
                ..RecoveryTuning::librist_like()
            },
        );
        let mut bond = SimpleReceiverBond::default();
        for (path, priority) in [(primary, 6), (standby, 1)] {
            bond.configure_path(
                path.listener,
                SimpleReceiverBondPathConfig {
                    recovery_priority: priority,
                    recovery: Some(recovery(300)),
                    session: Some(session(1200)),
                    cname: Some("listener".into()),
                    ..Default::default()
                },
                &template,
            )
            .unwrap();
        }
        bond.configure_peer_options(
            primary,
            &MainReceiverPeerConfig {
                recovery: Some(recovery(60)),
                session: Some(session(120)),
                cname: Some("primary-source".into()),
                ..Default::default()
            },
        )
        .unwrap();
        bond.configure_peer_options(
            standby,
            &MainReceiverPeerConfig {
                cname: Some("standby-source".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(bond.legs.is_empty());
        assert_eq!(bond.rtc_lifetime(Some(primary)), ms(120));
        assert_eq!(bond.rtc_lifetime(Some(standby)), ms(1200));
        let start = Instant::now();
        let mut echo = Vec::new();
        encode_sdes_cname(flow, "sender", &mut echo);
        encode_echo(
            Echo {
                ssrc: flow,
                ntp_timestamp: 0,
                kind: EchoKind::Request,
            },
            &mut echo,
        );
        fn check_cname(wire: &[u8], expected: &str) {
            assert!(decode_compound(wire).unwrap().iter().any(|packet|
                matches!(packet, RtcpPacket::SourceDescription { cname, .. } if cname == expected)));
        }
        for (path, name) in [(primary, "primary-source"), (standby, "standby-source")] {
            let reply = bond
                .handle_rtcp(control(path), &echo, true, &template, start, false)
                .unwrap()
                .unwrap();
            check_cname(&reply[0], name);
        }
        let input = |bond: &mut SimpleReceiverBond, path, sequence, ssrc, millis| {
            let media = encode_packet(RtpHeader::new_mpegts(sequence, 10, ssrc), b"media");
            bond.accept_rtp(
                path,
                &media,
                start + ms(millis),
                &template,
                Some(if path == primary { 6 } else { 1 }),
                false,
            )
            .unwrap()
            .unwrap()
        };
        let (_, epoch, standby_id, _) = input(&mut bond, standby, 10, flow, 0);
        let (_, same_epoch, primary_id, _) = input(&mut bond, primary, 11, flow, 1);
        assert_eq!(same_epoch, epoch);
        assert_ne!(standby_id, primary_id);
        assert_eq!(bond.playout_buffer(flow, epoch), Some(ms(300)));
        assert_eq!(input(&mut bond, standby, 13, flow, 2).3.newly_missing, [12]);
        let poll = |bond: &mut SimpleReceiverBond, millis, path, sequence, name, send| {
            let mut saw = false;
            bond.poll(start + ms(millis), 0, |target, wire| {
                let nacks = decode_nacks_from_compound(wire).unwrap();
                if nacks.is_empty() {
                    return true;
                }
                assert_eq!(target, control(path));
                assert_eq!(nacks, [sequence]);
                check_cname(wire, name);
                saw = true;
                send
            });
            assert!(saw);
        };
        poll(&mut bond, 20, primary, 12, "primary-source", false);
        assert_eq!(bond.peer_stats(primary).unwrap().nack_entries_sent, 0);
        poll(&mut bond, 21, primary, 12, "primary-source", true);
        assert_eq!(bond.peer_stats(primary).unwrap().nack_entries_sent, 1);
        assert!(input(&mut bond, primary, 12, flow | 1, 22).3.recovered);

        assert_eq!(
            input(&mut bond, standby, 15, flow, 150).3.newly_missing,
            [14]
        );
        poll(&mut bond, 160, standby, 14, "standby-source", true);
        assert!(input(&mut bond, standby, 14, flow | 1, 161).3.recovered);
        for (path, packets) in [(primary, 2), (standby, 4)] {
            let stats = bond.peer_stats(path).unwrap();
            assert_eq!(stats.received_packets, packets);
            assert_eq!(stats.nack_packets, 1);
            assert_eq!(stats.nack_entries_sent, 1);
            assert_eq!(stats.recovered_packets, 1);
        }
        assert_eq!(bond.flow(flow).unwrap().stats().nack_entries_sent, 2);
    }

    #[test]
    fn configured_simple_flow_ramps_toward_largest_live_midpoint_without_resetting_recovery() {
        let flow = 42;
        let first = SimpleBondAddr {
            listener: 0,
            remote: ([127, 0, 0, 1], 40_000).into(),
        };
        let second = SimpleBondAddr {
            listener: 1,
            ..first
        };
        let variable = SimpleBondAddr {
            listener: 2,
            ..first
        };
        let template = SimpleReceiverCore::new(flow, "bond", NackMode::Range).with_recovery_tuning(
            RecoveryTuning {
                measure_rtt: false,
                ..RecoveryTuning::librist_like()
            },
        );
        let mut bond = SimpleReceiverBond::default();
        let ms = Duration::from_millis;
        for (path, low, high, timeout) in [
            (first, 100, 100, 10),
            (second, 300, 300, 2),
            (variable, 90, 110, 10),
        ] {
            bond.configure_path(
                path.listener,
                SimpleReceiverBondPathConfig {
                    remote: Some(path.remote),
                    remote_rtcp: Some(simple_rtcp_addr(path.remote).unwrap()),
                    recovery: Some((
                        RecoveryConfig {
                            length_min: ms(low),
                            length_max: ms(high),
                            ..RecoveryConfig::default()
                        },
                        CongestionControlMode::Normal,
                    )),
                    session: Some(MainSessionConfig {
                        session_timeout: Duration::from_secs(timeout),
                        ..MainSessionConfig::default()
                    }),
                    ..SimpleReceiverBondPathConfig::default()
                },
                &template,
            )
            .unwrap();
        }

        let start = Instant::now();
        let input = |bond: &mut SimpleReceiverBond, path, sequence, ssrc, millis| {
            let media = encode_packet(RtpHeader::new_mpegts(sequence, 10, ssrc), b"media");
            bond.accept_rtp(path, &media, start + ms(millis), &template, None, false)
                .unwrap()
                .unwrap()
        };
        let (_, epoch, _, _) = input(&mut bond, first, 100, flow, 0);
        assert_eq!(input(&mut bond, second, 101, flow, 0).1, epoch);
        bond.poll(start + ms(1_000), 0, |_, _| true);
        assert_eq!(bond.playout_buffer(flow, epoch), Some(ms(100)));

        assert_eq!(input(&mut bond, variable, 102, flow, 1_100).1, epoch);
        assert_eq!(bond.next_timeout(), Some(start + ms(1_000)));
        bond.poll(start + ms(1_100), 0, |_, _| true);
        assert_eq!(bond.next_timeout(), Some(start + ms(1_116)));
        assert_eq!(
            input(&mut bond, first, 104, flow, 1_111).3.newly_missing,
            [103]
        );
        bond.poll(start + ms(1_116), 0, |_, _| true);
        assert_eq!(bond.playout_buffer(flow, epoch), Some(ms(102)));
        assert_eq!(bond.flow(flow).unwrap().missing_sequences(), [103]);
        assert!(input(&mut bond, variable, 103, flow | 1, 1_119).3.recovered);

        // A delayed poll advances the steps that passed without shifting
        // the next step to the time at which the poll happened.
        bond.poll(start + ms(1_907), 0, |_, _| true);
        assert_eq!(bond.playout_buffer(flow, epoch), Some(ms(200)));
        assert_eq!(bond.next_timeout(), Some(start + ms(1_916)));
        bond.poll(start + ms(2_700), 0, |_, _| true);
        assert_eq!(bond.playout_buffer(flow, epoch), Some(ms(300)));

        // The largest-window leg went silent during the first ramp. The
        // next target excludes it after the two-second cooldown.
        bond.poll(start + ms(4_699), 0, |_, _| true);
        assert_eq!(bond.playout_buffer(flow, epoch), Some(ms(300)));
        bond.poll(start + ms(4_700), 0, |_, _| true);
        bond.poll(start + ms(6_300), 0, |_, _| true);
        assert_eq!(bond.playout_buffer(flow, epoch), Some(ms(100)));
        assert_eq!(bond.flow(flow).unwrap().recovery_age(), ms(100));
        assert_eq!(bond.flow(flow).unwrap().stats().holes_reset, 0);
        assert_eq!(bond.playout_buffer(flow, epoch + 1), None);
    }

    #[test]
    fn bonded_nacks_group_at_librist_limit_and_retry_refused_group() {
        let flow = 42;
        let first = SimpleBondAddr {
            listener: 0,
            remote: ([127, 0, 0, 1], 40_000).into(),
        };
        let second = SimpleBondAddr {
            listener: 1,
            ..first
        };
        let control = simple_rtcp_addr(first.remote).unwrap();
        let selected = SimpleBondAddr {
            remote: control,
            ..second
        };
        let recovery = RecoveryConfig {
            reorder_buffer: Duration::from_millis(2),
            rtt_min: Duration::from_millis(100),
            ..RecoveryConfig::default()
        };
        let tuning = RecoveryTuning {
            measure_rtt: false,
            ..RecoveryTuning::librist_like()
        };

        for mode in [NackMode::Range, NackMode::Bitmask] {
            let template = SimpleReceiverCore::new(flow, "bond", mode)
                .with_recovery_config(recovery.clone(), CongestionControlMode::Normal)
                .with_recovery_tuning(tuning);
            let mut bond = SimpleReceiverBond::default();
            bond.add_peer(first, control, 1, &template).unwrap();
            bond.add_peer(second, control, 2, &template).unwrap();
            let start = Instant::now();
            for (path, sequence) in [(first, 0), (second, 1), (first, 402)] {
                let media = encode_packet(RtpHeader::new_mpegts(sequence, 10, flow), b"media");
                assert!(bond
                    .accept_rtp(path, &media, start, &template, None, false)
                    .unwrap()
                    .is_some());
            }

            let now = start + Duration::from_millis(10);
            let mut offered = Vec::new();
            bond.poll(now, 0, |target, packet| {
                let missing = decode_nacks_from_compound(packet).unwrap();
                if missing.is_empty() {
                    return true;
                }
                assert_eq!(target, selected);
                offered.push(missing);
                offered.len() == 1
            });
            assert_eq!(
                offered,
                [(2..=200).collect::<Vec<_>>(), (201..=399).collect()]
            );
            assert_eq!(bond.flow(flow).unwrap().stats().nack_entries_sent, 199);

            offered.clear();
            bond.poll(now + Duration::from_millis(2), 0, |target, packet| {
                let missing = decode_nacks_from_compound(packet).unwrap();
                if !missing.is_empty() {
                    assert_eq!(target, selected);
                    offered.push(missing);
                }
                true
            });
            assert_eq!(offered, [(201..=399).collect::<Vec<_>>(), vec![400, 401]]);
            let stats = bond.flow(flow).unwrap().stats();
            assert_eq!(stats.nack_entries_sent, 400);
            assert_eq!(stats.nack_packets, 3);
        }
    }

    #[test]
    fn bonded_receive_epoch_restarts_only_after_every_leg_expires() {
        let flow = 2;
        let first = SimpleBondAddr {
            listener: 0,
            remote: ([127, 0, 0, 1], 40_000).into(),
        };
        let second = SimpleBondAddr {
            listener: 1,
            ..first
        };
        let control = SimpleBondAddr {
            remote: simple_rtcp_addr(first.remote).unwrap(),
            ..first
        };
        let template = SimpleReceiverCore::new(flow, "bond", NackMode::Range);
        let media = |sequence| encode_packet(RtpHeader::new_mpegts(sequence, 10, flow), b"media");
        for control_first in [false, true] {
            let mut bond = SimpleReceiverBond::default();
            bond.add_peer(first, control.remote, 1, &template).unwrap();
            let idle = bond.legs[&first].silence_limit(bond.recovery_buffer);
            let start = Instant::now();
            let (_, original, original_peer, _) = bond
                .accept_rtp(first, &media(65_530), start, &template, None, false)
                .unwrap()
                .unwrap();
            let (_, surviving, surviving_peer, _) = bond
                .accept_rtp(
                    second,
                    &media(65_531),
                    start + idle / 2,
                    &template,
                    Some(1),
                    false,
                )
                .unwrap()
                .unwrap();
            assert_eq!(original, surviving);
            assert_ne!(original_peer, surviving_peer);
            let after_first_timeout = start + idle + Duration::from_millis(1);
            let (_, rejoined, rejoined_peer, payload) = bond
                .accept_rtp(
                    first,
                    &media(65_533),
                    after_first_timeout,
                    &template,
                    None,
                    false,
                )
                .unwrap()
                .unwrap();
            assert_eq!(original, rejoined);
            assert_eq!(original_peer, rejoined_peer);
            assert_eq!(payload.newly_missing, [65_532]);

            let after_both_timeouts = after_first_timeout + idle;
            if control_first {
                let mut report = Vec::new();
                encode_sender_report(
                    SenderReport {
                        ssrc: flow,
                        ntp_timestamp: ntp_now(),
                        rtp_timestamp: 10,
                        sender_packets: 0,
                        sender_bytes: 0,
                    },
                    &mut report,
                );
                bond.handle_rtcp(
                    control,
                    &report,
                    false,
                    &template,
                    after_both_timeouts,
                    false,
                )
                .unwrap();
                assert!(bond.flow(flow).is_none());
            }
            let (_, restarted, restarted_peer, payload) = bond
                .accept_rtp(
                    first,
                    &media(0),
                    after_both_timeouts,
                    &template,
                    None,
                    false,
                )
                .unwrap()
                .unwrap();
            assert_ne!(restarted, original);
            assert_eq!(original_peer, restarted_peer);
            assert_eq!(payload.sequence, 0);
            assert!(payload.newly_missing.is_empty());
            assert!(bond.flow(flow).unwrap().missing_sequences().is_empty());
        }
    }

    #[test]
    fn discovered_control_rejoins_after_silence_without_resetting_shared_recovery() {
        let flow = 2;
        let first_rtp = SimpleBondAddr {
            listener: 0,
            remote: ([127, 0, 0, 1], 40001).into(),
        };
        let second_rtp = SimpleBondAddr {
            listener: 1,
            ..first_rtp
        };
        let old_control = SimpleBondAddr {
            remote: ([127, 0, 0, 1], 41000).into(),
            ..first_rtp
        };
        let new_control = SimpleBondAddr {
            remote: ([127, 0, 0, 1], 42000).into(),
            ..first_rtp
        };
        let second_control = SimpleBondAddr {
            listener: 1,
            ..old_control
        };
        let config = RecoveryConfig {
            length_min: Duration::from_millis(1400),
            length_max: Duration::from_millis(1600),
            reorder_buffer: Duration::from_millis(2),
            ..RecoveryConfig::default()
        };
        let mut template = SimpleReceiverCore::new(flow, "rust", NackMode::Range);
        template.set_recovery_config(config.clone(), Default::default());
        template.set_recovery_tuning(RecoveryTuning::librist_like());
        let mut bond = SimpleReceiverBond::default();
        bond.set_recovery_config(&config, Default::default());
        let start = Instant::now();

        let media = |sequence| encode_packet(RtpHeader::new_mpegts(sequence, 10, flow), b"media");
        bond.accept_rtp(first_rtp, &media(100), start, &template, Some(5), false)
            .unwrap();
        bond.accept_rtp(second_rtp, &media(101), start, &template, Some(1), false)
            .unwrap();
        let mut report = Vec::new();
        encode_sender_report(
            SenderReport {
                ssrc: flow,
                ntp_timestamp: ntp_now(),
                rtp_timestamp: 10,
                sender_packets: 0,
                sender_bytes: 0,
            },
            &mut report,
        );
        let mut measured = report.clone();
        encode_echo(
            Echo {
                ssrc: flow,
                ntp_timestamp: ntp_now() - ((5u64 << 32) / 1000),
                kind: EchoKind::Response { delay: 0 },
            },
            &mut measured,
        );
        assert!(bond
            .handle_rtcp(old_control, &measured, true, &template, start, false)
            .unwrap()
            .is_some());
        assert!(bond.peer_stats(first_rtp).unwrap().rtt_micros.is_some());
        assert_eq!(bond.feedback_target(flow, start), Some(old_control));

        let early = start + Duration::from_millis(2500);
        bond.handle_rtcp(second_control, &report, true, &template, early, false)
            .unwrap();
        let (_, _, _, gap) = bond
            .accept_rtp(first_rtp, &media(103), early, &template, Some(5), false)
            .unwrap()
            .unwrap();
        assert_eq!(gap.newly_missing, [102]);
        assert!(bond
            .handle_rtcp(new_control, &report, true, &template, early, false)
            .unwrap()
            .is_none());
        assert_eq!(bond.feedback_target(flow, early), Some(old_control));

        let rejoin = start + Duration::from_millis(3100);
        assert_eq!(bond.feedback_target(flow, rejoin), Some(second_control));
        assert!(bond
            .handle_rtcp(new_control, &report, true, &template, rejoin, false)
            .unwrap()
            .is_some());
        assert_eq!(bond.feedback_target(flow, rejoin), Some(new_control));
        assert!(bond
            .handle_rtcp(old_control, &report, true, &template, rejoin, false)
            .unwrap()
            .is_none());
        let path = bond.peer_stats(first_rtp).unwrap();
        assert_eq!(path.received_packets, 2);
        assert_eq!(path.rtt_micros, None);
        assert_eq!(bond.flow(flow).unwrap().missing_sequences(), [102]);
        let mut nack_paths = Vec::new();
        bond.poll(rejoin, ntp_now(), |target, packet| {
            if decode_nacks_from_compound(packet).unwrap().contains(&102) {
                nack_paths.push(target);
            }
            true
        });
        assert_eq!(nack_paths, [new_control]);
    }
}
