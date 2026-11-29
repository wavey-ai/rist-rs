use super::{
    bind_simple_pair_preserving_ports, core_to_io_error, ensure_same_address_family,
    ensure_split_pair_capacity, flush_queue, no_remote_peer_error, queue_datagram, send_or_queue,
    send_scheduled_repairs, service_deadline, service_read_error_is_local, simple_rtcp_addr,
    simple_rtp_addr, validate_rtp_sequence, InlineService, MainMioPeerNetwork, MainMioPeerPath,
    MultiSenderRegistration, PendingDatagram, RetryCadence, RtpUdpSocket, SentRetries,
    SocketBackpressureStats, DEFAULT_MAIN_PEER_CAPACITY, INLINE_READ_LIMIT, ORIGINAL_BACKLOG_LIMIT,
    PENDING_SEND_CAPACITY, SERVICE_READ_LIMIT,
};
use mio::event::Source;
use mio::{Interest, Registry, Token};
use rist_core::bonding::{RttMuteConfig, RttMuteState};
use rist_core::packet::rtcp::{decode_compound, encode_echo, Echo, EchoKind, RtcpPacket};
use rist_core::simple::{DEFAULT_RTCP_ECHO_INTERVAL, DEFAULT_RTCP_REPORT_INTERVAL};
use rist_core::time::ntp_now;
use rist_core::{
    CongestionControlMode, MainSessionConfig, MainSessionTimers, OutboundPacket, RecoveryConfig,
    RecoveryTuning, SenderStats, SimpleSenderCore, SimpleSenderPeerState, SplitMode,
    WeightedPeerSelector,
};
use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

struct SocketPair {
    network: Option<MainMioPeerNetwork>,
    listener: Option<ListeningGroup>,
    rtp: RtpUdpSocket,
    rtcp: RtpUdpSocket,
    media: VecDeque<PendingDatagram>,
    control: VecDeque<PendingDatagram>,
    spare: Vec<Vec<u8>>,
    selected: usize,
}

impl SocketPair {
    fn bind(
        local: SocketAddr,
        ssrc: u32,
        network: Option<MainMioPeerNetwork>,
        configured_ports: &[u16],
    ) -> io::Result<Self> {
        let (rtp, rtcp) = bind_simple_pair_preserving_ports(local, ssrc, false, configured_ports)?;
        if let Some(config) = &network {
            for socket in [&rtp, &rtcp] {
                socket.set_multicast_interface(&config.interface)?;
                if let Some(limit) = config.multicast_hop_limit {
                    socket.set_multicast_hop_limit(limit)?;
                }
            }
        }
        Ok(Self {
            network,
            listener: None,
            rtp,
            rtcp,
            media: VecDeque::new(),
            control: VecDeque::new(),
            spare: Vec::new(),
            selected: 0,
        })
    }

    fn register(&mut self, registration: &MultiSenderRegistration) -> io::Result<()> {
        let MultiSenderRegistration {
            registry,
            token,
            interests,
        } = registration;
        self.rtp.register(registry, *token, *interests)?;
        if let Err(error) = self.rtcp.register(registry, *token, *interests) {
            let _ = self.rtp.deregister(registry);
            return Err(error);
        }
        Ok(())
    }

    fn set_socket_retries(&mut self, enabled: bool) {
        self.rtp.librist_socket_retries = enabled;
        self.rtcp.librist_socket_retries = enabled;
    }

    fn send_media(&mut self, peer: SocketAddr, bytes: &[u8]) -> io::Result<()> {
        self.write_media(peer, bytes).map(|_| ())
    }

    fn write_media(&mut self, peer: SocketAddr, bytes: &[u8]) -> io::Result<super::DatagramWrite> {
        super::write_or_queue(
            &mut self.rtp,
            &mut self.media,
            &mut self.spare,
            peer,
            bytes,
            &[],
        )
    }

    fn write_repair(&mut self, peer: SocketAddr, bytes: &[u8]) -> io::Result<super::DatagramWrite> {
        if self.rtp.librist_socket_retries && !self.media.is_empty() {
            flush_queue(&mut self.rtp, &mut self.media, &mut self.spare)?;
        }
        self.write_media(peer, bytes)
    }

    fn send_control(&mut self, peer: SocketAddr, bytes: &[u8]) -> io::Result<()> {
        send_or_queue(
            &mut self.rtcp,
            &mut self.control,
            &mut self.spare,
            peer,
            bytes,
            &[],
        )
    }

    fn flush(&mut self) -> io::Result<usize> {
        let control = flush_queue(&mut self.rtcp, &mut self.control, &mut self.spare)?;
        let media = flush_queue(&mut self.rtp, &mut self.media, &mut self.spare)?;
        Ok(control + media)
    }
}

/// Settings inherited by each receiver that calls a Simple listener pair.
#[derive(Debug, Clone, Default)]
pub struct SimpleMioListenerConfig {
    pub weight: u32,
    pub session: Option<MainSessionConfig>,
    pub recovery: Option<(RecoveryConfig, CongestionControlMode)>,
    pub rtt_mute: RttMuteConfig,
}

struct ListeningGroup {
    configuration: SimpleMioListenerConfig,
    cname: Option<String>,
    arrival_clock: Option<fn() -> u64>,
    representative: Option<usize>,
}

struct Peer {
    rtp: SocketAddr,
    rtcp: SocketAddr,
    pair: usize,
    arrival_clock: Option<fn() -> u64>,
    recovery: SimpleSenderPeerState,
    timers: MainSessionTimers,
    recovery_buffer: Option<Duration>,
    mute_config: RttMuteConfig,
    mute: RttMuteState,
    stalled: bool,
}

impl Peer {
    fn rtt(&self) -> Option<Duration> {
        self.recovery.rtt().srtt_micros().map(Duration::from_micros)
    }

    fn silent(&self, now: Instant) -> bool {
        self.timers.last_peer_activity().is_some_and(|last| {
            now.saturating_duration_since(last)
                > self.timers.config().keepalive_interval.saturating_mul(3)
        })
    }

    fn timed_out(&self, now: Instant, default_buffer: Duration) -> bool {
        self.timers.last_peer_activity().is_some_and(|last| {
            now.saturating_duration_since(last)
                > self
                    .timers
                    .config()
                    .session_timeout
                    .saturating_add(self.recovery_buffer.unwrap_or(default_buffer))
        })
    }
}

/// Simple sender with one shared RTP sequence and send history, and
/// independent feedback state for each destination.
pub struct SimpleMioMultiSender {
    core: SimpleSenderCore,
    retry_cadence: RetryCadence,
    ssrc: u32,
    pairs: Vec<SocketPair>,
    configured_ports: Vec<u16>,
    peers: Vec<Peer>,
    registration: Option<MultiSenderRegistration>,
    selector: WeightedPeerSelector,
    selected: Vec<usize>,
    split_selected: Vec<usize>,
    split_mode: SplitMode,
    read_cursor: usize,
    next_timer_at: Option<Instant>,
    next_report_at: Option<Instant>,
    next_path_check: Option<Instant>,
    sole_carrier: Option<(usize, Instant)>,
    recovery_buffer: Duration,
    session: MainSessionConfig,
    inline: InlineService,
}

impl SimpleMioMultiSender {
    pub fn bind(local: SocketAddr, ssrc: u32, history_packets: usize) -> io::Result<Self> {
        Self::bind_preserving_ports(local, ssrc, history_packets, Vec::new())
    }

    /// Bind without assigning any configured port to an automatically
    /// allocated RTP/RTCP pair. Explicit pairs can still use those ports.
    pub fn bind_preserving_ports(
        local: SocketAddr,
        ssrc: u32,
        history_packets: usize,
        configured_ports: Vec<u16>,
    ) -> io::Result<Self> {
        Ok(Self {
            core: SimpleSenderCore::new(ssrc, history_packets),
            retry_cadence: RetryCadence::default(),
            ssrc,
            pairs: vec![SocketPair::bind(local, ssrc, None, &configured_ports)?],
            configured_ports,
            peers: Vec::new(),
            registration: None,
            selector: WeightedPeerSelector::new(),
            selected: Vec::new(),
            split_selected: Vec::new(),
            split_mode: SplitMode::Off,
            read_cursor: 0,
            next_timer_at: None,
            next_report_at: None,
            next_path_check: None,
            sole_carrier: None,
            recovery_buffer: RecoveryConfig::default().length_max,
            session: MainSessionConfig {
                keepalive_interval: DEFAULT_RTCP_ECHO_INTERVAL,
                ..MainSessionConfig::default()
            },
            inline: InlineService::default(),
        })
    }

    pub fn add_peer(&mut self, peer: SocketAddr, weight: u32) -> io::Result<usize> {
        ensure_same_address_family(self.pairs[0].rtp.local_addr()?, peer)?;
        let rtcp = simple_rtcp_addr(peer)?;
        Ok(self.push_peer(peer, rtcp, weight, 0))
    }

    /// Listens for receiver callers on an even RTP port and the next RTCP
    /// port. A selected listener sends to all its active receiver callers.
    pub fn add_listener(&mut self, local: SocketAddr, weight: u32) -> io::Result<SocketAddr> {
        self.add_listener_with_config(
            local,
            SimpleMioListenerConfig {
                weight,
                ..Default::default()
            },
        )
    }

    pub fn add_listener_with_config(
        &mut self,
        local: SocketAddr,
        configuration: SimpleMioListenerConfig,
    ) -> io::Result<SocketAddr> {
        self.add_listener_with_cname(local, configuration, None)
    }

    /// Adds a configured listener whose discovered peers use its CNAME.
    pub fn add_listener_with_cname(
        &mut self,
        local: SocketAddr,
        configuration: SimpleMioListenerConfig,
        cname: Option<String>,
    ) -> io::Result<SocketAddr> {
        self.add_listener_with_arrival_clock(local, configuration, cname, None)
    }

    /// Bind a listener whose admitted peers share the given original-media clock.
    pub fn add_listener_with_arrival_clock(
        &mut self,
        local: SocketAddr,
        configuration: SimpleMioListenerConfig,
        cname: Option<String>,
        clock: Option<fn() -> u64>,
    ) -> io::Result<SocketAddr> {
        if local.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a Simple sender listener requires a unicast bind address",
            ));
        }
        let mut pair = SocketPair::bind(local, self.ssrc, None, &self.configured_ports)?;
        pair.set_socket_retries(self.core.recovery_tuning().librist_socket_retries);
        let bound = pair.rtp.local_addr()?;
        if let Some(registration) = &self.registration {
            pair.register(registration)?;
        }
        if let Some((recovery, _)) = &configuration.recovery {
            self.core.extend_history_for_listener(recovery);
        }
        self.retry_cadence
            .register(configuration.recovery.as_ref().map_or_else(
                || self.core.send_recovery_settings(None).0,
                |(recovery, _)| recovery,
            ));
        pair.listener = Some(ListeningGroup {
            configuration,
            cname,
            arrival_clock: clock,
            representative: None,
        });
        self.pairs.push(pair);
        Ok(bound)
    }

    /// Compatible settings share an RTP/RTCP pair. Each multicast group on
    /// a configured route gets a distinct pair for unicast feedback.
    pub fn add_peer_with_network(
        &mut self,
        peer: SocketAddr,
        weight: u32,
        network: MainMioPeerNetwork,
    ) -> io::Result<usize> {
        ensure_same_address_family(network.local, peer)?;
        if network
            .multicast_hop_limit
            .is_some_and(|limit| limit == 0 || !peer.ip().is_multicast())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a nonzero hop limit requires a multicast peer",
            ));
        }
        let rtcp = simple_rtcp_addr(peer)?;
        let existing = self.pairs.iter().enumerate().find_map(|(index, pair)| {
            if pair.network.as_ref() != Some(&network) {
                return None;
            }
            let another_group = peer.ip().is_multicast()
                && self.peers.iter().any(|existing| {
                    existing.pair == index
                        && existing.rtp.ip().is_multicast()
                        && existing.rtp != peer
                });
            (!another_group).then_some(index)
        });
        let pair = match existing {
            Some(index) => index,
            None => {
                let mut pair = SocketPair::bind(
                    network.local,
                    self.ssrc,
                    Some(network),
                    &self.configured_ports,
                )?;
                pair.set_socket_retries(self.core.recovery_tuning().librist_socket_retries);
                if let Some(active) = &self.registration {
                    pair.register(active)?;
                }
                let index = self.pairs.len();
                self.pairs.push(pair);
                index
            }
        };
        Ok(self.push_peer(peer, rtcp, weight, pair))
    }

    fn push_peer(&mut self, rtp: SocketAddr, rtcp: SocketAddr, weight: u32, pair: usize) -> usize {
        let index = self.peers.len();
        self.selector.add_peer(weight);
        self.peers.push(self.new_peer(rtp, rtcp, pair));
        if self.pairs[pair].listener.is_none() {
            self.retry_cadence
                .register_inherited(index, self.core.send_recovery_settings(None).0);
        }
        self.core.peer_history_changed();
        self.next_path_check = None;
        self.next_timer_at = None;
        self.selected.reserve(self.peers.len());
        self.split_selected.reserve(self.peers.len());
        index
    }

    fn new_peer(&self, rtp: SocketAddr, rtcp: SocketAddr, pair: usize) -> Peer {
        Peer {
            rtp,
            rtcp,
            pair,
            arrival_clock: self.pairs[pair]
                .listener
                .as_ref()
                .and_then(|listener| listener.arrival_clock),
            recovery: self.core.new_peer_state(),
            timers: MainSessionTimers::with_config(self.session),
            recovery_buffer: None,
            mute_config: RttMuteConfig::default(),
            mute: RttMuteState::default(),
            stalled: false,
        }
    }

    pub fn set_peer_weight(&mut self, peer: usize, weight: u32) -> bool {
        let Some(path) = self.peers.get(peer).map(|peer| peer.pair) else {
            return false;
        };
        self.next_path_check = None;
        if let Some(listener) = &mut self.pairs[path].listener {
            listener.configuration.weight = weight;
            for (index, _) in self
                .peers
                .iter()
                .enumerate()
                .filter(|(_, peer)| peer.pair == path)
            {
                self.selector.set_weight(index, weight);
            }
            return true;
        }
        self.selector.set_weight(peer, weight)
    }

    pub fn set_peer_rtt_mute(&mut self, index: usize, config: RttMuteConfig) -> bool {
        let Some(peer) = self.peers.get_mut(index) else {
            return false;
        };
        peer.mute_config = config;
        self.next_path_check = None;
        true
    }

    /// Use a path-local egress clock for originals while retaining source time for repair.
    pub fn set_peer_arrival_clock(&mut self, peer: usize, clock: Option<fn() -> u64>) -> bool {
        let Some(peer) = self.peers.get_mut(peer) else {
            return false;
        };
        peer.arrival_clock = clock;
        true
    }

    pub fn set_peer_session_config(&mut self, index: usize, config: MainSessionConfig) -> bool {
        let Some(peer) = self.peers.get_mut(index) else {
            return false;
        };
        peer.timers.set_config(config);
        self.next_timer_at = None;
        self.next_path_check = None;
        true
    }

    pub fn set_peer_cname(&mut self, index: usize, cname: impl Into<String>) -> bool {
        let Some(peer) = self.peers.get_mut(index) else {
            return false;
        };
        peer.recovery.set_cname(cname);
        true
    }

    pub fn set_session_config(&mut self, config: MainSessionConfig) {
        self.session = config;
        for peer in &mut self.peers {
            peer.timers.set_config(config);
        }
        self.next_timer_at = None;
        self.next_path_check = None;
    }

    pub fn set_peer_recovery_config(
        &mut self,
        index: usize,
        config: RecoveryConfig,
        congestion: CongestionControlMode,
    ) -> bool {
        let Some(peer) = self.peers.get_mut(index) else {
            return false;
        };
        peer.recovery_buffer = Some(config.length_max);
        self.retry_cadence.register_override(index, &config);
        peer.recovery.set_recovery_config(config, congestion);
        self.core.peer_history_changed();
        true
    }

    pub fn set_recovery_config(
        &mut self,
        config: RecoveryConfig,
        congestion: CongestionControlMode,
    ) {
        self.recovery_buffer = config.length_max;
        self.next_path_check = None;
        self.retry_cadence.update_inherited(&config);
        self.core.set_recovery_config(config, congestion);
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        for pair in &mut self.pairs {
            pair.set_socket_retries(tuning.librist_socket_retries);
        }
        self.retry_cadence.set_enabled(tuning.librist_retry_pacing);
        self.core.set_recovery_tuning(tuning);
    }

    /// Select the shared media clock for the RTP field of sender reports.
    pub fn set_sender_report_clock(&mut self, clock: Option<fn() -> u64>) {
        self.core.set_sender_report_clock(clock);
    }

    pub fn set_next_sequence(&mut self, sequence: u32) {
        self.core.set_next_sequence(sequence);
    }

    pub fn set_split_mode(&mut self, mode: SplitMode) {
        self.split_mode = mode;
    }

    pub fn enable_null_packet_suppression(&mut self) {
        self.core.enable_null_packet_suppression();
    }

    pub fn set_multicast_if_v4(&self, interface: Ipv4Addr) -> io::Result<()> {
        self.pairs[0].rtp.set_multicast_if_v4(interface)?;
        self.pairs[0].rtcp.set_multicast_if_v4(interface)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        let pair = if self.pairs.len() > 1 && self.peers.iter().all(|peer| peer.pair > 0) {
            1
        } else {
            0
        };
        self.pairs[pair].rtp.local_addr()
    }

    /// Returns the RTP addresses of the bound listener pairs, in bind order.
    pub fn listener_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.pairs
            .iter()
            .filter(|pair| pair.listener.is_some())
            .map(|pair| pair.rtp.local_addr())
            .collect()
    }

    pub fn peer_local_addr(&self, peer: usize) -> io::Result<Option<SocketAddr>> {
        self.peers
            .get(peer)
            .map(|peer| self.pairs[peer.pair].rtp.local_addr())
            .transpose()
    }

    pub fn peer_rtcp_local_addr(&self, peer: usize) -> io::Result<Option<SocketAddr>> {
        self.peers
            .get(peer)
            .map(|peer| self.pairs[peer.pair].rtcp.local_addr())
            .transpose()
    }

    pub fn peer_stats(&self, peer: usize) -> Option<SenderStats> {
        Some(self.peers.get(peer)?.recovery.stats())
    }

    pub fn peer_path(&self, peer: usize) -> Option<MainMioPeerPath> {
        let peer = self.peers.get(peer)?;
        Some(MainMioPeerPath {
            smoothed_rtt: peer.rtt(),
            stalled: peer.stalled,
            rtt_muted: peer.mute.muted,
            rtt_mute_events: peer.mute.mute_events,
        })
    }

    pub fn stats(&self) -> SenderStats {
        let mut stats = self.core.stats();
        for peer in &self.peers {
            stats.add_peer_feedback(peer.recovery.stats());
        }
        stats
    }

    pub fn socket_backpressure_stats(&self) -> SocketBackpressureStats {
        let mut stats = SocketBackpressureStats::default();
        for pair in &self.pairs {
            stats.merge(pair.rtp.backpressure_stats);
            stats.merge(pair.rtcp.backpressure_stats);
        }
        stats
    }

    /// Encodes media directly into the shared RTP history. With splitting
    /// enabled each half gets its own weighted path selection and both
    /// halves are accepted into the bounded queues together.
    pub fn send_payload_with(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        observe: impl FnMut(usize, u32, &[u8]),
    ) -> io::Result<usize> {
        self.send_payload_with_rtp_sequence(
            payload,
            ntp_timestamp,
            ntp_timestamp,
            now,
            None,
            observe,
        )
    }

    /// Sends one payload with an optional explicit sequence shared by all
    /// selected Simple legs. `control_ntp` drives RTCP independently of
    /// source time.
    pub fn send_payload_with_rtp_sequence(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
        mut observe: impl FnMut(usize, u32, &[u8]),
    ) -> io::Result<usize> {
        validate_rtp_sequence(self.split_mode, sequence)?;
        if self.peers.is_empty() {
            return Err(no_remote_peer_error());
        }
        self.flush_pending()?;
        self.update_paths(now);
        self.core
            .refresh_history_for_peers(now, self.peers.iter().map(|peer| &peer.recovery));
        let accepted = if let Some((first, second)) = self.split_mode.split(payload) {
            ensure_split_pair_capacity(payload, 0)?;
            self.send_split_pair([first, second], ntp_timestamp, now, &mut observe)?
        } else {
            self.send_one_payload(payload, ntp_timestamp, now, sequence, &mut observe)?
        };
        if accepted != 0 {
            self.retry_cadence.observe_original(now);
        }
        if self.next_timer_at.map_or(true, |at| now >= at) {
            let _ = self.poll_rtcp(now, control_ntp);
        }
        if self.inline.due() {
            let mut buf = self.inline.take_buf();
            if !self
                .drain_feedback(&mut buf, INLINE_READ_LIMIT, now)
                .unwrap_or(false)
            {
                self.inline.wake(now);
            }
            self.inline.buf = buf;
            let _ = self.poll_repairs(now);
        } else if self.retry_cadence.ready(now) {
            let _ = self.poll_paced_retries(now, None);
        }
        Ok(accepted)
    }

    fn ensure_media_capacity(&mut self, split: bool) -> io::Result<()> {
        let first = if split {
            self.split_selected.as_slice()
        } else {
            &[]
        };
        for pair in &mut self.pairs {
            pair.selected = 0;
        }
        for &index in first.iter().chain(&self.selected) {
            let pair = &mut self.pairs[self.peers[index].pair];
            pair.selected += 1;
            if pair.media.len() + pair.selected > PENDING_SEND_CAPACITY {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "RIST pending-send queue is full",
                ));
            }
        }
        Ok(())
    }

    fn send_one_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        observe: &mut impl FnMut(usize, u32, &[u8]),
    ) -> io::Result<usize> {
        self.select_data_peers(now)?;
        self.ensure_media_capacity(false)?;
        let Self {
            core,
            pairs,
            peers,
            selected,
            ..
        } = self;
        core.prepare_payload_with_rtp_sequence(
            payload,
            ntp_timestamp,
            now,
            sequence,
            |sequence, mut original| {
                let mut accepted = 0;
                let mut error = None;
                for &index in selected.iter() {
                    let peer = &mut peers[index];
                    original.with_original_timestamp(
                        peer.arrival_clock.map(|clock| clock()),
                        |bytes| match pairs[peer.pair].send_media(peer.rtp, bytes) {
                            Ok(()) => {
                                peer.recovery.record_send(bytes.len());
                                observe(index, sequence, bytes);
                                accepted += 1;
                            }
                            Err(err) => error = Some(err),
                        },
                    );
                }
                match error {
                    Some(error) if accepted == 0 => Err(error),
                    _ => Ok(accepted),
                }
            },
        )
    }

    fn send_split_pair(
        &mut self,
        halves: [&[u8]; 2],
        ntp_timestamp: u64,
        now: Instant,
        observe: &mut impl FnMut(usize, u32, &[u8]),
    ) -> io::Result<usize> {
        self.select_data_peers(now)?;
        std::mem::swap(&mut self.selected, &mut self.split_selected);
        self.select_data_peers(now)?;
        self.ensure_media_capacity(true)?;
        let next = self.core.next_sequence();
        self.core.set_next_sequence(next.wrapping_add(next & 1));
        let Self {
            core,
            pairs,
            peers,
            selected,
            split_selected,
            ..
        } = self;
        for (half, destinations) in halves
            .into_iter()
            .zip([split_selected.iter(), selected.iter()])
        {
            core.prepare_payload_with_rtp_sequence(
                half,
                ntp_timestamp,
                now,
                None,
                |sequence, mut original| {
                    for &index in destinations {
                        let peer = &mut peers[index];
                        let pair = &mut pairs[peer.pair];
                        original.with_original_timestamp(
                            peer.arrival_clock.map(|clock| clock()),
                            |bytes| {
                                queue_datagram(
                                    &mut pair.media,
                                    &mut pair.spare,
                                    peer.rtp,
                                    bytes,
                                    &[],
                                );
                                peer.recovery.record_send(bytes.len());
                                observe(index, sequence, bytes);
                            },
                        );
                    }
                },
            );
        }
        let accepted = split_selected.len() + selected.len();
        // Both halves now belong to their send queues. An I/O failure during
        // the flush leaves queued packets available to the service loop.
        let _ = self.flush_pending();
        Ok(accepted)
    }

    fn update_paths(&mut self, now: Instant) {
        if self.next_path_check.is_some_and(|at| now < at) {
            return;
        }
        self.next_path_check = Some(now + Duration::from_millis(20));
        let weighted = self
            .peers
            .iter()
            .zip(self.selector.weights())
            .filter(|(_, weight)| **weight > 0)
            .map(|(peer, _)| peer);
        let can_stall = weighted.clone().count() > 1
            && weighted
                .clone()
                .any(|peer| !peer.silent(now) && !peer.timed_out(now, self.recovery_buffer));
        let can_mute = weighted
            .filter(|peer| !peer.mute_config.drop.is_zero())
            .count()
            > 1;
        let mut carrier = false;
        let mut best = None;
        for (index, (peer, &weight)) in self
            .peers
            .iter_mut()
            .zip(self.selector.weights())
            .enumerate()
        {
            peer.stalled = weight > 0 && can_stall && peer.silent(now);
            let rtt = peer.rtt();
            if weight == 0 || !can_mute {
                peer.mute.observe(RttMuteConfig::default(), None, now);
            } else {
                peer.mute.observe(peer.mute_config, rtt, now);
            }
            if weight == 0 || peer.stalled || peer.timed_out(now, self.recovery_buffer) {
                continue;
            }
            if !peer.mute.wants_mute {
                carrier = true;
            } else if let Some(rtt) = rtt {
                if best.map_or(true, |better| (rtt, index) < better) {
                    best = Some((rtt, index));
                }
            }
        }
        let keep = if carrier {
            None
        } else if let Some((index, since)) = self.sole_carrier.filter(|&(index, _)| {
            let peer = &self.peers[index];
            self.selector.weights()[index] > 0
                && peer.mute.wants_mute
                && !peer.stalled
                && !peer.timed_out(now, self.recovery_buffer)
        }) {
            let peer = &self.peers[index];
            let challenger = best.filter(|&(rtt, _)| {
                now.saturating_duration_since(since) >= peer.mute_config.settle
                    && peer
                        .rtt()
                        .is_some_and(|current| rtt.saturating_mul(2) <= current)
            });
            Some(challenger.map_or(index, |(_, challenger)| challenger))
        } else {
            best.map(|(_, index)| index)
        };
        if keep != self.sole_carrier.map(|(index, _)| index) {
            self.sole_carrier = keep.map(|index| (index, now));
        }
        for (index, peer) in self.peers.iter_mut().enumerate() {
            peer.mute
                .apply(peer.mute.wants_mute && keep != Some(index), now);
        }
    }

    fn select_data_peers(&mut self, now: Instant) -> io::Result<()> {
        let buffer = self.recovery_buffer;
        for listener in self
            .pairs
            .iter_mut()
            .filter_map(|pair| pair.listener.as_mut())
        {
            listener.representative = None;
        }
        for (index, peer) in self.peers.iter().enumerate() {
            if let Some(listener) = &mut self.pairs[peer.pair].listener {
                if !peer.stalled && !peer.mute.muted && !peer.timed_out(now, buffer) {
                    listener.representative.get_or_insert(index);
                }
            }
        }
        let weighted = self.selector.select_weighted_by(|index, weight| {
            let peer = &self.peers[index];
            let listener = &self.pairs[peer.pair].listener;
            if listener
                .as_ref()
                .is_some_and(|listener| listener.representative != Some(index))
                || peer.stalled
                || peer.mute.muted
                || peer.timed_out(now, buffer)
            {
                0
            } else {
                peer.mute.effective_weight(peer.mute_config, weight, now)
            }
        });
        self.selected.clear();
        let mut fallback = None;
        let mut has_carrier = weighted.is_some();
        for (index, (peer, &weight)) in self
            .peers
            .iter_mut()
            .zip(self.selector.weights())
            .enumerate()
        {
            if peer.timed_out(now, buffer) {
                continue;
            }
            if weight == 0 {
                self.selected.push(index);
                has_carrier = true;
            } else if peer.stalled || peer.mute.muted {
                let rtt = peer.rtt().unwrap_or(Duration::MAX);
                let rank = (peer.stalled, rtt, index);
                if fallback.map_or(true, |best| rank < best) {
                    fallback = Some(rank);
                }
                if !peer.stalled
                    && !peer.timers.is_timed_out(now)
                    && peer.mute.should_trickle(
                        peer.mute_config.trickle,
                        rtt,
                        peer.recovery_buffer.unwrap_or(buffer),
                    )
                {
                    self.selected.push(index);
                }
            }
        }
        if let Some(index) = weighted {
            self.selected.push(index);
            let path = self.peers[index].pair;
            if self.pairs[path].listener.is_some() {
                for (sibling, peer) in self.peers.iter().enumerate() {
                    if sibling != index
                        && peer.pair == path
                        && !peer.stalled
                        && !peer.mute.muted
                        && !peer.timed_out(now, buffer)
                    {
                        self.selected.push(sibling);
                    }
                }
            }
        }
        if let Some((_, _, index)) = fallback.filter(|_| !has_carrier) {
            if !self.selected.contains(&index) {
                self.selected.push(index);
            }
        }
        if self.selected.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "all RIST peer paths timed out",
            ));
        }
        Ok(())
    }

    fn poll_rtcp(&mut self, now: Instant, ntp_timestamp: u64) -> io::Result<()> {
        if self.peers.is_empty() {
            return Ok(());
        }
        let report_due = self.next_report_at.map_or(true, |at| now >= at);
        if report_due {
            self.next_report_at = Some(now + DEFAULT_RTCP_REPORT_INTERVAL);
        }
        self.next_timer_at = self.next_report_at;
        let report = report_due.then(|| self.core.build_sender_report(ntp_timestamp));
        let mut echo = None;
        let mut report_with_echo = None;
        let mut first_error = None;
        let mut sent = false;
        for peer in &mut self.peers {
            let initial = peer.timers.next_keepalive_at().is_none();
            let echo_due = peer.timers.poll(now).keepalive_due || initial;
            if let Some(due) = peer.timers.next_keepalive_at() {
                self.next_timer_at = self.next_timer_at.map(|at| at.min(due));
            }
            if !report_due && !echo_due {
                continue;
            }
            let named = peer.recovery.cname().map(|_| {
                self.core
                    .build_rtcp_for_peer(&peer.recovery, ntp_timestamp, report_due, echo_due)
            });
            let packet = match (&named, &report, echo_due) {
                (Some(named), _, _) => named,
                (None, Some(report), true) => report_with_echo.get_or_insert_with(|| {
                    let mut bytes = report.clone();
                    encode_echo(
                        Echo {
                            ssrc: self.ssrc & !1,
                            ntp_timestamp,
                            kind: EchoKind::Request,
                        },
                        &mut bytes,
                    );
                    bytes
                }),
                (None, Some(report), false) => report,
                (None, None, true) => {
                    echo.get_or_insert_with(|| self.core.build_echo_request(ntp_timestamp))
                }
                (None, None, false) => continue,
            };
            match self.pairs[peer.pair].send_control(peer.rtcp, packet) {
                Ok(()) => {
                    self.core.record_control_bandwidth_for_peer(
                        &mut peer.recovery,
                        now,
                        packet.len(),
                    );
                    sent = true;
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) if !sent => Err(error),
            _ => Ok(()),
        }
    }

    fn recv_feedback(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr, usize)>> {
        for _ in 0..self.pairs.len() {
            let pair = self.read_cursor;
            self.read_cursor = (pair + 1) % self.pairs.len();
            if let Some((from, len)) = self.pairs[pair].rtcp.recv_datagram_len(buf)? {
                return Ok(Some((pair, from, len)));
            }
        }
        Ok(None)
    }

    fn feedback_peer(&self, pair: usize, from: SocketAddr) -> Option<usize> {
        if let Some(index) = self
            .peers
            .iter()
            .position(|peer| peer.pair == pair && peer.rtcp == from)
        {
            return Some(index);
        }
        let mut groups = self
            .peers
            .iter()
            .enumerate()
            .filter(|(_, peer)| peer.pair == pair && peer.rtp.ip().is_multicast());
        let (index, group) = groups.next()?;
        (!groups.any(|(_, candidate)| candidate.rtp != group.rtp)).then_some(index)
    }

    fn accept_listener_peer(
        &mut self,
        pair: usize,
        from: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) -> io::Result<Option<usize>> {
        let Some(listener) = &self.pairs[pair].listener else {
            return Ok(None);
        };
        let Ok(rtp) = simple_rtp_addr(from) else {
            return Ok(None);
        };
        if !decode_compound(payload)
            .map_err(core_to_io_error)?
            .iter()
            .any(|packet| {
                matches!(
                    packet,
                    RtcpPacket::ReceiverReport(_)
                        | RtcpPacket::EmptyReceiverReport { .. }
                        | RtcpPacket::Echo(Echo {
                            kind: EchoKind::Request,
                            ..
                        })
                )
            })
        {
            return Ok(None);
        }

        let configuration = listener.configuration.clone();
        let cname = listener.cname.clone();
        let count = self
            .peers
            .iter()
            .filter(|peer| self.pairs[peer.pair].listener.is_some())
            .count();
        let index = if count < DEFAULT_MAIN_PEER_CAPACITY {
            self.push_peer(rtp, from, configuration.weight, pair)
        } else {
            let Some(index) = self.peers.iter().position(|peer| {
                self.pairs[peer.pair].listener.is_some()
                    && peer.timed_out(now, self.recovery_buffer)
            }) else {
                return Ok(None);
            };
            let retired = &self.peers[index];
            let sockets = &mut self.pairs[retired.pair];
            sockets.media.retain(|packet| packet.peer != retired.rtp);
            sockets.control.retain(|packet| packet.peer != retired.rtcp);
            self.retry_cadence.discard_peer(index);
            self.peers[index] = self.new_peer(rtp, from, pair);
            self.core.peer_history_changed();
            self.selector.set_weight(index, configuration.weight);
            self.next_timer_at = None;
            if self
                .sole_carrier
                .is_some_and(|(carrier, _)| carrier == index)
            {
                self.sole_carrier = None;
            }
            index
        };
        let peer = &mut self.peers[index];
        if let Some(cname) = cname {
            peer.recovery.set_cname(cname);
        }
        peer.mute_config = configuration.rtt_mute;
        if let Some(session) = configuration.session {
            peer.timers.set_config(session);
        }
        if let Some((recovery, congestion)) = configuration.recovery {
            peer.recovery_buffer = Some(recovery.length_max);
            peer.recovery.set_recovery_config(recovery, congestion);
        }
        self.retry_cadence
            .register(self.core.send_recovery_settings(Some(&peer.recovery)).0);
        Ok(Some(index))
    }

    fn handle_feedback(
        &mut self,
        pair: usize,
        from: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) -> io::Result<Option<Vec<OutboundPacket>>> {
        let index = match self.feedback_peer(pair, from) {
            Some(index) => index,
            None => match self.accept_listener_peer(pair, from, payload, now)? {
                Some(index) => index,
                None => return Ok(None),
            },
        };
        simple_rtp_addr(from)?;
        // Configured Simple callers occupy both an RTP and an RTCP entry in C.
        let multiple_peers = self.peers.len() > 1 || self.pairs[pair].listener.is_none();
        let peer = &mut self.peers[index];
        let mut outcome = if self.retry_cadence.enabled() {
            let requests = self
                .core
                .decode_feedback_requests_for_peer(&mut peer.recovery, payload, ntp_now(), now)
                .map_err(core_to_io_error)?;
            self.core.admit_paced_requests_for_peer(
                &mut peer.recovery,
                &requests.sequences,
                now,
                multiple_peers,
                |sequence, congestion| self.retry_cadence.enqueue(index, sequence, now, congestion),
            );
            rist_core::FeedbackOutcome {
                retries: Vec::new(),
                responses: requests.responses,
            }
        } else {
            self.core
                .handle_feedback_outcome_for_peer_at(&mut peer.recovery, payload, ntp_now(), now)
                .map_err(core_to_io_error)?
        };
        peer.timers.observe_peer_activity(now);
        self.next_path_check = None;
        self.update_paths(now);
        let sockets = &mut self.pairs[pair];
        for response in &outcome.responses {
            match sockets.send_control(from, response) {
                Ok(()) => self.core.record_control_bandwidth_for_peer(
                    &mut self.peers[index].recovery,
                    now,
                    response.len(),
                ),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        if self.retry_cadence.enabled() {
            return self
                .poll_paced_retries(now, Some(index))
                .map(|sent| Some(sent.packets));
        }
        let (egress_pair, destination) = self.repair_egress(index, now);
        let sockets = &mut self.pairs[egress_pair];
        let mut retained = 0;
        for position in 0..outcome.retries.len() {
            let repair = &outcome.retries[position];
            if sockets.media.len() >= PENDING_SEND_CAPACITY {
                sockets.flush()?;
            }
            match sockets.write_repair(destination, &repair.bytes) {
                Ok(super::DatagramWrite::Sent) => {
                    outcome.retries.swap(retained, position);
                    retained += 1;
                }
                Ok(super::DatagramWrite::Dropped) => self
                    .core
                    .retransmit_not_sent_for_peer(&mut self.peers[index].recovery, repair.sequence),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    for repair in &outcome.retries[position..] {
                        self.core.retransmit_not_sent_for_peer(
                            &mut self.peers[index].recovery,
                            repair.sequence,
                        );
                    }
                    outcome.retries.drain(retained..position);
                    return Ok(Some(outcome.retries));
                }
                Err(error) => return Err(error),
            }
        }
        outcome.retries.truncate(retained);
        Ok(Some(outcome.retries))
    }

    pub fn try_recv_feedback_and_retransmit(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<Vec<OutboundPacket>>> {
        let now = Instant::now();
        let Some((pair, from, len)) = self.recv_feedback(buf)? else {
            self.inline.wake_at = None;
            self.poll_repairs(now)?;
            return Ok(None);
        };
        self.handle_feedback(pair, from, &buf[..len], now)
    }

    fn drain_feedback(&mut self, buf: &mut [u8], limit: usize, now: Instant) -> io::Result<bool> {
        for _ in 0..limit {
            let (pair, from, len) = match self.recv_feedback(buf) {
                Ok(Some(received)) => received,
                Ok(None) => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                Err(error) => return Err(error),
            };
            if let Err(error) = self.handle_feedback(pair, from, &buf[..len], now) {
                if !service_read_error_is_local(&error) {
                    return Err(error);
                }
            }
        }
        Ok(false)
    }

    fn poll_repairs(&mut self, now: Instant) -> io::Result<()> {
        self.update_paths(now);
        self.poll_paced_retries(now, None)?;
        for index in 0..self.peers.len() {
            if self.peers[index]
                .recovery
                .next_repair_at()
                .map_or(true, |at| at > now)
            {
                continue;
            }
            let (pair, destination) = self.repair_egress(index, now);
            let peer = &mut self.peers[index];
            let sockets = &mut self.pairs[pair];
            loop {
                let room = PENDING_SEND_CAPACITY.saturating_sub(sockets.media.len());
                if room == 0 {
                    sockets.flush()?;
                    if sockets.media.len() >= PENDING_SEND_CAPACITY {
                        self.core
                            .discard_due_repairs_for_peer_at(&mut peer.recovery, now);
                        break;
                    }
                    continue;
                }
                let repairs = self.core.poll_scheduled_repairs_for_peer_limited_at(
                    &mut peer.recovery,
                    now,
                    room,
                );
                if repairs.is_empty() {
                    break;
                }
                send_scheduled_repairs(
                    &mut (&mut *sockets, &mut peer.recovery),
                    repairs,
                    |(sockets, _), packet, _| {
                        sockets
                            .write_repair(destination, &packet.bytes)
                            .map(|write| write == super::DatagramWrite::Sent)
                    },
                    |(_, recovery), repair| {
                        self.core.scheduled_repair_not_sent_for_peer(
                            recovery,
                            repair.packet.sequence,
                            repair.packet.bytes.len(),
                            repair.kind,
                        );
                    },
                )?;
            }
        }
        Ok(())
    }

    fn poll_paced_retries(
        &mut self,
        now: Instant,
        report_peer: Option<usize>,
    ) -> io::Result<SentRetries<OutboundPacket>> {
        let mut sent = SentRetries::new(report_peer);
        if !self.retry_cadence.start_cycle(now) {
            return Ok(sent);
        }
        if self
            .pairs
            .iter()
            .any(|pair| pair.media.len() >= ORIGINAL_BACKLOG_LIMIT)
        {
            self.flush_pending()?;
            if self
                .pairs
                .iter()
                .any(|pair| pair.media.len() >= ORIGINAL_BACKLOG_LIMIT)
            {
                return Ok(sent);
            }
        }
        while let Some(request) = self.retry_cadence.pop() {
            let index = request.peer;
            let (pair, destination) = self.repair_egress(index, now);
            let peer = &mut self.peers[index].recovery;
            let repair = self.core.retransmit_queued_for_peer_at(
                peer,
                request.sequence,
                request.requested_at,
                now,
            );
            if let Some(repair) = repair {
                match self.pairs[pair].write_repair(destination, &repair.bytes) {
                    Ok(super::DatagramWrite::Sent) => {
                        self.retry_cadence.sent();
                        sent.record(index, || repair);
                    }
                    Ok(super::DatagramWrite::Dropped) => self
                        .core
                        .retransmit_not_sent_for_peer(peer, repair.sequence),
                    Err(error) => {
                        self.core
                            .retransmit_not_sent_for_peer(peer, repair.sequence);
                        return Err(error);
                    }
                }
            }
            if self.pairs[pair].media.len() >= ORIGINAL_BACKLOG_LIMIT {
                break;
            }
        }
        Ok(sent)
    }

    fn repair_egress(&self, ingress: usize, now: Instant) -> (usize, SocketAddr) {
        let peer = &self.peers[ingress];
        if self.pairs[peer.pair].listener.is_some()
            || peer.rtp.ip().is_multicast()
            || (!peer.mute.muted && !peer.stalled)
        {
            return (peer.pair, peer.rtp);
        }
        self.peers
            .iter()
            .zip(self.selector.weights())
            .enumerate()
            .filter(|(index, (peer, weight))| {
                *index != ingress
                    && **weight > 0
                    && self.pairs[peer.pair].listener.is_none()
                    && !peer.stalled
                    && !peer.mute.muted
                    && !peer.timed_out(now, self.recovery_buffer)
            })
            .filter_map(|(index, (peer, _))| peer.rtt().map(|rtt| (rtt, index)))
            .min()
            .map_or((peer.pair, peer.rtp), |(_, index)| {
                let route = &self.peers[index];
                (route.pair, route.rtp)
            })
    }

    pub fn flush_pending(&mut self) -> io::Result<usize> {
        self.pairs
            .iter_mut()
            .try_fold(0, |sent, pair| pair.flush().map(|n| sent + n))
    }

    pub fn next_timeout(&self) -> Option<Instant> {
        let repair = self
            .peers
            .iter()
            .filter_map(|peer| peer.recovery.next_repair_at());
        [
            self.next_timer_at,
            self.inline.wake_at,
            self.retry_cadence.next_due(),
        ]
        .into_iter()
        .flatten()
        .chain(repair)
        .min()
    }

    pub fn service(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
        buf: &mut [u8],
    ) -> io::Result<Option<Instant>> {
        self.inline.wake_at = None;
        self.flush_pending()?;
        let drained = self.drain_feedback(buf, SERVICE_READ_LIMIT, now)?;
        self.poll_repairs(now)?;
        if let Err(error) = self.poll_rtcp(now, ntp_timestamp) {
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
        }
        let pending = self
            .pairs
            .iter()
            .any(|pair| !pair.control.is_empty() || !pair.media.is_empty());
        Ok(service_deadline(
            now,
            self.next_timeout(),
            !drained,
            pending,
        ))
    }

    fn sockets_mut(&mut self) -> impl Iterator<Item = &mut RtpUdpSocket> {
        self.pairs
            .iter_mut()
            .flat_map(|pair| [&mut pair.rtp, &mut pair.rtcp])
    }
}

/// Registers every RTP and RTCP socket under the same token.
impl Source for SimpleMioMultiSender {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        let owned = registry.try_clone()?;
        let mut count = 0;
        let result = self.sockets_mut().try_for_each(|socket| {
            socket.register(registry, token, interests)?;
            count += 1;
            Ok(())
        });
        if result.is_err() {
            for socket in self.sockets_mut().take(count) {
                let _ = socket.deregister(registry);
            }
        } else {
            self.registration = Some(MultiSenderRegistration {
                registry: owned,
                token,
                interests,
            });
        }
        result
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.sockets_mut()
            .try_for_each(|socket| socket.reregister(registry, token, interests))?;
        if let Some(active) = &mut self.registration {
            active.token = token;
            active.interests = interests;
        }
        Ok(())
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        self.registration = None;
        let mut first_error = None;
        for socket in self.sockets_mut() {
            if let Err(error) = socket.deregister(registry) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report_rtt(sender: &mut SimpleMioMultiSender, leg: usize, at: Instant, rtt_ms: u64) {
        let mut packet = Vec::new();
        encode_echo(
            Echo {
                ssrc: sender.ssrc,
                ntp_timestamp: ntp_now() - ((rtt_ms << 32) / 1_000),
                kind: EchoKind::Response { delay: 0 },
            },
            &mut packet,
        );
        sender
            .handle_feedback(0, sender.peers[leg].rtcp, &packet, at)
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn bounded_simple_multi_reports_only_successful_eager_and_scheduled_repairs() {
        let local = ([127, 0, 0, 1], 0).into();
        let sink =
            crate::SimpleMioReceiver::bind(local, 2, "sink", crate::NackMode::Range).unwrap();
        let mut sender = SimpleMioMultiSender::bind(local, 2, 32).unwrap();
        sender.add_peer(sink.local_addr().unwrap(), 0).unwrap();
        sender.set_recovery_tuning(RecoveryTuning {
            librist_socket_retries: true,
            ..RecoveryTuning::default()
        });
        sender.set_recovery_config(RecoveryConfig::default(), CongestionControlMode::Off);

        let now = Instant::now();
        sender
            .send_payload_with(b"original", ntp_now(), now, |_, _, _| {})
            .unwrap();
        let feedback =
            rist_core::packet::rtcp::encode_nack_compound(crate::NackMode::Range, 2, "sink", &[0]);
        let remote = sender.peers[0].rtcp;
        sender.pairs[0]
            .rtp
            .test_send_errors
            .push_back(libc::ENOBUFS);
        assert!(sender
            .handle_feedback(0, remote, &feedback, now)
            .unwrap()
            .unwrap()
            .is_empty());
        assert_eq!(sender.peer_stats(0).unwrap().retransmitted_packets, 0);

        for elapsed in [1, 2] {
            let at = now + Duration::from_millis(elapsed);
            assert_eq!(
                sender
                    .handle_feedback(0, remote, &feedback, at)
                    .unwrap()
                    .unwrap()
                    .len(),
                1
            );
        }
        let before = sender.peer_stats(0).unwrap();
        sender.pairs[0]
            .rtp
            .test_send_errors
            .push_back(libc::ENOBUFS);
        sender.poll_repairs(now + Duration::from_millis(3)).unwrap();
        let after = sender.peer_stats(0).unwrap();
        assert_eq!(after.retransmitted_packets, before.retransmitted_packets);
        assert_eq!(after.retransmitted_bytes, before.retransmitted_bytes);
        assert_eq!(after.duplicate_repairs, before.duplicate_repairs);
        assert_eq!(
            after.repairs_dropped_queue_full,
            before.repairs_dropped_queue_full + 1
        );
        assert_eq!(sender.socket_backpressure_stats().drops, 2);
    }

    #[test]
    fn split_payload_waits_for_capacity_for_both_halves() {
        let mut sender = SimpleMioMultiSender::bind(([127, 0, 0, 1], 0).into(), 2, 32).unwrap();
        let destination = ([127, 0, 0, 1], 28000).into();
        sender.add_peer(destination, 1).unwrap();
        sender.set_next_sequence(101);
        let pair = &mut sender.pairs[0];
        for _ in 1..PENDING_SEND_CAPACITY {
            queue_datagram(
                &mut pair.media,
                &mut pair.spare,
                destination,
                b"pending",
                &[],
            );
        }

        let error = sender
            .send_split_pair(
                [b"left", b"right"],
                ntp_now(),
                Instant::now(),
                &mut |_, _, _| panic!("neither half should be accepted"),
            )
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(sender.pairs[0].media.len(), PENDING_SEND_CAPACITY - 1);
        assert_eq!(sender.core.next_sequence(), 101);
        assert_eq!(sender.stats().sent_packets, 0);
        assert_eq!(sender.peer_stats(0).unwrap().sent_packets, 0);
    }

    #[test]
    fn simple_paths_stall_mute_and_rejoin_without_losing_the_only_carrier() {
        let mut sender = SimpleMioMultiSender::bind(([127, 0, 0, 1], 0).into(), 2, 32).unwrap();
        sender.add_peer(([127, 0, 0, 1], 28000).into(), 3).unwrap();
        sender.add_peer(([127, 0, 0, 1], 28002).into(), 2).unwrap();
        let threshold = RttMuteConfig {
            drop: Duration::from_millis(40),
            restore: Duration::from_millis(25),
            settle: Duration::from_millis(40),
            trickle: 2,
        };
        sender.set_peer_rtt_mute(0, threshold);
        sender.set_peer_rtt_mute(1, threshold);
        let start = Instant::now();
        report_rtt(&mut sender, 0, start, 6);
        report_rtt(&mut sender, 1, start, 110);
        let muted = start + Duration::from_millis(60);
        sender.update_paths(muted);
        assert!(sender.peer_path(1).unwrap().rtt_muted);
        assert_eq!(sender.peer_path(1).unwrap().rtt_mute_events, 1);
        sender.select_data_peers(muted).unwrap();
        assert_eq!(sender.selected, [0]);
        sender.select_data_peers(muted).unwrap();
        assert_eq!(sender.selected, [1, 0]);
        assert_eq!(sender.repair_egress(1, muted), (0, sender.peers[0].rtp));

        let stalled = start + Duration::from_millis(350);
        report_rtt(&mut sender, 1, stalled, 110);
        assert!(sender.peer_path(0).unwrap().stalled);
        assert!(!sender.peer_path(1).unwrap().rtt_muted);
        sender.select_data_peers(stalled).unwrap();
        assert_eq!(sender.selected, [1]);

        let again = stalled + Duration::from_millis(20);
        report_rtt(&mut sender, 0, again, 6);
        assert!(!sender.peer_path(0).unwrap().stalled);
        assert!(sender.peer_path(1).unwrap().rtt_muted);
        for _ in 0..64 {
            report_rtt(&mut sender, 1, again, 7);
        }
        assert!(sender.peer_path(1).unwrap().rtt_muted);
        let restored = again + Duration::from_millis(100);
        sender.update_paths(restored);
        assert!(!sender.peer_path(1).unwrap().rtt_muted);
        assert_eq!(sender.peer_path(1).unwrap().rtt_mute_events, 2);
    }
}
