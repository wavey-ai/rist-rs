use crate::auth::EapolFrame;
use crate::crypto::{PskKey, PskReceiveCounters};
use crate::endpoint::{CongestionControlMode, RecoveryConfig, RecoveryTuning};
use crate::packet::gre::{
    decode_eapol_payload, decode_encrypted_buffer_negotiation_packet,
    decode_encrypted_keepalive_packet, decode_encrypted_reduced_packet, decode_main_packet,
    encode_buffer_negotiation_payload, encode_eapol_payload,
    encode_encrypted_buffer_negotiation_payload, encode_encrypted_keepalive_payload,
    encode_encrypted_oob_payload, encode_encrypted_reduced_into, encode_encrypted_reduced_payload,
    encode_keepalive_payload, encode_oob_payload, encode_reduced_payload, reduced_header,
    BufferNegotiation, BufferNegotiationPacket, GreHeader, GreKeepalive, KeepalivePacket,
    MainPacket, OwnedBufferNegotiationPacket, OwnedKeepalivePacket, OwnedReducedPacket,
    ReducedHeader, ReducedPacket,
};
use crate::packet::rtcp::{NackMode, SenderReport};
use crate::packet::rtp::RtpPacket;
use crate::simple::{
    retry_packet, with_original_rtp_timestamp, FeedbackRequests, OutboundPacket, ReceivedPayload,
    RtcpDue, ScheduledRepair, ScheduledRepairKind, SimpleReceiverCore, SimpleSenderCore,
    SimpleSenderPeerState, MAX_NACK_PACKETS_PER_POLL,
};
use crate::stats::{ReceiverStats, SenderStats};
use crate::time::ntp_now;
use crate::Result;
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

/// Hasher for the per-peer flow maps, keyed by the normalized RTP SSRC or
/// by the transport's logical flow ID for Direct media. The maps hold at
/// most `max_flows` entries, so the hash is a single multiply.
#[derive(Debug, Clone, Copy, Default)]
struct FlowIdHasher(u64);

impl Hasher for FlowIdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(self.0.rotate_left(8) ^ u64::from(byte));
        }
    }

    fn write_u32(&mut self, value: u32) {
        self.write_u64(u64::from(value));
    }

    fn write_u64(&mut self, value: u64) {
        let mixed = (self.0 ^ value).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.0 = mixed ^ (mixed >> 32);
    }
}

type FlowMap<V> = HashMap<u32, V, BuildHasherDefault<FlowIdHasher>>;

pub const DEFAULT_VIRT_SRC_PORT: u16 = 1971;
pub const DEFAULT_VIRT_DST_PORT: u16 = 1968;
pub const DEFAULT_MAIN_KEEPALIVE_INTERVAL: Duration = Duration::from_millis(1000);
pub const DEFAULT_MAIN_SESSION_TIMEOUT: Duration = Duration::from_millis(2000);
pub const DEFAULT_MAIN_FLOWS_PER_PEER: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainSessionConfig {
    pub keepalive_interval: Duration,
    pub session_timeout: Duration,
}

impl Default for MainSessionConfig {
    fn default() -> Self {
        Self {
            keepalive_interval: DEFAULT_MAIN_KEEPALIVE_INTERVAL,
            session_timeout: DEFAULT_MAIN_SESSION_TIMEOUT,
        }
    }
}

impl From<crate::endpoint::ConnectionConfig> for MainSessionConfig {
    fn from(config: crate::endpoint::ConnectionConfig) -> Self {
        Self {
            keepalive_interval: config.keepalive_interval,
            session_timeout: config.session_timeout,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainSessionPoll {
    pub keepalive_due: bool,
    pub timed_out: bool,
}

#[derive(Debug, Clone)]
pub struct MainSessionTimers {
    config: MainSessionConfig,
    next_keepalive: Option<Instant>,
    last_peer_activity: Option<Instant>,
}

impl MainSessionTimers {
    pub fn new() -> Self {
        Self::with_config(MainSessionConfig::default())
    }

    pub fn with_config(config: MainSessionConfig) -> Self {
        Self {
            config,
            next_keepalive: None,
            last_peer_activity: None,
        }
    }

    pub fn config(&self) -> MainSessionConfig {
        self.config
    }

    pub fn set_config(&mut self, config: MainSessionConfig) {
        self.config = config;
        self.next_keepalive = None;
    }

    pub fn observe_peer_activity(&mut self, now: Instant) {
        self.last_peer_activity = Some(now);
    }

    pub fn last_peer_activity(&self) -> Option<Instant> {
        self.last_peer_activity
    }

    /// When [`Self::poll`] next reports a keepalive as due (`None` before
    /// the first poll arms the timer).
    pub fn next_keepalive_at(&self) -> Option<Instant> {
        self.next_keepalive
    }

    pub fn is_timed_out(&self, now: Instant) -> bool {
        self.peer_timed_out(now)
    }

    pub fn poll(&mut self, now: Instant) -> MainSessionPoll {
        MainSessionPoll {
            keepalive_due: self.poll_keepalive(now),
            timed_out: self.peer_timed_out(now),
        }
    }

    fn poll_keepalive(&mut self, now: Instant) -> bool {
        let interval = self.config.keepalive_interval;
        let Some(due) = self.next_keepalive else {
            self.next_keepalive = Some(now + interval);
            return interval.is_zero();
        };
        if now < due {
            return false;
        }
        self.next_keepalive = Some(next_due_after(due, now, interval));
        true
    }

    fn peer_timed_out(&self, now: Instant) -> bool {
        let Some(last_activity) = self.last_peer_activity else {
            return false;
        };
        elapsed_at_least(now, last_activity, self.config.session_timeout)
    }
}

impl Default for MainSessionTimers {
    fn default() -> Self {
        Self::new()
    }
}

fn next_due_after(due: Instant, now: Instant, interval: Duration) -> Instant {
    if interval.is_zero() {
        return now;
    }
    let mut next = due + interval;
    while next <= now {
        next += interval;
    }
    next
}

fn elapsed_at_least(now: Instant, then: Instant, duration: Duration) -> bool {
    now.checked_duration_since(then)
        .map(|elapsed| elapsed >= duration)
        .unwrap_or(false)
}

/// What [`MainSenderCore::send_payload_with`] sent: the datagram's
/// sequences and length, without its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainPacketMeta {
    pub rtp_sequence: u32,
    pub gre_sequence: u32,
    pub retry: bool,
    /// The datagram's length in bytes.
    pub len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainOutboundPacket {
    pub rtp_sequence: u32,
    pub gre_sequence: u32,
    pub retry: bool,
    pub bytes: Vec<u8>,
}

/// What a Main sender owes the peer for one feedback compound: echo
/// responses (send first) and retransmissions, each wrapped in reduced GRE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MainFeedbackOutcome {
    pub retries: Vec<MainOutboundPacket>,
    pub responses: Vec<MainControlPacket>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainReceiverFeedback {
    /// The control packet's sequence, in GRE or native Advanced framing.
    pub gre_sequence: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainControlPacket {
    pub gre_sequence: u32,
    pub bytes: Vec<u8>,
}

/// One scheduled compound shared by the peers of a Main sender.
pub struct MainSenderRtcp {
    due: RtcpDue,
    ntp_timestamp: u64,
    media_ntp: u64,
    default_payload: Vec<u8>,
}

impl MainSenderRtcp {
    /// The original media clock sample, in NTP units, paired with this report.
    pub fn media_ntp(&self) -> u64 {
        self.media_ntp
    }
}

#[derive(Debug, Clone)]
pub struct MainSenderPeerState {
    simple: SimpleSenderPeerState,
    next_gre_sequence: u32,
    tx_key: Option<PskKey>,
    rx_key: Option<PskKey>,
    ports: Option<ReducedHeader>,
}

impl MainSenderPeerState {
    pub fn set_cname(&mut self, cname: impl Into<String>) {
        self.simple.set_cname(cname);
    }

    pub fn stats(&self) -> SenderStats {
        let mut stats = self.simple.stats();
        add_psk_counters_to_sender(&mut stats, self.rx_key.as_ref());
        stats
    }

    pub fn rtt(&self) -> crate::RttEstimator {
        self.simple.rtt()
    }

    /// Creates isolated nonce state for one source of multicast feedback.
    /// Each source draws on the same receive-wide rekey budget.
    pub fn fresh_rx_key(&self) -> Option<PskKey> {
        self.rx_key.as_ref().map(PskKey::fresh_copy)
    }

    pub fn fresh_tx_key(&self) -> Option<PskKey> {
        self.tx_key.as_ref().map(PskKey::fresh_sender_copy)
    }

    pub fn rx_peer_proven(&self) -> bool {
        self.rx_key.as_ref().map_or(true, PskKey::receive_proven)
    }

    pub fn transmit_passphrase(&self) -> Option<&[u8]> {
        self.tx_key.as_ref().map(PskKey::passphrase)
    }

    pub fn install_srp_media_keys(&mut self, tx: Option<&[u8]>, rx: Option<&[u8]>) -> Result<bool> {
        install_srp_media_keys(&mut self.tx_key, &mut self.rx_key, tx, rx).map(|(tx, _)| tx)
    }

    pub fn absorb_psk_counters(&mut self, counters: PskReceiveCounters) {
        if let Some(key) = &mut self.rx_key {
            key.absorb_counters(counters);
        }
    }

    pub fn set_ports(&mut self, src_port: u16, dst_port: u16) {
        self.ports = Some(ReducedHeader { src_port, dst_port });
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion: CongestionControlMode,
    ) {
        self.simple.set_recovery_config(recovery, congestion);
    }

    /// When a duplicate repair for this peer is next due.
    pub fn next_repair_at(&self) -> Option<Instant> {
        self.simple.next_repair_at()
    }

    /// Also installs a receive key for the same passphrase when there is
    /// none, so clear packets from the peer are dropped.
    pub fn set_tx_key(&mut self, key: PskKey) {
        if self.rx_key.is_none() {
            self.rx_key = rx_key_for(&key);
        }
        self.tx_key = Some(key);
    }

    /// Also installs a transmit key for the same passphrase when there is
    /// none, so the peer state never sends clear.
    pub fn set_rx_key(&mut self, key: PskKey) {
        if self.tx_key.is_none() {
            self.tx_key = tx_key_for(&key);
        }
        self.rx_key = Some(key);
    }
}

/// The shared RTP packet in the history ring, available while one or more
/// peers frame it for transmission.
pub struct MainPeerPayload<'a> {
    rtp: &'a mut [u8],
    framing: MainPeerFraming,
}

struct MainPeerFraming {
    rtp_sequence: u32,
    gre_version: u8,
    ports: ReducedHeader,
    source_port: Option<NonZeroU16>,
    bandwidth_at: Option<Instant>,
}

impl MainPeerPayload<'_> {
    /// Virtual source port supplied for this packet, if any.
    pub fn source_port_override(&self) -> Option<NonZeroU16> {
        self.framing.source_port
    }

    /// The shared encoded RTP packet payload used for clear multi-peer fan-out.
    pub fn rtp_bytes(&self) -> &[u8] {
        self.rtp
    }

    /// Send this media in another profile while keeping the shared RTP history
    /// and the receiving leg's send counters.
    pub fn send_advanced_with<R, E>(
        &self,
        state: &mut MainSenderPeerState,
        send: impl FnOnce(MainPacketMeta) -> std::result::Result<R, E>,
    ) -> std::result::Result<R, E> {
        let result = send(self.advanced_meta(state));
        if result.is_ok() {
            state.simple.record_send(self.rtp.len());
        }
        result
    }

    fn advanced_meta(&self, state: &mut MainSenderPeerState) -> MainPacketMeta {
        MainPacketMeta {
            rtp_sequence: self.framing.rtp_sequence,
            gre_sequence: next_peer_gre_sequence(state),
            retry: false,
            len: 0,
        }
    }

    /// Like [`Self::send_advanced_with`], with the Direct wire length.
    /// Return zero wire bytes if the transport dropped the datagram.
    pub fn send_advanced_with_wire_len<R, E>(
        &self,
        state: &mut MainSenderPeerState,
        send: impl FnOnce(MainPacketMeta) -> std::result::Result<(R, usize), E>,
    ) -> std::result::Result<R, E> {
        let (result, wire_bytes) = send(self.advanced_meta(state))?;
        if wire_bytes != 0 {
            state.simple.record_send(self.rtp.len());
            if let Some(now) = self.framing.bandwidth_at {
                state.simple.record_primary_bandwidth(now, wire_bytes);
            }
        }
        Ok(result)
    }

    pub fn send_with<R, E>(
        &self,
        state: &mut MainSenderPeerState,
        encrypted: &mut Vec<u8>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> std::result::Result<R, E>,
    ) -> std::result::Result<R, E> {
        self.framing
            .send_with_rtp(self.rtp, state, encrypted, |meta, head, body| {
                send(meta, head, body).map(|result| (result, true))
            })
    }

    /// Frame an original for this peer using its egress timestamp. Other
    /// peers and subsequent repairs can still use the shared source time.
    pub fn send_with_original_timestamp<R, E>(
        &mut self,
        state: &mut MainSenderPeerState,
        encrypted: &mut Vec<u8>,
        original_timestamp: Option<u64>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> std::result::Result<R, E>,
    ) -> std::result::Result<R, E> {
        self.try_transmit_original(state, encrypted, original_timestamp, |meta, head, body| {
            send(meta, head, body).map(|result| (result, true))
        })
    }

    /// Frame an original and charge the peer's send budget if the transport
    /// accepted the datagram. The callback returns false for a local drop.
    pub fn try_transmit_original<R, E>(
        &mut self,
        state: &mut MainSenderPeerState,
        encrypted: &mut Vec<u8>,
        original_timestamp: Option<u64>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> std::result::Result<(R, bool), E>,
    ) -> std::result::Result<R, E> {
        let framing = &self.framing;
        with_original_rtp_timestamp(self.rtp, original_timestamp, |rtp| {
            framing.send_with_rtp(rtp, state, encrypted, send)
        })
    }
}

impl MainPeerFraming {
    fn send_with_rtp<R, E>(
        &self,
        rtp: &[u8],
        state: &mut MainSenderPeerState,
        encrypted: &mut Vec<u8>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> std::result::Result<(R, bool), E>,
    ) -> std::result::Result<R, E> {
        let gre_sequence = next_peer_gre_sequence(state);
        let mut ports = state.ports.unwrap_or(self.ports);
        ports.src_port = self.source_port.map_or(ports.src_port, NonZeroU16::get);
        let (header, body);
        let clear_header;
        if let Some(key) = &mut state.tx_key {
            encode_encrypted_reduced_into(
                self.gre_version,
                gre_sequence,
                ports,
                rtp,
                key,
                encrypted,
            );
            header = encrypted.as_slice();
            body = &[][..];
        } else {
            clear_header = reduced_header(self.gre_version, gre_sequence, ports);
            header = clear_header.as_slice();
            body = rtp;
        }
        let (result, accepted) = send(
            MainPacketMeta {
                rtp_sequence: self.rtp_sequence,
                gre_sequence,
                retry: false,
                len: header.len() + body.len(),
            },
            header,
            body,
        )?;
        if accepted {
            state.simple.record_send(rtp.len());
            if let Some(now) = self.bandwidth_at {
                state
                    .simple
                    .record_primary_bandwidth(now, header.len() + body.len());
            }
        }
        Ok(result)
    }
}

#[derive(Debug, Clone)]
pub struct MainSenderCore {
    simple: SimpleSenderCore,
    pair_split: bool,
    gre_version: u8,
    next_gre_sequence: u32,
    virt_src_port: u16,
    virt_dst_port: u16,
    tx_key: Option<PskKey>,
    rx_key: Option<PskKey>,
}

impl MainSenderCore {
    pub fn new(flow_id: u32, history_packets: usize) -> Self {
        Self {
            simple: SimpleSenderCore::new(flow_id, history_packets),
            pair_split: false,
            gre_version: 1,
            next_gre_sequence: 0,
            virt_src_port: DEFAULT_VIRT_SRC_PORT,
            virt_dst_port: DEFAULT_VIRT_DST_PORT,
            tx_key: None,
            rx_key: None,
        }
    }

    pub fn with_ports(mut self, virt_src_port: u16, virt_dst_port: u16) -> Self {
        self.set_ports(virt_src_port, virt_dst_port);
        self
    }

    pub fn set_ports(&mut self, virt_src_port: u16, virt_dst_port: u16) {
        self.virt_src_port = virt_src_port;
        self.virt_dst_port = virt_dst_port;
    }

    pub fn set_cname(&mut self, cname: impl Into<String>) {
        self.simple.set_cname(cname);
    }

    pub fn cname(&self) -> &str {
        self.simple.cname()
    }

    pub fn cname_for_peer<'a>(&'a self, state: &'a MainSenderPeerState) -> &'a str {
        state.simple.cname().unwrap_or(self.cname())
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        self.simple
            .set_recovery_config(recovery, congestion_control);
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        self.simple.set_recovery_tuning(tuning);
    }

    pub fn with_recovery_tuning(mut self, tuning: RecoveryTuning) -> Self {
        self.set_recovery_tuning(tuning);
        self
    }

    pub fn recovery_tuning(&self) -> RecoveryTuning {
        self.simple.recovery_tuning()
    }

    /// Recovery settings used by this sender or one peer sharing its history.
    pub fn send_recovery_settings<'a>(
        &'a self,
        peer: Option<&'a MainSenderPeerState>,
    ) -> (&'a RecoveryConfig, CongestionControlMode) {
        self.simple
            .send_recovery_settings(peer.map(|peer| &peer.simple))
    }

    pub fn with_gre_version(mut self, gre_version: u8) -> Self {
        self.gre_version = gre_version;
        self
    }

    pub fn upgrade_gre_version(&mut self, gre_version: u8) {
        self.gre_version = self.gre_version.max(gre_version);
    }

    pub fn with_null_packet_suppression(mut self, enabled: bool) -> Self {
        self.simple = self.simple.with_null_packet_suppression(enabled);
        self
    }

    /// Also installs a receive key for the same passphrase when there is
    /// none, so clear packets from the peer are dropped.
    pub fn with_tx_key(mut self, key: PskKey) -> Self {
        self.set_tx_key(key);
        self
    }

    /// Also installs a transmit key for the same passphrase when there is
    /// none, so the endpoint never sends clear.
    pub fn with_rx_key(mut self, key: PskKey) -> Self {
        self.set_rx_key(key);
        self
    }

    pub fn with_psk(mut self, key: PskKey) -> Self {
        self.tx_key = Some(key.clone());
        self.rx_key = Some(key);
        self
    }

    /// Also installs a receive key for the same passphrase when there is
    /// none, so clear packets from the peer are dropped.
    pub fn set_tx_key(&mut self, key: PskKey) {
        if self.rx_key.is_none() {
            self.rx_key = rx_key_for(&key);
        }
        self.tx_key = Some(key);
    }

    /// Also installs a transmit key for the same passphrase when there is
    /// none, so the endpoint never sends clear.
    pub fn set_rx_key(&mut self, key: PskKey) {
        if self.tx_key.is_none() {
            self.tx_key = tx_key_for(&key);
        }
        self.rx_key = Some(key);
    }

    pub fn enable_null_packet_suppression(&mut self) {
        self.simple.enable_null_packet_suppression();
    }

    pub fn disable_null_packet_suppression(&mut self) {
        self.simple.disable_null_packet_suppression();
    }

    pub fn null_packet_suppression_enabled(&self) -> bool {
        self.simple.null_packet_suppression_enabled()
    }

    pub fn set_next_rtp_sequence(&mut self, sequence: u32) {
        self.simple.set_next_sequence(sequence);
    }

    pub fn next_rtp_sequence(&self) -> u32 {
        self.simple.next_sequence()
    }

    pub fn set_pair_split_advertised(&mut self, enabled: bool) {
        self.pair_split = enabled;
    }

    pub fn send_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> MainOutboundPacket {
        self.send_payload_with(payload, ntp_timestamp, now, |meta, head, body| {
            let mut bytes = Vec::with_capacity(meta.len);
            bytes.extend_from_slice(head);
            bytes.extend_from_slice(body);
            MainOutboundPacket {
                rtp_sequence: meta.rtp_sequence,
                gre_sequence: meta.gre_sequence,
                retry: false,
                bytes,
            }
        })
    }

    /// [`Self::send_payload`] without an owned packet: `send` gets the
    /// datagram as two parts to send back to back (`head` then `body`).
    /// Unencrypted, `head` is the GRE header on the stack and `body` the RTP
    /// packet in its send-history slot, so the payload is copied once and
    /// nothing is allocated once the history is warm. With a PSK, `head` is
    /// the whole encrypted datagram and `body` is empty.
    pub fn send_payload_with<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> R,
    ) -> R {
        self.send_payload_with_rtp_sequence(payload, ntp_timestamp, now, None, send)
    }

    /// Optionally sets the embedded RTP sequence for this one block. The
    /// GRE sequence and next automatic RTP sequence are independent.
    pub fn send_payload_with_rtp_sequence<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> R,
    ) -> R {
        self.send_payload_with_rtp_sequence_and_source_port(
            payload,
            ntp_timestamp,
            now,
            sequence,
            None,
            send,
        )
    }

    /// Overrides the virtual source port for one media packet and its repairs.
    pub fn send_payload_with_rtp_sequence_and_source_port<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> R,
    ) -> R {
        let (result, wire_bytes) = self.prepare_main_wire(
            payload,
            ntp_timestamp,
            None,
            now,
            sequence,
            source_port,
            send,
        );
        self.record_primary_bandwidth(now, wire_bytes);
        result
    }

    /// Like [`Self::send_payload_with_rtp_sequence_and_source_port`], but only
    /// charges the wire bandwidth when the transport accepts the packet.
    pub fn try_send_payload_with_rtp_sequence_and_source_port<R, E>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> std::result::Result<R, E>,
    ) -> std::result::Result<R, E> {
        self.try_send_payload_with_original_timestamp(
            payload,
            ntp_timestamp,
            None,
            now,
            sequence,
            source_port,
            send,
        )
    }

    /// Override the original's NTP-format timestamp at egress. Recovery
    /// retains the source NTP timestamp and the optional virtual source port.
    #[allow(clippy::too_many_arguments)]
    pub fn try_send_payload_with_original_timestamp<R, E>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        original_timestamp: Option<u64>,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> std::result::Result<R, E>,
    ) -> std::result::Result<R, E> {
        self.try_transmit_original(
            payload,
            ntp_timestamp,
            original_timestamp,
            now,
            sequence,
            source_port,
            |meta, head, body| send(meta, head, body).map(|result| (result, true)),
        )
    }

    /// Frame an original and account for its wire bytes when the transport
    /// accepts it. A local drop still leaves the original in recovery history.
    #[allow(clippy::too_many_arguments)]
    pub fn try_transmit_original<R, E>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        original_timestamp: Option<u64>,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> std::result::Result<(R, bool), E>,
    ) -> std::result::Result<R, E> {
        let (result, wire_bytes) = self.prepare_main_wire(
            payload,
            ntp_timestamp,
            original_timestamp,
            now,
            sequence,
            source_port,
            send,
        );
        let (result, accepted) = result?;
        if accepted {
            self.record_primary_bandwidth(now, wire_bytes);
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_main_wire<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        original_timestamp: Option<u64>,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(MainPacketMeta, &[u8], &[u8]) -> R,
    ) -> (R, usize) {
        let gre_sequence = self.next_gre_sequence();
        let gre_version = self.gre_version;
        let reduced = ReducedHeader {
            src_port: source_port.map_or(self.virt_src_port, NonZeroU16::get),
            dst_port: self.virt_dst_port,
        };
        let tx_key = &mut self.tx_key;
        self.simple.send_payload_with_wire_timestamp(
            payload,
            ntp_timestamp,
            original_timestamp,
            now,
            sequence,
            source_port,
            |rtp_sequence, rtp| {
                if let Some(key) = tx_key {
                    let bytes = encode_encrypted_reduced_payload(
                        gre_version,
                        gre_sequence,
                        reduced,
                        rtp,
                        key,
                    );
                    let meta = MainPacketMeta {
                        rtp_sequence,
                        gre_sequence,
                        retry: false,
                        len: bytes.len(),
                    };
                    return (send(meta, &bytes, &[]), bytes.len());
                }
                let header = reduced_header(gre_version, gre_sequence, reduced);
                let meta = MainPacketMeta {
                    rtp_sequence,
                    gre_sequence,
                    retry: false,
                    len: header.as_slice().len() + rtp.len(),
                };
                (send(meta, header.as_slice(), rtp), meta.len)
            },
        )
    }

    /// [`Self::send_payload_with`] into `out`, which is cleared first: the
    /// whole datagram in a buffer the caller reuses.
    pub fn send_payload_into(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        out: &mut Vec<u8>,
    ) -> MainPacketMeta {
        self.send_payload_with(payload, ntp_timestamp, now, |meta, head, body| {
            out.clear();
            out.extend_from_slice(head);
            out.extend_from_slice(body);
            meta
        })
    }

    pub fn prepare_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> OutboundPacket {
        self.simple.send_payload(payload, ntp_timestamp, now)
    }

    pub fn prepare_payload_with<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        send: impl FnOnce(MainPeerPayload<'_>) -> R,
    ) -> R {
        self.prepare_payload_with_rtp_sequence(payload, ntp_timestamp, now, None, send)
    }

    /// Prepares one shared payload with an optional caller-provided RTP
    /// sequence for all selected Main legs.
    pub fn prepare_payload_with_rtp_sequence<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        send: impl FnOnce(MainPeerPayload<'_>) -> R,
    ) -> R {
        self.prepare_payload_with_rtp_sequence_and_source_port(
            payload,
            ntp_timestamp,
            now,
            sequence,
            None,
            send,
        )
    }

    /// Share one packet history and virtual source port across selected legs.
    pub fn prepare_payload_with_rtp_sequence_and_source_port<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(MainPeerPayload<'_>) -> R,
    ) -> R {
        let gre_version = self.gre_version;
        let bandwidth_at = self
            .simple
            .recovery_tuning()
            .librist_bandwidth
            .then_some(now);
        let ports = ReducedHeader {
            src_port: self.virt_src_port,
            dst_port: self.virt_dst_port,
        };
        self.simple.prepare_payload_with_writable_rtp(
            payload,
            ntp_timestamp,
            now,
            sequence,
            source_port,
            |rtp_sequence, rtp| {
                send(MainPeerPayload {
                    rtp,
                    framing: MainPeerFraming {
                        rtp_sequence,
                        gre_version,
                        ports,
                        source_port,
                        bandwidth_at,
                    },
                })
            },
        )
    }

    /// Store an original in the shared RTP repair history and hand its sequence
    /// metadata to the Advanced Direct encoder without preparing a Main packet.
    pub fn send_advanced_payload_with<R>(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        source_port: Option<NonZeroU16>,
        send: impl FnOnce(MainPacketMeta) -> R,
    ) -> R {
        let gre_sequence = &mut self.next_gre_sequence;
        self.simple.send_payload_with_rtp_sequence_and_source_port(
            payload,
            ntp_timestamp,
            now,
            None,
            source_port,
            |rtp_sequence, _| send(direct_media_meta(gre_sequence, rtp_sequence, false)),
        )
    }

    /// Reserve history for a configured listener before its first peer is admitted.
    pub fn extend_history_for_listener(&mut self, recovery: &RecoveryConfig) {
        self.simple.extend_history_for_listener(recovery);
    }

    /// Refresh on the next send after adding, replacing, or reconfiguring a peer.
    pub fn peer_history_changed(&mut self) {
        self.simple.peer_history_changed();
    }

    /// Update the shared recovery history for all media paths.
    pub fn refresh_history_for_peers<'a>(
        &mut self,
        now: Instant,
        peers: impl Iterator<Item = &'a MainSenderPeerState>,
    ) {
        self.simple
            .refresh_history_for_peers(now, peers.map(|peer| &peer.simple));
    }

    /// Use the configured sender session's advertised recovery time for
    /// retirement, including the pinned sender's two-packet shrink rule.
    pub fn refresh_history_to_session_offer(&mut self, now: Instant, target_ms: u64) {
        self.simple
            .refresh_history_to_session_offer(now, Duration::from_millis(target_ms));
    }

    pub fn new_peer_state(&self) -> MainSenderPeerState {
        MainSenderPeerState {
            simple: self.simple.new_peer_state(),
            next_gre_sequence: 0,
            // Its own nonce: this peer's GRE sequence also starts at 0.
            tx_key: self.tx_key.as_ref().map(PskKey::fresh_sender_copy),
            rx_key: self.rx_key.as_ref().map(PskKey::fresh_copy),
            ports: None,
        }
    }

    pub fn wrap_payload_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        packet: &OutboundPacket,
    ) -> MainOutboundPacket {
        state.simple.record_send(packet.bytes.len());
        let wire = self.wrap_rtp_for_peer(state, packet.sequence, packet.retry, &packet.bytes);
        if !packet.retry {
            self.record_primary_bandwidth_for_peer(state, Instant::now(), wire.bytes.len());
        }
        wire
    }

    /// Account a sent media or RTCP datagram on Main's shared wire path.
    pub fn record_primary_bandwidth(&mut self, now: Instant, bytes: usize) {
        self.simple.record_control_bandwidth(now, bytes);
    }

    /// Account a sent media or RTCP datagram on one peer's Main wire path.
    pub fn record_primary_bandwidth_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        now: Instant,
        bytes: usize,
    ) {
        self.simple
            .record_control_bandwidth_for_peer(&mut state.simple, now, bytes);
    }

    /// Direct repairs traverse the same GRE path as originals and are also charged as repairs.
    pub fn record_direct_repair_bandwidth(&mut self, now: Instant, bytes: usize) {
        self.record_primary_bandwidth(now, bytes);
        self.simple.record_repair_bandwidth(now, bytes);
    }

    /// Replace a prepared peer repair's provisional Main size with its actual Direct size.
    pub fn replace_peer_repair_bandwidth(
        &self,
        state: &mut MainSenderPeerState,
        prepared_bytes: usize,
        wire_bytes: usize,
    ) {
        if self.simple.recovery_tuning().librist_bandwidth {
            state
                .simple
                .replace_repair_bandwidth(prepared_bytes, wire_bytes);
        }
    }

    pub fn handle_feedback(&mut self, packet: &[u8]) -> Result<Vec<MainOutboundPacket>> {
        let packet = self.decode_reduced(packet)?;
        self.handle_reduced_feedback(packet.reduced(), packet.payload())
    }

    pub fn retransmit_advanced(
        &mut self,
        sequences: &[u32],
        now: Instant,
    ) -> Vec<MainOutboundPacket> {
        self.simple
            .retransmit_mapped_at(sequences, now, retry_packet)
            .into_iter()
            .map(|retry| self.wrap_and_record_repair(retry, now))
            .collect()
    }

    /// Resolve 32-bit Direct NACKs and return metadata for the accepted
    /// repairs. The original RTP and source attributes remain in history.
    pub fn retransmit_direct(&mut self, sequences: &[u32], now: Instant) -> Vec<MainPacketMeta> {
        let gre_sequence = &mut self.next_gre_sequence;
        self.simple
            .retransmit_mapped_at(sequences, now, |sequence, _| {
                direct_media_meta(gre_sequence, sequence, true)
            })
    }

    /// Resolve an Advanced 32-bit NACK in the shared history and account it
    /// to its original ingress leg.
    pub fn retransmit_advanced_routed_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        alternate: Option<&mut MainSenderPeerState>,
        sequences: &[u32],
        now: Instant,
    ) -> Vec<MainOutboundPacket> {
        let retries = self.simple.retransmit_mapped_for_peer_at(
            &mut state.simple,
            sequences,
            now,
            retry_packet,
        );
        self.wrap_and_record_peer_repairs(state, alternate, retries, now)
    }

    /// Encode one admitted retry and account its final Main wire size.
    pub fn retransmit_queued(
        &mut self,
        sequence: u32,
        requested_at: Instant,
        now: Instant,
    ) -> Option<MainOutboundPacket> {
        let repair =
            self.simple
                .retransmit_queued_mapped_at(sequence, requested_at, now, retry_packet)?;
        Some(self.wrap_and_record_repair(repair, now))
    }

    /// Prepare one admitted Direct retry using the request's queue age.
    pub fn retransmit_queued_direct(
        &mut self,
        sequence: u32,
        requested_at: Instant,
        now: Instant,
    ) -> Option<MainPacketMeta> {
        let gre_sequence = &mut self.next_gre_sequence;
        self.simple
            .retransmit_queued_mapped_at(sequence, requested_at, now, |sequence, _| {
                direct_media_meta(gre_sequence, sequence, true)
            })
    }

    /// Encode one queued retry on its selected egress, with the budget
    /// charged to the ingress peer that requested it.
    pub fn retransmit_queued_routed_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        alternate: Option<&mut MainSenderPeerState>,
        sequence: u32,
        requested_at: Instant,
        now: Instant,
    ) -> Option<MainOutboundPacket> {
        let repair = self.simple.retransmit_queued_mapped_for_peer_at(
            &mut state.simple,
            sequence,
            requested_at,
            now,
            retry_packet,
        )?;
        let egress = alternate.unwrap_or(&mut *state);
        let wire = self.wrap_rtp_for_peer(egress, repair.sequence, true, &repair.bytes);
        if self.simple.recovery_tuning().librist_bandwidth {
            state.simple.record_repair_bandwidth(now, wire.bytes.len());
        }
        Some(wire)
    }

    pub fn ports_for_peer(&self, state: &MainSenderPeerState) -> crate::VirtualPorts {
        let ports = state.ports.unwrap_or(ReducedHeader {
            src_port: self.virt_src_port,
            dst_port: self.virt_dst_port,
        });
        crate::VirtualPorts {
            src: ports.src_port,
            dst: ports.dst_port,
        }
    }

    pub fn set_advanced_recovery_depth(&mut self, depth: u8) -> Result<()> {
        self.simple
            .set_advanced_history_limit(crate::advanced::advanced_recovery_packets(depth)?);
        Ok(())
    }

    /// Currently allocated packet slots in the shared send history.
    pub fn history_capacity(&self) -> usize {
        self.simple.history_capacity()
    }

    pub fn saved_rtp(&self, sequence: u32) -> Option<(&[u8], u64)> {
        self.saved_rtp_with_source_port(sequence)
            .map(|(rtp, ntp, _)| (rtp, ntp))
    }

    /// Recover the original RTP, source time and per-packet source override
    /// for re-encoding the media on an Advanced Direct path.
    pub fn saved_rtp_with_source_port(
        &self,
        sequence: u32,
    ) -> Option<(&[u8], u64, Option<NonZeroU16>)> {
        let packet = self.simple.saved_packet(sequence)?;
        Some((
            &packet.payload,
            packet.source_ntp,
            packet.virtual_source_port,
        ))
    }

    /// Retransmissions for one feedback compound. Echo requests in it are
    /// not answered; use [`Self::handle_reduced_feedback_outcome`].
    pub fn handle_reduced_feedback(
        &mut self,
        reduced: ReducedHeader,
        payload: &[u8],
    ) -> Result<Vec<MainOutboundPacket>> {
        Ok(self
            .handle_reduced_feedback_outcome(reduced, payload, ntp_now(), Instant::now())?
            .retries)
    }

    /// Handles one feedback compound: RTT samples from echo responses,
    /// answers to echo requests and retransmissions, all wrapped.
    pub fn handle_reduced_feedback_outcome(
        &mut self,
        _reduced: ReducedHeader,
        payload: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<MainFeedbackOutcome> {
        let (retries, responses) =
            self.simple
                .handle_feedback_mapped_at(payload, now_ntp, now, retry_packet)?;
        let responses = responses
            .iter()
            .map(|response| self.wrap_control_payload(response))
            .collect();
        let retries = retries
            .into_iter()
            .map(|retry| self.wrap_and_record_repair(retry, now))
            .collect();
        Ok(MainFeedbackOutcome { retries, responses })
    }

    /// Decode NACKs and prepare echo responses before polling a retry queue.
    pub fn decode_reduced_feedback_requests(
        &mut self,
        payload: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<FeedbackRequests<MainControlPacket>> {
        let requests = self
            .simple
            .decode_feedback_requests(payload, now_ntp, now)?;
        let responses = requests
            .responses
            .iter()
            .map(|response| self.wrap_control_payload(response))
            .collect();
        Ok(FeedbackRequests {
            sequences: requests.sequences,
            responses,
        })
    }

    /// Decode NACKs and echo requests on one peer sharing the send history.
    pub fn decode_reduced_feedback_requests_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        payload: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<FeedbackRequests<MainControlPacket>> {
        let requests = self.simple.decode_feedback_requests_for_peer(
            &mut state.simple,
            payload,
            now_ntp,
            now,
        )?;
        let responses = requests
            .responses
            .iter()
            .map(|response| self.wrap_control_for_peer(state, response))
            .collect();
        Ok(FeedbackRequests {
            sequences: requests.sequences,
            responses,
        })
    }

    /// Admit decoded feedback to the sender's retry FIFO.
    pub fn admit_paced_requests(
        &mut self,
        sequences: &[u32],
        now: Instant,
        enqueue: impl FnMut(u32, CongestionControlMode) -> bool,
    ) {
        self.simple
            .admit_paced_requests(sequences, now, false, enqueue);
    }

    /// Admit decoded feedback for one peer sharing the retry FIFO.
    pub fn admit_paced_requests_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        sequences: &[u32],
        now: Instant,
        multiple_peers: bool,
        enqueue: impl FnMut(u32, CongestionControlMode) -> bool,
    ) {
        self.simple.admit_paced_requests_for_peer(
            &mut state.simple,
            sequences,
            now,
            multiple_peers,
            enqueue,
        );
    }

    /// Handle reduced RTCP on a Direct media path. Echo responses keep Main
    /// framing, and repairs use the Advanced encoder with shared RTP history.
    pub fn handle_reduced_feedback_for_direct(
        &mut self,
        payload: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<(Vec<MainControlPacket>, Vec<MainPacketMeta>)> {
        let (sequences, responses) =
            self.simple
                .handle_feedback_mapped_at(payload, now_ntp, now, |sequence, _| sequence)?;
        let responses = responses
            .iter()
            .map(|response| self.wrap_control_payload(response))
            .collect();
        let repairs = sequences
            .into_iter()
            .map(|sequence| direct_media_meta(&mut self.next_gre_sequence, sequence, true))
            .collect();
        Ok((responses, repairs))
    }

    pub fn handle_feedback_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        packet: &[u8],
    ) -> Result<Vec<MainOutboundPacket>> {
        let packet = decode_reduced_for_peer(state, packet)?;
        self.handle_reduced_feedback_for_peer(state, packet.payload())
    }

    pub fn handle_reduced_feedback_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        payload: &[u8],
    ) -> Result<Vec<MainOutboundPacket>> {
        Ok(self
            .handle_reduced_feedback_outcome_for_peer(state, payload, ntp_now(), Instant::now())?
            .retries)
    }

    /// [`Self::handle_reduced_feedback_outcome`] for one peer of a
    /// multi-peer sender.
    pub fn handle_reduced_feedback_outcome_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        payload: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<MainFeedbackOutcome> {
        self.handle_reduced_feedback_routed_for_peer(state, None, payload, now_ntp, now)
    }

    /// Keep retry accounting and echo responses on the NACK ingress leg.
    /// The optional egress leg supplies its own GRE sequence and key.
    pub fn handle_reduced_feedback_routed_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        alternate: Option<&mut MainSenderPeerState>,
        payload: &[u8],
        now_ntp: u64,
        now: Instant,
    ) -> Result<MainFeedbackOutcome> {
        let (retries, responses) = self.simple.handle_feedback_mapped_for_peer_at(
            &mut state.simple,
            payload,
            now_ntp,
            now,
            retry_packet,
        )?;
        let responses = responses
            .iter()
            .map(|response| self.wrap_control_for_peer(state, response))
            .collect();
        let retries = self.wrap_and_record_peer_repairs(state, alternate, retries, now);
        Ok(MainFeedbackOutcome { retries, responses })
    }

    /// Repairs the sender sends on its own, due at `now` (see
    /// [`SimpleSenderCore::poll_repairs_at`]), wrapped.
    pub fn poll_repairs(&mut self, now: Instant) -> Vec<MainOutboundPacket> {
        self.poll_repairs_limited(now, usize::MAX)
    }

    /// [`Self::poll_repairs`], at most `limit` of them (see
    /// [`SimpleSenderCore::poll_repairs_limited_at`]).
    pub fn poll_repairs_limited(&mut self, now: Instant, limit: usize) -> Vec<MainOutboundPacket> {
        self.poll_scheduled_repairs_limited(now, limit)
            .into_iter()
            .map(|repair| repair.packet)
            .collect()
    }

    #[doc(hidden)]
    pub fn poll_scheduled_repairs_limited(
        &mut self,
        now: Instant,
        limit: usize,
    ) -> Vec<ScheduledRepair<MainOutboundPacket>> {
        self.simple
            .poll_repairs_mapped_at(now, limit, retry_packet)
            .into_iter()
            .map(|repair| repair.map(|packet| self.wrap_and_record_repair(packet, now)))
            .collect()
    }

    /// Take at most `limit` due repairs for an Advanced Direct path.
    pub fn poll_direct_repairs_limited(
        &mut self,
        now: Instant,
        limit: usize,
    ) -> Vec<MainPacketMeta> {
        self.poll_scheduled_direct_repairs_limited(now, limit)
            .into_iter()
            .map(|repair| repair.packet)
            .collect()
    }

    #[doc(hidden)]
    pub fn poll_scheduled_direct_repairs_limited(
        &mut self,
        now: Instant,
        limit: usize,
    ) -> Vec<ScheduledRepair<MainPacketMeta>> {
        let gre_sequence = &mut self.next_gre_sequence;
        self.simple
            .poll_repairs_mapped_at(now, limit, |sequence, _| {
                direct_media_meta(gre_sequence, sequence, true)
            })
    }

    /// Drops the repairs due at `now` unsent (see
    /// [`SimpleSenderCore::discard_due_repairs_at`]).
    pub fn discard_due_repairs(&mut self, now: Instant) -> usize {
        self.simple.discard_due_repairs_at(now)
    }

    /// Takes back a retransmission of RTP sequence `rtp_sequence` that
    /// could not be sent (see [`SimpleSenderCore::retransmit_not_sent`]).
    pub fn retransmit_not_sent(&mut self, rtp_sequence: u32) {
        let wire_bytes = self.prepared_repair_wire_len(rtp_sequence, self.tx_key.is_some());
        self.simple
            .retransmit_not_sent_with_wire_bytes(rtp_sequence, wire_bytes);
    }

    /// Undo one rejected repair with its exact accounted wire length.
    pub fn retransmit_not_sent_wire(&mut self, rtp_sequence: u32, wire_bytes: usize) {
        self.simple
            .retransmit_not_sent_with_wire_bytes(rtp_sequence, Some(wire_bytes));
    }

    /// [`Self::retransmit_not_sent`] for one peer of a multi-peer sender.
    pub fn retransmit_not_sent_for_peer(&self, state: &mut MainSenderPeerState, rtp_sequence: u32) {
        let wire_bytes = self.prepared_repair_wire_len(rtp_sequence, state.tx_key.is_some());
        self.simple.retransmit_not_sent_for_peer_with_wire_bytes(
            &mut state.simple,
            rtp_sequence,
            wire_bytes,
        );
    }

    /// Undo one rejected peer repair with its exact accounted wire length.
    pub fn retransmit_not_sent_wire_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        rtp_sequence: u32,
        wire_bytes: usize,
    ) {
        self.simple.retransmit_not_sent_for_peer_with_wire_bytes(
            &mut state.simple,
            rtp_sequence,
            Some(wire_bytes),
        );
    }

    #[doc(hidden)]
    pub fn scheduled_repair_not_sent(
        &mut self,
        sequence: u32,
        wire_bytes: usize,
        kind: ScheduledRepairKind,
    ) {
        self.simple
            .scheduled_repair_not_sent(sequence, wire_bytes, kind);
    }

    #[doc(hidden)]
    pub fn scheduled_repair_not_sent_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        sequence: u32,
        wire_bytes: usize,
        kind: ScheduledRepairKind,
    ) {
        self.simple.scheduled_repair_not_sent_for_peer(
            &mut state.simple,
            sequence,
            wire_bytes,
            kind,
        );
    }

    fn prepared_repair_wire_len(&self, rtp_sequence: u32, keyed: bool) -> Option<usize> {
        if !self.simple.recovery_tuning().librist_bandwidth {
            return None;
        }
        self.saved_rtp(rtp_sequence).map(|(rtp, _)| {
            // GRE base, sequence, and virtual ports, plus VSF and key if used.
            12 + 4 * usize::from(self.gre_version >= 2) + 4 * usize::from(keyed) + rtp.len()
        })
    }

    /// [`Self::poll_repairs`] for one peer of a multi-peer sender.
    pub fn poll_repairs_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        now: Instant,
    ) -> Vec<MainOutboundPacket> {
        self.poll_repairs_for_peer_limited(state, now, usize::MAX)
    }

    /// [`Self::poll_repairs_limited`] for one peer of a multi-peer sender.
    pub fn poll_repairs_for_peer_limited(
        &self,
        state: &mut MainSenderPeerState,
        now: Instant,
        limit: usize,
    ) -> Vec<MainOutboundPacket> {
        self.poll_repairs_routed_for_peer(state, None, now, limit)
    }

    pub fn poll_repairs_routed_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        alternate: Option<&mut MainSenderPeerState>,
        now: Instant,
        limit: usize,
    ) -> Vec<MainOutboundPacket> {
        self.poll_scheduled_repairs_routed_for_peer(state, alternate, now, limit)
            .into_iter()
            .map(|repair| repair.packet)
            .collect()
    }

    #[doc(hidden)]
    pub fn poll_scheduled_repairs_routed_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        alternate: Option<&mut MainSenderPeerState>,
        now: Instant,
        limit: usize,
    ) -> Vec<ScheduledRepair<MainOutboundPacket>> {
        let repairs = self.simple.poll_repairs_mapped_for_peer_at(
            &mut state.simple,
            now,
            limit,
            retry_packet,
        );
        let egress = alternate.unwrap_or(&mut *state);
        let wire: Vec<_> = repairs
            .into_iter()
            .map(|repair| {
                repair.map(|packet| {
                    self.wrap_rtp_for_peer(egress, packet.sequence, true, &packet.bytes)
                })
            })
            .collect();
        if self.simple.recovery_tuning().librist_bandwidth {
            for repair in &wire {
                state
                    .simple
                    .record_repair_bandwidth(now, repair.packet.bytes.len());
            }
        }
        wire
    }

    fn wrap_and_record_repair(
        &mut self,
        repair: OutboundPacket,
        now: Instant,
    ) -> MainOutboundPacket {
        let wire = self.wrap_rtp(repair.sequence, true, &repair.bytes);
        self.simple.record_repair_bandwidth(now, wire.bytes.len());
        wire
    }

    fn wrap_and_record_peer_repairs(
        &self,
        state: &mut MainSenderPeerState,
        alternate: Option<&mut MainSenderPeerState>,
        repairs: Vec<OutboundPacket>,
        now: Instant,
    ) -> Vec<MainOutboundPacket> {
        let egress = alternate.unwrap_or(&mut *state);
        let wire: Vec<_> = repairs
            .into_iter()
            .map(|repair| self.wrap_rtp_for_peer(egress, repair.sequence, true, &repair.bytes))
            .collect();
        if self.simple.recovery_tuning().librist_bandwidth {
            for repair in &wire {
                state
                    .simple
                    .record_repair_bandwidth(now, repair.bytes.len());
            }
        }
        wire
    }

    /// [`Self::discard_due_repairs`] for one peer of a multi-peer sender.
    pub fn discard_due_repairs_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        now: Instant,
    ) -> usize {
        self.simple
            .discard_due_repairs_for_peer_at(&mut state.simple, now)
    }

    pub fn next_repair_at(&self) -> Option<Instant> {
        self.simple.next_repair_at()
    }

    pub fn next_rtcp_at(&self) -> Option<Instant> {
        self.simple.next_rtcp_at()
    }

    pub fn poll_rtcp(&mut self, now: Instant, ntp_timestamp: u64) -> Option<MainControlPacket> {
        self.poll_rtcp_with_media_time(now, ntp_timestamp)
            .map(|(packet, _)| packet)
    }

    /// Poll RTCP and return the media clock sample for a matching outer RTP header.
    pub fn poll_rtcp_with_media_time(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
    ) -> Option<(MainControlPacket, u64)> {
        let report = self.poll_rtcp_for_peers(now, ntp_timestamp)?;
        let packet = self.wrap_control_payload(&report.default_payload);
        Some((packet, report.media_ntp))
    }

    /// Select the NTP-format media clock for the RTP field of Sender Reports.
    pub fn set_sender_report_clock(&mut self, clock: Option<fn() -> u64>) {
        self.simple.set_sender_report_clock(clock);
    }

    pub fn build_sender_report(&mut self, ntp_timestamp: u64) -> MainControlPacket {
        let packet = self.simple.build_sender_report(ntp_timestamp);
        self.wrap_control_payload(&packet)
    }

    pub fn build_sender_report_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        ntp_timestamp: u64,
    ) -> MainControlPacket {
        let packet = self
            .simple
            .build_rtcp_for_peer(&state.simple, ntp_timestamp, true, false);
        self.wrap_control_for_peer(state, &packet)
    }

    pub fn poll_rtcp_payload(&mut self, now: Instant, ntp_timestamp: u64) -> Option<Vec<u8>> {
        self.simple.poll_rtcp(now, ntp_timestamp)
    }

    /// Polls the shared RTCP deadlines once for a multi-peer sender.
    pub fn poll_rtcp_for_peers(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
    ) -> Option<MainSenderRtcp> {
        let due = self.simple.poll_rtcp_due(now)?;
        let media_ntp = self.simple.report_media_ntp(ntp_timestamp);
        Some(MainSenderRtcp {
            due,
            ntp_timestamp,
            media_ntp,
            default_payload: self.simple.build_due_rtcp_payload_at_media_time(
                due,
                ntp_timestamp,
                media_ntp,
                None,
            ),
        })
    }

    /// Encodes the scheduled compound with the peer's CNAME and GRE state.
    pub fn wrap_rtcp_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        report: &MainSenderRtcp,
    ) -> MainControlPacket {
        let named = state.simple.cname().map(|cname| {
            self.simple.build_due_rtcp_payload_at_media_time(
                report.due,
                report.ntp_timestamp,
                report.media_ntp,
                Some(cname),
            )
        });
        self.wrap_control_for_peer(state, named.as_deref().unwrap_or(&report.default_payload))
    }

    pub fn wrap_control_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        payload: &[u8],
    ) -> MainControlPacket {
        let gre_sequence = next_peer_gre_sequence(state);
        let reduced = state.ports.unwrap_or(ReducedHeader {
            src_port: self.virt_src_port,
            dst_port: self.virt_dst_port,
        });
        let bytes = if let Some(key) = &mut state.tx_key {
            encode_encrypted_reduced_payload(self.gre_version, gre_sequence, reduced, payload, key)
        } else {
            encode_reduced_payload(self.gre_version, gre_sequence, reduced, payload)
        };
        MainControlPacket {
            gre_sequence,
            bytes,
        }
    }

    pub fn build_keepalive_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        keepalive: GreKeepalive<'_>,
    ) -> MainControlPacket {
        let keepalive = keepalive.with_pair_split(self.pair_split);
        let gre_sequence = next_peer_gre_sequence(state);
        let bytes = if let Some(key) = &mut state.tx_key {
            encode_encrypted_keepalive_payload(self.gre_version, gre_sequence, keepalive, key)
        } else {
            encode_keepalive_payload(self.gre_version, gre_sequence, keepalive)
        };
        MainControlPacket {
            gre_sequence,
            bytes,
        }
    }

    pub fn build_eapol_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        frame: &EapolFrame,
    ) -> Result<MainControlPacket> {
        let gre_sequence = next_peer_gre_sequence(state);
        Ok(MainControlPacket {
            gre_sequence,
            bytes: encode_eapol_payload(self.gre_version, gre_sequence, frame)?,
        })
    }

    pub fn decode_datagram_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        packet: &[u8],
    ) -> Result<MainPacket> {
        decode_main_packet(packet, state.rx_key.as_mut())
    }

    pub fn build_keepalive(&mut self, keepalive: GreKeepalive<'_>) -> MainControlPacket {
        let keepalive = keepalive.with_pair_split(self.pair_split);
        let gre_sequence = self.next_gre_sequence();
        let bytes = if let Some(key) = &mut self.tx_key {
            encode_encrypted_keepalive_payload(self.gre_version, gre_sequence, keepalive, key)
        } else {
            encode_keepalive_payload(self.gre_version, gre_sequence, keepalive)
        };
        MainControlPacket {
            gre_sequence,
            bytes,
        }
    }

    pub fn build_buffer_negotiation(
        &mut self,
        negotiation: BufferNegotiation<'_>,
    ) -> MainControlPacket {
        let gre_sequence = self.next_gre_sequence();
        build_buffer_control(gre_sequence, negotiation, self.tx_key.as_mut())
    }

    /// Maximum recovery window offered on this flow, in whole milliseconds.
    /// Zero indicates that no repair window is available to advertise.
    pub fn recovery_offer_ms(&self) -> u16 {
        self.simple.recovery_offer_ms(None)
    }

    /// The recovery window offered to one peer sharing this sender's history.
    pub fn recovery_offer_for_peer_ms(&self, state: &MainSenderPeerState) -> u16 {
        self.simple.recovery_offer_ms(Some(&state.simple))
    }

    /// Whether automatic buffer negotiation uses the pinned librist context target.
    pub fn librist_session_buffer_offers(&self) -> bool {
        self.simple.recovery_tuning().librist_session_buffer_offers
    }

    /// Update the pinned context target on registration or listener child creation.
    /// Keep the internal millisecond value until it is serialized as a wire `u16`.
    pub fn librist_buffer_offer_target_ms(
        &self,
        previous_ms: u64,
        recovery: Option<&RecoveryConfig>,
    ) -> u64 {
        self.simple
            .librist_buffer_offer_target_ms(previous_ms, recovery)
    }

    pub fn build_buffer_negotiation_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        negotiation: BufferNegotiation<'_>,
    ) -> MainControlPacket {
        let gre_sequence = next_peer_gre_sequence(state);
        build_buffer_control(gre_sequence, negotiation, state.tx_key.as_mut())
    }

    pub fn build_eapol(&mut self, frame: &EapolFrame) -> Result<MainControlPacket> {
        let gre_sequence = self.next_gre_sequence();
        Ok(MainControlPacket {
            gre_sequence,
            bytes: encode_eapol_payload(self.gre_version, gre_sequence, frame)?,
        })
    }

    pub fn build_oob(&mut self, payload: &[u8]) -> MainControlPacket {
        let gre_sequence = self.next_gre_sequence();
        let bytes = if let Some(key) = &mut self.tx_key {
            encode_encrypted_oob_payload(self.gre_version, gre_sequence, payload, key)
        } else {
            encode_oob_payload(self.gre_version, gre_sequence, payload)
        };
        MainControlPacket {
            gre_sequence,
            bytes,
        }
    }

    pub fn accept_keepalive(&mut self, packet: &[u8]) -> Result<OwnedKeepalivePacket> {
        accept_keepalive_with(self.rx_key.as_mut(), packet)
    }

    pub fn accept_buffer_negotiation(
        &mut self,
        packet: &[u8],
    ) -> Result<OwnedBufferNegotiationPacket> {
        accept_buffer_negotiation_with(self.rx_key.as_mut(), packet)
    }

    pub fn accept_eapol(&mut self, packet: &[u8]) -> Result<EapolFrame> {
        Ok(decode_eapol_payload(packet)?.frame)
    }

    pub fn decode_datagram(&mut self, packet: &[u8]) -> Result<MainPacket> {
        decode_main_packet(packet, self.rx_key.as_mut())
    }

    /// Decodes a Main-profile datagram using a caller-owned `scratch` buffer
    /// for decryption so reduced-header data and RTCP packets avoid per-packet
    /// heap allocations and header shifts.
    pub fn decode_datagram_into<'a>(
        &mut self,
        packet: &'a [u8],
        scratch: &'a mut Vec<u8>,
    ) -> Result<crate::packet::gre::DecodedMainPacket<'a>> {
        crate::packet::gre::decode_main_packet_into(packet, self.rx_key.as_mut(), scratch)
    }

    /// Whether a receive key is configured (then every packet but EAPOL
    /// must arrive encrypted).
    pub fn has_rx_key(&self) -> bool {
        self.rx_key.is_some()
    }

    /// A copy of the receive key with no history, for one candidate
    /// source: a listening sender decrypts each source's packets with its
    /// own copy until it has chosen its peer, so packets from one source
    /// can never shut out another's nonce. Copies share one budget of
    /// nonce changes ([`crate::crypto::MAX_SHARED_RECEIVE_REKEYS_PER_SECOND`]).
    pub fn fresh_rx_key(&self) -> Option<PskKey> {
        self.rx_key.as_ref().map(PskKey::fresh_copy)
    }

    pub fn fresh_tx_key(&self) -> Option<PskKey> {
        self.tx_key.as_ref().map(PskKey::fresh_sender_copy)
    }

    /// Install directional media passphrases authenticated by the transport's SRP session.
    /// Returns whether the transmit key changed.
    pub fn install_srp_media_keys(&mut self, tx: Option<&[u8]>, rx: Option<&[u8]>) -> Result<bool> {
        install_srp_media_keys(&mut self.tx_key, &mut self.rx_key, tx, rx).map(|(tx, _)| tx)
    }

    /// The configured transmit passphrase, for an authenticated EAP exchange.
    pub fn transmit_passphrase(&self) -> Option<&[u8]> {
        self.tx_key.as_ref().map(PskKey::passphrase)
    }

    pub fn rx_peer_proven(&self) -> bool {
        self.rx_key.as_ref().map_or(true, PskKey::receive_proven)
    }

    /// [`Self::decode_datagram`] with a receive key of the caller's (one
    /// from [`Self::fresh_rx_key`]).
    pub fn decode_datagram_with_rx_key(
        &self,
        key: &mut PskKey,
        packet: &[u8],
    ) -> Result<MainPacket> {
        decode_main_packet(packet, Some(key))
    }

    /// Makes `key` (a candidate's copy from [`Self::fresh_rx_key`]) the
    /// receive key, keeping the counters of the one it replaces. Does
    /// nothing without a receive key.
    pub fn adopt_rx_key(&mut self, mut key: PskKey) {
        if let Some(current) = &self.rx_key {
            key.absorb_counters(current.receive_counters());
            self.rx_key = Some(key);
        }
    }

    /// Adds the counters of a receive-key copy that is being dropped to
    /// the receive key's, so stats keep them.
    pub fn absorb_psk_counters(&mut self, counters: PskReceiveCounters) {
        if let Some(key) = &mut self.rx_key {
            key.absorb_counters(counters);
        }
    }

    pub fn stats(&self) -> SenderStats {
        let mut stats = self.simple.stats();
        add_psk_counters_to_sender(&mut stats, self.rx_key.as_ref());
        stats
    }

    fn wrap_rtp_for_peer(
        &self,
        state: &mut MainSenderPeerState,
        rtp_sequence: u32,
        retry: bool,
        rtp_packet: &[u8],
    ) -> MainOutboundPacket {
        let gre_sequence = next_peer_gre_sequence(state);
        let mut reduced = state.ports.unwrap_or(ReducedHeader {
            src_port: self.virt_src_port,
            dst_port: self.virt_dst_port,
        });
        if retry {
            reduced.src_port = self
                .simple
                .saved_packet(rtp_sequence)
                .and_then(|packet| packet.virtual_source_port)
                .map_or(reduced.src_port, NonZeroU16::get);
        }
        let bytes = if let Some(key) = &mut state.tx_key {
            encode_encrypted_reduced_payload(
                self.gre_version,
                gre_sequence,
                reduced,
                rtp_packet,
                key,
            )
        } else {
            encode_reduced_payload(self.gre_version, gre_sequence, reduced, rtp_packet)
        };
        MainOutboundPacket {
            rtp_sequence,
            gre_sequence,
            retry,
            bytes,
        }
    }

    fn wrap_rtp(
        &mut self,
        rtp_sequence: u32,
        retry: bool,
        rtp_packet: &[u8],
    ) -> MainOutboundPacket {
        let gre_sequence = self.next_gre_sequence();
        let reduced = ReducedHeader {
            src_port: self
                .simple
                .saved_packet(rtp_sequence)
                .and_then(|packet| packet.virtual_source_port)
                .map_or(self.virt_src_port, NonZeroU16::get),
            dst_port: self.virt_dst_port,
        };
        let bytes = if let Some(key) = &mut self.tx_key {
            encode_encrypted_reduced_payload(
                self.gre_version,
                gre_sequence,
                reduced,
                rtp_packet,
                key,
            )
        } else {
            encode_reduced_payload(self.gre_version, gre_sequence, reduced, rtp_packet)
        };
        MainOutboundPacket {
            rtp_sequence,
            gre_sequence,
            retry,
            bytes,
        }
    }

    fn wrap_control_payload(&mut self, payload: &[u8]) -> MainControlPacket {
        let gre_sequence = self.next_gre_sequence();
        let reduced = ReducedHeader {
            src_port: self.virt_src_port,
            dst_port: self.virt_dst_port,
        };
        let bytes = if let Some(key) = &mut self.tx_key {
            encode_encrypted_reduced_payload(self.gre_version, gre_sequence, reduced, payload, key)
        } else {
            encode_reduced_payload(self.gre_version, gre_sequence, reduced, payload)
        };
        MainControlPacket {
            gre_sequence,
            bytes,
        }
    }

    fn next_gre_sequence(&mut self) -> u32 {
        let sequence = self.next_gre_sequence;
        self.next_gre_sequence = self.next_gre_sequence.wrapping_add(1);
        sequence
    }

    fn decode_reduced<'a>(&mut self, packet: &'a [u8]) -> Result<DecodedReduced<'a>> {
        decode_reduced_with(self.rx_key.as_mut(), packet)
    }
}

fn direct_media_meta(
    next_gre_sequence: &mut u32,
    rtp_sequence: u32,
    retry: bool,
) -> MainPacketMeta {
    let gre_sequence = *next_gre_sequence;
    *next_gre_sequence = gre_sequence.wrapping_add(1);
    MainPacketMeta {
        rtp_sequence,
        gre_sequence,
        retry,
        len: 0,
    }
}

fn build_buffer_control(
    gre_sequence: u32,
    negotiation: BufferNegotiation<'_>,
    key: Option<&mut PskKey>,
) -> MainControlPacket {
    let bytes = if let Some(key) = key {
        encode_encrypted_buffer_negotiation_payload(gre_sequence, negotiation, key)
    } else {
        encode_buffer_negotiation_payload(gre_sequence, negotiation)
    };
    MainControlPacket {
        gre_sequence,
        bytes,
    }
}

fn next_peer_gre_sequence(state: &mut MainSenderPeerState) -> u32 {
    let sequence = state.next_gre_sequence;
    state.next_gre_sequence = state.next_gre_sequence.wrapping_add(1);
    sequence
}

fn decode_reduced_for_peer<'a>(
    state: &mut MainSenderPeerState,
    packet: &'a [u8],
) -> Result<DecodedReduced<'a>> {
    decode_reduced_with(state.rx_key.as_mut(), packet)
}

/// Decodes a reduced packet. With a receive key it must be encrypted and
/// pass the PSK checks (a clear one is dropped and counted); without one
/// an encrypted packet cannot be read.
fn decode_reduced_with<'a>(
    rx_key: Option<&mut PskKey>,
    packet: &'a [u8],
) -> Result<DecodedReduced<'a>> {
    if let Some(key) = rx_key {
        return Ok(DecodedReduced::Owned(decode_encrypted_reduced_packet(
            packet, key,
        )?));
    }
    let (gre, _) = GreHeader::decode(packet)?;
    if gre.key.is_some() {
        return Err(crate::Error::UnsupportedGreProtocol(gre.protocol_type));
    }
    Ok(DecodedReduced::Borrowed(ReducedPacket::decode(packet)?))
}

/// [`decode_reduced_with`] for keepalives.
fn accept_keepalive_with(
    rx_key: Option<&mut PskKey>,
    packet: &[u8],
) -> Result<OwnedKeepalivePacket> {
    if let Some(key) = rx_key {
        return decode_encrypted_keepalive_packet(packet, key);
    }
    let (gre, _) = GreHeader::decode(packet)?;
    if gre.key.is_some() {
        return Err(crate::Error::UnsupportedGreProtocol(gre.protocol_type));
    }
    Ok(KeepalivePacket::decode(packet)?.into_owned())
}

/// [`decode_reduced_with`] for buffer negotiation.
fn accept_buffer_negotiation_with(
    rx_key: Option<&mut PskKey>,
    packet: &[u8],
) -> Result<OwnedBufferNegotiationPacket> {
    if let Some(key) = rx_key {
        return decode_encrypted_buffer_negotiation_packet(packet, key);
    }
    let (gre, _) = GreHeader::decode(packet)?;
    if gre.key.is_some() {
        return Err(crate::Error::UnsupportedGreProtocol(gre.protocol_type));
    }
    Ok(BufferNegotiationPacket::decode(packet)?.into_owned())
}

/// The transmit key an endpoint uses when it was given only a receive key:
/// one for the same passphrase, so nothing but EAPOL goes out clear.
fn tx_key_for(rx_key: &PskKey) -> Option<PskKey> {
    Some(rx_key.sender_for())
}

fn install_srp_media_keys(
    tx_key: &mut Option<PskKey>,
    rx_key: &mut Option<PskKey>,
    tx_passphrase: Option<&[u8]>,
    rx_passphrase: Option<&[u8]>,
) -> Result<(bool, bool)> {
    let tx = tx_passphrase
        .map(|password| PskKey::renewed_srp_key(tx_key.as_ref(), password, true))
        .transpose()?
        .flatten();
    let rx = rx_passphrase
        .map(|password| PskKey::renewed_srp_key(rx_key.as_ref(), password, false))
        .transpose()?
        .flatten();
    let changed = (tx.is_some(), rx.is_some());
    if let Some(key) = tx {
        *tx_key = Some(key);
    }
    if let Some(key) = rx {
        *rx_key = Some(key);
    }
    Ok(changed)
}

/// The receive key an endpoint uses when it was given only a transmit key:
/// one for the same passphrase, so it drops clear packets from its peer.
fn rx_key_for(tx_key: &PskKey) -> Option<PskKey> {
    Some(tx_key.receiver_for())
}

fn add_psk_counters_to_receiver(stats: &mut ReceiverStats, key: Option<&PskKey>) {
    if let Some(key) = key {
        let counters = key.receive_counters();
        stats.clear_packets_dropped += counters.clear_packets_dropped;
        stats.decrypt_rejected += counters.decrypt_rejected;
        stats.decrypt_latched += counters.decrypt_latched;
        stats.nonce_latches += counters.nonce_latches;
    }
}

fn add_psk_counters_to_sender(stats: &mut SenderStats, key: Option<&PskKey>) {
    if let Some(key) = key {
        let counters = key.receive_counters();
        stats.clear_packets_dropped += counters.clear_packets_dropped;
        stats.decrypt_rejected += counters.decrypt_rejected;
        stats.decrypt_latched += counters.decrypt_latched;
        stats.nonce_latches += counters.nonce_latches;
    }
}

#[derive(Debug, Clone)]
struct ReceiverBufferNegotiation {
    sender_limit: Duration,
    next_sample: Instant,
    advertised_ms: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct MainReceiverCore {
    advanced_history_limit: usize,
    configured_primary_flow_id: u32,
    primary_flow_id: u32,
    cname: String,
    nack_mode: NackMode,
    flows: FlowMap<SimpleReceiverCore>,
    /// Flow ids in ascending order.
    flow_order: Vec<u32>,
    max_flows: usize,
    recovery: RecoveryConfig,
    buffer_negotiation: Option<ReceiverBufferNegotiation>,
    congestion_control: CongestionControlMode,
    tuning: RecoveryTuning,
    gre_version: u8,
    next_gre_sequence: u32,
    last_reduced: Option<ReducedHeader>,
    flow_reduced: FlowMap<ReducedHeader>,
    tx_key: Option<PskKey>,
    rx_key: Option<PskKey>,
}

impl MainReceiverCore {
    pub fn cname(&self) -> &str {
        &self.cname
    }

    pub fn set_cname(&mut self, cname: impl Into<String>) {
        self.cname = crate::simple::normalized_cname(cname);
        for flow in self.flows.values_mut() {
            flow.set_cname(self.cname.as_str());
        }
    }

    /// Recovery policy used by newly discovered flows.
    pub fn recovery_config(&self) -> (&RecoveryConfig, CongestionControlMode) {
        (&self.recovery, self.congestion_control)
    }

    pub fn nack_mode(&self) -> NackMode {
        self.nack_mode
    }

    pub fn new(flow_id: u32, cname: impl Into<String>, nack_mode: NackMode) -> Self {
        let cname = cname.into();
        let mut flows = FlowMap::default();
        flows.insert(
            flow_id,
            SimpleReceiverCore::new(flow_id, cname.clone(), nack_mode),
        );
        Self {
            configured_primary_flow_id: flow_id,
            primary_flow_id: flow_id,
            advanced_history_limit: 65_536 << crate::advanced::DEFAULT_ADVANCED_RECOVERY_DEPTH,
            cname,
            nack_mode,
            flows,
            flow_order: vec![flow_id],
            max_flows: DEFAULT_MAIN_FLOWS_PER_PEER,
            recovery: RecoveryConfig::default(),
            buffer_negotiation: None,
            congestion_control: CongestionControlMode::default(),
            tuning: RecoveryTuning::default(),
            gre_version: 1,
            next_gre_sequence: 0,
            last_reduced: None,
            flow_reduced: FlowMap::default(),
            tx_key: None,
            rx_key: None,
        }
    }

    pub fn with_gre_version(mut self, gre_version: u8) -> Self {
        self.gre_version = gre_version;
        self
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        for flow in self.flows.values_mut() {
            flow.set_recovery_config(recovery.clone(), congestion_control);
        }
        self.recovery = recovery;
        self.congestion_control = congestion_control;
        if !self.buffer_negotiation.as_ref().is_some_and(|state| {
            self.recovery.length_min < self.recovery.length_max
                && self.recovery.length_min <= state.sender_limit
        }) {
            self.buffer_negotiation = None;
        }
    }

    /// Starts adaptive recovery for a variable-size receiver after the
    /// transport accepts an authenticated session buffer offer.
    pub fn accept_sender_buffer_offer(&mut self, sender_max_ms: u16, now: Instant) {
        if sender_max_ms == 0 || self.recovery.length_min >= self.recovery.length_max {
            return;
        }
        let sender_limit = Duration::from_millis(u64::from(sender_max_ms));
        if sender_limit < self.recovery.length_min {
            if self.buffer_negotiation.take().is_some() {
                let fixed_age = self.recovery.length_min
                    + (self.recovery.length_max - self.recovery.length_min) / 2;
                for flow in self.flows.values_mut() {
                    flow.set_recovery_age(fixed_age, now);
                }
            }
            return;
        }
        match &mut self.buffer_negotiation {
            Some(state) => state.sender_limit = sender_limit,
            None => {
                self.buffer_negotiation = Some(ReceiverBufferNegotiation {
                    sender_limit,
                    next_sample: now + Duration::from_secs(1),
                    advertised_ms: None,
                });
            }
        }
    }

    /// Samples the active flows once per second and reports the largest
    /// receive window on this peer's session.
    pub fn poll_buffer_negotiation(
        &mut self,
        now: Instant,
        rtt_multiplier: u32,
        shared_flow: Option<&Self>,
        send: impl FnMut(&MainControlPacket) -> bool,
    ) -> bool {
        self.poll_buffer_negotiation_for_flows(
            now,
            rtt_multiplier,
            |flow| shared_flow.and_then(|core| core.stats_for_flow(flow)),
            send,
        )
    }

    /// Poll session negotiation with the recovery statistics selected for each flow.
    pub fn poll_buffer_negotiation_for_flows(
        &mut self,
        now: Instant,
        rtt_multiplier: u32,
        mut shared_stats: impl FnMut(u32) -> Option<ReceiverStats>,
        mut send: impl FnMut(&MainControlPacket) -> bool,
    ) -> bool {
        let Some(state) = &mut self.buffer_negotiation else {
            return false;
        };
        if now < state.next_sample {
            return false;
        }
        state.next_sample = now + Duration::from_secs(1);
        let Some(target) = self
            .flows
            .iter_mut()
            .filter_map(|(flow_id, flow)| {
                flow.adjust_recovery_buffer(
                    state.sender_limit,
                    rtt_multiplier,
                    now,
                    shared_stats(*flow_id),
                )
            })
            .max()
        else {
            return false;
        };
        let target_ms = u16::try_from(target.as_millis()).unwrap_or(u16::MAX);
        if state.advertised_ms == Some(target_ms) {
            return false;
        }
        let packet = self.build_buffer_negotiation(BufferNegotiation::session(0, target_ms));
        if !send(&packet) {
            return false;
        }
        if let Some(state) = &mut self.buffer_negotiation {
            state.advertised_ms = Some(target_ms);
        }
        true
    }

    pub fn adaptive_flow_buffer(&self, flow_id: u32) -> Option<Duration> {
        self.buffer_negotiation.as_ref()?;
        self.flows
            .get(&flow_id)
            .map(SimpleReceiverCore::peer_recovery_target)
    }

    /// Live ordered playout window for an existing flow.
    pub fn playout_buffer_state(
        &self,
        flow_id: u32,
        now: Instant,
    ) -> Option<crate::recovery::ReceiveBufferState> {
        self.flows
            .get(&flow_id)
            .map(|flow| flow.playout_buffer_state(now))
    }

    pub fn next_buffer_adjustment(&self) -> Option<Instant> {
        self.buffer_negotiation
            .as_ref()
            .map(|state| state.next_sample)
    }

    /// A GRE buffer offer carries a weak key check. Apply it only after a
    /// packet on the same receive nonce has demonstrated media key possession.
    pub fn buffer_offer_proven(&self, nonce: Option<u32>) -> bool {
        match (&self.rx_key, nonce) {
            (None, None) => true,
            (Some(key), Some(nonce)) => key.receive_nonce_proven(nonce.to_be_bytes()),
            _ => false,
        }
    }

    pub fn bonded_flow_buffer(&self, flow_id: u32) -> Option<Duration> {
        self.flows
            .get(&flow_id)
            .map(SimpleReceiverCore::peer_recovery_target)
    }

    /// Sets the shared recovery flow's configured window immediately.
    pub fn set_bonded_flow_buffer(&mut self, flow_id: u32, window: Option<Duration>, now: Instant) {
        if let Some(flow) = self.flows.get_mut(&flow_id) {
            let window = window.unwrap_or_else(|| {
                self.recovery.length_min
                    + self
                        .recovery
                        .length_max
                        .saturating_sub(self.recovery.length_min)
                        / 2
            });
            flow.set_recovery_age(window, now);
        }
    }

    /// Move ordered playout toward the current shared peer window.
    pub fn adjust_bonded_flow_buffer(&mut self, flow_id: u32, window: Duration, now: Instant) {
        if let Some(flow) = self.flows.get_mut(&flow_id) {
            flow.adapt_recovery_age(window, now);
        }
    }

    pub fn with_recovery_tuning(mut self, tuning: RecoveryTuning) -> Self {
        self.set_recovery_tuning(tuning);
        self
    }

    /// Applies `tuning` to every flow, present and future.
    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        for flow in self.flows.values_mut() {
            flow.set_recovery_tuning(tuning);
        }
        self.tuning = tuning;
    }

    pub fn recovery_tuning(&self) -> RecoveryTuning {
        self.tuning
    }

    /// The earliest [`SimpleReceiverCore::next_poll_at`] of all flows.
    pub fn next_poll_at(&self) -> Option<Instant> {
        self.flows
            .values()
            .filter_map(SimpleReceiverCore::next_poll_at)
            .chain(self.next_buffer_adjustment())
            .min()
    }

    /// Also installs a receive key for the same passphrase when there is
    /// none, so clear packets from the peer are dropped.
    pub fn with_tx_key(mut self, key: PskKey) -> Self {
        self.set_tx_key(key);
        self
    }

    /// Also installs a transmit key for the same passphrase when there is
    /// none, so the endpoint never sends clear.
    pub fn with_rx_key(mut self, key: PskKey) -> Self {
        self.set_rx_key(key);
        self
    }

    pub fn with_psk(mut self, key: PskKey) -> Self {
        self.tx_key = Some(key.clone());
        self.rx_key = Some(key);
        self
    }

    /// Also installs a receive key for the same passphrase when there is
    /// none, so clear packets from the peer are dropped.
    pub fn set_tx_key(&mut self, key: PskKey) {
        if self.rx_key.is_none() {
            self.rx_key = rx_key_for(&key);
        }
        self.tx_key = Some(key);
    }

    /// Also installs a transmit key for the same passphrase when there is
    /// none, so the endpoint never sends clear.
    pub fn set_rx_key(&mut self, key: PskKey) {
        if self.tx_key.is_none() {
            self.tx_key = tx_key_for(&key);
        }
        self.rx_key = Some(key);
    }

    pub fn decode_datagram(&mut self, packet: &[u8]) -> Result<MainPacket> {
        decode_main_packet(packet, self.rx_key.as_mut())
    }

    /// Decodes a Main-profile datagram using a caller-owned `scratch` buffer
    /// for decryption so reduced-header data and RTCP packets avoid per-packet
    /// heap allocations and header shifts.
    pub fn decode_datagram_into<'a>(
        &mut self,
        packet: &'a [u8],
        scratch: &'a mut Vec<u8>,
    ) -> Result<crate::packet::gre::DecodedMainPacket<'a>> {
        crate::packet::gre::decode_main_packet_into(packet, self.rx_key.as_mut(), scratch)
    }

    pub fn fresh_session(&self) -> Self {
        let mut session = Self::new(
            self.configured_primary_flow_id,
            self.cname.clone(),
            self.nack_mode,
        )
        .with_gre_version(self.gre_version);
        session.set_recovery_config(self.recovery.clone(), self.congestion_control);
        session.set_recovery_tuning(self.tuning);
        session.max_flows = self.max_flows;
        session.advanced_history_limit = self.advanced_history_limit;
        if let Some(key) = &self.tx_key {
            // Its own nonce: the session's GRE sequence also starts at 0.
            session.set_tx_key(key.fresh_sender_copy());
        }
        if let Some(key) = &self.rx_key {
            session.set_rx_key(key.fresh_copy());
        }
        session
    }

    pub fn fresh_advanced_rx_key(&self) -> Option<PskKey> {
        self.rx_key.as_ref().map(PskKey::fresh_copy)
    }

    /// Install directional media passphrases authenticated by the transport's SRP session.
    /// Returns whether the receive key changed.
    pub fn install_srp_media_keys(&mut self, tx: Option<&[u8]>, rx: Option<&[u8]>) -> Result<bool> {
        install_srp_media_keys(&mut self.tx_key, &mut self.rx_key, tx, rx).map(|(_, rx)| rx)
    }

    /// The configured transmit passphrase, for an authenticated EAP exchange.
    pub fn transmit_passphrase(&self) -> Option<&[u8]> {
        self.tx_key.as_ref().map(PskKey::passphrase)
    }

    /// Whether a receive key is configured (then every packet but EAPOL
    /// must arrive encrypted).
    pub fn has_rx_key(&self) -> bool {
        self.rx_key.is_some()
    }

    /// With a receive key, drops (and counts) a datagram that arrived
    /// clear, other than EAPOL, before any session state is made for it.
    pub fn screen_clear_datagram(&mut self, packet: &[u8]) -> Result<()> {
        match &mut self.rx_key {
            Some(key) => crate::packet::gre::screen_clear_datagram(packet, key),
            None => Ok(()),
        }
    }

    /// Whether this session's source has shown it holds the passphrase:
    /// always true without a receive key; with one, true once a packet
    /// passed the checks with a strong verdict (RTP data or RTCP) under a
    /// nonce that is still tracked and not shut out
    /// ([`PskKey::receive_proven`]). Keepalives, buffer negotiation and
    /// out-of-band packets pass with a weak verdict that a host with no key
    /// gets every time, so a session that has sent only those is not
    /// proven: an endpoint should not take it as its peer (send it
    /// feedback or keepalives) or count its packets as peer activity.
    pub fn rx_peer_proven(&self) -> bool {
        self.rx_key.as_ref().map_or(true, PskKey::receive_proven)
    }

    /// What the receive key turned away (zero without a key).
    pub fn psk_receive_counters(&self) -> PskReceiveCounters {
        self.rx_key
            .as_ref()
            .map(PskKey::receive_counters)
            .unwrap_or_default()
    }

    pub fn accept_packet(&mut self, packet: &[u8]) -> Result<ReceivedPayload> {
        let packet = self.decode_reduced(packet)?;
        self.accept_reduced(packet.reduced(), packet.payload())
    }

    pub fn accept_reduced(
        &mut self,
        reduced: ReducedHeader,
        payload: &[u8],
    ) -> Result<ReceivedPayload> {
        self.accept_reduced_at(reduced, payload, Instant::now())
    }

    /// [`Self::accept_reduced`] with the caller's clock reading.
    pub fn accept_reduced_at(
        &mut self,
        reduced: ReducedHeader,
        payload: &[u8],
        now: Instant,
    ) -> Result<ReceivedPayload> {
        self.accept_reduced_with_leg(reduced, payload, now, None)
    }

    pub fn accept_reduced_with_leg(
        &mut self,
        reduced: ReducedHeader,
        payload: &[u8],
        now: Instant,
        leg: Option<&mut MainReceiverCore>,
    ) -> Result<ReceivedPayload> {
        self.accept_reduced_with_leg_and_id(reduced, payload, now, leg)
            .map(|(_, packet)| packet)
    }

    /// Accept a reduced media packet and return its normalized wire SSRC.
    pub fn accept_reduced_with_leg_and_id(
        &mut self,
        reduced: ReducedHeader,
        payload: &[u8],
        now: Instant,
        leg: Option<&mut MainReceiverCore>,
    ) -> Result<(u32, ReceivedPayload)> {
        self.accept_reduced_with_leg_and_discontinuity(reduced, payload, now, leg)
            .map(|(flow_id, packet, _)| (flow_id, packet))
    }

    /// Accept reduced media and report a retained Main sequence discontinuity.
    /// The last result indicates that this packet starts a new sequence run
    /// for the existing flow.
    pub fn accept_reduced_with_leg_and_discontinuity(
        &mut self,
        reduced: ReducedHeader,
        payload: &[u8],
        now: Instant,
        leg: Option<&mut MainReceiverCore>,
    ) -> Result<(u32, ReceivedPayload, bool)> {
        let mut packet = RtpPacket::decode(payload)?;
        let retry = packet.header.ssrc & 1 == 1;
        let flow_id = packet.header.ssrc & !1;
        packet.header.ssrc = flow_id;
        if let Some(ref leg) = leg {
            if !leg.flows.contains_key(&flow_id) && leg.flows.len() >= leg.max_flows {
                return Err(crate::Error::MainFlowCapacityExceeded {
                    maximum: leg.max_flows,
                });
            }
        }
        let (received, discontinuity) = self
            .flow_mut(flow_id)?
            .accept_main_rtp_packet_with_retry_at(packet, retry, now, leg.is_some())?;
        self.last_reduced = Some(reduced);
        self.flow_reduced.insert(flow_id, reduced);
        if let Some(leg) = leg {
            let tracker = leg.flow_mut(flow_id)?;
            if discontinuity {
                tracker.reset_retained_main_sequence();
            }
            tracker.note_bonded_payload(&received, retry, now);
            leg.last_reduced = Some(reduced);
            leg.flow_reduced.insert(flow_id, reduced);
        }
        Ok((flow_id, received, discontinuity))
    }

    /// Reset the sequence and pending repairs on a sibling Main receive leg.
    pub fn reset_retained_main_sequence(&mut self, flow_id: u32) {
        if let Some(flow) = self.flows.get_mut(&flow_id) {
            flow.reset_retained_main_sequence();
        }
    }

    /// Start a new media framing era while preserving RTCP identity and RTT.
    pub fn reset_receive_framing(&mut self, flow_id: u32) {
        if let Some(flow) = self.flows.get_mut(&flow_id) {
            flow.reset_receive_framing();
        }
    }

    /// Retire a shared recovery flow when its last media path is removed.
    pub fn retire_bonded_flow(&mut self, flow_id: u32) {
        self.retire_receive_flow(flow_id);
    }

    /// Remove one flow's media, sender report and recovery state. The
    /// primary flow stays available for receiver configuration and polls.
    pub fn retire_receive_flow(&mut self, flow_id: u32) {
        if flow_id == self.primary_flow_id && flow_id == self.configured_primary_flow_id {
            if let Some(flow) = self.flows.get_mut(&flow_id) {
                *flow = flow.fresh_for_flow(flow_id);
            }
        } else if let Some(flow) = self.flows.remove(&flow_id) {
            if let Ok(index) = self.flow_order.binary_search(&flow_id) {
                self.flow_order.remove(index);
            }
            if flow_id == self.primary_flow_id {
                self.primary_flow_id = self.configured_primary_flow_id;
                if let Entry::Vacant(entry) = self.flows.entry(self.primary_flow_id) {
                    entry.insert(flow.fresh_for_flow(self.primary_flow_id));
                    let index = self
                        .flow_order
                        .partition_point(|id| *id < self.primary_flow_id);
                    self.flow_order.insert(index, self.primary_flow_id);
                }
            }
        }
        let route = self.flow_reduced.remove(&flow_id);
        if route.is_some() && route == self.last_reduced {
            self.last_reduced = self
                .flow_order
                .iter()
                .find_map(|id| self.flow_reduced.get(id).copied());
        }
    }

    pub fn next_bonded_nack_at(&self) -> Option<Instant> {
        self.flows
            .values()
            .filter_map(SimpleReceiverCore::next_nack_at)
            .min()
    }

    pub fn bonded_flow_id(&self, index: usize) -> Option<u32> {
        self.flow_order.get(index).copied()
    }

    pub fn primary_flow_id(&self) -> u32 {
        self.primary_flow_id
    }

    pub fn path_rtt_for_flow(&self, flow_id: u32) -> Option<crate::RttEstimator> {
        self.flow_reduced.get(&flow_id)?;
        self.flows.get(&flow_id).map(SimpleReceiverCore::rtt)
    }

    /// Recent original-media spacing on this leg of a bonded flow.
    pub fn bonded_path_media_interval(&self, flow_id: u32) -> Option<Duration> {
        self.flows.get(&flow_id)?.bonded_media_interval()
    }

    /// Remaining age budget for the shared receiver's next recovery batch.
    pub fn bonded_nack_time_left(&self, flow_id: u32, now: Instant) -> Option<Duration> {
        Some(self.flows.get(&flow_id)?.nack_time_left(now))
    }

    pub fn poll_bonded_nacks_for_flow(
        &mut self,
        flow_id: u32,
        now: Instant,
        now_ntp: u64,
        leg: &mut MainReceiverCore,
        mut send: impl FnMut(MainReceiverFeedback) -> bool,
    ) -> usize {
        let rtt = leg.path_rtt_for_flow(flow_id);
        let reduced = reply_reduced(leg.flow_reduced.get(&flow_id).copied());
        self.flows.get_mut(&flow_id).map_or(0, |flow| {
            flow.poll_bonded_nacks_with_cname(now, now_ntp, rtt, Some(&leg.cname), |packet| {
                send(wrap_receiver_feedback(
                    leg.gre_version,
                    &mut leg.next_gre_sequence,
                    &mut leg.tx_key,
                    reduced,
                    packet,
                ))
            })
        })
    }

    /// Send the shared flow's full-width NACKs along a negotiated Advanced leg.
    pub fn poll_bonded_advanced_nacks_for_flow(
        &mut self,
        flow_id: u32,
        now: Instant,
        now_ntp: u64,
        leg: &MainReceiverCore,
        (control_ssrc, next_sequence): (u32, &mut u32),
        send: impl FnMut(MainReceiverFeedback) -> bool,
    ) -> usize {
        self.poll_bonded_advanced_nacks_for_flow_with_media_ssrc(
            flow_id,
            now,
            now_ntp,
            leg,
            (control_ssrc, flow_id, next_sequence),
            send,
        )
    }

    /// Send the shared recovery flow's NACKs for the SSRC used on this leg.
    /// `control` contains the local control SSRC, the remote media SSRC,
    /// and the leg's next control sequence.
    pub fn poll_bonded_advanced_nacks_for_flow_with_media_ssrc(
        &mut self,
        flow_id: u32,
        now: Instant,
        now_ntp: u64,
        leg: &MainReceiverCore,
        control: (u32, u32, &mut u32),
        send: impl FnMut(MainReceiverFeedback) -> bool,
    ) -> usize {
        let rtt = leg.path_rtt_for_flow(flow_id);
        self.flows.get_mut(&flow_id).map_or(0, |flow| {
            poll_advanced_nack_feedback(flow, now, now_ntp, rtt, control, true, send)
        })
    }

    pub fn build_bonded_feedback(&mut self, leg: &mut MainReceiverCore) -> MainReceiverFeedback {
        let flow_id = self.primary_flow_id;
        let feedback = self
            .flows
            .get_mut(&flow_id)
            .expect("primary Main receiver flow must exist")
            .build_feedback_and_record_with_cname(&leg.cname);
        leg.wrap_feedback_payload_for_flow(flow_id, &feedback)
    }

    pub fn build_feedback(&mut self) -> MainReceiverFeedback {
        let feedback = self
            .flows
            .get_mut(&self.primary_flow_id)
            .expect("primary Main receiver flow must exist")
            .build_feedback_and_record();
        self.wrap_feedback_payload(&feedback)
    }

    pub fn accept_advanced_at(
        &mut self,
        header: crate::advanced::AdvancedHeader,
        payload: Vec<u8>,
        now: Instant,
    ) -> Result<ReceivedPayload> {
        self.accept_advanced_with_leg(header, payload, now, None)
    }

    /// Track native Advanced data on a shared flow and account for the
    /// arrival on its physical leg. Only the shared flow detects gaps.
    pub fn accept_advanced_with_leg(
        &mut self,
        header: crate::advanced::AdvancedHeader,
        payload: Vec<u8>,
        now: Instant,
        leg: Option<&mut MainReceiverCore>,
    ) -> Result<ReceivedPayload> {
        self.accept_advanced_for_flow_with_leg(header, header.ssrc & !1, payload, now, leg, false)
            .map(|(received, _)| received)
    }

    /// Track Direct media for the logical flow established by the transport.
    /// The incoming wire SSRC can differ from the flow's RTCP identity.
    /// The Flow ID extension in `header` still carries virtual ports.
    /// Set `wire_replaced` for a transport-verified replacement of the
    /// media SSRC. If the original rolls the sequence back, recovery is
    /// rebased and the second result is `true`.
    pub fn accept_advanced_for_flow_with_leg(
        &mut self,
        header: crate::advanced::AdvancedHeader,
        flow_id: u32,
        payload: Vec<u8>,
        now: Instant,
        mut leg: Option<&mut MainReceiverCore>,
        wire_replaced: bool,
    ) -> Result<(ReceivedPayload, bool)> {
        if let Some(ref leg) = leg {
            if !leg.flows.contains_key(&flow_id) && leg.flows.len() >= leg.max_flows {
                return Err(crate::Error::MainFlowCapacityExceeded {
                    maximum: leg.max_flows,
                });
            }
        }
        let reduced = header.flow_id.map_or_else(
            || {
                self.flow_reduced
                    .get(&flow_id)
                    .copied()
                    .unwrap_or(ReducedHeader {
                        src_port: 0,
                        dst_port: 0,
                    })
            },
            |ports| ReducedHeader {
                src_port: ports.inner(),
                dst_port: ports.outer(),
            },
        );
        let history_limit = self.advanced_history_limit;
        let tracker = self.flow_mut(flow_id)?;
        let mut leg_tracker = match leg.as_mut() {
            Some(leg) => Some(leg.flow_mut(flow_id)?),
            None => None,
        };
        let rollback = wire_replaced
            && !header.retransmit
            && tracker.advanced_sequence_rolled_back(header.sequence);
        if rollback {
            tracker.reset_retained_advanced_sequence();
            if let Some(ref mut leg) = leg_tracker {
                leg.reset_retained_advanced_sequence();
            }
        }
        let received =
            tracker.accept_full_sequence_at(flow_id, &header, payload, now, history_limit);
        if let Some(leg) = leg_tracker {
            leg.note_advanced_bonded_payload(&received, header.retransmit, now);
        }
        self.last_reduced = Some(reduced);
        self.flow_reduced.insert(flow_id, reduced);
        if let Some(leg) = leg {
            if header.flow_id.is_some() || !leg.flow_reduced.contains_key(&flow_id) {
                leg.last_reduced = Some(reduced);
                leg.flow_reduced.insert(flow_id, reduced);
            }
        }
        Ok((received, rollback))
    }

    /// Arm a playout restart on an existing flow without changing its identity.
    pub fn request_playout_reanchor(
        &mut self,
        flow_id: u32,
        window: Duration,
        uses_source_clock: bool,
    ) -> bool {
        let Some(flow) = self.flows.get_mut(&flow_id) else {
            return false;
        };
        flow.request_playout_reanchor(window, uses_source_clock);
        true
    }

    /// Reset recovery for a Direct flow with a new media sequence run.
    /// The next original establishes the new sequence, preserving RTCP
    /// reports, RTT, and cumulative statistics for the logical flow.
    pub fn reset_retained_advanced_sequence(&mut self, flow_id: u32) {
        if let Some(flow) = self.flows.get_mut(&flow_id) {
            flow.reset_retained_advanced_sequence();
        }
    }

    /// Whether a flow has admitted media, including on a bonded leg that
    /// only records its own arrivals. RTCP alone does not establish media.
    pub fn has_receive_media(&self, flow_id: u32) -> bool {
        self.flows
            .get(&flow_id)
            .is_some_and(SimpleReceiverCore::has_receive_media)
    }

    /// Check whether the given Direct tracker can be relabeled. Transports
    /// can preflight every leg before changing a shared flow's identity.
    pub fn can_promote_advanced_flow(&self, old_id: u32, new_id: u32) -> bool {
        old_id != new_id
            && self
                .flows
                .get(&old_id)
                .is_some_and(SimpleReceiverCore::has_direct_media)
            && !self.has_receive_media(new_id)
    }

    /// Move Direct recovery to the logical flow ID validated by the
    /// transport. The target may be absent or already have control state.
    /// Returns false without changing either entry if the target has media.
    pub fn promote_advanced_flow(&mut self, old_id: u32, new_id: u32) -> bool {
        if !self.can_promote_advanced_flow(old_id, new_id) {
            return false;
        }
        let mut flow = self
            .flows
            .remove(&old_id)
            .expect("checked Direct flow must exist");
        let target = self.flows.remove(&new_id);
        let old_index = self
            .flow_order
            .binary_search(&old_id)
            .expect("checked Direct flow must be listed");
        self.flow_order.remove(old_index);
        if target.is_none() {
            let index = self.flow_order.partition_point(|id| *id < new_id);
            self.flow_order.insert(index, new_id);
        }
        flow.promote_advanced_flow(new_id, target);
        self.flows.insert(new_id, flow);
        if self.primary_flow_id == old_id {
            self.primary_flow_id = new_id;
        }
        if let Some(route) = self.flow_reduced.remove(&old_id) {
            let route_for_feedback = *self.flow_reduced.entry(new_id).or_insert(route);
            if self.last_reduced == Some(route) {
                self.last_reduced = Some(route_for_feedback);
            }
        }
        true
    }

    pub fn set_advanced_recovery_depth(&mut self, depth: u8) -> Result<()> {
        self.advanced_history_limit = crate::advanced::advanced_recovery_packets(depth)?;
        Ok(())
    }

    pub fn poll_rtcp(&mut self, now: Instant, now_ntp: u64) -> Option<MainReceiverFeedback> {
        let packet = self
            .flows
            .get_mut(&self.primary_flow_id)
            .expect("primary Main receiver flow must exist")
            .poll_rtcp(now, now_ntp)?;
        Some(self.wrap_feedback_payload(&packet))
    }

    pub fn poll_rtcp_all(
        &mut self,
        now: Instant,
        now_ntp: u64,
    ) -> Vec<(u32, MainReceiverFeedback)> {
        let mut due = Vec::new();
        self.poll_rtcp_all_with(now, now_ntp, |flow_id, feedback| {
            due.push((flow_id, feedback));
            true
        });
        due
    }

    /// [`Self::poll_rtcp_all`] for a transport that sends each packet as it
    /// is built: `send` puts one wrapped packet of a flow on the wire and
    /// returns whether it went out. Flows are polled in ascending flow-id
    /// order, each for up to [`MAX_NACK_PACKETS_PER_POLL`] packets. Holes
    /// count as requested only once `send` accepted their packet (see
    /// [`SimpleReceiverCore::poll_rtcp_with`]). After the first refusal no
    /// further packet is built: the refused packet's holes and every later
    /// due hole stay due for the next poll. Returns the number of packets
    /// `send` accepted.
    pub fn poll_rtcp_all_with<F>(&mut self, now: Instant, now_ntp: u64, mut send: F) -> usize
    where
        F: FnMut(u32, MainReceiverFeedback) -> bool,
    {
        self.poll_rtcp_all_with_payload(now, now_ntp, |flow, wrapped, _| send(flow, wrapped))
    }

    /// Gives the transport the generated RTCP before its GRE envelope as
    /// well, for a peer whose feedback uses a different wire format.
    pub fn poll_rtcp_all_with_payload<F>(&mut self, now: Instant, now_ntp: u64, send: F) -> usize
    where
        F: FnMut(u32, MainReceiverFeedback, &[u8]) -> bool,
    {
        self.poll_feedback_by_flow(now, now_ntp, |_| None, None, send)
    }

    /// Poll the actual wire packets for a peer that can carry Main and
    /// Advanced flows. Direct flows use full-width NACKs and Main reports.
    pub fn poll_feedback_for_peer(
        &mut self,
        now: Instant,
        now_ntp: u64,
        mut direct_flow: impl FnMut(u32) -> bool,
        control: (u32, &mut u32),
        send: impl FnMut(MainReceiverFeedback) -> bool,
    ) -> usize {
        self.poll_feedback_for_peer_with_media_ssrcs(
            now,
            now_ntp,
            |flow_id| direct_flow(flow_id).then_some(flow_id),
            control,
            send,
        )
    }

    /// For each Direct flow, supply the wire media SSRC to request repairs.
    pub fn poll_feedback_for_peer_with_media_ssrcs(
        &mut self,
        now: Instant,
        now_ntp: u64,
        direct_media_ssrc: impl FnMut(u32) -> Option<u32>,
        control: (u32, &mut u32),
        mut send: impl FnMut(MainReceiverFeedback) -> bool,
    ) -> usize {
        self.poll_feedback_by_flow(
            now,
            now_ntp,
            direct_media_ssrc,
            Some(control),
            |_, packet, _| send(packet),
        )
    }

    fn poll_feedback_by_flow(
        &mut self,
        now: Instant,
        now_ntp: u64,
        mut direct_media_ssrc: impl FnMut(u32) -> Option<u32>,
        mut control: Option<(u32, &mut u32)>,
        mut send: impl FnMut(u32, MainReceiverFeedback, &[u8]) -> bool,
    ) -> usize {
        let Self {
            flows,
            flow_order,
            flow_reduced,
            gre_version,
            next_gre_sequence,
            tx_key,
            ..
        } = self;
        let mut accepted = 0;
        let mut refused = false;
        for &flow_id in flow_order.iter() {
            if refused {
                break;
            }
            let flow = flows
                .get_mut(&flow_id)
                .expect("listed Main receiver flow must exist");
            let media_ssrc = control.as_ref().and_then(|_| direct_media_ssrc(flow_id));
            if let Some(((control_ssrc, sequence), media_ssrc)) = control.as_mut().zip(media_ssrc) {
                accepted += poll_advanced_nack_feedback(
                    flow,
                    now,
                    now_ntp,
                    None,
                    (*control_ssrc, media_ssrc, sequence),
                    false,
                    |feedback| {
                        refused = !send(flow_id, feedback, &[]);
                        !refused
                    },
                );
                if refused {
                    break;
                }
            }
            let reduced = reply_reduced(flow_reduced.get(&flow_id).copied());
            let wrap_and_send = |packet: &[u8]| {
                let feedback = wrap_receiver_feedback(
                    *gre_version,
                    next_gre_sequence,
                    tx_key,
                    reduced,
                    packet,
                );
                refused = !send(flow_id, feedback, packet);
                !refused
            };
            accepted += if media_ssrc.is_some() {
                flow.poll_rtcp_reports_with(now, now_ntp, wrap_and_send)
            } else {
                flow.poll_rtcp_with(now, now_ntp, MAX_NACK_PACKETS_PER_POLL, wrap_and_send)
            };
        }
        accepted
    }

    pub fn handle_rtcp(
        &mut self,
        packet: &[u8],
        now_ntp: u64,
    ) -> Result<Vec<MainReceiverFeedback>> {
        let packet = self.decode_reduced(packet)?;
        self.handle_reduced_rtcp(packet.reduced(), packet.payload(), now_ntp)
    }

    pub fn handle_reduced_rtcp(
        &mut self,
        reduced: ReducedHeader,
        payload: &[u8],
        now_ntp: u64,
    ) -> Result<Vec<MainReceiverFeedback>> {
        self.handle_reduced_rtcp_with_report(reduced, payload, now_ntp)
            .map(|(responses, _)| responses)
    }

    /// Process an RTCP compound and also return the sender report it carried.
    pub fn handle_reduced_rtcp_with_report(
        &mut self,
        reduced: ReducedHeader,
        payload: &[u8],
        now_ntp: u64,
    ) -> Result<(Vec<MainReceiverFeedback>, Option<SenderReport>)> {
        let flow_id = rtcp_flow_id(payload).unwrap_or(self.primary_flow_id);
        let (responses, report) = self
            .flow_mut(flow_id)?
            .handle_rtcp_with_report_at(payload, now_ntp)?;
        self.last_reduced = Some(reduced);
        self.flow_reduced.insert(flow_id, reduced);
        Ok((
            responses
                .into_iter()
                .map(|response| self.wrap_feedback_payload_for_flow(flow_id, &response))
                .collect(),
            report,
        ))
    }

    fn wrap_feedback_payload(&mut self, feedback: &[u8]) -> MainReceiverFeedback {
        let reduced = reply_reduced(self.last_reduced);
        self.wrap_feedback_with_reduced(reduced, feedback)
    }

    fn wrap_feedback_payload_for_flow(
        &mut self,
        flow_id: u32,
        feedback: &[u8],
    ) -> MainReceiverFeedback {
        let reduced = reply_reduced(self.flow_reduced.get(&flow_id).copied());
        self.wrap_feedback_with_reduced(reduced, feedback)
    }

    fn wrap_feedback_with_reduced(
        &mut self,
        reduced: ReducedHeader,
        feedback: &[u8],
    ) -> MainReceiverFeedback {
        wrap_receiver_feedback(
            self.gre_version,
            &mut self.next_gre_sequence,
            &mut self.tx_key,
            reduced,
            feedback,
        )
    }

    pub fn build_keepalive(&mut self, keepalive: GreKeepalive<'_>) -> MainControlPacket {
        let gre_sequence = self.next_gre_sequence();
        let bytes = if let Some(key) = &mut self.tx_key {
            encode_encrypted_keepalive_payload(self.gre_version, gre_sequence, keepalive, key)
        } else {
            encode_keepalive_payload(self.gre_version, gre_sequence, keepalive)
        };
        MainControlPacket {
            gre_sequence,
            bytes,
        }
    }

    pub fn build_buffer_negotiation(
        &mut self,
        negotiation: BufferNegotiation<'_>,
    ) -> MainControlPacket {
        let gre_sequence = self.next_gre_sequence();
        let bytes = if let Some(key) = &mut self.tx_key {
            encode_encrypted_buffer_negotiation_payload(gre_sequence, negotiation, key)
        } else {
            encode_buffer_negotiation_payload(gre_sequence, negotiation)
        };
        MainControlPacket {
            gre_sequence,
            bytes,
        }
    }

    pub fn build_eapol(&mut self, frame: &EapolFrame) -> Result<MainControlPacket> {
        let gre_sequence = self.next_gre_sequence();
        Ok(MainControlPacket {
            gre_sequence,
            bytes: encode_eapol_payload(self.gre_version, gre_sequence, frame)?,
        })
    }

    pub fn build_oob(&mut self, payload: &[u8]) -> MainControlPacket {
        let gre_sequence = self.next_gre_sequence();
        let bytes = if let Some(key) = &mut self.tx_key {
            encode_encrypted_oob_payload(self.gre_version, gre_sequence, payload, key)
        } else {
            encode_oob_payload(self.gre_version, gre_sequence, payload)
        };
        MainControlPacket {
            gre_sequence,
            bytes,
        }
    }

    pub fn accept_keepalive(&mut self, packet: &[u8]) -> Result<OwnedKeepalivePacket> {
        accept_keepalive_with(self.rx_key.as_mut(), packet)
    }

    pub fn accept_buffer_negotiation(
        &mut self,
        packet: &[u8],
    ) -> Result<OwnedBufferNegotiationPacket> {
        accept_buffer_negotiation_with(self.rx_key.as_mut(), packet)
    }

    pub fn accept_eapol(&mut self, packet: &[u8]) -> Result<EapolFrame> {
        Ok(decode_eapol_payload(packet)?.frame)
    }

    pub fn missing_sequences(&self) -> Vec<u32> {
        self.flows
            .get(&self.primary_flow_id)
            .expect("primary Main receiver flow must exist")
            .missing_sequences()
    }

    /// The primary flow's statistics, with the session's PSK counters.
    pub fn stats(&self) -> ReceiverStats {
        let mut stats = self
            .flows
            .get(&self.primary_flow_id)
            .expect("primary Main receiver flow must exist")
            .stats();
        add_psk_counters_to_receiver(&mut stats, self.rx_key.as_ref());
        stats
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    pub fn max_flows(&self) -> usize {
        self.max_flows
    }

    pub fn set_max_flows(&mut self, max_flows: usize) -> Result<()> {
        if max_flows == 0 || self.flows.len() > max_flows {
            return Err(crate::Error::MainFlowCapacityExceeded { maximum: max_flows });
        }
        self.max_flows = max_flows;
        Ok(())
    }

    pub fn flow_ids(&self) -> Vec<u32> {
        self.flow_order.clone()
    }

    pub fn stats_for_flow(&self, flow_id: u32) -> Option<ReceiverStats> {
        self.flows.get(&flow_id).map(SimpleReceiverCore::stats)
    }

    pub fn sender_report_for_flow(&self, flow_id: u32) -> Option<SenderReport> {
        self.flows.get(&flow_id)?.sender_report_for_flow(flow_id)
    }

    pub fn missing_sequences_for_flow(&self, flow_id: u32) -> Option<Vec<u32>> {
        self.flows
            .get(&flow_id)
            .map(SimpleReceiverCore::missing_sequences)
    }

    fn next_gre_sequence(&mut self) -> u32 {
        let sequence = self.next_gre_sequence;
        self.next_gre_sequence = self.next_gre_sequence.wrapping_add(1);
        sequence
    }

    fn flow_mut(&mut self, flow_id: u32) -> Result<&mut SimpleReceiverCore> {
        let flows = self.flows.len();
        match self.flows.entry(flow_id) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => {
                if flows >= self.max_flows {
                    return Err(crate::Error::MainFlowCapacityExceeded {
                        maximum: self.max_flows,
                    });
                }
                let position = self.flow_order.partition_point(|id| *id < flow_id);
                self.flow_order.insert(position, flow_id);
                Ok(entry.insert(
                    SimpleReceiverCore::new(flow_id, self.cname.clone(), self.nack_mode)
                        .with_recovery_config(self.recovery.clone(), self.congestion_control)
                        .with_recovery_tuning(self.tuning),
                ))
            }
        }
    }

    fn decode_reduced<'a>(&mut self, packet: &'a [u8]) -> Result<DecodedReduced<'a>> {
        decode_reduced_with(self.rx_key.as_mut(), packet)
    }
}

fn poll_advanced_nack_feedback(
    flow: &mut SimpleReceiverCore,
    now: Instant,
    now_ntp: u64,
    rtt: Option<crate::RttEstimator>,
    (control_ssrc, media_ssrc, next_sequence): (u32, u32, &mut u32),
    bonded: bool,
    mut send: impl FnMut(MainReceiverFeedback) -> bool,
) -> usize {
    let mut sequence = *next_sequence;
    flow.poll_advanced_nacks(
        now,
        now_ntp,
        rtt,
        (control_ssrc, media_ssrc, next_sequence),
        bonded,
        |bytes| {
            let accepted = send(MainReceiverFeedback {
                gre_sequence: sequence,
                bytes: bytes.to_vec(),
            });
            sequence = sequence.wrapping_add(u32::from(accepted));
            accepted
        },
    )
}

fn rtcp_flow_id(payload: &[u8]) -> Option<u32> {
    (payload.len() >= 8).then(|| u32::from_be_bytes(payload[4..8].try_into().unwrap()) & !1)
}

enum DecodedReduced<'a> {
    Borrowed(ReducedPacket<'a>),
    Owned(OwnedReducedPacket),
}

impl DecodedReduced<'_> {
    fn reduced(&self) -> ReducedHeader {
        match self {
            Self::Borrowed(packet) => packet.reduced,
            Self::Owned(packet) => packet.reduced,
        }
    }

    fn payload(&self) -> &[u8] {
        match self {
            Self::Borrowed(packet) => packet.payload,
            Self::Owned(packet) => &packet.payload,
        }
    }
}

/// Wraps one receiver RTCP compound in a reduced-overhead GRE packet (and
/// encrypts it with `tx_key`), consuming one GRE sequence.
fn wrap_receiver_feedback(
    gre_version: u8,
    next_gre_sequence: &mut u32,
    tx_key: &mut Option<PskKey>,
    reduced: ReducedHeader,
    feedback: &[u8],
) -> MainReceiverFeedback {
    let gre_sequence = *next_gre_sequence;
    *next_gre_sequence = gre_sequence.wrapping_add(1);
    let bytes = if let Some(key) = tx_key {
        encode_encrypted_reduced_payload(gre_version, gre_sequence, reduced, feedback, key)
    } else {
        encode_reduced_payload(gre_version, gre_sequence, reduced, feedback)
    };
    MainReceiverFeedback {
        gre_sequence,
        bytes,
    }
}

fn reply_reduced(flow_reduced: Option<ReducedHeader>) -> ReducedHeader {
    flow_reduced
        .map(|reduced| ReducedHeader {
            src_port: reduced.dst_port,
            dst_port: reduced.src_port,
        })
        .unwrap_or(ReducedHeader {
            src_port: DEFAULT_VIRT_DST_PORT,
            dst_port: DEFAULT_VIRT_SRC_PORT,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advanced::{AdvancedControl, AdvancedHeader, AdvancedPacket};
    use crate::auth::{EapPacket, EAPOL_VERSION_3};
    use crate::mpegts::{TS_NULL_PID, TS_PACKET_SIZE, TS_SYNC_BYTE};
    use crate::packet::gre::{
        BufferNegotiationPacket, KeepalivePacket, GRE_PROTOCOL_TYPE_KEEPALIVE,
        GRE_PROTOCOL_TYPE_REDUCED, KEEPALIVE_CAP1_NULL_PACKET_DELETION,
        KEEPALIVE_CAP2_REDUCED_OVERHEAD,
    };
    use crate::packet::rtcp::{decode_compound, Echo, EchoKind, RtcpPacket, SenderReport};
    use crate::packet::rtp::RtpPacket;
    use crate::time::{mpegts_rtp_timestamp, ntp_from_unix_duration};
    use std::time::Duration;

    #[test]
    fn send_payload_with_sends_the_same_datagram_from_the_history_slot() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut owned = MainSenderCore::new(0x1122_3344, 64).with_gre_version(2);
        let mut borrowed = MainSenderCore::new(0x1122_3344, 64).with_gre_version(2);
        let mut out = Vec::new();
        for n in 0..100u32 {
            let payload = vec![n as u8; 1_316];
            let expected = owned.send_payload(&payload, ntp, now);
            let meta = if n % 2 == 0 {
                borrowed.send_payload_with(&payload, ntp, now, |meta, head, body| {
                    out.clear();
                    out.extend_from_slice(head);
                    out.extend_from_slice(body);
                    // GRE (8), VSF (4), ports (4); the RTP packet apart.
                    assert_eq!(head.len(), 16);
                    assert_eq!(body.len(), 12 + 1_316);
                    meta
                })
            } else {
                borrowed.send_payload_into(&payload, ntp, now, &mut out)
            };
            assert_eq!(out, expected.bytes, "packet {n}");
            assert_eq!(meta.rtp_sequence, expected.rtp_sequence);
            assert_eq!(meta.gre_sequence, expected.gre_sequence);
            assert_eq!(meta.len, expected.bytes.len());
            assert!(!meta.retry);
        }
        assert_eq!(borrowed.stats().sent_packets, 100);
        assert_eq!(borrowed.stats().sent_bytes, owned.stats().sent_bytes);
    }

    #[test]
    fn send_payload_with_encrypts_into_one_part() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender =
            MainSenderCore::new(0x1122_3344, 64).with_tx_key(PskKey::new(256, b"secret").unwrap());
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_rx_key(PskKey::receiver(256, b"secret").unwrap());
        for n in 0..3u8 {
            let datagram = sender.send_payload_with(&[n; 188], ntp, now, |meta, head, body| {
                assert!(body.is_empty());
                assert_eq!(meta.len, head.len());
                head.to_vec()
            });
            assert!(GreHeader::decode(&datagram).unwrap().0.key.is_some());
            let received = receiver.accept_packet(&datagram).unwrap();
            assert_eq!(received.sequence, u32::from(n));
            assert_eq!(received.payload, vec![n; 188]);
        }
    }

    #[test]
    fn main_profile_wraps_rtp_in_reduced_gre() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);
        let packet = sender.send_payload(b"payload", ntp, now);
        let decoded = ReducedPacket::decode(&packet.bytes).unwrap();
        assert_eq!(decoded.gre.version, 1);
        assert_eq!(decoded.gre.protocol_type, GRE_PROTOCOL_TYPE_REDUCED);
        assert_eq!(decoded.gre.sequence, Some(0));
        assert_eq!(decoded.reduced.src_port, DEFAULT_VIRT_SRC_PORT);
        assert_eq!(decoded.reduced.dst_port, DEFAULT_VIRT_DST_PORT);
        assert_eq!(decoded.payload[0], 0x80);
        assert_eq!(decoded.payload[1], 0x21);
    }

    #[test]
    fn main_sender_clears_the_retry_bit_of_an_odd_flow_id() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3345, 64);
        let packet = sender.send_payload(b"payload", ntp, now);
        let decoded = ReducedPacket::decode(&packet.bytes).unwrap();
        let rtp = RtpPacket::decode(decoded.payload).unwrap();
        assert_eq!(rtp.header.ssrc, 0x1122_3344);
        assert_eq!(sender.stats().flow_id, 0x1122_3344);
    }

    #[test]
    fn main_session_timers_schedule_keepalive_and_timeout() {
        let start = Instant::now();
        let mut timers = MainSessionTimers::with_config(MainSessionConfig {
            keepalive_interval: Duration::from_millis(10),
            session_timeout: Duration::from_millis(30),
        });

        assert_eq!(
            timers.poll(start),
            MainSessionPoll {
                keepalive_due: false,
                timed_out: false,
            }
        );
        assert!(timers.poll(start + Duration::from_millis(10)).keepalive_due);

        timers.observe_peer_activity(start + Duration::from_millis(15));
        assert!(!timers.poll(start + Duration::from_millis(44)).timed_out);
        assert!(timers.poll(start + Duration::from_millis(45)).timed_out);
    }

    #[test]
    fn main_profile_feedback_retransmits_original_rtp_sequence_in_new_gre_packet() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);

        let first = sender.send_payload(b"first", ntp, now);
        let lost = sender.send_payload(b"lost", ntp, now);
        let third = sender.send_payload(b"third", ntp, now);

        receiver.accept_packet(&first.bytes).unwrap();
        let observed = receiver.accept_packet(&third.bytes).unwrap();
        assert_eq!(observed.newly_missing, vec![1]);

        let feedback = receiver.build_feedback();
        let feedback_decoded = ReducedPacket::decode(&feedback.bytes).unwrap();
        assert_eq!(feedback_decoded.reduced.src_port, DEFAULT_VIRT_DST_PORT);
        assert_eq!(feedback_decoded.reduced.dst_port, DEFAULT_VIRT_SRC_PORT);

        let retries = sender.handle_feedback(&feedback.bytes).unwrap();
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].rtp_sequence, lost.rtp_sequence);
        assert_ne!(retries[0].gre_sequence, lost.gre_sequence);
        assert!(retries[0].retry);

        let recovered = receiver.accept_packet(&retries[0].bytes).unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.payload, b"lost");
    }

    #[test]
    fn main_source_port_override_keeps_the_original_stream_through_rtp_wrap() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let flow = 42;
        let mut sender = MainSenderCore::new(flow, 64).with_ports(7000, 8000);
        sender.set_next_rtp_sequence(u32::from(u16::MAX) - 1);
        let mut receiver = MainReceiverCore::new(flow, "rust", NackMode::Range);
        let first = sender.send_payload(b"start", ntp, now);
        receiver.accept_packet(&first.bytes).unwrap();
        let mut send = |payload: &[u8], source_port| {
            sender.send_payload_with_rtp_sequence_and_source_port(
                payload,
                ntp,
                now,
                None,
                NonZeroU16::new(source_port),
                |meta, head, body| (meta, [head, body].concat()),
            )
        };
        let (lost, lost_wire) = send(b"first input", 1000);
        let (next, next_wire) = send(b"second input", 2000);
        assert_eq!(lost.rtp_sequence, u32::from(u16::MAX));
        assert_eq!(next.rtp_sequence, u32::from(u16::MAX) + 1);
        assert_eq!(
            ReducedPacket::decode(&lost_wire).unwrap().reduced.src_port,
            1000
        );
        assert_eq!(
            ReducedPacket::decode(&next_wire).unwrap().reduced.src_port,
            2000
        );
        receiver.accept_packet(&next_wire).unwrap();

        sender.set_ports(9000, 9100);
        let feedback = receiver.build_feedback();
        let repairs = sender.handle_feedback(&feedback.bytes).unwrap();
        assert_eq!(repairs.len(), 1);
        let repair = &repairs[0];
        let reduced = ReducedPacket::decode(&repair.bytes).unwrap();
        assert!(repair.retry);
        assert_ne!(repair.gre_sequence, lost.gre_sequence);
        assert_eq!(
            reduced.reduced,
            ReducedHeader {
                src_port: 1000,
                dst_port: 9100
            }
        );
        let (saved_rtp, saved_ntp, source_port) = sender
            .saved_rtp_with_source_port(lost.rtp_sequence)
            .unwrap();
        assert_eq!(saved_ntp, ntp);
        assert_eq!(source_port, NonZeroU16::new(1000));
        assert_eq!(
            RtpPacket::decode(saved_rtp).unwrap().payload,
            b"first input"
        );
        let recovered = receiver.accept_packet(&repair.bytes).unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.payload, b"first input");
    }

    #[test]
    fn main_source_port_override_retains_source_across_encrypted_alternate_egress() {
        let flow = 42;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(flow, 64);
        let mut original = sender.new_peer_state();
        original.set_ports(7000, 8000);
        let mut alternate = sender.new_peer_state();
        alternate.set_ports(7100, 8100);
        alternate.set_tx_key(PskKey::new(128, b"alternate").unwrap());
        let source_port = NonZeroU16::new(1000);
        let mut scratch = Vec::new();
        let sequence = sender.prepare_payload_with_rtp_sequence_and_source_port(
            b"original",
            ntp,
            now,
            None,
            source_port,
            |packet| {
                assert_eq!(packet.source_port_override(), source_port);
                packet
                    .send_with(&mut original, &mut scratch, |meta, head, body| {
                        let bytes = [head, body].concat();
                        let frame = ReducedPacket::decode(&bytes).unwrap();
                        assert_eq!(
                            frame.reduced,
                            ReducedHeader {
                                src_port: 1000,
                                dst_port: 8000
                            }
                        );
                        Ok::<_, ()>(meta.rtp_sequence)
                    })
                    .unwrap()
            },
        );
        sender.prepare_payload_with_rtp_sequence_and_source_port(
            b"other input",
            ntp,
            now,
            None,
            NonZeroU16::new(2000),
            |_| (),
        );
        let nack = crate::packet::rtcp::encode_nack_compound(
            NackMode::Range,
            flow,
            "receiver",
            &[sequence],
        );
        let repairs = sender
            .handle_reduced_feedback_routed_for_peer(
                &mut original,
                Some(&mut alternate),
                &nack,
                ntp,
                now,
            )
            .unwrap()
            .retries;
        assert_eq!(repairs.len(), 1);
        let repair = &repairs[0];
        let mut receiver = MainReceiverCore::new(flow, "rust", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"alternate").unwrap());
        let frame = receiver.decode_reduced(&repair.bytes).unwrap();
        assert_eq!(
            frame.reduced(),
            ReducedHeader {
                src_port: 1000,
                dst_port: 8100
            }
        );
        let rtp = RtpPacket::decode(frame.payload()).unwrap();
        assert_eq!(rtp.header.ssrc, flow | 1);
        assert_eq!(rtp.payload, b"original");
        assert_eq!(original.stats().retransmitted_packets, 1);
        assert_eq!(alternate.stats().retransmitted_packets, 0);
    }

    #[test]
    fn main_source_port_override_is_cleared_when_history_is_replaced() {
        let mut sender = MainSenderCore::new(42, 1).with_ports(7000, 8000);
        let now = Instant::now();
        sender.send_payload_with_rtp_sequence_and_source_port(
            b"old",
            1,
            now,
            Some(7),
            NonZeroU16::new(1000),
            |_, _, _| (),
        );
        sender.send_payload_with_rtp_sequence(b"new", 2, now, Some(7), |_, _, _| ());
        let (rtp, source_ntp, source_port) = sender.saved_rtp_with_source_port(7).unwrap();
        assert_eq!(source_port, None);
        assert_eq!(source_ntp, 2);
        assert_eq!(RtpPacket::decode(rtp).unwrap().payload, b"new");
    }

    #[test]
    fn main_profile_feedback_repairs_loss_after_rtp_sequence_wrap() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);
        sender.set_next_rtp_sequence(0xffff);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);

        let first = sender.send_payload(b"first", ntp, now);
        let lost = sender.send_payload(b"lost", ntp, now);
        let third = sender.send_payload(b"third", ntp, now);

        receiver.accept_packet(&first.bytes).unwrap();
        let observed = receiver.accept_packet(&third.bytes).unwrap();
        assert_eq!(observed.newly_missing, vec![0x1_0000]);

        let feedback = receiver.build_feedback();
        let retries = sender.handle_feedback(&feedback.bytes).unwrap();
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].rtp_sequence, lost.rtp_sequence);
        assert!(retries[0].retry);

        let recovered = receiver.accept_packet(&retries[0].bytes).unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.payload, b"lost");
    }

    #[test]
    fn main_bonded_nacks_group_on_the_selected_leg_across_rtp_wrap() {
        use crate::packet::rtcp::decode_nacks_from_compound;
        use crate::packet::rtp::{encode_packet, RtpHeader};

        let now = Instant::now();
        let flow = 42;
        let mut shared = MainReceiverCore::new(flow, "bond", NackMode::Range)
            .with_recovery_tuning(RecoveryTuning::librist_like());
        let mut first = shared.fresh_session();
        let mut second = shared.fresh_session();
        first.set_cname("first leg");
        second.set_cname("second leg");
        let first_ports = ReducedHeader {
            src_port: 8000,
            dst_port: 8002,
        };
        let second_ports = ReducedHeader {
            src_port: 8004,
            dst_port: 8006,
        };
        let base = 65_434_u32;
        for (sequence, ports, leg) in [
            (base - 1, second_ports, &mut second),
            (base, first_ports, &mut first),
        ] {
            let rtp = encode_packet(RtpHeader::new_mpegts(sequence as u16, 10, flow), b"media");
            shared
                .accept_reduced_with_leg(ports, &rtp, now, Some(leg))
                .unwrap();
        }
        let rtp = encode_packet(RtpHeader::new_mpegts((base + 401) as u16, 11, flow), b"gap");
        shared
            .accept_reduced_with_leg(first_ports, &rtp, now, Some(&mut first))
            .unwrap();

        let assert_cname = |payload: &[u8], expected: &str| {
            let cname =
                decode_compound(payload)
                    .unwrap()
                    .into_iter()
                    .find_map(|packet| match packet {
                        RtcpPacket::SourceDescription { ssrc, cname } if ssrc == flow => {
                            Some(cname)
                        }
                        _ => None,
                    });
            assert_eq!(cname.as_deref(), Some(expected));
        };
        let manual = shared.build_bonded_feedback(&mut first);
        let reduced = ReducedPacket::decode(&manual.bytes).unwrap();
        assert_eq!(reduced.reduced, reply_reduced(Some(first_ports)));
        assert_cname(reduced.payload, "first leg");

        let mut groups = Vec::new();
        assert_eq!(
            shared.poll_bonded_nacks_for_flow(
                flow,
                now + Duration::from_millis(50),
                0,
                &mut second,
                |packet| {
                    let reduced = ReducedPacket::decode(&packet.bytes).unwrap();
                    assert_eq!(reduced.reduced, reply_reduced(Some(second_ports)));
                    assert_eq!(packet.gre_sequence, groups.len() as u32);
                    assert_cname(reduced.payload, "second leg");
                    groups.push(decode_nacks_from_compound(reduced.payload).unwrap());
                    true
                }
            ),
            3
        );
        let expected = (base + 1..=base + 400)
            .map(|sequence| u32::from(sequence as u16))
            .collect::<Vec<_>>();
        assert_eq!(groups, expected.chunks(199).collect::<Vec<_>>());
        assert_eq!(shared.stats().nack_entries_sent, 400);
    }

    #[test]
    fn main_profile_recovers_sustained_periodic_loss() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 256);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let mut lost_sequences = Vec::new();

        for index in 0..200u32 {
            let payload = index.to_be_bytes();
            let packet = sender.send_payload(&payload, ntp, now);
            if index % 10 == 3 {
                lost_sequences.push(packet.rtp_sequence);
            } else {
                receiver.accept_packet(&packet.bytes).unwrap();
            }
        }

        assert_eq!(receiver.missing_sequences(), lost_sequences);

        let feedback = receiver.build_feedback();
        let retries = sender.handle_feedback(&feedback.bytes).unwrap();
        assert_eq!(retries.len(), lost_sequences.len());

        for retry in retries {
            let recovered = receiver.accept_packet(&retry.bytes).unwrap();
            assert!(recovered.recovered);
        }

        assert!(receiver.missing_sequences().is_empty());
        assert_eq!(
            receiver.stats().recovered_packets,
            lost_sequences.len() as u64
        );
    }

    #[test]
    fn main_poll_rtcp_all_sends_every_due_nack_packet_per_flow_in_flow_order() {
        let start = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver = MainReceiverCore::new(0x10, "rust", NackMode::Range)
            .with_recovery_tuning(RecoveryTuning {
                measure_rtt: false,
                ..RecoveryTuning::librist_like()
            });
        let mut senders =
            [0x30_u32, 0x10, 0x20].map(|ssrc| (ssrc, MainSenderCore::new(ssrc, 4096)));
        for (_, sender) in &mut senders {
            for index in 0..=1_000_u32 {
                let packet = sender.send_payload(&index.to_be_bytes(), ntp, start);
                if index % 2 == 0 {
                    receiver.accept_packet(&packet.bytes).unwrap();
                }
            }
        }
        assert_eq!(receiver.flow_ids(), vec![0x10, 0x20, 0x30]);
        // Every hole was detected after `start`: none is due yet.
        let now = start;
        assert!(receiver.poll_rtcp_all(now, ntp).is_empty());
        let due = receiver.poll_rtcp_all(Instant::now() + Duration::from_millis(20), ntp);
        // 500 isolated holes per flow: 3 packets of at most 200 records each.
        let flows = due.iter().map(|(flow_id, _)| *flow_id).collect::<Vec<_>>();
        assert_eq!(
            flows,
            vec![0x10, 0x10, 0x10, 0x20, 0x20, 0x20, 0x30, 0x30, 0x30]
        );
        for (ssrc, sender) in &mut senders {
            let mut retries = 0;
            let mut first = None;
            for (_, feedback) in due.iter().filter(|(flow_id, _)| flow_id == ssrc) {
                let packets = sender.handle_feedback(&feedback.bytes).unwrap();
                first.get_or_insert(packets[0].rtp_sequence);
                retries += packets.len();
            }
            assert_eq!(retries, 500, "flow {ssrc:#x}");
            assert_eq!(first, Some(1), "oldest hole first");
            let stats = receiver.stats_for_flow(*ssrc).unwrap();
            assert_eq!(stats.nack_packets, 3);
            assert_eq!(stats.nack_entries_sent, 500);
        }
    }

    #[test]
    fn main_poll_rtcp_all_with_stops_at_a_refused_send_and_keeps_holes_due() {
        let start = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver = MainReceiverCore::new(0x10, "rust", NackMode::Range)
            .with_recovery_tuning(RecoveryTuning {
                measure_rtt: false,
                ..RecoveryTuning::librist_like()
            });
        for ssrc in [0x10_u32, 0x20] {
            let mut sender = MainSenderCore::new(ssrc, 4096);
            for index in 0..=1_000_u32 {
                let packet = sender.send_payload(&index.to_be_bytes(), ntp, start);
                if index % 2 == 0 {
                    receiver.accept_packet(&packet.bytes).unwrap();
                }
            }
        }
        let now = start;
        assert!(receiver.poll_rtcp_all(now, ntp).is_empty());
        let first_poll = Instant::now() + Duration::from_millis(20);
        // Accept the first packet of flow 0x10, refuse the second.
        let mut offered = Vec::new();
        let accepted = receiver.poll_rtcp_all_with(first_poll, ntp, |flow_id, _| {
            offered.push(flow_id);
            offered.len() == 1
        });
        assert_eq!(accepted, 1);
        assert_eq!(offered, vec![0x10, 0x10], "nothing offered after a refusal");
        let stats = receiver.stats_for_flow(0x10).unwrap();
        assert_eq!(stats.nack_packets, 1);
        assert_eq!(stats.nack_entries_sent, 200);
        assert_eq!(stats.nack_entries_deferred, 300);
        assert_eq!(receiver.stats_for_flow(0x20).unwrap().nack_packets, 0);

        // The next poll requests the refused holes and the untouched flow.
        let due = receiver.poll_rtcp_all(first_poll + Duration::from_millis(20), ntp);
        let flows = due.iter().map(|(flow_id, _)| *flow_id).collect::<Vec<_>>();
        assert_eq!(flows, vec![0x10, 0x10, 0x10, 0x20, 0x20, 0x20]);
        assert_eq!(
            receiver.stats_for_flow(0x10).unwrap().nack_entries_sent,
            200 + 500
        );
        assert_eq!(
            receiver.stats_for_flow(0x20).unwrap().nack_entries_sent,
            500
        );
    }

    #[test]
    fn main_profile_normalizes_librist_retry_ssrc_bit() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let reduced = ReducedHeader {
            src_port: DEFAULT_VIRT_SRC_PORT,
            dst_port: DEFAULT_VIRT_DST_PORT,
        };

        let first = sender.prepare_payload(b"first", ntp, now);
        let lost = sender.prepare_payload(b"lost", ntp, now);
        let third = sender.prepare_payload(b"third", ntp, now);

        receiver.accept_reduced(reduced, &first.bytes).unwrap();
        let observed = receiver.accept_reduced(reduced, &third.bytes).unwrap();
        assert_eq!(observed.newly_missing, vec![1]);

        let mut retry = lost.bytes.clone();
        retry[11] |= 1;
        let recovered = receiver.accept_reduced(reduced, &retry).unwrap();

        assert!(recovered.recovered);
        assert_eq!(recovered.payload, b"lost");
        assert!(receiver.missing_sequences().is_empty());
        assert_eq!(receiver.stats().recovered_packets, 1);
    }

    #[test]
    fn main_sender_answers_echo_request_through_reduced_gre() {
        let now = Instant::now();
        let request_ntp = ntp_from_unix_duration(Duration::from_secs(9));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);
        let mut request = Vec::new();
        crate::packet::rtcp::encode_empty_receiver_report(0x1122_3344, &mut request);
        crate::packet::rtcp::encode_echo(
            Echo {
                ssrc: 0x1122_3344,
                ntp_timestamp: request_ntp,
                kind: EchoKind::Request,
            },
            &mut request,
        );
        let reduced = ReducedHeader {
            src_port: DEFAULT_VIRT_DST_PORT,
            dst_port: DEFAULT_VIRT_SRC_PORT,
        };
        let outcome = sender
            .handle_reduced_feedback_outcome(reduced, &request, request_ntp, now)
            .unwrap();
        assert!(outcome.retries.is_empty());
        assert_eq!(outcome.responses.len(), 1);
        let decoded = ReducedPacket::decode(&outcome.responses[0].bytes).unwrap();
        assert_eq!(decoded.reduced.src_port, DEFAULT_VIRT_SRC_PORT);
        assert!(decode_compound(decoded.payload)
            .unwrap()
            .contains(&RtcpPacket::Echo(Echo {
                ssrc: 0x1122_3344,
                ntp_timestamp: request_ntp,
                kind: EchoKind::Response { delay: 0 },
            })));
    }

    #[test]
    fn main_duplicate_repairs_are_wrapped_and_marked() {
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let first = sender.send_payload(b"first", ntp, t);
        let _lost = sender.send_payload(b"lost", ntp, t);
        let third = sender.send_payload(b"third", ntp, t);
        receiver.accept_packet(&first.bytes).unwrap();
        receiver.accept_packet(&third.bytes).unwrap();
        // The first packet goes out twice: the copy is wrapped and marked,
        // and a receiver that has the original drops it.
        assert_eq!(sender.next_repair_at(), Some(t + Duration::from_millis(1)));
        let startup = sender.poll_repairs(t + Duration::from_millis(1));
        assert_eq!(startup.len(), 1);
        assert!(startup[0].retry);
        assert!(receiver.accept_packet(&startup[0].bytes).unwrap().duplicate);
        let feedback = receiver.build_feedback();
        let reduced = ReducedHeader {
            src_port: DEFAULT_VIRT_DST_PORT,
            dst_port: DEFAULT_VIRT_SRC_PORT,
        };
        let payload = ReducedPacket::decode(&feedback.bytes)
            .unwrap()
            .payload
            .to_vec();
        for at in [t, t + Duration::from_millis(10)] {
            let outcome = sender
                .handle_reduced_feedback_outcome(reduced, &payload, ntp, at)
                .unwrap();
            assert_eq!(outcome.retries.len(), 1);
        }
        let due = sender.next_repair_at().unwrap();
        let copies = sender.poll_repairs(due);
        assert_eq!(copies.len(), 1);
        assert!(copies[0].retry);
        let decoded = ReducedPacket::decode(&copies[0].bytes).unwrap();
        assert_eq!(
            RtpPacket::decode(decoded.payload).unwrap().header.ssrc,
            0x1122_3345
        );
        let recovered = receiver.accept_packet(&copies[0].bytes).unwrap();
        assert!(recovered.recovered);
    }

    #[test]
    fn main_retransmission_carries_the_retry_bit_and_round_trips() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);

        let first = sender.send_payload(b"first", ntp, now);
        let _lost = sender.send_payload(b"lost", ntp, now);
        let third = sender.send_payload(b"third", ntp, now);
        receiver.accept_packet(&first.bytes).unwrap();
        receiver.accept_packet(&third.bytes).unwrap();

        let feedback = receiver.build_feedback();
        let retries = sender.handle_feedback(&feedback.bytes).unwrap();
        assert_eq!(retries.len(), 1);
        let decoded = ReducedPacket::decode(&retries[0].bytes).unwrap();
        let rtp = RtpPacket::decode(decoded.payload).unwrap();
        assert_eq!(rtp.header.ssrc, 0x1122_3345, "retries are marked SSRC | 1");

        let recovered = receiver.accept_packet(&retries[0].bytes).unwrap();
        assert!(recovered.recovered);
        assert_eq!(receiver.flow_ids(), vec![0x1122_3344]);
        assert_eq!(receiver.stats().retry_packets_received, 1);
    }

    #[test]
    fn main_profile_preserves_npd_through_gre() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64).with_null_packet_suppression(true);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);

        let mut payload = Vec::new();
        payload.extend_from_slice(&ts_packet(0x0100, b"first"));
        payload.extend_from_slice(&ts_packet(TS_NULL_PID, b""));
        payload.extend_from_slice(&ts_packet(0x0101, b"third"));

        let packet = sender.send_payload(&payload, ntp, now);
        let reduced = ReducedPacket::decode(&packet.bytes).unwrap();
        let rtp = RtpPacket::decode(reduced.payload).unwrap();
        assert!(rtp.extension.is_some());
        assert_eq!(rtp.payload.len(), TS_PACKET_SIZE * 2);

        let received = receiver.accept_packet(&packet.bytes).unwrap();
        assert_eq!(received.payload, payload);
    }

    #[test]
    fn sender_control_packets_share_gre_sequence_space() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);

        let data = sender.send_payload(b"payload", ntp, now);
        let keepalive = sender.build_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]));
        let negotiation = sender.build_buffer_negotiation(BufferNegotiation::session(1000, 250));

        assert_eq!(data.gre_sequence, 0);
        assert_eq!(keepalive.gre_sequence, 1);
        assert_eq!(negotiation.gre_sequence, 2);

        let decoded_keepalive = KeepalivePacket::decode(&keepalive.bytes).unwrap();
        assert_eq!(
            decoded_keepalive.gre.protocol_type,
            GRE_PROTOCOL_TYPE_KEEPALIVE
        );
        assert_eq!(decoded_keepalive.gre.sequence, Some(1));
        assert_eq!(decoded_keepalive.gre.version, 1);
        assert_eq!(decoded_keepalive.keepalive.mac, [1, 2, 3, 4, 5, 6]);
        assert_eq!(
            decoded_keepalive.keepalive.capabilities1 & KEEPALIVE_CAP1_NULL_PACKET_DELETION,
            KEEPALIVE_CAP1_NULL_PACKET_DELETION
        );
        assert_eq!(
            decoded_keepalive.keepalive.capabilities2 & KEEPALIVE_CAP2_REDUCED_OVERHEAD,
            KEEPALIVE_CAP2_REDUCED_OVERHEAD
        );

        let decoded_negotiation = BufferNegotiationPacket::decode(&negotiation.bytes).unwrap();
        assert_eq!(decoded_negotiation.gre.sequence, Some(2));
        assert_eq!(decoded_negotiation.negotiation.sender_max_buffer_ms, 1000);
        assert_eq!(
            decoded_negotiation.negotiation.receiver_current_buffer_ms,
            250
        );
    }

    #[test]
    fn sender_gre_negotiation_only_upgrades_the_version() {
        let mut sender = MainSenderCore::new(0x1122_3344, 64);

        sender.upgrade_gre_version(2);
        sender.upgrade_gre_version(1);

        let keepalive = sender.build_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]));
        let decoded = KeepalivePacket::decode(&keepalive.bytes).unwrap();
        assert_eq!(decoded.gre.version, 2);
    }

    #[test]
    fn sender_polls_scheduled_rtcp_over_reduced_gre() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64);

        assert_eq!(sender.poll_rtcp(now, ntp), None);
        let control = sender.poll_rtcp(now + Duration::from_secs(1), ntp).unwrap();

        assert_eq!(control.gre_sequence, 0);
        let reduced = ReducedPacket::decode(&control.bytes).unwrap();
        assert_eq!(reduced.reduced.src_port, DEFAULT_VIRT_SRC_PORT);
        assert_eq!(reduced.reduced.dst_port, DEFAULT_VIRT_DST_PORT);
        assert_eq!(
            decode_compound(reduced.payload).unwrap(),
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

    #[test]
    fn receiver_accepts_main_control_packets() {
        let mut sender = MainSenderCore::new(0x1122_3344, 64);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let keepalive = sender.build_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]));
        let negotiation = sender.build_buffer_negotiation(BufferNegotiation::session(1000, 250));

        let keepalive = receiver.accept_keepalive(&keepalive.bytes).unwrap();
        assert!(keepalive.keepalive.supports_null_packet_deletion());
        let negotiation = receiver
            .accept_buffer_negotiation(&negotiation.bytes)
            .unwrap();
        assert_eq!(negotiation.negotiation.receiver_current_buffer_ms, 250);
    }

    #[test]
    fn main_profile_encrypts_and_decrypts_control_packets() {
        let sender_tx = PskKey::new(256, b"secret").unwrap();
        let receiver_rx = PskKey::receiver(256, b"secret").unwrap();
        let mut sender = MainSenderCore::new(0x1122_3344, 64).with_tx_key(sender_tx);
        let mut receiver =
            MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range).with_rx_key(receiver_rx);

        let keepalive = sender.build_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]));
        let keepalive_header = GreHeader::decode(&keepalive.bytes).unwrap().0;
        assert!(keepalive_header.key.is_some());
        assert!(KeepalivePacket::decode(&keepalive.bytes).is_err());
        let keepalive = receiver.accept_keepalive(&keepalive.bytes).unwrap();
        assert_eq!(keepalive.keepalive.mac, [1, 2, 3, 4, 5, 6]);
        assert!(keepalive.keepalive.supports_reduced_overhead());

        let negotiation = sender.build_buffer_negotiation(BufferNegotiation::session(1000, 250));
        let negotiation_header = GreHeader::decode(&negotiation.bytes).unwrap().0;
        assert!(negotiation_header.key.is_some());
        assert!(BufferNegotiationPacket::decode(&negotiation.bytes).is_err());
        let negotiation = receiver
            .accept_buffer_negotiation(&negotiation.bytes)
            .unwrap();
        assert_eq!(negotiation.negotiation.sender_max_buffer_ms, 1000);
        assert_eq!(negotiation.negotiation.receiver_current_buffer_ms, 250);
    }

    #[test]
    fn main_profile_sends_eapol_control_packets_in_clear() {
        let sender_tx = PskKey::new(256, b"secret").unwrap();
        let receiver_rx = PskKey::receiver(256, b"secret").unwrap();
        let mut sender = MainSenderCore::new(0x1122_3344, 64).with_tx_key(sender_tx);
        let mut receiver =
            MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range).with_rx_key(receiver_rx);
        let frame =
            EapolFrame::eap(EAPOL_VERSION_3, &EapPacket::identity_response(3, b"rist")).unwrap();

        let packet = sender.build_eapol(&frame).unwrap();
        let header = GreHeader::decode(&packet.bytes).unwrap().0;
        assert_eq!(
            header.protocol_type,
            crate::packet::gre::GRE_PROTOCOL_TYPE_EAPOL
        );
        assert!(header.key.is_none());

        let accepted = receiver.accept_eapol(&packet.bytes).unwrap();
        assert_eq!(accepted.eap_packet().unwrap().data, b"rist");
    }

    #[test]
    fn main_profile_encrypts_and_decrypts_payload() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let tx_key = PskKey::new(256, b"secret").unwrap();
        let rx_key = PskKey::receiver(256, b"secret").unwrap();
        let mut sender = MainSenderCore::new(0x1122_3344, 64).with_tx_key(tx_key);
        let mut receiver =
            MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range).with_rx_key(rx_key);

        let packet = sender.send_payload(b"payload", ntp, now);
        assert!(GreHeader::decode(&packet.bytes).unwrap().0.key.is_some());
        assert!(ReducedPacket::decode(&packet.bytes).is_err());

        let received = receiver.accept_packet(&packet.bytes).unwrap();
        assert_eq!(received.payload, b"payload");
    }

    #[test]
    fn main_profile_recovers_over_encrypted_feedback() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let sender_tx = PskKey::new(256, b"secret").unwrap();
        let sender_rx = PskKey::receiver(256, b"secret").unwrap();
        let receiver_tx = PskKey::new(256, b"secret").unwrap();
        let receiver_rx = PskKey::receiver(256, b"secret").unwrap();
        let mut sender = MainSenderCore::new(0x1122_3344, 64)
            .with_tx_key(sender_tx)
            .with_rx_key(sender_rx);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_tx_key(receiver_tx)
            .with_rx_key(receiver_rx);

        let first = sender.send_payload(b"first", ntp, now);
        let lost = sender.send_payload(b"lost", ntp, now);
        let third = sender.send_payload(b"third", ntp, now);

        receiver.accept_packet(&first.bytes).unwrap();
        let observed = receiver.accept_packet(&third.bytes).unwrap();
        assert_eq!(observed.newly_missing, vec![1]);

        let feedback = receiver.build_feedback();
        assert_eq!(&feedback.bytes[..4], &[0x30, 0x48, 0x88, 0xb6]);
        let retries = sender.handle_feedback(&feedback.bytes).unwrap();
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].rtp_sequence, lost.rtp_sequence);

        let recovered = receiver.accept_packet(&retries[0].bytes).unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.payload, b"lost");
    }

    /// A Main receiver with a key drops clear data, RTCP, keepalives and
    /// buffer negotiation on every entry point, counts them, delivers
    /// nothing, and still takes EAPOL in clear.
    #[test]
    fn keyed_main_receiver_drops_clear_packets_on_every_entry_point() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut clear_sender = MainSenderCore::new(0x1122_3344, 64);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());

        // The first poll arms the report timer.
        assert_eq!(clear_sender.poll_rtcp(now, ntp), None);
        let rtcp = clear_sender
            .poll_rtcp(now + Duration::from_secs(1), ntp)
            .unwrap();
        let data = clear_sender.send_payload(b"clear", ntp, now + Duration::from_secs(1));
        let keepalive =
            clear_sender.build_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]));
        let negotiation =
            clear_sender.build_buffer_negotiation(BufferNegotiation::session(1000, 0));

        let clear = crate::Error::ClearPacketWithPsk;
        assert_eq!(receiver.accept_packet(&data.bytes).unwrap_err(), clear);
        assert_eq!(receiver.decode_datagram(&data.bytes).unwrap_err(), clear);
        assert_eq!(receiver.handle_rtcp(&rtcp.bytes, ntp).unwrap_err(), clear);
        assert_eq!(receiver.decode_datagram(&rtcp.bytes).unwrap_err(), clear);
        assert_eq!(
            receiver.accept_keepalive(&keepalive.bytes).unwrap_err(),
            clear
        );
        assert_eq!(
            receiver.decode_datagram(&keepalive.bytes).unwrap_err(),
            clear
        );
        assert_eq!(
            receiver
                .accept_buffer_negotiation(&negotiation.bytes)
                .unwrap_err(),
            clear
        );
        assert_eq!(
            receiver.screen_clear_datagram(&data.bytes).unwrap_err(),
            clear
        );

        let stats = receiver.stats();
        assert_eq!(stats.clear_packets_dropped, 8);
        assert_eq!(stats.received_packets, 0);
        assert_eq!(stats.decrypt_rejected, 0);
        assert_eq!(receiver.flow_count(), 1);

        let frame =
            EapolFrame::eap(EAPOL_VERSION_3, &EapPacket::identity_response(3, b"rist")).unwrap();
        let eapol = clear_sender.build_eapol(&frame).unwrap();
        receiver.screen_clear_datagram(&eapol.bytes).unwrap();
        assert!(matches!(
            receiver.decode_datagram(&eapol.bytes).unwrap(),
            MainPacket::Eapol(_)
        ));
        assert_eq!(receiver.accept_eapol(&eapol.bytes).unwrap(), frame);
        assert_eq!(receiver.stats().clear_packets_dropped, 8);

        // A fresh session for a new source starts its counters at zero.
        assert_eq!(receiver.fresh_session().stats().clear_packets_dropped, 0);
    }

    /// A keyed receive session is proven only by checked data or RTCP: a
    /// forged keepalive from a host with no key (which decrypts to
    /// something that passes the keepalive check every time) and the
    /// peer's own keepalives leave it unproven.
    #[test]
    fn keyed_receive_session_is_proven_only_by_data_or_rtcp() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let template = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        assert!(MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range).rx_peer_proven());

        // GRE K and S, keepalive protocol, a fixed nonce, eight junk bytes.
        let mut forged = vec![0x30, 0x00, 0x88, 0xb5, 0x0b, 0xad, 0x00, 0x01];
        forged.extend_from_slice(&7u32.to_be_bytes());
        forged.extend_from_slice(&[0x5a; 8]);
        let mut attacker = template.fresh_session();
        for _ in 0..100 {
            assert!(matches!(
                attacker.decode_datagram(&forged).unwrap(),
                MainPacket::Keepalive(_)
            ));
        }
        assert!(!attacker.rx_peer_proven());

        let mut sender =
            MainSenderCore::new(0x1122_3344, 64).with_tx_key(PskKey::new(128, b"secret").unwrap());
        let mut session = template.fresh_session();
        let keepalive = sender.build_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]));
        let negotiation = sender.build_buffer_negotiation(BufferNegotiation::session(1000, 0));
        assert!(matches!(
            session.decode_datagram(&keepalive.bytes).unwrap(),
            MainPacket::Keepalive(_)
        ));
        assert!(matches!(
            session.decode_datagram(&negotiation.bytes).unwrap(),
            MainPacket::BufferNegotiation(_)
        ));
        assert!(!session.rx_peer_proven());
        let data = sender.send_payload(b"payload", ntp, now);
        assert!(matches!(
            session.decode_datagram(&data.bytes).unwrap(),
            MainPacket::Reduced(_)
        ));
        assert!(session.rx_peer_proven());

        // RTCP proves a session as well.
        let mut rtcp_session = template.fresh_session();
        assert_eq!(sender.poll_rtcp(now, ntp), None);
        let rtcp = sender.poll_rtcp(now + Duration::from_secs(1), ntp).unwrap();
        rtcp_session.decode_datagram(&rtcp.bytes).unwrap();
        assert!(rtcp_session.rx_peer_proven());
    }

    /// A keyed Main sender takes no clear feedback: a clear NACK is
    /// dropped and counted, and nothing is retransmitted for it.
    #[test]
    fn keyed_main_sender_drops_clear_feedback() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64)
            .with_tx_key(PskKey::new(128, b"secret").unwrap())
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let mut clear_receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let first = sender.send_payload(b"first", ntp, now);
        let _lost = sender.send_payload(b"lost", ntp, now);
        let third = sender.send_payload(b"third", ntp, now);
        clear_receiver.accept_packet(&first.bytes).unwrap();
        clear_receiver.accept_packet(&third.bytes).unwrap();
        // A NACK with the same content, sent clear.
        let nack =
            crate::packet::rtcp::encode_nack_compound(NackMode::Range, 0x1122_3344, "rust", &[1]);
        let clear_nack = crate::packet::gre::encode_reduced_payload(
            1,
            0,
            ReducedHeader {
                src_port: DEFAULT_VIRT_DST_PORT,
                dst_port: DEFAULT_VIRT_SRC_PORT,
            },
            &nack,
        );
        assert_eq!(
            sender.handle_feedback(&clear_nack).unwrap_err(),
            crate::Error::ClearPacketWithPsk
        );
        assert_eq!(
            sender.decode_datagram(&clear_nack).unwrap_err(),
            crate::Error::ClearPacketWithPsk
        );
        let stats = sender.stats();
        assert_eq!(stats.clear_packets_dropped, 2);
        assert_eq!(stats.retransmitted_packets, 0);

        let mut peer = sender.new_peer_state();
        assert_eq!(
            sender
                .handle_feedback_for_peer(&mut peer, &clear_nack)
                .unwrap_err(),
            crate::Error::ClearPacketWithPsk
        );
        assert_eq!(peer.stats().clear_packets_dropped, 1);
    }

    #[test]
    fn buffer_offer_adapts_by_flow_and_preserves_an_open_gap() {
        let start = Instant::now();
        let sample = start + Duration::from_secs(1);
        let flow = 42;
        let mut sender = MainSenderCore::new(flow, 64);
        sender.set_next_rtp_sequence(5000);
        let mut receiver = MainReceiverCore::new(flow, "receiver", NackMode::Range);
        receiver.set_recovery_config(
            RecoveryConfig {
                length_min: Duration::from_millis(80),
                length_max: Duration::from_millis(350),
                ..RecoveryConfig::default()
            },
            CongestionControlMode::default(),
        );
        receiver.accept_sender_buffer_offer(300, start);
        receiver.accept_sender_buffer_offer(300, sample - Duration::from_millis(10));
        assert_eq!(receiver.next_buffer_adjustment(), Some(sample));
        assert!(!receiver.poll_buffer_negotiation(sample, 7, None, |_| panic!("no media")));

        let second = sample + Duration::from_secs(1);
        let arrived = second - Duration::from_millis(10);
        for index in 0..3 {
            let packet = sender.send_payload(b"sample", 0, arrived);
            if index != 1 {
                let packet = ReducedPacket::decode(&packet.bytes).unwrap();
                receiver
                    .accept_reduced_at(packet.reduced, packet.payload, arrived)
                    .unwrap();
            }
        }

        assert!(receiver.poll_buffer_negotiation(second, 7, None, |packet| {
            let report = BufferNegotiationPacket::decode(&packet.bytes).unwrap();
            assert_eq!(report.negotiation, BufferNegotiation::session(0, 165));
            true
        }));
        assert_eq!(
            receiver.adaptive_flow_buffer(flow),
            Some(Duration::from_millis(165))
        );
        assert_eq!(receiver.missing_sequences(), [5001]);

        receiver.accept_sender_buffer_offer(70, second);
        assert_eq!(receiver.adaptive_flow_buffer(flow), None);
        assert_eq!(
            receiver.bonded_flow_buffer(flow),
            Some(Duration::from_millis(215))
        );
        assert_eq!(receiver.missing_sequences(), [5001]);
    }

    #[test]
    fn advanced_direct_retains_a_logical_flow_across_a_reused_wire_sequence() {
        let now = Instant::now();
        let flow_id = 42;
        let old_ssrc = 76;
        let new_ssrc = 84;
        let mut receiver = MainReceiverCore::new(flow_id, "receiver", NackMode::Range);
        receiver.set_max_flows(1).unwrap();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let report = SenderReport {
            ssrc: flow_id,
            ntp_timestamp: ntp,
            rtp_timestamp: 90_000,
            sender_packets: 2,
            sender_bytes: 8,
        };
        let mut rtcp = Vec::new();
        crate::packet::rtcp::encode_sender_report(report, &mut rtcp);
        crate::packet::rtcp::encode_echo(
            Echo {
                ssrc: flow_id,
                ntp_timestamp: ntp - (1 << 26),
                kind: EchoKind::Response { delay: 0 },
            },
            &mut rtcp,
        );
        receiver
            .handle_reduced_rtcp(
                ReducedHeader {
                    src_port: 9000,
                    dst_port: 9001,
                },
                &rtcp,
                ntp,
            )
            .unwrap();
        let rtt = receiver.stats_for_flow(flow_id).unwrap().rtt_micros;
        assert!(rtt.is_some());
        let buffer = Duration::from_millis(300);
        receiver.set_bonded_flow_buffer(flow_id, Some(buffer), now);

        let accept = |receiver: &mut MainReceiverCore, header: AdvancedHeader, wire_replaced| {
            receiver
                .accept_advanced_for_flow_with_leg(
                    header,
                    flow_id,
                    b"data".to_vec(),
                    now,
                    None,
                    wire_replaced,
                )
                .unwrap()
        };
        for sequence in [40_000, 40_002] {
            let (packet, rollback) = accept(
                &mut receiver,
                AdvancedHeader::direct(sequence, sequence, old_ssrc),
                false,
            );
            assert!(!packet.duplicate);
            assert!(!rollback);
        }
        assert_eq!(
            receiver.missing_sequences_for_flow(flow_id).unwrap(),
            [40_001]
        );
        let (restarted, rollback) = accept(
            &mut receiver,
            AdvancedHeader::direct(40_000, 41_000, new_ssrc),
            true,
        );
        assert!(rollback);
        assert!(!restarted.duplicate);
        assert!(restarted.newly_missing.is_empty());
        assert_eq!(restarted.sequence, 40_000);
        assert!(receiver
            .missing_sequences_for_flow(flow_id)
            .unwrap()
            .is_empty());
        let (next, rollback) = accept(
            &mut receiver,
            AdvancedHeader::direct(40_001, 41_001, new_ssrc),
            false,
        );
        assert!(!rollback);
        assert!(!next.duplicate);
        assert!(next.newly_missing.is_empty());

        let (low_sequence, rollback) = accept(
            &mut receiver,
            AdvancedHeader::direct(5, 42_000, old_ssrc),
            true,
        );
        assert!(rollback);
        assert!(low_sequence.newly_missing.is_empty());
        assert_eq!(receiver.flow_ids(), [flow_id]);
        assert_eq!(receiver.sender_report_for_flow(flow_id), Some(report));
        assert_eq!(receiver.bonded_flow_buffer(flow_id), Some(buffer));
        let stats = receiver.stats_for_flow(flow_id).unwrap();
        assert_eq!(stats.rtt_micros, rtt);
        assert_eq!(stats.received_packets, 5);
        assert_eq!(stats.duplicate_packets, 0);
        assert_eq!(stats.holes_reset, 1);
        let feedback = receiver.build_feedback();
        let packet = receiver.decode_reduced(&feedback.bytes).unwrap();
        let RtcpPacket::ReceiverReport(report) = decode_compound(packet.payload()).unwrap()[0]
        else {
            panic!("missing receiver report");
        };
        assert_eq!(report.highest_sequence, 5);
        assert_eq!(report.cumulative_packet_loss, 1);
    }

    #[test]
    fn advanced_direct_wire_replacement_retains_holes_through_forward_sequence_wrap() {
        let mut receiver = MainReceiverCore::new(42, "receiver", NackMode::Range);
        let now = Instant::now();
        for (sequence, ssrc, replacement, duplicate) in [
            (u32::MAX - 3, 76, false, false),
            (u32::MAX - 1, 76, false, false),
            (u32::MAX, 84, true, false),
            (0, 88, true, false),
            (0, 90, true, true),
            (2, 92, true, false),
        ] {
            let (received, rollback) = receiver
                .accept_advanced_for_flow_with_leg(
                    AdvancedHeader::direct(sequence, 0, ssrc),
                    42,
                    b"data".to_vec(),
                    now,
                    None,
                    replacement,
                )
                .unwrap();
            assert_eq!(received.sequence, sequence);
            assert_eq!(received.duplicate, duplicate);
            assert!(!rollback);
        }
        assert_eq!(receiver.missing_sequences(), [u32::MAX - 2, 1]);
        assert_eq!(receiver.stats().holes_reset, 0);
    }

    #[test]
    fn advanced_direct_wire_replacement_capacity_failure_preserves_shared_recovery() {
        let mut receiver = MainReceiverCore::new(42, "receiver", NackMode::Range);
        let mut full_leg = MainReceiverCore::new(44, "receiver", NackMode::Range);
        full_leg.set_max_flows(1).unwrap();
        let now = Instant::now();
        for sequence in [100, 102] {
            receiver
                .accept_advanced_for_flow_with_leg(
                    AdvancedHeader::direct(sequence, sequence, 76),
                    42,
                    b"data".to_vec(),
                    now,
                    None,
                    false,
                )
                .unwrap();
        }
        let nack_at = receiver.next_bonded_nack_at();
        let rejected = receiver.accept_advanced_for_flow_with_leg(
            AdvancedHeader::direct(5, 200, 84),
            42,
            b"restarted".to_vec(),
            now,
            Some(&mut full_leg),
            true,
        );
        assert_eq!(
            rejected.unwrap_err(),
            crate::Error::MainFlowCapacityExceeded { maximum: 1 }
        );
        assert_eq!(receiver.flow_ids(), [42]);
        assert_eq!(full_leg.flow_ids(), [44]);
        assert_eq!(receiver.missing_sequences(), [101]);
        assert_eq!(receiver.stats().holes_reset, 0);
        assert_eq!(receiver.next_bonded_nack_at(), nack_at);
    }

    #[test]
    fn advanced_direct_aliased_feedback_targets_the_wire_media_ssrc() {
        let now = Instant::now();
        let flow_id = 42;
        let media_ssrc = 76;
        let control_ssrc = 88;
        let mut receiver = MainReceiverCore::new(flow_id, "receiver", NackMode::Range);
        for sequence in [100, 102] {
            receiver
                .accept_advanced_for_flow_with_leg(
                    AdvancedHeader::direct(sequence, sequence, media_ssrc),
                    flow_id,
                    b"data".to_vec(),
                    now,
                    None,
                    false,
                )
                .unwrap();
        }
        let mut control_sequence = 70;
        let mut advanced_feedback = Vec::new();
        receiver.poll_feedback_for_peer_with_media_ssrcs(
            now + Duration::from_millis(50),
            0,
            |flow| (flow == flow_id).then_some(media_ssrc),
            (control_ssrc, &mut control_sequence),
            |feedback| {
                if AdvancedPacket::decode(&feedback.bytes).is_ok() {
                    advanced_feedback.push(feedback);
                }
                true
            },
        );
        assert_eq!(advanced_feedback.len(), 1);
        let nack = AdvancedPacket::decode(&advanced_feedback[0].bytes).unwrap();
        assert_eq!(nack.header.ssrc, control_ssrc | 1);
        assert_eq!(nack.header.sequence, 70);
        assert_eq!(control_sequence, 71);
        let AdvancedControl::Nack(nack) = AdvancedControl::decode(nack.payload).unwrap() else {
            panic!("missing Direct NACK");
        };
        assert_eq!(nack.media_ssrc, media_ssrc);
        assert_eq!(nack.sequences().collect::<Vec<_>>(), [101]);
    }

    #[test]
    fn advanced_direct_bond_shares_aliased_recovery_and_selects_the_legs_ssrc() {
        let now = Instant::now();
        let flow_id = 42;
        let mut receiver = MainReceiverCore::new(flow_id, "receiver", NackMode::Range);
        let mut leg_a = receiver.fresh_session();
        let mut leg_b = receiver.fresh_session();
        for (sequence, ssrc, duplicate) in [(100, 76, false), (100, 84, true), (102, 76, false)] {
            let leg = if ssrc == 76 { &mut leg_a } else { &mut leg_b };
            let (payload, rollback) = receiver
                .accept_advanced_for_flow_with_leg(
                    AdvancedHeader::direct(sequence, sequence, ssrc),
                    flow_id,
                    b"data".to_vec(),
                    now,
                    Some(leg),
                    false,
                )
                .unwrap();
            assert_eq!(payload.duplicate, duplicate);
            assert!(!rollback);
        }
        assert_eq!(receiver.flow_ids(), [flow_id]);
        assert_eq!(leg_a.flow_ids(), [flow_id]);
        assert_eq!(leg_b.flow_ids(), [flow_id]);
        assert_eq!(receiver.missing_sequences_for_flow(flow_id).unwrap(), [101]);
        let mut next_control_sequence = 0;
        let mut feedback = Vec::new();
        assert_eq!(
            receiver.poll_bonded_advanced_nacks_for_flow_with_media_ssrc(
                flow_id,
                now + Duration::from_millis(50),
                0,
                &leg_b,
                (88, 84, &mut next_control_sequence),
                |packet| {
                    feedback.push(packet);
                    true
                },
            ),
            1
        );
        let packet = AdvancedPacket::decode(&feedback[0].bytes).unwrap();
        let AdvancedControl::Nack(nack) = AdvancedControl::decode(packet.payload).unwrap() else {
            panic!("missing Direct NACK");
        };
        assert_eq!(nack.media_ssrc, 84);
        assert_eq!(nack.sequences().collect::<Vec<_>>(), [101]);
    }

    #[test]
    fn advanced_direct_bond_preserves_group_boundaries_and_control_sequence_on_refusal() {
        let flow = 42;
        let media_ssrc = 84;
        let control_ssrc = 88;
        let base = u32::MAX - 99;
        let start_control = u32::MAX - 1;
        let now = Instant::now();
        let poll_at = now + Duration::from_millis(50);
        let tuning = RecoveryTuning {
            measure_rtt: false,
            ..RecoveryTuning::librist_like()
        };
        let recovery = RecoveryConfig {
            rtt_min: Duration::from_millis(100),
            ..RecoveryConfig::default()
        };
        for (mode, full_group) in [
            (NackMode::Range, vec![199]),
            (NackMode::Bitmask, vec![33, 33, 33, 33, 33, 33, 1]),
        ] {
            let mut receiver =
                MainReceiverCore::new(flow, "bond", mode).with_recovery_tuning(tuning);
            receiver.set_recovery_config(recovery.clone(), CongestionControlMode::Normal);
            let mut leg = receiver.fresh_session();
            for sequence in [base, base.wrapping_add(401)] {
                receiver
                    .accept_advanced_for_flow_with_leg(
                        AdvancedHeader::direct(sequence, 10, media_ssrc),
                        flow,
                        b"media".to_vec(),
                        now,
                        Some(&mut leg),
                        false,
                    )
                    .unwrap();
            }

            let mut sequence = start_control;
            let mut groups = Vec::new();
            let mut accepted_control = start_control;
            let mut accepted = Vec::new();
            for (poll, first_attempt) in
                [(poll_at, true), (poll_at + Duration::from_millis(2), false)]
            {
                groups.clear();
                receiver.poll_bonded_advanced_nacks_for_flow_with_media_ssrc(
                    flow,
                    poll,
                    0,
                    &leg,
                    (control_ssrc, media_ssrc, &mut sequence),
                    |feedback| {
                        let packet = AdvancedPacket::decode(&feedback.bytes).unwrap();
                        assert_eq!(packet.header.ssrc, control_ssrc | 1);
                        assert_eq!(packet.header.sequence, accepted_control);
                        assert_eq!(feedback.gre_sequence, accepted_control);
                        let AdvancedControl::Nack(nack) = packet.control().unwrap() else {
                            panic!("expected Direct NACK");
                        };
                        assert_eq!(nack.media_ssrc, media_ssrc);
                        let requests = nack.sequences().collect::<Vec<_>>();
                        groups.push(requests.len());
                        if first_attempt && groups.len() > full_group.len() {
                            return false;
                        }
                        accepted.extend(requests);
                        accepted_control = accepted_control.wrapping_add(1);
                        true
                    },
                );
                assert_eq!(sequence, accepted_control);
                let mut expected = full_group.clone();
                expected.push(if first_attempt { full_group[0] } else { 2 });
                assert_eq!(groups, expected);
                assert_eq!(
                    receiver.stats().nack_entries_sent,
                    if first_attempt { 199 } else { 400 }
                );
            }
            assert_eq!(
                accepted,
                (1..=400)
                    .map(|offset| base.wrapping_add(offset))
                    .collect::<Vec<_>>()
            );
        }
    }

    fn store_direct_promotion_report(
        receiver: &mut MainReceiverCore,
        flow_id: u32,
        reduced: ReducedHeader,
        ntp: u64,
        rtt_ntp: u64,
    ) -> SenderReport {
        let report = SenderReport {
            ssrc: flow_id,
            ntp_timestamp: ntp,
            rtp_timestamp: 90_000,
            sender_packets: 2,
            sender_bytes: 8,
        };
        let mut payload = Vec::new();
        crate::packet::rtcp::encode_sender_report(report, &mut payload);
        crate::packet::rtcp::encode_echo(
            Echo {
                ssrc: flow_id,
                ntp_timestamp: ntp - rtt_ntp,
                kind: EchoKind::Response { delay: 0 },
            },
            &mut payload,
        );
        receiver
            .handle_reduced_rtcp(reduced, &payload, ntp)
            .unwrap();
        report
    }

    #[test]
    fn advanced_direct_promotion_reuses_active_recovery_and_control_only_report() {
        let mut receiver = MainReceiverCore::new(84, "receiver", NackMode::Range);
        receiver.set_max_flows(2).unwrap();
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let old_route = ReducedHeader {
            src_port: 7000,
            dst_port: 8000,
        };
        store_direct_promotion_report(&mut receiver, 76, old_route, ntp, 1 << 24);
        for sequence in [100, 102] {
            receiver
                .accept_advanced_at(
                    AdvancedHeader::direct(sequence, sequence, 76),
                    b"data".to_vec(),
                    now,
                )
                .unwrap();
        }
        let window = Duration::from_millis(330);
        receiver.set_bonded_flow_buffer(76, Some(window), now);
        let mut control_sequence = 0;
        receiver.poll_feedback_for_peer(
            now + Duration::from_millis(40),
            ntp,
            |flow| flow == 76,
            (90, &mut control_sequence),
            |_| true,
        );
        let before = receiver.stats_for_flow(76).unwrap();
        assert!(before.rtt_micros.is_some());
        assert_eq!(before.nack_entries_sent, 1);
        let next_nack_at = receiver.next_bonded_nack_at();
        let target_route = ReducedHeader {
            src_port: 9000,
            dst_port: 9100,
        };
        let report = store_direct_promotion_report(
            &mut receiver,
            84,
            target_route,
            ntp + (1 << 24),
            1 << 26,
        );
        assert!(!receiver.has_receive_media(84));
        assert!(receiver.can_promote_advanced_flow(76, 84));
        assert!(receiver.promote_advanced_flow(76, 84));
        assert_eq!(receiver.flow_ids(), [84]);
        assert!(receiver.has_receive_media(84));
        assert!(receiver.stats_for_flow(76).is_none());
        assert_eq!(receiver.stats().flow_id, 84);
        assert_eq!(receiver.stats().nack_entries_sent, 1);
        assert_eq!(receiver.stats().rtt_micros, before.rtt_micros);
        assert_eq!(receiver.next_bonded_nack_at(), next_nack_at);
        assert_eq!(receiver.bonded_flow_buffer(84), Some(window));
        assert_eq!(receiver.missing_sequences(), [101]);
        assert_eq!(receiver.sender_report_for_flow(84), Some(report));
        assert_eq!(receiver.flow_reduced.get(&84), Some(&target_route));
        assert!(!receiver.flow_reduced.contains_key(&76));

        let mut repair = AdvancedHeader::direct(101, 101, 76);
        repair.retransmit = true;
        let (recovered, rollback) = receiver
            .accept_advanced_for_flow_with_leg(
                repair,
                84,
                b"repair".to_vec(),
                now + Duration::from_millis(75),
                None,
                false,
            )
            .unwrap();
        assert!(recovered.recovered);
        assert!(!rollback);
        assert!(receiver.missing_sequences().is_empty());
    }

    #[test]
    fn advanced_direct_promotion_at_capacity_keeps_live_and_template_primary_ids() {
        let mut receiver = MainReceiverCore::new(76, "receiver", NackMode::Range);
        receiver.set_max_flows(1).unwrap();
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let route = ReducedHeader {
            src_port: 9000,
            dst_port: 9100,
        };
        let report = store_direct_promotion_report(&mut receiver, 76, route, ntp, 1 << 26);
        receiver
            .accept_advanced_at(AdvancedHeader::direct(40_000, 3, 76), vec![4], now)
            .unwrap();
        assert!(receiver.promote_advanced_flow(76, 84));
        assert_eq!(receiver.primary_flow_id(), 84);
        assert_eq!(receiver.flow_count(), 1);
        assert_eq!(receiver.sender_report_for_flow(84), Some(report));
        assert_eq!(receiver.flow_reduced.get(&84), Some(&route));
        let fresh = receiver.fresh_session();
        assert_eq!(fresh.flow_ids(), [76]);
        assert_eq!(fresh.max_flows(), 1);
        assert!(!fresh.has_receive_media(76));
        let mut cloned = receiver.clone();
        assert_eq!(cloned.flow_ids(), [84]);
        assert!(cloned.has_receive_media(84));
        cloned.retire_receive_flow(84);
        assert_eq!(cloned.flow_ids(), [76]);
        assert_eq!(cloned.primary_flow_id(), 76);
        assert_eq!(cloned.last_reduced, None);
        assert!(!cloned.has_receive_media(76));
        assert!(cloned.sender_report_for_flow(76).is_none());
        assert_eq!(receiver.stats().received_packets, 1);
    }

    #[test]
    fn advanced_direct_promotion_refuses_a_target_established_on_a_bonded_leg() {
        let mut shared = MainReceiverCore::new(76, "receiver", NackMode::Range);
        let mut leg = shared.fresh_session();
        let now = Instant::now();
        for (wire, sequence) in [(76, 100), (76, 102), (84, 200), (84, 202)] {
            shared
                .accept_advanced_with_leg(
                    AdvancedHeader::direct(sequence, sequence, wire),
                    vec![3],
                    now,
                    Some(&mut leg),
                )
                .unwrap();
        }
        assert!(leg.can_promote_advanced_flow(76, 88));
        assert!(leg.has_receive_media(84));
        assert!(!leg.can_promote_advanced_flow(76, 84));
        assert!(!leg.promote_advanced_flow(76, 84));
        assert!(!shared.promote_advanced_flow(76, 84));
        assert_eq!(leg.stats_for_flow(76).unwrap().received_packets, 2);
        assert_eq!(leg.stats_for_flow(84).unwrap().received_packets, 2);
        assert_eq!(shared.missing_sequences_for_flow(76).unwrap(), [101]);
        assert_eq!(shared.missing_sequences_for_flow(84).unwrap(), [201]);

        let mut main = MainSenderCore::new(88, 64);
        let packet = main.send_payload(b"Main media", 0, now);
        leg.accept_packet(&packet.bytes).unwrap();
        assert!(leg.has_receive_media(88));
        assert!(!leg.promote_advanced_flow(76, 88));
    }

    /// An endpoint given only a receive key encrypts what it sends with
    /// the same passphrase: a receiver's NACKs, reports and keepalives,
    /// and a sender's data, are never clear.
    #[test]
    fn receive_key_alone_makes_an_endpoint_send_encrypted() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainSenderCore::new(0x1122_3344, 64)
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let first = sender.send_payload(b"first", ntp, now);
        let _lost = sender.send_payload(b"lost", ntp, now);
        let third = sender.send_payload(b"third", ntp, now);
        for packet in [&first, &third] {
            assert!(GreHeader::decode(&packet.bytes).unwrap().0.key.is_some());
            receiver.accept_packet(&packet.bytes).unwrap();
        }
        let feedback = receiver.build_feedback();
        let keepalive = receiver.build_keepalive(GreKeepalive::librist_default([1; 6]));
        let negotiation = receiver.build_buffer_negotiation(BufferNegotiation::session(0, 500));
        let oob = receiver.build_oob(b"oob");
        for bytes in [
            &feedback.bytes,
            &keepalive.bytes,
            &negotiation.bytes,
            &oob.bytes,
        ] {
            assert!(GreHeader::decode(bytes).unwrap().0.key.is_some());
        }
        let retries = sender.handle_feedback(&feedback.bytes).unwrap();
        assert_eq!(retries.len(), 1);
        assert!(GreHeader::decode(&retries[0].bytes)
            .unwrap()
            .0
            .key
            .is_some());
        assert!(receiver.accept_packet(&retries[0].bytes).unwrap().recovered);
        assert_eq!(receiver.stats().decrypt_rejected, 0);
        assert_eq!(sender.stats().decrypt_rejected, 0);
    }

    /// An endpoint given only a transmit key drops clear packets from its
    /// peer: a sender takes no clear NACK, a receiver no clear data.
    #[test]
    fn transmit_key_alone_makes_an_endpoint_drop_clear_packets() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut clear_sender = MainSenderCore::new(0x1122_3344, 64);
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_tx_key(PskKey::new(128, b"secret").unwrap());
        let data = clear_sender.send_payload(b"clear", ntp, now);
        assert_eq!(
            receiver.accept_packet(&data.bytes).unwrap_err(),
            crate::Error::ClearPacketWithPsk
        );
        let mut sender =
            MainSenderCore::new(0x1122_3344, 64).with_tx_key(PskKey::new(128, b"secret").unwrap());
        let mut clear_receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range);
        let first = clear_sender.send_payload(b"a", ntp, now);
        clear_receiver.accept_packet(&first.bytes).unwrap();
        let report = clear_receiver.build_feedback();
        assert_eq!(
            sender.handle_feedback(&report.bytes).unwrap_err(),
            crate::Error::ClearPacketWithPsk
        );
        assert_eq!(receiver.stats().clear_packets_dropped, 1);
        assert_eq!(sender.stats().clear_packets_dropped, 1);
        // And what the receiver sends is still encrypted.
        let keepalive = receiver.build_keepalive(GreKeepalive::librist_default([1; 6]));
        assert!(GreHeader::decode(&keepalive.bytes).unwrap().0.key.is_some());
    }

    /// A receiver keyed with the wrong passphrase delivers nothing from an
    /// encrypted sender and counts the rejection; the nonce is shut out
    /// after its first failure, so later packets are not even decrypted.
    #[test]
    fn wrong_passphrase_receiver_delivers_nothing_and_counts() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender =
            MainSenderCore::new(0x1122_3344, 64).with_tx_key(PskKey::new(128, b"right").unwrap());
        let mut receiver = MainReceiverCore::new(0x1122_3344, "rust", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"wrong").unwrap());
        let mut payload = Vec::new();
        for pid in 0x100..0x107 {
            payload.extend_from_slice(&ts_packet(pid, b"wrong secret"));
        }
        for _ in 0..50 {
            let packet = sender.send_payload(&payload, ntp, now);
            assert!(receiver.accept_packet(&packet.bytes).is_err());
        }
        let stats = receiver.stats();
        assert_eq!(stats.received_packets, 0);
        assert_eq!(stats.decrypt_rejected, 1);
        assert_eq!(stats.decrypt_latched, 49);
        assert_eq!(stats.nonce_latches, 1);
        assert_eq!(receiver.flow_count(), 1);
    }

    fn ts_packet(pid: u16, label: &[u8]) -> Vec<u8> {
        let mut packet = vec![0xff; TS_PACKET_SIZE];
        packet[0] = TS_SYNC_BYTE;
        packet[1..3].copy_from_slice(&pid.to_be_bytes());
        packet[3] = 0x10;
        packet[4..4 + label.len()].copy_from_slice(label);
        packet
    }

    fn gre_nonce(datagram: &[u8]) -> ([u8; 4], u32) {
        let (gre, _) = GreHeader::decode(datagram).unwrap();
        (
            gre.key.expect("encrypted").to_be_bytes(),
            gre.sequence.expect("encrypted"),
        )
    }

    /// Each peer state of a keyed sender encrypts with its own nonce:
    /// peers' GRE sequences each start at 0, so a shared nonce would put
    /// different packets under one AES-CTR keystream. A receiver with the
    /// passphrase decrypts every peer's packets.
    #[test]
    fn sender_peer_states_get_their_own_transmit_nonce() {
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender =
            MainSenderCore::new(0x1122_3344, 64).with_tx_key(PskKey::new(128, b"secret").unwrap());
        let mut peer_a = sender.new_peer_state();
        let mut peer_b = sender.new_peer_state();
        let core_nonce = sender.tx_key.as_ref().unwrap().nonce();
        let nonce_a = peer_a.tx_key.as_ref().unwrap().nonce();
        let nonce_b = peer_b.tx_key.as_ref().unwrap().nonce();
        assert_ne!(nonce_a, nonce_b);
        assert_ne!(nonce_a, core_nonce);
        assert_ne!(nonce_b, core_nonce);

        // Different packets to each peer at the same GRE sequence (what a
        // weighted multi-sender does): different nonces on the wire, and
        // the ciphertext XOR is not the plaintext XOR.
        let packet_a = sender.prepare_payload(&[0x47; 188], ntp, now);
        let packet_b = sender.prepare_payload(&[0x11; 188], ntp, now);
        let wire_a = sender.wrap_payload_for_peer(&mut peer_a, &packet_a);
        let wire_b = sender.wrap_payload_for_peer(&mut peer_b, &packet_b);
        let (wire_nonce_a, seq_a) = gre_nonce(&wire_a.bytes);
        let (wire_nonce_b, seq_b) = gre_nonce(&wire_b.bytes);
        assert_eq!(seq_a, seq_b);
        assert_eq!((wire_nonce_a, wire_nonce_b), (nonce_a, nonce_b));
        for wire in [&wire_a.bytes, &wire_b.bytes] {
            let mut receiver = MainReceiverCore::new(0x1122_3344, "rx", NackMode::Range)
                .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
            assert!(matches!(
                receiver.decode_datagram(wire).unwrap(),
                MainPacket::Reduced(_)
            ));
            assert_eq!(receiver.stats().decrypt_rejected, 0);
        }
    }

    /// Each receiver session encrypts its NACKs and reports with its own
    /// nonce, whether the receiver was given a transmit key or only a
    /// receive key.
    #[test]
    fn receiver_sessions_get_their_own_transmit_nonce() {
        let with_tx = MainReceiverCore::new(0x1122_3344, "rx", NackMode::Range)
            .with_tx_key(PskKey::new(128, b"secret").unwrap())
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let rx_only = MainReceiverCore::new(0x1122_3344, "rx", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        for template in [with_tx, rx_only] {
            let template_nonce = template.tx_key.as_ref().unwrap().nonce();
            let mut a = template.fresh_session();
            let mut b = template.fresh_session();
            let nonce_a = a.tx_key.as_ref().unwrap().nonce();
            let nonce_b = b.tx_key.as_ref().unwrap().nonce();
            assert_ne!(nonce_a, nonce_b);
            assert_ne!(nonce_a, template_nonce);
            assert_ne!(nonce_b, template_nonce);
            let feedback_a = a.build_feedback();
            let feedback_b = b.build_feedback();
            let (wire_a, seq_a) = gre_nonce(&feedback_a.bytes);
            let (wire_b, seq_b) = gre_nonce(&feedback_b.bytes);
            assert_eq!(seq_a, seq_b);
            assert_ne!(wire_a, wire_b);
        }
    }

    /// Review 3, defect 2: a new receiver session or sender peer state picks
    /// its own transmit nonce but derives no AES key (PBKDF2) until it first
    /// sends, so sessions that a flood of forged packets creates cost no
    /// derivation outside the receive-wide budget.
    #[test]
    fn new_sessions_and_peer_states_derive_no_key_until_they_send() {
        let with_tx = MainReceiverCore::new(0x1122_3344, "rx", NackMode::Range)
            .with_tx_key(PskKey::new(128, b"secret").unwrap())
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let rx_only = MainReceiverCore::new(0x1122_3344, "rx", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        for template in [with_tx, rx_only] {
            let mut session = template.fresh_session();
            assert!(!session.tx_key.as_ref().unwrap().aes_key_derived());
            assert!(!session.rx_key.as_ref().unwrap().aes_key_derived());
            let nonce = session.tx_key.as_ref().unwrap().nonce();
            assert_ne!(nonce, [0; 4]);
            let feedback = session.build_feedback();
            assert_eq!(gre_nonce(&feedback.bytes).0, nonce);
            assert!(session.tx_key.as_ref().unwrap().aes_key_derived());
        }

        let sender = MainSenderCore::new(0x1122_3344, 64)
            .with_tx_key(PskKey::new(128, b"secret").unwrap())
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let state = sender.new_peer_state();
        assert!(!state.tx_key.as_ref().unwrap().aes_key_derived());
        assert!(!state.rx_key.as_ref().unwrap().aes_key_derived());
    }
}
