use super::advanced_clock::{capture_clock_tolerance, store_capture_clock, AdvancedCaptureClock};
use super::*;
use rist_core::advanced::{
    advanced_rtp_timestamp, decompress_lz4, main_keepalive_advertises_advanced,
    AdvancedCompression, AdvancedControl, AdvancedEncapsulation, AdvancedFlowId, AdvancedHeader,
    AdvancedPacket, AdvancedPsk, AdvancedTimestamp, Lz4Compressor, ADVANCED_CAPABLE,
    MAIN_ADVANCED_CAPABILITIES,
};
use rist_core::crypto::DecryptVerdict;
use rist_core::packet::rtcp::{
    decode_compound, encode_echo, Echo, EchoKind, RtcpHeader, RtcpPacket,
};
use std::collections::hash_map::Entry;
use std::fmt::Write as _;

pub(super) struct AdvancedSender {
    peer_capable: bool,
    native_seen: bool,
    pair_keepalives: bool,
    sequence: u32,
    flow_id: u32,
    flow: AdvancedFlowId,
    datagram: Vec<u8>,
    compress: bool,
    compressor: Option<Lz4Compressor>,
    compression_scratch: Vec<u8>,
    tx_key: Option<PskKey>,
    next_ctr_iv: u32,
    encryption_scratch: Vec<u8>,
}

impl AdvancedSender {
    pub(super) fn new(
        flow_id: u32,
        ports: rist_core::VirtualPorts,
        tx_key: Option<PskKey>,
    ) -> Self {
        Self {
            peer_capable: false,
            native_seen: false,
            pair_keepalives: false,
            sequence: 0,
            flow_id,
            flow: AdvancedFlowId::new(ports.dst, ports.src, 0),
            datagram: Vec::new(),
            compress: false,
            compressor: None,
            compression_scratch: Vec::new(),
            tx_key,
            next_ctr_iv: 0,
            encryption_scratch: Vec::new(),
        }
    }

    pub(super) fn enabled_for_media(&self) -> bool {
        self.peer_capable
    }

    pub(super) fn has_tx_key(&self) -> bool {
        self.tx_key.is_some()
    }

    pub(super) fn set_ports(&mut self, ports: VirtualPorts) {
        self.flow = AdvancedFlowId::new(ports.dst, ports.src, 0);
    }

    pub(super) fn set_compression(&mut self, compress: bool) {
        self.compress = compress;
        if compress && self.compressor.is_none() {
            self.compressor = Some(Lz4Compressor::new());
        }
    }

    pub(super) fn compression_enabled(&self) -> bool {
        self.compress
    }

    pub(super) fn payload_limit(&self) -> usize {
        MAX_RIST_DATAGRAM_SIZE - if self.has_tx_key() { 28 } else { 20 }
    }

    pub(super) fn saw_native_control(&mut self) {
        self.native_seen = true;
    }

    pub(super) fn uses_native_control(&self) -> bool {
        self.peer_capable && self.native_seen
    }

    pub(super) fn needs_pair_keepalive(&mut self, split: bool) -> bool {
        // The split L bit exists on Main keepalives, including a later
        // advertisement clearing the bit if the mode changes.
        self.pair_keepalives |= split;
        self.pair_keepalives
    }

    pub(super) fn observe_main(&mut self, keepalive_suffix: &[u8]) {
        self.peer_capable |= main_keepalive_advertises_advanced(keepalive_suffix);
    }

    pub(super) fn set_tx_key(&mut self, tx_key: Option<PskKey>) {
        self.tx_key = tx_key;
    }

    pub(super) fn reset_negotiation(&mut self) {
        self.peer_capable = false;
        self.native_seen = false;
    }

    pub(super) fn encode_media(
        &mut self,
        meta: MainPacketMeta,
        timestamp: u32,
        payload: &[u8],
        source_port: Option<NonZeroU16>,
    ) -> io::Result<(Option<MainControlPacket>, &[u8], MainPacketMeta)> {
        self.encode_media_with_precompressed(meta, timestamp, payload, source_port, None)
    }

    pub(super) fn encode_media_with_precompressed(
        &mut self,
        mut meta: MainPacketMeta,
        timestamp: u32,
        payload: &[u8],
        source_port: Option<NonZeroU16>,
        precompressed: Option<Option<&[u8]>>,
    ) -> io::Result<(Option<MainControlPacket>, &[u8], MainPacketMeta)> {
        let mut header = AdvancedHeader::direct(meta.rtp_sequence, timestamp, self.flow_id);
        header.retransmit = meta.retry;
        header.flow_id = Some(source_port.map_or(self.flow, |source| {
            AdvancedFlowId::new(self.flow.outer(), source.get(), self.flow.sub())
        }));
        let payload = if self.compress {
            match precompressed {
                Some(Some(compressed)) => {
                    header.compression = AdvancedCompression::Lz4;
                    compressed
                }
                Some(None) => payload,
                None if self
                    .compressor
                    .get_or_insert_with(Lz4Compressor::new)
                    .compress(payload, &mut self.compression_scratch) =>
                {
                    header.compression = AdvancedCompression::Lz4;
                    &self.compression_scratch
                }
                None => payload,
            }
        } else {
            payload
        };
        let mut nonce_update = None;
        let payload = if let Some(key) = &mut self.tx_key {
            // The explicit CTR IV counts all datagrams, including repairs,
            // so it never repeats within a key even if media jumps or wraps.
            let iv = self.next_ctr_iv;
            self.next_ctr_iv = iv.wrapping_add(1);
            self.encryption_scratch.clear();
            self.encryption_scratch.extend_from_slice(payload);
            let previous_nonce = key.nonce();
            key.encrypt_in_place(1, iv, &mut self.encryption_scratch);
            let nonce = key.nonce();
            if nonce != previous_nonce {
                nonce_update = Some(AdvancedControl::FutureNonce {
                    nonce,
                    key_size: key.key_size().bits() as u16,
                });
            }
            header.psk = AdvancedPsk::AesCtr { nonce, iv };
            &self.encryption_scratch
        } else {
            payload
        };
        self.datagram.clear();
        header
            .encode(payload, &mut self.datagram)
            .map_err(core_to_io_error)?;
        meta.len = self.datagram.len();
        let announcement = nonce_update
            .map(|control| self.control(control, ntp_now()))
            .transpose()?;
        Ok((announcement, &self.datagram, meta))
    }

    pub(super) fn encode_repair(
        &mut self,
        retry: &MainOutboundPacket,
        saved_rtp: &[u8],
        source_ntp: u64,
        source_port: Option<NonZeroU16>,
    ) -> io::Result<(Option<MainControlPacket>, &[u8])> {
        self.encode_saved_repair(
            MainPacketMeta {
                rtp_sequence: retry.rtp_sequence,
                gre_sequence: retry.gre_sequence,
                retry: true,
                len: 0,
            },
            saved_rtp,
            source_ntp,
            source_port,
        )
    }

    fn encode_saved_repair(
        &mut self,
        meta: MainPacketMeta,
        saved_rtp: &[u8],
        source_ntp: u64,
        source_port: Option<NonZeroU16>,
    ) -> io::Result<(Option<MainControlPacket>, &[u8])> {
        let rtp = RtpPacket::decode(saved_rtp).map_err(core_to_io_error)?;
        let expanded = rtp
            .extension
            .filter(|extension| extension.has_null_packet_deletion())
            .and_then(|extension| {
                rist_core::expand_null_packets(rtp.payload, extension.npd_bits).ok()
            });
        self.encode_media(
            meta,
            advanced_rtp_timestamp(source_ntp),
            expanded.as_deref().unwrap_or(rtp.payload),
            source_port,
        )
        .map(|(announcement, bytes, _)| (announcement, bytes))
    }

    pub(super) fn encode_original(
        &mut self,
        core: &mut MainSenderCore,
        payload: &[u8],
        source_ntp: u64,
        original_ntp: u64,
        now: Instant,
        source_port: Option<NonZeroU16>,
    ) -> io::Result<(Option<MainControlPacket>, &[u8], MainPacketMeta)> {
        core.send_advanced_payload_with(payload, source_ntp, now, source_port, |meta| {
            self.encode_media(
                meta,
                advanced_rtp_timestamp(original_ntp),
                payload,
                source_port,
            )
        })
    }

    pub(super) fn control(
        &mut self,
        control: AdvancedControl<'_>,
        now_ntp: u64,
    ) -> io::Result<MainControlPacket> {
        build_control(control, &mut self.sequence, now_ntp, self.flow_id)
    }

    pub(super) fn keepalive_packets(
        &mut self,
        mac: [u8; 6],
        now: u64,
        cname: &str,
    ) -> io::Result<(MainControlPacket, MainControlPacket)> {
        let keepalive = self.control(
            AdvancedControl::Keepalive {
                mac,
                capabilities: ADVANCED_CAPABLE,
                json: &[],
            },
            now,
        )?;
        let mut json = String::with_capacity(112 + cname.len());
        json.push_str(r#"{"session":""#);
        for ch in cname.chars() {
            match ch {
                '"' => json.push_str("\\\""),
                '\\' => json.push_str("\\\\"),
                '\0'..='\x1f' => write!(json, "\\u{:04x}", u32::from(ch)).expect("String write"),
                ch => json.push(ch),
            }
        }
        write!(
            json,
            r#"","virt_dst_port":{},"profile":"advanced","flow_id":{},"flow_inner":{}}}"#,
            self.flow.outer(),
            self.flow.outer(),
            self.flow.inner()
        )
        .expect("String write");
        let attributes = self.control(
            AdvancedControl::FlowAttribute {
                json: json.as_bytes(),
            },
            now,
        )?;
        Ok((keepalive, attributes))
    }

    pub(super) fn wrap_control(
        &mut self,
        mut packet: MainControlPacket,
        now_ntp: u64,
    ) -> io::Result<MainControlPacket> {
        if self.peer_capable && self.native_seen {
            let header = AdvancedHeader::main_gre(
                self.sequence,
                advanced_rtp_timestamp(now_ntp),
                self.flow_id,
            );
            let mut bytes = Vec::new();
            header
                .encode(&packet.bytes, &mut bytes)
                .map_err(core_to_io_error)?;
            self.sequence = self.sequence.wrapping_add(1);
            packet.bytes = bytes;
        }
        Ok(packet)
    }
}

impl MainMioSender {
    pub(super) fn sends_direct_media(&self) -> bool {
        self.advanced
            .as_ref()
            .is_some_and(AdvancedSender::enabled_for_media)
            && self.advanced_peer_established()
    }

    pub(super) fn advanced_peer_established(&self) -> bool {
        if self.peer.is_some_and(|peer| peer.ip().is_multicast()) {
            // Advertise the configured profile on the group. Only a
            // unicast session can select Direct and Advanced feedback.
            false
        } else if self.srp.is_some() || self.srp_authenticator.is_some() {
            self.srp_authenticated()
        } else {
            self.core.rx_peer_proven()
        }
    }

    /// Enable Advanced Baseline.Direct negotiation on this Main-compatible socket.
    pub fn enable_advanced(&mut self, ports: rist_core::VirtualPorts) {
        self.core
            .set_advanced_recovery_depth(rist_core::advanced::DEFAULT_ADVANCED_RECOVERY_DEPTH)
            .expect("the default Advanced depth is supported");
        self.advanced = Some(AdvancedSender::new(
            self.core.stats().flow_id,
            ports,
            self.core.fresh_tx_key(),
        ));
        if self.auto_keepalive.is_none() {
            self.set_keepalive_mac([0; 6]);
        }
    }

    pub fn set_advanced_recovery_depth(&mut self, depth: u8) -> rist_core::Result<()> {
        self.core.set_advanced_recovery_depth(depth)
    }

    /// Set compression for negotiated Advanced data packets.
    pub fn set_advanced_compression(&mut self, enabled: bool) {
        if let Some(advanced) = &mut self.advanced {
            advanced.set_compression(enabled);
        }
    }

    pub(super) fn send_advanced_keepalive(
        &mut self,
        keepalive: GreKeepalive<'_>,
    ) -> io::Result<Option<MainControlPacket>> {
        let established = self.advanced_peer_established();
        let Some(advanced) = &mut self.advanced else {
            return Ok(None);
        };
        let pair_keepalive = advanced.needs_pair_keepalive(self.split_mode != SplitMode::Off);
        if !advanced.peer_capable || !advanced.native_seen || !established {
            return Ok(None);
        }
        let (native, attributes) =
            advanced.keepalive_packets(keepalive.mac, ntp_now(), self.core.cname())?;
        let marker = if pair_keepalive {
            let packet = self.build_keepalive(keepalive);
            self.enqueue_packet(&packet.bytes)?;
            Some(packet)
        } else {
            None
        };
        if self.pending.len() < PENDING_SEND_CAPACITY {
            self.enqueue_packet(&native.bytes)?;
        }
        if self.pending.len() < PENDING_SEND_CAPACITY {
            self.enqueue_packet(&attributes.bytes)?;
        }
        self.flush_pending()?;
        Ok(Some(marker.unwrap_or(native)))
    }

    pub(super) fn send_advanced_echo(&mut self, now_ntp: u64) -> io::Result<()> {
        let established = self.advanced_peer_established();
        let Some(advanced) = &mut self.advanced else {
            return Ok(());
        };
        if !advanced.peer_capable
            || !advanced.native_seen
            || !established
            || self.pending.len() >= PENDING_SEND_CAPACITY
        {
            return Ok(());
        }
        let packet = advanced.control(
            AdvancedControl::EchoRequest {
                requester_ssrc: advanced.flow_id | 1,
                ntp_timestamp: now_ntp,
            },
            now_ntp,
        )?;
        self.enqueue_packet(&packet.bytes)
    }

    pub(super) fn handle_advanced(
        &mut self,
        from: SocketAddr,
        packet: AdvancedPacket<'_>,
    ) -> io::Result<MainSenderEvent> {
        // Native controls are clear. An established unicast peer is required
        // before its controls can cause any processing or retransmission.
        if self.peer != Some(from)
            || !self.advanced_peer_established()
            || !self.srp_authenticated()
            || self
                .advanced
                .as_ref()
                .map_or(true, |advanced| !advanced.peer_capable)
        {
            return Err(advanced_session_error());
        }

        if packet.header.encapsulation == AdvancedEncapsulation::MainGre {
            let inner = main_gre_payload(packet)?;
            let event = self.handle_datagram(from, inner, true)?;
            if let Some(advanced) = &mut self.advanced {
                advanced.native_seen = true;
            }
            return Ok(event);
        }

        let now = Instant::now();
        let now_ntp = ntp_now();
        let control = packet.control().map_err(core_to_io_error)?;
        let advanced = self.advanced.as_mut().expect("checked above");
        advanced.native_seen = true;
        let mut retries = Vec::new();
        match control {
            AdvancedControl::Nack(nack)
                if (nack.media_ssrc & !1) == (advanced.flow_id & !1)
                    // librist 0.2.20 puts its own protected SSRC in the
                    // NACK body and its unprotected SSRC in the header.
                    || (packet.header.ssrc & 1 == 1
                        && nack.media_ssrc == packet.header.ssrc & !1) =>
            {
                let sequences: Vec<_> = nack.sequences().collect();
                if self.retry_cadence.enabled() {
                    self.enqueue_paced_retries(sequences, now);
                    retries = self.poll_paced_retries(now, Some(0))?.packets;
                } else {
                    let packets = self.core.retransmit_direct(&sequences, now);
                    retries = self.send_direct_retries(&packets, now)?;
                }
            }
            AdvancedControl::Nack(_) => {}
            AdvancedControl::EchoRequest {
                requester_ssrc,
                ntp_timestamp,
            } => {
                let packet = advanced.control(
                    AdvancedControl::EchoResponse {
                        requester_ssrc,
                        ntp_timestamp,
                        processing_delay_us: 0,
                    },
                    now_ntp,
                )?;
                self.send_or_queue(from, &packet.bytes, &[])?;
            }
            AdvancedControl::EchoResponse {
                requester_ssrc,
                ntp_timestamp,
                processing_delay_us,
            } => {
                let mut rtcp = Vec::new();
                encode_echo(
                    Echo {
                        ssrc: requester_ssrc,
                        ntp_timestamp,
                        kind: EchoKind::Response {
                            delay: processing_delay_us,
                        },
                    },
                    &mut rtcp,
                );
                self.core
                    .handle_reduced_feedback_outcome(
                        rist_core::packet::ReducedHeader {
                            src_port: 0,
                            dst_port: 0,
                        },
                        &rtcp,
                        now_ntp,
                        now,
                    )
                    .map_err(core_to_io_error)?;
            }
            _ => {}
        }
        self.timers.observe_peer_activity(now);
        Ok(MainSenderEvent::Feedback { from, retries })
    }

    pub(super) fn send_direct_retries(
        &mut self,
        packets: &[MainPacketMeta],
        now: Instant,
    ) -> io::Result<Vec<MainOutboundPacket>> {
        let mut sent = Vec::with_capacity(packets.len());
        for (index, &meta) in packets.iter().enumerate() {
            match self.send_direct_repair(meta, now) {
                Ok(Some(bytes)) => sent.push(MainOutboundPacket {
                    rtp_sequence: meta.rtp_sequence,
                    gre_sequence: meta.gre_sequence,
                    retry: true,
                    bytes: bytes.to_vec(),
                }),
                Ok(None) => self.core.retransmit_not_sent_wire(meta.rtp_sequence, 0),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    for unsent in &packets[index..] {
                        self.core.retransmit_not_sent_wire(unsent.rtp_sequence, 0);
                    }
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(sent)
    }

    pub(super) fn send_direct_repair(
        &mut self,
        meta: MainPacketMeta,
        now: Instant,
    ) -> io::Result<Option<&[u8]>> {
        self.ensure_srp_authenticated()?;
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        if self.socket.librist_socket_retries && !self.pending.is_empty() {
            self.flush_pending()?;
        }
        let (saved_rtp, source_ntp, source_port) = self
            .core
            .saved_rtp_with_source_port(meta.rtp_sequence)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Advanced repair has no send history",
                )
            })?;
        let advanced = self.advanced.as_mut().expect("negotiated Direct");
        let (announcement, bytes) =
            advanced.encode_saved_repair(meta, saved_rtp, source_ntp, source_port)?;
        send_announcement(
            &mut self.socket,
            &mut self.pending,
            &mut self.spare,
            peer,
            announcement,
        );
        let write = write_or_queue(
            &mut self.socket,
            &mut self.pending,
            &mut self.spare,
            peer,
            bytes,
            &[],
        )?;
        if write == DatagramWrite::Dropped {
            return Ok(None);
        }
        self.core.record_direct_repair_bandwidth(now, bytes.len());
        Ok(Some(bytes))
    }
}

pub(super) fn advanced_receiver_peer_established(runtime: &MainReceiverPeerRuntime) -> bool {
    if runtime.srp.is_some() || runtime.srp_client.is_some() {
        receiver_runtime_authenticated(runtime)
    } else {
        runtime.core.rx_peer_proven()
    }
}

impl MainReceiverPeerRuntime {
    fn can_promote_direct_flow(&self, wire: u32, logical: u32) -> bool {
        !self.receive_flows.contains_key(&logical)
            && self.advanced.source_clocks.can_promote_wire(wire, logical)
            && self.core.can_promote_advanced_flow(wire, logical)
    }

    fn promote_direct_flow(&mut self, wire: u32, logical: u32) {
        assert!(self.core.promote_advanced_flow(wire, logical));
        let flow = self
            .receive_flows
            .remove(&wire)
            .expect("the promoted Direct flow is active");
        self.receive_flows.insert(logical, flow);
        self.advanced.source_clocks.promote_wire(wire, logical);
    }

    pub(super) fn install_advanced_srp_keys(&mut self) -> io::Result<()> {
        let passphrases = if let Some(session) = &self.srp {
            session
                .negotiated_v4()
                .then(|| (session.tx_media_passphrase(), session.rx_passphrase()))
        } else if let Some(session) = &self.srp_client {
            session
                .negotiated_v4()
                .then(|| (session.tx_media_passphrase(), session.rx_passphrase()))
        } else {
            None
        };
        if let Some((transmit, receive)) = passphrases {
            if self
                .core
                .install_srp_media_keys(transmit, receive)
                .map_err(core_to_io_error)?
            {
                self.advanced.reset_key();
            }
        }
        Ok(())
    }

    pub(super) fn request_advanced_srp_passphrase(&mut self) -> io::Result<Option<EapolFrame>> {
        if let Some(session) = &mut self.srp {
            if session.rx_passphrase().is_none() {
                return session.request_peer_passphrase().map_err(core_to_io_error);
            }
        } else if let Some(session) = &mut self.srp_client {
            if session.rx_passphrase().is_none() {
                return session.request_peer_passphrase().map_err(core_to_io_error);
            }
        }
        Ok(None)
    }
}

#[derive(Default)]
pub(super) struct AdvancedReceiverPeer {
    advertised: bool,
    source_clocks: AdvancedReceiveClocks,
    type8_bindings: HashMap<u32, AdvancedType8Binding>,
    pre_type8_identity: PreType8DirectIdentity,
    capture_clocks: HashMap<AdvancedCaptureClockKey, AdvancedCaptureClock>,
    pub(super) control_sequence: u32,
    last_media: Option<AdvancedMediaMetadata>,
    flow_attributes: Option<Vec<u8>>,
    rx_key: Option<PskKey>,
    decrypt_scratch: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum CaptureClockSource {
    Type8Report,
    Synchronization,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct AdvancedCaptureClockKey {
    ssrc: u32,
    flow_id: Option<AdvancedFlowId>,
    source: CaptureClockSource,
}

#[derive(Default)]
struct AdvancedReceiveClock {
    clock: AdvancedTimestamp,
    anchor: Option<(Instant, u64)>,
}

const MAX_ADVANCED_SOURCE_CLOCKS: usize = 256;

#[derive(Clone, Copy)]
struct AdvancedType8Binding {
    flow_id: u32,
    observed: Instant,
}

#[derive(Clone, Copy)]
struct IdentityObservation {
    id: u32,
    seen: Instant,
}

/// The latest observation of two distinct identities is sufficient to
/// distinguish a sole recent candidate from concurrent candidates.
#[derive(Default)]
struct RecentDirectIdentities {
    latest: Option<IdentityObservation>,
    other: Option<IdentityObservation>,
}

impl RecentDirectIdentities {
    fn observe(&mut self, id: u32, now: Instant) -> bool {
        let previous = self.latest.replace(IdentityObservation { id, seen: now });
        if previous.is_some_and(|observation| observation.id == id) {
            return false;
        }
        self.other = previous;
        true
    }

    fn sole(&self, now: Instant) -> Option<u32> {
        let fresh = |observation: IdentityObservation| {
            now.saturating_duration_since(observation.seen)
                < rist_core::main_profile::DEFAULT_MAIN_SESSION_TIMEOUT
        };
        if self.other.is_some_and(fresh) {
            return None;
        }
        self.latest
            .filter(|&observation| fresh(observation))
            .map(|observation| observation.id)
    }
}

#[derive(Default)]
struct PreType8DirectIdentity {
    reports: RecentDirectIdentities,
    keepalives: RecentDirectIdentities,
    revision: u64,
}

impl PreType8DirectIdentity {
    fn observe_report(&mut self, rtcp: &[u8], now: Instant) {
        let Ok(header) = RtcpHeader::decode(rtcp) else {
            return;
        };
        let Ok(packets) = decode_compound(rtcp) else {
            return;
        };
        let flow = header.ssrc & !1;
        let mut sender_report = false;
        let mut source_description = false;
        let mut competing_id = false;
        for packet in packets {
            match packet {
                RtcpPacket::SenderReport(report) if report.ssrc & !1 == flow => {
                    sender_report = true;
                }
                RtcpPacket::SourceDescription { ssrc, cname } if !cname.is_empty() => {
                    source_description |= ssrc & !1 == flow;
                    competing_id |= ssrc & !1 != flow;
                }
                RtcpPacket::SenderReport(_) => competing_id = true,
                _ => {}
            }
        }
        if !(sender_report && source_description) {
            return;
        }
        if competing_id {
            self.invalidate();
        } else if self.reports.observe(flow, now) {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    fn observe_keepalive(&mut self, wire: u32, now: Instant) {
        if self.keepalives.observe(wire, now) {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    fn candidate(&self, wire: u32, now: Instant) -> Option<u32> {
        if self.keepalives.sole(now) != Some(wire) {
            return None;
        }
        self.reports.sole(now).filter(|&logical| logical != wire)
    }

    fn invalidate(&mut self) {
        self.reports = RecentDirectIdentities::default();
        self.keepalives = RecentDirectIdentities::default();
        self.revision = self.revision.wrapping_add(1);
    }
}

/// A reporting hint. The wire identity still owns recovery, pairing and
/// clocks unless a verified Type 8 report promotes it.
pub(super) struct AdvancedProvisionalIdentity {
    pub(super) path: MainReceiverPath,
    pub(super) logical: u32,
    control_revision: u64,
    wire_revision: u64,
}

#[derive(Clone, Copy)]
struct AdvancedDirectRoute {
    flow_id: u32,
    previous_wire: Option<u32>,
    declared: bool,
}

#[derive(Clone, Copy)]
struct AdvancedWireIdentity {
    flow_id: u32,
    declared: bool,
}

#[derive(Default)]
pub(super) struct AdvancedReceiveClocks {
    // Admission of current wire identities is bounded by the recovery core.
    wire_by_flow: HashMap<u32, u32>,
    flow_by_wire: HashMap<u32, AdvancedWireIdentity>,
    retired_wires: HashMap<u32, u32>,
    wire_revision: u64,
    // Multiple Flow IDs can use the same SSRC and recovery sequence space.
    clocks: HashMap<(u32, Option<AdvancedFlowId>), AdvancedReceiveClock>,
}

impl AdvancedReceiveClocks {
    pub(super) fn reset_playout_source(&mut self, flow_id: u32) {
        if let Some(wire) = self.direct_wire(flow_id) {
            self.reset_source_clock(wire);
        }
    }

    pub(super) fn is_direct_flow(&self, ssrc: u32) -> bool {
        self.direct_wire(ssrc).is_some()
    }

    pub(super) fn direct_wire(&self, flow_id: u32) -> Option<u32> {
        self.wire_by_flow.get(&(flow_id & !1)).copied()
    }

    fn direct_flow_for_wire(&self, wire: u32) -> Option<u32> {
        self.flow_by_wire
            .get(&(wire & !1))
            .map(|identity| identity.flow_id)
    }

    pub(super) fn is_retired_wire(&self, wire: u32) -> bool {
        self.retired_wires.contains_key(&(wire & !1))
    }

    fn resolve_direct(
        &self,
        wire: u32,
        advertised: Option<u32>,
        retry: bool,
        max_flows: usize,
    ) -> Option<AdvancedDirectRoute> {
        if self.is_retired_wire(wire) {
            return None;
        }
        if let Some(&identity) = self.flow_by_wire.get(&wire) {
            // Once a wire belongs to a validated logical flow, conflicting
            // control on another path cannot bind it to that path's stream.
            if identity.declared && advertised.is_some_and(|binding| binding != identity.flow_id) {
                return None;
            }
            return Some(AdvancedDirectRoute {
                flow_id: identity.flow_id,
                previous_wire: None,
                declared: identity.declared || advertised == Some(identity.flow_id),
            });
        }
        let flow_id = advertised.unwrap_or(wire);
        let previous_wire = self.direct_wire(flow_id);
        if previous_wire.is_some()
            && (advertised.is_none()
                || retry
                || self.retired_wires.len() >= max_flows.saturating_mul(2))
        {
            return None;
        }
        Some(AdvancedDirectRoute {
            flow_id,
            previous_wire,
            declared: advertised.is_some(),
        })
    }

    #[cfg(test)]
    fn note_direct_flow(&mut self, ssrc: u32) -> bool {
        self.note_direct_wire(ssrc & !1, ssrc & !1, false)
    }

    fn note_direct_wire(&mut self, flow_id: u32, wire: u32, declared: bool) -> bool {
        let previous = self.wire_by_flow.insert(flow_id, wire);
        if previous == Some(wire) {
            if declared {
                self.flow_by_wire
                    .get_mut(&wire)
                    .expect("a known Direct wire has an identity")
                    .declared = true;
            }
            return false;
        }
        if let Some(previous) = previous {
            self.flow_by_wire.remove(&previous);
            self.retired_wires.insert(previous, flow_id);
            self.clocks.retain(|&(ssrc, _), _| ssrc != previous);
        }
        self.wire_revision = self.wire_revision.wrapping_add(1);
        self.flow_by_wire
            .insert(wire, AdvancedWireIdentity { flow_id, declared });
        true
    }

    fn can_promote_wire(&self, wire: u32, logical: u32) -> bool {
        self.flow_by_wire
            .get(&wire)
            .is_some_and(|identity| identity.flow_id == wire && !identity.declared)
            && !self.wire_by_flow.contains_key(&logical)
    }

    fn declare_wire(&mut self, wire: u32, logical: u32) {
        if let Some(identity) = self
            .flow_by_wire
            .get_mut(&wire)
            .filter(|identity| identity.flow_id == logical)
        {
            identity.declared = true;
        }
    }

    fn promote_wire(&mut self, wire: u32, logical: u32) {
        let identity = self
            .flow_by_wire
            .get_mut(&wire)
            .expect("an active Direct wire is being promoted");
        identity.flow_id = logical;
        identity.declared = true;
        self.wire_by_flow.remove(&wire);
        self.wire_by_flow.insert(logical, wire);
    }

    pub(super) fn retire_flow(&mut self, flow_id: u32) {
        if let Some(wire) = self.wire_by_flow.remove(&(flow_id & !1)) {
            self.flow_by_wire.remove(&wire);
            self.clocks.retain(|&(ssrc, _), _| ssrc != wire);
        }
        self.retired_wires
            .retain(|_, logical| *logical != (flow_id & !1));
    }

    fn reset_source_clock(&mut self, wire: u32) {
        self.clocks.retain(|&(ssrc, _), _| ssrc != wire);
    }

    fn reconstruct_source(
        &mut self,
        header: AdvancedHeader,
        arrived_at: Instant,
        arrival_ntp: u64,
        advance: bool,
    ) -> (u64, Instant) {
        let key = (header.ssrc & !1, header.flow_id);
        let has_capacity = self.clocks.len() < MAX_ADVANCED_SOURCE_CLOCKS;
        let clock = match self.clocks.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if advance && has_capacity => {
                entry.insert(AdvancedReceiveClock::default())
            }
            // Unfamiliar repair traffic and excess IDs do not displace a
            // known timeline. Media still uses the existing recovery flow.
            Entry::Vacant(_) => return (arrival_ntp, arrived_at),
        };
        clock.reconstruct_source(header.timestamp, arrived_at, arrival_ntp, advance)
    }
}

/// Wire metadata and the reconstructed source time of the last Advanced packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvancedMediaMetadata {
    pub header: AdvancedHeader,
    pub source_ntp: u64,
    /// Reconstructed source time on the receiver's monotonic clock.
    pub source_at: Instant,
    pub arrived_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AdvancedMediaTiming {
    pub(super) media: AdvancedMediaMetadata,
    pub(super) logical_flow_id: u32,
    pub(super) capture_ntp: Option<u64>,
    pub(super) virtual_ports: VirtualPorts,
}

impl AdvancedReceiveClock {
    fn reconstruct_source(
        &mut self,
        timestamp: u32,
        arrived_at: Instant,
        arrival_ntp: u64,
        advance: bool,
    ) -> (u64, Instant) {
        let (anchor, anchor_ntp) = *self.anchor.get_or_insert((arrived_at, arrival_ntp));
        let since_anchor = arrived_at.saturating_duration_since(anchor);
        let elapsed_ntp = (since_anchor.as_nanos() << 32) / 1_000_000_000;
        let monotonic_ntp = anchor_ntp.wrapping_add(elapsed_ntp as u64);
        let source_ntp = self.clock.reconstruct(timestamp, monotonic_ntp, advance);
        let ticks = source_ntp.wrapping_sub(anchor_ntp) as i64;
        let micros = ((u128::from(ticks.unsigned_abs()) * 1_000_000 + (1 << 31)) >> 32) as u64;
        let offset = Duration::from_micros(micros);
        let source_at = if ticks >= 0 {
            anchor.checked_add(offset)
        } else {
            anchor.checked_sub(offset)
        }
        .unwrap_or(arrived_at);
        (source_ntp, source_at)
    }
}

impl AdvancedReceiverPeer {
    pub(super) fn retire_flow(&mut self, flow_id: u32) {
        let active = self.direct_wire(flow_id);
        let belongs_to_flow = |wire| {
            active == Some(wire)
                || self.source_clocks.retired_wires.get(&wire) == Some(&flow_id)
                || self
                    .type8_bindings
                    .get(&wire)
                    .is_some_and(|binding| binding.flow_id == flow_id)
        };
        self.capture_clocks
            .retain(|key, _| !belongs_to_flow(key.ssrc));
        if self
            .last_media
            .is_some_and(|media| belongs_to_flow(media.header.ssrc & !1))
        {
            self.last_media = None;
        }
        self.type8_bindings
            .retain(|&wire, binding| active != Some(wire) && binding.flow_id != flow_id);
        self.source_clocks.retire_flow(flow_id);
    }

    pub(super) fn reset_key(&mut self) {
        self.rx_key = None;
        self.capture_clocks.clear();
        self.type8_bindings.clear();
        self.pre_type8_identity.invalidate();
    }

    pub(super) fn observe_bare_report_for_direct(&mut self, rtcp: &[u8], now: Instant) {
        self.pre_type8_identity.observe_report(rtcp, now);
    }

    pub(super) fn observe_type8_binding(
        &mut self,
        wire: u32,
        flow_id: u32,
        now: Instant,
        max_flows: usize,
    ) -> bool {
        if self
            .source_clocks
            .flow_by_wire
            .get(&wire)
            .is_some_and(|identity| identity.declared && identity.flow_id != flow_id)
        {
            return false;
        }
        if self.type8_bindings.len() >= max_flows.saturating_mul(2) {
            self.type8_bindings
                .retain(|_, binding| binding.current(now));
        }
        let has_capacity = self.type8_bindings.len() < max_flows.saturating_mul(2);
        let binding = AdvancedType8Binding {
            flow_id,
            observed: now,
        };
        let accepted = match self.type8_bindings.entry(wire) {
            Entry::Occupied(mut old) if old.get().flow_id == flow_id || !old.get().current(now) => {
                old.insert(binding);
                true
            }
            Entry::Vacant(slot) if has_capacity => {
                slot.insert(binding);
                true
            }
            _ => false,
        };
        if accepted && self.pre_type8_identity.keepalives.latest.is_some() {
            // An explicit Direct declaration takes precedence over any
            // earlier inference even if a core relabel would collide.
            self.pre_type8_identity.invalidate();
        }
        accepted
    }

    fn type8_flow(&self, wire: u32, now: Instant) -> Option<u32> {
        let binding = self.type8_bindings.get(&wire)?;
        binding.current(now).then_some(binding.flow_id)
    }

    pub(super) fn observe_capture_report(
        &mut self,
        outer: AdvancedHeader,
        report: SenderReport,
        now: Instant,
        now_ntp: u64,
        buffer: Duration,
        max_flows: usize,
    ) {
        if let Some(clock) = AdvancedCaptureClock::from_type8(outer.timestamp, report, now) {
            self.observe_capture_clock(
                outer,
                CaptureClockSource::Type8Report,
                clock,
                now_ntp,
                buffer,
                max_flows,
            );
        }
    }

    fn observe_capture_clock(
        &mut self,
        header: AdvancedHeader,
        source: CaptureClockSource,
        clock: AdvancedCaptureClock,
        now_ntp: u64,
        buffer: Duration,
        max_flows: usize,
    ) {
        let key = AdvancedCaptureClockKey {
            ssrc: header.ssrc & !1,
            flow_id: header.flow_id,
            source,
        };
        store_capture_clock(
            &mut self.capture_clocks,
            key,
            clock,
            now_ntp,
            buffer,
            max_flows.saturating_mul(2),
        );
    }

    fn capture_ntp(
        &self,
        header: AdvancedHeader,
        arrived_at: Instant,
        arrival_ntp: u64,
        buffer: Duration,
    ) -> Option<u64> {
        let mut key = AdvancedCaptureClockKey {
            ssrc: header.ssrc & !1,
            flow_id: header.flow_id,
            source: CaptureClockSource::Synchronization,
        };
        let tolerance = capture_clock_tolerance(buffer);
        let capture = |key| {
            self.capture_clocks.get(&key)?.source_ntp(
                header.timestamp,
                arrived_at,
                arrival_ntp,
                tolerance,
            )
        };
        capture(key).or_else(|| {
            key.source = CaptureClockSource::Type8Report;
            capture(key).or_else(|| {
                // librist wraps RTCP with a report for the SSRC. It omits the
                // outer Flow ID even when Direct packets carry one.
                key.flow_id?;
                key.flow_id = None;
                capture(key)
            })
        })
    }

    pub(super) fn psk_receive_counters(&self) -> PskReceiveCounters {
        self.rx_key
            .as_ref()
            .map_or_else(PskReceiveCounters::default, PskKey::receive_counters)
    }

    fn decode_media(
        &mut self,
        core: &MainReceiverCore,
        packet: AdvancedPacket<'_>,
    ) -> rist_core::Result<Vec<u8>> {
        if self.rx_key.is_none() {
            self.rx_key = core.fresh_advanced_rx_key();
        }
        match (packet.header.psk, &mut self.rx_key) {
            (AdvancedPsk::None, Some(key)) => {
                key.note_clear_dropped();
                Err(rist_core::Error::ClearPacketWithPsk)
            }
            (AdvancedPsk::None, None) => match packet.header.compression {
                AdvancedCompression::None => Ok(packet.payload.to_vec()),
                AdvancedCompression::Lz4 => decompress_lz4(packet.payload),
            },
            (AdvancedPsk::AesCtr { .. }, None) => Err(rist_core::Error::UnsupportedAdvancedPsk(1)),
            (AdvancedPsk::AesCtr { nonce, iv }, Some(key)) => match packet.header.compression {
                AdvancedCompression::None => {
                    key.decrypt_checked_with(nonce, 1, iv, packet.payload, |_| DecryptVerdict::Weak)
                }
                AdvancedCompression::Lz4 => {
                    let mut decompressed = None;
                    key.decrypt_checked_into(
                        nonce,
                        1,
                        iv,
                        packet.payload,
                        &mut self.decrypt_scratch,
                        |clear| match decompress_lz4(clear) {
                            Ok(output) => {
                                decompressed = Some(output);
                                DecryptVerdict::Strong
                            }
                            Err(_) => DecryptVerdict::Bad,
                        },
                    )?;
                    decompressed.ok_or(rist_core::Error::InvalidAdvancedLz4Block)
                }
            },
        }
    }

    pub(super) fn observe_main(&mut self, keepalive_suffix: &[u8]) -> bool {
        let newly_advertised =
            !self.advertised && main_keepalive_advertises_advanced(keepalive_suffix);
        self.advertised |= newly_advertised;
        newly_advertised
    }

    pub(super) fn is_direct_flow(&self, flow_id: u32) -> bool {
        self.source_clocks.is_direct_flow(flow_id)
    }

    pub(super) fn direct_wire(&self, flow_id: u32) -> Option<u32> {
        self.source_clocks.direct_wire(flow_id)
    }

    pub(super) fn reset_playout_source(&mut self, flow_id: u32) {
        self.source_clocks.reset_playout_source(flow_id);
    }

    pub(super) fn direct_flow_for_wire(&self, wire: u32) -> Option<u32> {
        self.source_clocks.direct_flow_for_wire(wire)
    }

    pub(super) fn is_retired_wire(&self, wire: u32) -> bool {
        self.source_clocks.is_retired_wire(wire)
    }

    pub(super) fn has_direct_media(&self) -> bool {
        !self.source_clocks.wire_by_flow.is_empty()
    }

    pub(super) fn poll_feedback(
        &mut self,
        core: &mut MainReceiverCore,
        live_flows: Option<&HashMap<u32, MainReceiveFlow>>,
        now: Instant,
        now_ntp: u64,
        ssrc: u32,
        send: impl FnMut(MainReceiverFeedback) -> bool,
    ) -> usize {
        core.poll_feedback_for_peer_with_media_ssrcs(
            now,
            now_ntp,
            |flow| {
                let admitted = live_flows?.get(&flow)?;
                if admitted.framing == MainReceiveFraming::Direct {
                    self.source_clocks.direct_wire(flow)
                } else {
                    None
                }
            },
            (ssrc, &mut self.control_sequence),
            send,
        )
    }
}

impl AdvancedType8Binding {
    fn current(self, now: Instant) -> bool {
        now.saturating_duration_since(self.observed)
            < rist_core::main_profile::DEFAULT_MAIN_SESSION_TIMEOUT
    }
}

/// Type 8 authorizes an alias only when the compound RTCP SSRC, sender
/// report and SDES all identify the same logical flow.
pub(super) fn type8_logical_flow(rtcp: &[u8]) -> Option<u32> {
    let flow_id = RtcpHeader::decode(rtcp).ok()?.ssrc & !1;
    let packets = decode_compound(rtcp).ok()?;
    let report_matches = packets.iter().any(
        |packet| matches!(packet, RtcpPacket::SenderReport(report) if report.ssrc & !1 == flow_id),
    );
    let sdes_matches = packets.iter().any(|packet| {
        matches!(packet, RtcpPacket::SourceDescription { ssrc, cname }
            if ssrc & !1 == flow_id && !cname.is_empty())
    });
    (report_matches && sdes_matches).then_some(flow_id)
}

impl MainMioReceiver {
    /// The reporting identity of a live receive epoch. Initial Direct media
    /// may use a logical ID inferred from recent bare SR/SDES and a matching
    /// native keepalive. Recovery stays on the wire SSRC until Type 8 confirms
    /// the association.
    pub fn reported_receive_flow_id_for_epoch(&self, epoch: u64, bonded: bool) -> Option<u32> {
        let identity = self.receive_epochs.flows_by_epoch.get(&epoch)?;
        if identity.bonded != bonded {
            return None;
        }
        let logical = identity.provisional_advanced.as_ref().and_then(|hint| {
            self.current_advanced_report_hint(hint, identity.flow_id, epoch, bonded)
        });
        Some(logical.unwrap_or(identity.flow_id))
    }

    fn current_advanced_report_hint(
        &self,
        hint: &AdvancedProvisionalIdentity,
        wire: u32,
        epoch: u64,
        bonded: bool,
    ) -> Option<u32> {
        let runtime = self.peer_runtime.get(&hint.path)?;
        if !receiver_runtime_authenticated(runtime)
            || !advanced_receiver_peer_established(runtime)
            || runtime.advanced.pre_type8_identity.revision != hint.control_revision
            || !runtime
                .receive_flows
                .get(&wire)
                .is_some_and(|flow| flow.epoch == epoch)
        {
            return None;
        }
        let (clocks, core) = if bonded {
            (
                &self.advanced_bond_clocks,
                self.direct_bond_core.as_deref()?,
            )
        } else {
            (&runtime.advanced.source_clocks, &runtime.core)
        };
        (clocks.wire_revision == hint.wire_revision
            && !core.has_receive_media(hint.logical)
            && (!bonded || !self.core.has_receive_media(hint.logical)))
        .then_some(hint.logical)
    }

    pub(super) fn promote_type8_flow(
        &mut self,
        path: MainReceiverPath,
        wire: u32,
        logical: u32,
        bonded: bool,
        now: Instant,
    ) -> bool {
        let origin = self
            .peer_runtime
            .get_mut(&path)
            .expect("the Type 8 report has a verified path");
        if origin.advanced.direct_flow_for_wire(wire) != Some(wire) {
            // A control-only path cannot rename a sibling's media. The
            // matching Direct packet can confirm this path later.
            return false;
        }
        let Some(epoch) = origin
            .receive_flows
            .get(&wire)
            .filter(|flow| flow.framing == MainReceiveFraming::Direct)
            .map(|flow| flow.epoch)
        else {
            return false;
        };
        if wire == logical {
            origin.advanced.source_clocks.declare_wire(wire, logical);
            if bonded {
                self.advanced_bond_clocks.declare_wire(wire, logical);
            }
            return false;
        }
        if bonded {
            let affected = |runtime: &MainReceiverPeerRuntime| {
                runtime
                    .receive_flows
                    .get(&wire)
                    .is_some_and(|flow| flow.bonded && flow.epoch == epoch)
            };
            let Some(core) = self.direct_bond_core.as_mut() else {
                return false;
            };
            let old = MainReceiveCohort::direct(wire);
            let new = MainReceiveCohort::direct(logical);
            if self.receive_epochs.bonded_flows.contains_key(&new)
                || !self.advanced_bond_clocks.can_promote_wire(wire, logical)
                || !core.can_promote_advanced_flow(wire, logical)
                || self.peer_runtime.values().any(|runtime| {
                    affected(runtime) && !runtime.can_promote_direct_flow(wire, logical)
                })
            {
                return false;
            }
            assert!(core.promote_advanced_flow(wire, logical));
            self.advanced_bond_clocks.promote_wire(wire, logical);
            for runtime in self
                .peer_runtime
                .values_mut()
                .filter(|runtime| affected(runtime))
            {
                runtime.promote_direct_flow(wire, logical);
            }
            if self.adaptive_bond_flows.remove(&old) {
                self.adaptive_bond_flows.insert(new);
            }
            if let Some(window) = self.configured_bond_windows.remove(&old) {
                self.configured_bond_windows.insert(new, window);
            }
        } else {
            if !origin.can_promote_direct_flow(wire, logical) {
                return false;
            }
            origin.promote_direct_flow(wire, logical);
        }
        self.receive_epochs
            .promote_flow(epoch, wire, logical, bonded);
        if bonded && !self.adaptive_bond_flows.is_empty() {
            self.refresh_bonded_buffer(now);
        }
        true
    }

    /// Enable Advanced Baseline.Direct negotiation on this Main-compatible socket.
    pub fn enable_advanced(&mut self) {
        self.advanced = true;
    }

    pub fn set_advanced_recovery_depth(&mut self, depth: u8) -> rist_core::Result<()> {
        self.core.set_advanced_recovery_depth(depth)?;
        if let Some(core) = &mut self.direct_bond_core {
            core.set_advanced_recovery_depth(depth)?;
        }
        for runtime in self.peer_runtime.values_mut() {
            runtime.core.set_advanced_recovery_depth(depth)?;
        }
        Ok(())
    }

    pub fn advanced_flow_attributes(&self, peer: SocketAddr) -> Option<&[u8]> {
        self.peer_runtime
            .get(&self.path_for_peer(peer))?
            .advanced
            .flow_attributes
            .as_deref()
    }

    pub fn advanced_media_metadata(&self, peer: SocketAddr) -> Option<AdvancedMediaMetadata> {
        self.peer_runtime
            .get(&self.path_for_peer(peer))?
            .advanced
            .last_media
    }

    pub(super) fn handle_advanced_receiver(
        &mut self,
        path: MainReceiverPath,
        packet: AdvancedPacket<'_>,
        mut output: PairOutput<'_>,
    ) -> io::Result<Option<MainReceiverEvent>> {
        let bonded = self.receive_bond_priority(path).is_some();
        if packet.header.encapsulation == AdvancedEncapsulation::MainGre {
            let wire = packet.header.ssrc;
            if (bonded && self.advanced_bond_clocks.is_retired_wire(wire))
                || self
                    .peer_runtime
                    .get(&path)
                    .is_some_and(|runtime| runtime.advanced.is_retired_wire(wire))
            {
                return Ok(None);
            }
            return self.handle_main_datagram_for_output(
                path,
                main_gre_payload(packet)?,
                output,
                Some(packet.header),
            );
        }
        let from = path.peer;
        let socket =
            main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener);
        let runtime = self
            .peer_runtime
            .get_mut(&path)
            .ok_or_else(advanced_session_error)?;
        if !receiver_runtime_authenticated(runtime)
            || !advanced_receiver_peer_established(runtime)
            || runtime.timers.last_peer_activity().is_none()
        {
            return Err(advanced_session_error());
        }
        let now = Instant::now();
        let now_ntp = ntp_now();
        let event = match packet.header.encapsulation {
            AdvancedEncapsulation::Direct => {
                let wire = packet.header.ssrc & !1;
                let announced = runtime.advanced.type8_flow(wire, now);
                let table = if bonded {
                    &self.advanced_bond_clocks
                } else {
                    &runtime.advanced.source_clocks
                };
                let first_wire = table.flow_by_wire.is_empty();
                let Some(route) = table.resolve_direct(
                    wire,
                    announced,
                    packet.header.retransmit,
                    runtime.core.max_flows(),
                ) else {
                    return Ok(None);
                };
                let flow_id = route.flow_id;
                let preliminary = if first_wire && announced.is_none() && !packet.header.retransmit
                {
                    runtime
                        .advanced
                        .pre_type8_identity
                        .candidate(wire, now)
                        .filter(|&logical| {
                            if bonded {
                                !self.core.has_receive_media(logical)
                                    && !self
                                        .direct_bond_core
                                        .as_deref()
                                        .is_some_and(|core| core.has_receive_media(logical))
                            } else {
                                !runtime.core.has_receive_media(logical)
                            }
                        })
                } else {
                    None
                };
                let bytes = runtime
                    .advanced
                    .decode_media(&runtime.core, packet)
                    .map_err(core_to_io_error)?;
                let path_mode = self
                    .path_playout_modes
                    .get(&socket.bound_local)
                    .copied()
                    .unwrap_or_default();
                let buffer = runtime.core.recovery_config().0.length_max;
                let capture_ntp = match self.mixed_bond_clocks.as_ref().filter(|_| bonded) {
                    Some(clocks) if clocks.realtime(flow_id, path_mode) => {
                        let capture = clocks.direct_capture_ntp(
                            flow_id,
                            path,
                            packet.header,
                            (now, now_ntp),
                            buffer,
                        );
                        if capture.is_none() && matches!(output, PairOutput::Wire(_)) {
                            return Ok(None);
                        }
                        if path_mode == rist_core::TimingMode::Arrival {
                            None
                        } else {
                            capture
                        }
                    }
                    None if self
                        .playout
                        .is_some_and(|config| config.mode == rist_core::TimingMode::Rtc) =>
                    {
                        runtime
                            .advanced
                            .capture_ntp(packet.header, now, now_ntp, buffer)
                    }
                    _ => None,
                };
                let wire_replaced = route.previous_wire.is_some();
                let mut shared = bonded.then(|| {
                    self.direct_bond_core
                        .get_or_insert_with(|| Box::new(self.core.fresh_session()))
                        .as_mut()
                });
                let Some(switched_framing) = runtime.prepare_media_framing(
                    &self.receive_epochs,
                    flow_id,
                    MainReceiveFraming::Direct,
                    shared.as_deref(),
                    packet.header.retransmit,
                )?
                else {
                    return Ok(None);
                };
                let (payload, discontinuity) = if let Some(core) = shared.as_deref_mut() {
                    core.accept_advanced_for_flow_with_leg(
                        packet.header,
                        flow_id,
                        bytes,
                        now,
                        Some(&mut runtime.core),
                        wire_replaced,
                    )
                } else {
                    runtime.core.accept_advanced_for_flow_with_leg(
                        packet.header,
                        flow_id,
                        bytes,
                        now,
                        None,
                        wire_replaced,
                    )
                }
                .map_err(core_to_io_error)?;
                let new_leg = switched_framing || !runtime.receive_flows.contains_key(&flow_id);
                let receive_epoch = runtime.observe_media_flow(
                    &mut self.receive_epochs,
                    flow_id,
                    shared.as_deref(),
                    MainReceiveFraming::Direct,
                    switched_framing,
                    now,
                );
                let advanced = &mut runtime.advanced;
                if let Some(previous) = advanced.direct_wire(flow_id).filter(|&old| old != wire) {
                    advanced
                        .capture_clocks
                        .retain(|key, _| key.ssrc != previous);
                }
                if advanced
                    .source_clocks
                    .note_direct_wire(flow_id, wire, route.declared)
                {
                    let control = build_control(
                        AdvancedControl::Keepalive {
                            mac: [0; 6],
                            capabilities: ADVANCED_CAPABLE,
                            json: &[],
                        },
                        &mut advanced.control_sequence,
                        now_ntp,
                        socket.ssrc,
                    )?;
                    let _ = socket.send_packet_to(from, &control.bytes);
                }
                let clocks = if bonded {
                    self.advanced_bond_clocks
                        .note_direct_wire(flow_id, wire, route.declared);
                    &mut self.advanced_bond_clocks
                } else {
                    &mut advanced.source_clocks
                };
                if switched_framing && !bonded {
                    clocks.reset_source_clock(wire);
                }
                let (source_ntp, source_at) = clocks.reconstruct_source(
                    packet.header,
                    now,
                    now_ntp,
                    !packet.header.retransmit && !payload.duplicate,
                );
                if new_leg {
                    let identity = self
                        .receive_epochs
                        .flows_by_epoch
                        .get_mut(&receive_epoch)
                        .expect("admitted Direct media owns a receive epoch");
                    if let Some(logical) = preliminary.filter(|_| !payload.duplicate) {
                        identity.provisional_advanced = Some(AdvancedProvisionalIdentity {
                            path,
                            logical,
                            control_revision: advanced.pre_type8_identity.revision,
                            wire_revision: clocks.wire_revision,
                        });
                    } else if bonded {
                        // One path's unwrapped control cannot identify a
                        // shared flow for another contributing physical leg.
                        identity.provisional_advanced = None;
                    }
                }
                let metadata = AdvancedMediaMetadata {
                    header: packet.header,
                    source_ntp,
                    source_at,
                    arrived_at: now,
                };
                advanced.last_media = Some(metadata);
                let mut timing = AdvancedMediaTiming {
                    media: metadata,
                    logical_flow_id: flow_id,
                    capture_ntp,
                    virtual_ports: packet.header.flow_id.map_or(
                        runtime.implicit_advanced_ports,
                        |id| VirtualPorts {
                            src: id.inner(),
                            dst: id.outer(),
                        },
                    ),
                };
                let source = PairSource {
                    path: WireReceivePath {
                        local: socket.bound_local,
                        remote: from,
                        bonded,
                    },
                    listener: path.listener,
                    receive_epoch,
                    peer_id: Some(runtime.peer_id),
                };
                let pair_split_advertised = runtime.pair_split_advertised;
                self.last_peer = Some(path);
                runtime.timers.observe_peer_activity(now);
                if switched_framing {
                    self.retire_unused_receive_epochs(now, false);
                }
                if bonded && new_leg {
                    if let Some(clocks) = self
                        .mixed_bond_clocks
                        .as_mut()
                        .filter(|_| path_mode != rist_core::TimingMode::Rtc)
                    {
                        let capacity = self.max_peers.saturating_mul(self.core.max_flows());
                        clocks.observe_source_media(flow_id, now, capacity);
                    }
                    self.note_configured_bond_window(path, flow_id, now);
                }
                if let Some(previous) = route.previous_wire.filter(|_| discontinuity) {
                    self.retained_advanced_discontinuity(
                        path,
                        flow_id,
                        receive_epoch,
                        bonded,
                        previous,
                    );
                    output.set_sequence_discontinuity();
                }
                if let Some(logical) =
                    announced.filter(|&logical| flow_id == wire && logical != wire)
                {
                    if self.promote_type8_flow(path, wire, logical, bonded, now) {
                        timing.logical_flow_id = logical;
                    }
                }
                output.capture_advanced(source, timing);
                let payload = match &mut self.pair_merge {
                    Some(merge) => {
                        merge.push_advanced(source, timing, payload, pair_split_advertised, output)
                    }
                    None => Some((from, payload)),
                };
                return Ok(
                    payload.map(|(from, payload)| MainReceiverEvent::Payload { from, payload })
                );
            }
            AdvancedEncapsulation::Control => {
                let advanced = &mut runtime.advanced;
                match packet.control().map_err(core_to_io_error)? {
                    AdvancedControl::EchoRequest {
                        requester_ssrc,
                        ntp_timestamp,
                    } => {
                        let control = build_control(
                            AdvancedControl::EchoResponse {
                                requester_ssrc,
                                ntp_timestamp,
                                processing_delay_us: 0,
                            },
                            &mut advanced.control_sequence,
                            now_ntp,
                            socket.ssrc,
                        )?;
                        socket.send_packet_to(from, &control.bytes)?;
                    }
                    AdvancedControl::Keepalive { capabilities, .. } => {
                        advanced.advertised |= capabilities & ADVANCED_CAPABLE != 0;
                        if capabilities & ADVANCED_CAPABLE != 0
                            && !packet.header.retransmit
                            && packet.header.flow_id.is_none()
                        {
                            advanced
                                .pre_type8_identity
                                .observe_keepalive(packet.header.ssrc & !1, now);
                        }
                    }
                    AdvancedControl::FlowAttribute { json } => {
                        advanced.flow_attributes = Some(json.to_vec());
                    }
                    AdvancedControl::Synchronization {
                        ntp_timestamp,
                        rtp_timestamp,
                        ..
                    } if !runtime.core.has_rx_key() && !packet.header.retransmit => {
                        // The native control packet is clear. For a keyed
                        // session, correlate only a verified inner GRE report.
                        advanced.observe_capture_clock(
                            packet.header,
                            CaptureClockSource::Synchronization,
                            AdvancedCaptureClock {
                                ntp: ntp_timestamp,
                                rtp: rtp_timestamp,
                                received: now,
                            },
                            now_ntp,
                            runtime.core.recovery_config().0.length_max,
                            runtime.core.max_flows(),
                        );
                    }
                    AdvancedControl::FutureNonce { nonce, key_size } => {
                        if advanced.rx_key.is_none() {
                            advanced.rx_key = runtime.core.fresh_advanced_rx_key();
                        }
                        if let Some(key) = &mut advanced.rx_key {
                            if key_size == 0 || u32::from(key_size) == key.key_size().bits() {
                                // Stage into the future slot without evicting the active
                                // or previous nonce; rate-limited or latched announcements
                                // are ignored rather than aborting control dispatch.
                                let _ = key.prepare_future_nonce(nonce);
                            }
                        }
                    }
                    _ => {}
                }
                None
            }
            AdvancedEncapsulation::MainGre => unreachable!("handled before peer lookup"),
        };
        self.last_peer = Some(path);
        runtime.timers.observe_peer_activity(now);
        Ok(event)
    }

    fn retained_advanced_discontinuity(
        &mut self,
        path: MainReceiverPath,
        flow_id: u32,
        receive_epoch: u64,
        bonded: bool,
        previous_wire: u32,
    ) {
        if let Some(merge) = &mut self.pair_merge {
            merge.discard_advanced_flow(receive_epoch);
        }
        if bonded {
            for (&other, runtime) in &mut self.peer_runtime {
                if other != path
                    && runtime.advanced.direct_wire(flow_id) == Some(previous_wire)
                    && runtime
                        .receive_flows
                        .get(&flow_id)
                        .is_some_and(|flow| flow.epoch == receive_epoch)
                {
                    runtime.core.reset_retained_advanced_sequence(flow_id);
                    runtime
                        .advanced
                        .capture_clocks
                        .retain(|key, _| key.ssrc != previous_wire);
                }
            }
        }
    }
}

pub(super) fn advanced_main_keepalive(keepalive: GreKeepalive<'_>) -> GreKeepalive<'_> {
    GreKeepalive {
        json: &MAIN_ADVANCED_CAPABILITIES,
        ..keepalive
    }
}

pub(super) fn main_gre_payload<'a>(packet: AdvancedPacket<'a>) -> io::Result<&'a [u8]> {
    if packet.header.psk != AdvancedPsk::None
        || packet.header.compression != AdvancedCompression::None
        || AdvancedPacket::looks_like(packet.payload)
    {
        return Err(core_to_io_error(rist_core::Error::InvalidAdvancedControl));
    }
    Ok(packet.payload)
}

fn build_control(
    control: AdvancedControl<'_>,
    sequence: &mut u32,
    now_ntp: u64,
    ssrc: u32,
) -> io::Result<MainControlPacket> {
    let mut bytes = Vec::new();
    control
        .encode_packet(*sequence, now_ntp, ssrc, &mut bytes)
        .map_err(core_to_io_error)?;
    let packet = MainControlPacket {
        gre_sequence: *sequence,
        bytes,
    };
    *sequence = sequence.wrapping_add(1);
    Ok(packet)
}

pub(super) fn advanced_session_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Advanced packet requires an established unicast session",
    )
}

pub(super) fn send_announcement(
    socket: &mut RtpUdpSocket,
    pending: &mut VecDeque<PendingDatagram>,
    spare: &mut Vec<Vec<u8>>,
    peer: SocketAddr,
    announcement: Option<MainControlPacket>,
) {
    // An announcement is an optimization. Leave a slot for the media even
    // if the socket cannot send either datagram immediately.
    if pending.len() + 1 < PENDING_SEND_CAPACITY {
        if let Some(announcement) = announcement {
            let _ = send_or_queue(socket, pending, spare, peer, &announcement.bytes, &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    #[test]
    fn preliminary_direct_identity_requires_fresh_report_and_keepalive() {
        let logical = 42;
        let wire = 84;
        let mut state = PreType8DirectIdentity::default();
        let start = Instant::now();
        let report = MainSenderCore::new(logical, 16).build_sender_report(ntp_now());
        let rtcp = ReducedPacket::decode(&report.bytes).unwrap().payload;
        state.observe_report(rtcp, start);
        assert_eq!(state.candidate(wire, start), None);
        let later = start + rist_core::main_profile::DEFAULT_MAIN_SESSION_TIMEOUT;
        state.observe_keepalive(wire, later);
        assert_eq!(state.candidate(wire, later), None);
        state.observe_report(rtcp, later);
        assert_eq!(state.candidate(wire, later), Some(logical));
        let revision = state.revision;
        state.observe_keepalive(wire, later);
        assert_eq!(state.revision, revision);
        state.observe_keepalive(wire + 2, later);
        assert_eq!(state.candidate(wire, later), None);
        assert_ne!(state.revision, revision);
    }

    #[test]
    fn direct_implicit_virtual_ports_use_peer_identity_and_configured_destination() {
        let flow = 42;
        let sources = [(); 2].map(|_| StdUdpSocket::bind(addr()).unwrap());
        let peers: [SocketAddr; 2] =
            std::array::from_fn(|index| sources[index].local_addr().unwrap());
        let mut receiver = MainMioReceiver::bind(addr(), flow, "ports", NackMode::Range).unwrap();
        receiver.enable_advanced();
        receiver.set_advanced_virtual_destination_port(17_000);
        receiver
            .configure_peer(
                peers[1],
                MainReceiverPeerConfig {
                    advanced_virtual_destination_port: Some(18_000),
                    ..MainReceiverPeerConfig::default()
                },
            )
            .unwrap();
        let receive = |receiver: &mut MainMioReceiver, from, bytes: &[u8]| {
            let mut metadata = WireOrderMetadata::default();
            let event = receiver
                .handle_datagram_for_output(
                    MainReceiverPath::primary(from),
                    bytes,
                    PairOutput::Wire(&mut metadata),
                )
                .unwrap();
            let Some(MainReceiverEvent::Payload { payload, .. }) = event else {
                panic!("expected wire media");
            };
            metadata.into_input(payload)
        };
        let direct = |receiver: &mut MainMioReceiver, from, sequence, flow_id| {
            let mut header = AdvancedHeader::direct(sequence, 1000 + sequence, flow);
            header.flow_id = flow_id;
            let mut wire = Vec::new();
            header.encode(b"direct", &mut wire).unwrap();
            receive(receiver, from, &wire)
        };

        let mut main = MainSenderCore::new(flow, 16).with_ports(711, 913);
        let initial = main.send_payload(b"Main", ntp_now(), Instant::now());
        assert_eq!(
            receive(&mut receiver, peers[0], &initial.bytes).virtual_ports,
            Some(VirtualPorts { src: 711, dst: 913 })
        );
        let zero = Some(AdvancedFlowId::new(0, 0, 0));
        for (index, flow_id) in [
            None,
            zero,
            Some(AdvancedFlowId::new(20, 21, 2)),
            Some(AdvancedFlowId::new(0, 0, 1)),
        ]
        .into_iter()
        .enumerate()
        {
            let input = direct(&mut receiver, peers[0], index as u32 + 1, flow_id);
            assert_eq!(input.advanced_flow_id, flow_id);
            let expected = flow_id.map_or(
                VirtualPorts {
                    src: 32_770,
                    dst: 17_000,
                },
                |id| VirtualPorts {
                    src: id.inner(),
                    dst: id.outer(),
                },
            );
            assert_eq!(input.virtual_ports, Some(expected));
        }

        let main = MainSenderCore::new(flow, 16).send_payload(b"proof", ntp_now(), Instant::now());
        receive(&mut receiver, peers[1], &main.bytes);
        receiver.set_advanced_virtual_destination_port(19_000);
        assert_eq!(
            direct(&mut receiver, peers[0], 5, None).virtual_ports,
            Some(VirtualPorts {
                src: 32_770,
                dst: 19_000
            })
        );
        assert_eq!(
            direct(&mut receiver, peers[1], 1, None).virtual_ports,
            Some(VirtualPorts {
                src: 32_771,
                dst: 18_000
            })
        );

        let mut caller =
            MainMioReceiver::connect(addr(), peers[0], flow, "caller", NackMode::Range).unwrap();
        caller.enable_advanced();
        receive(&mut caller, peers[0], &initial.bytes);
        assert_eq!(
            direct(&mut caller, peers[0], 1, None).virtual_ports,
            Some(VirtualPorts {
                src: 32_769,
                dst: 1968
            })
        );
    }

    #[test]
    fn implicit_port_fallback_preserves_split_pair_identity_across_bond_legs() {
        let flow = 42;
        let source = StdUdpSocket::bind(addr()).unwrap();
        let peer = source.local_addr().unwrap();
        let mut receiver = MainMioReceiver::bind(addr(), flow, "bond", NackMode::Range).unwrap();
        receiver.enable_advanced();
        let secondary = receiver.add_bonded_listener(addr(), 1).unwrap();
        receiver
            .set_advanced_listener_virtual_destination_port(secondary, 20_000)
            .unwrap();
        receiver
            .set_merge_mode(MergeMode::Pairs, Duration::from_secs(1))
            .unwrap();
        let paths = [
            MainReceiverPath::primary(peer),
            MainReceiverPath { listener: 1, peer },
        ];
        let mut sender = MainSenderCore::new(flow, 16);
        for path in paths {
            let proof = sender.build_sender_report(ntp_now());
            receiver
                .handle_datagram_for_output(path, &proof.bytes, PairOutput::Arrival)
                .unwrap();
        }

        let receive = |receiver: &mut MainMioReceiver, index: usize, sequence| {
            let header = AdvancedHeader::direct(sequence, 1_000, flow);
            let mut bytes = Vec::new();
            header.encode(b"half", &mut bytes).unwrap();
            let mut metadata = WireOrderMetadata::default();
            let packet = receiver
                .handle_datagram_for_output(paths[index], &bytes, PairOutput::Wire(&mut metadata))
                .unwrap();
            let Some(MainReceiverEvent::Payload { payload, .. }) = packet else {
                panic!("expected a split wire half");
            };
            metadata.into_input(payload)
        };
        let inputs = [receive(&mut receiver, 0, 0), receive(&mut receiver, 1, 1)];
        assert_eq!(
            inputs[0].virtual_ports,
            Some(VirtualPorts {
                src: 32_771,
                dst: 1968
            })
        );
        assert_eq!(
            inputs[1].virtual_ports,
            Some(VirtualPorts {
                src: 32_772,
                dst: 20_000
            })
        );
        assert_eq!(inputs[1].advanced_flow_id, None);
        assert!(inputs[0]
            .pair_merge
            .unwrap()
            .can_pair_with(inputs[1].pair_merge.unwrap()));
        receiver.set_advanced_virtual_destination_port(21_000);
        assert_eq!(
            receive(&mut receiver, 0, 2).virtual_ports.unwrap().dst,
            21_000
        );
        assert_eq!(
            receive(&mut receiver, 1, 3).virtual_ports.unwrap().dst,
            20_000
        );
        receiver
            .configure_peer(
                peer,
                MainReceiverPeerConfig {
                    advanced_virtual_destination_port: Some(22_000),
                    ..MainReceiverPeerConfig::default()
                },
            )
            .unwrap();
        assert_eq!(
            receive(&mut receiver, 1, 4).virtual_ports.unwrap().dst,
            22_000
        );
    }

    #[test]
    fn source_clocks_separate_interleaved_flow_ids_and_normalize_ssrc() {
        let start = Instant::now();
        let ntp_at = |millis: u64| {
            rist_core::time::ntp_from_unix_duration(Duration::from_millis(1000 + millis))
        };
        let time_at = |millis| start + Duration::from_millis(millis);
        let mut clocks = AdvancedReceiveClocks::default();
        let mut first = AdvancedHeader::direct(0, u32::MAX - 999, 42);
        first.flow_id = Some(AdvancedFlowId::new(1001, 77, 1));
        let mut second = AdvancedHeader::direct(1, 2_000_000, 42);
        second.flow_id = Some(AdvancedFlowId::new(1001, 77, 2));

        assert!(clocks.note_direct_flow(first.ssrc));
        assert!(!clocks.note_direct_flow(second.ssrc | 1));
        assert_eq!(
            clocks.reconstruct_source(first, time_at(0), ntp_at(0), true),
            (ntp_at(0), time_at(0))
        );
        assert_eq!(
            clocks.reconstruct_source(second, time_at(1), ntp_at(1), true),
            (ntp_at(1), time_at(1))
        );

        first.timestamp = first.timestamp.wrapping_add(3000);
        assert_eq!(
            clocks
                .reconstruct_source(first, time_at(8), ntp_at(8), true)
                .1,
            time_at(3)
        );
        second.timestamp += 4000;
        assert_eq!(
            clocks
                .reconstruct_source(second, time_at(9), ntp_at(9), true)
                .1,
            time_at(5)
        );

        first.ssrc |= 1;
        first.timestamp = first.timestamp.wrapping_sub(1000);
        assert_eq!(
            clocks
                .reconstruct_source(first, time_at(10), ntp_at(10), false)
                .1,
            time_at(2)
        );
        assert_eq!(clocks.clocks.len(), 2);
        assert!(clocks.is_direct_flow(first.ssrc));
    }

    #[test]
    fn excess_source_ids_fall_back_to_arrival_without_evicting_active_clocks() {
        let start = Instant::now();
        let mut clocks = AdvancedReceiveClocks::default();
        let mut header = AdvancedHeader::direct(0, 1000, 42);
        let ntp = 1u64 << 32;
        for id in 0..MAX_ADVANCED_SOURCE_CLOCKS {
            header.flow_id = Some(AdvancedFlowId::new(id as u16, 0, 1));
            clocks.reconstruct_source(header, start, ntp, true);
        }
        header.flow_id = None;
        let later = start + Duration::from_millis(10);
        assert_eq!(
            clocks.reconstruct_source(header, later, ntp, true),
            (ntp, later)
        );
        assert_eq!(clocks.clocks.len(), MAX_ADVANCED_SOURCE_CLOCKS);
        header.flow_id = Some(AdvancedFlowId::new(0, 0, 1));
        header.timestamp += 1000;
        assert_eq!(
            clocks.reconstruct_source(header, later, ntp, true).1,
            start + Duration::from_millis(1)
        );
    }

    #[test]
    fn bonded_listeners_share_logical_clocks_and_ssrc_recovery() {
        let flow = 42;
        let source = StdUdpSocket::bind(addr()).unwrap();
        let peer = source.local_addr().unwrap();
        let mut receiver =
            MainMioReceiver::bind(addr(), flow, "receiver", NackMode::Range).unwrap();
        receiver.enable_advanced();
        let primary = receiver.local_addr().unwrap();
        receiver.add_bonded_listener(primary, 1).unwrap();
        receiver.add_bonded_listener(addr(), 2).unwrap();
        let paths = [
            MainReceiverPath::primary(peer),
            MainReceiverPath { listener: 1, peer },
        ];
        let mut sender = MainSenderCore::new(flow, 16);
        for path in paths {
            let proof = sender.build_sender_report(ntp_now());
            let event = receiver
                .handle_datagram_for_output(path, &proof.bytes, PairOutput::Arrival)
                .unwrap();
            assert!(matches!(event, Some(MainReceiverEvent::Rtcp { .. })));
        }

        let mut receive = |path, sequence, timestamp, sub| {
            let mut header = AdvancedHeader::direct(sequence, timestamp, flow);
            header.flow_id = Some(AdvancedFlowId::new(1968, 1971, sub));
            let mut wire = Vec::new();
            header.encode(b"media", &mut wire).unwrap();
            let mut metadata = WireOrderMetadata::default();
            let event = receiver
                .handle_datagram_for_output(path, &wire, PairOutput::Wire(&mut metadata))
                .unwrap();
            let Some(MainReceiverEvent::Payload { payload, .. }) = event else {
                panic!("expected Advanced media");
            };
            assert_eq!(payload.sequence, sequence);
            metadata.into_input(payload).advanced_media.unwrap()
        };
        let first = receive(paths[0], 0, 10_000, 1);
        let second = receive(paths[1], 1, 2_000_000, 2);
        let next_first = receive(paths[1], 3, 11_000, 1);
        let next_second = receive(paths[0], 4, 2_003_000, 2);
        assert_eq!(first.source_at, first.arrived_at);
        assert_eq!(second.source_at, second.arrived_at);
        assert_eq!(
            next_first.source_at,
            first.source_at + Duration::from_millis(1)
        );
        assert_eq!(
            next_second.source_at,
            second.source_at + Duration::from_millis(3)
        );
        assert_eq!(receiver.missing_sequences(), vec![2]);
    }

    #[test]
    fn advanced_multicast_advertises_capability_but_keeps_main_media() {
        let group = SocketAddr::from(([239, 251, 1, 2], 5000));
        let mut sender = MainMioSender::connect(addr(), group, 42, 16).unwrap();
        sender.enable_advanced(rist_core::VirtualPorts::default());
        let packet = sender.build_keepalive(GreKeepalive::librist_default([0; 6]));
        let packet = rist_core::packet::gre::KeepalivePacket::decode(&packet.bytes).unwrap();
        assert!(main_keepalive_advertises_advanced(packet.keepalive.json));
        sender
            .advanced
            .as_mut()
            .unwrap()
            .observe_main(&MAIN_ADVANCED_CAPABILITIES);
        assert!(!sender.advanced_peer_established());
    }

    #[test]
    fn keyed_advanced_peer_drops_clear_direct_data_after_main_proof() {
        let source = StdUdpSocket::bind(addr()).unwrap();
        let source = source.local_addr().unwrap();
        let flow = 0x9876_abcc;
        let secret = b"test";
        let mut receiver =
            MainMioReceiver::bind(addr(), flow, "receiver", NackMode::Range).unwrap();
        receiver.enable_advanced();
        receiver.set_rx_key(PskKey::receiver(128, secret).unwrap());
        let mut sender =
            MainSenderCore::new(flow, 16).with_tx_key(PskKey::new(128, secret).unwrap());
        let main = sender.send_payload(b"main proof", ntp_now(), Instant::now());
        let event = receiver
            .handle_receiver_datagram(source, &main.bytes)
            .unwrap();
        assert!(matches!(event, Some(MainReceiverEvent::Payload { .. })));

        let mut clear = Vec::new();
        AdvancedHeader::direct(1, 0, flow)
            .encode(b"clear injection", &mut clear)
            .unwrap();
        let error = receiver
            .handle_receiver_datagram(source, &clear)
            .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<rist_core::Error>()),
            Some(&rist_core::Error::ClearPacketWithPsk)
        );
        assert_eq!(receiver.psk_receive_counters().clear_packets_dropped, 1);
    }

    #[test]
    fn native_32_bit_nack_retransmits_the_range_across_u16_wrap() {
        let raw = StdUdpSocket::bind(addr()).unwrap();
        raw.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let flow = 0x9876_abcc;
        let mut sender =
            MainMioSender::connect(addr(), raw.local_addr().unwrap(), flow, 128).unwrap();
        sender.enable_advanced(rist_core::VirtualPorts::default());
        let source = raw.local_addr().unwrap();
        let mut keepalive = MainSenderCore::new(flow, 4);
        let packet = keepalive.build_keepalive(advanced_main_keepalive(
            GreKeepalive::librist_default([1; 6]),
        ));
        sender
            .handle_datagram(source, &packet.bytes, false)
            .unwrap();
        sender.set_next_rtp_sequence(0x1_ffff);
        for payload in [b"one", b"two", b"end"] {
            let packet = sender
                .send_payload(payload, ntp_now(), Instant::now())
                .unwrap();
            assert!(AdvancedPacket::decode(&packet.bytes).is_ok());
        }

        let now = ntp_now();
        let mut bytes = Vec::new();
        let nack = rist_core::advanced::AdvancedNack {
            media_ssrc: flow,
            first: 0x1_ffff,
            loss: rist_core::advanced::AdvancedNackLoss::Range { additional: 1 },
        };
        AdvancedControl::Nack(nack)
            .encode_packet(3, now, flow, &mut bytes)
            .unwrap();
        let event = sender.handle_datagram(source, &bytes, false).unwrap();
        let MainSenderEvent::Feedback { retries, .. } = event else {
            panic!("expected repair");
        };
        let mut repairs = retries
            .iter()
            .map(|repair| AdvancedPacket::decode(&repair.bytes).unwrap());
        let first = repairs.next().unwrap();
        let second = repairs.next().unwrap();
        assert!(repairs.next().is_none());
        assert!(first.header.retransmit && second.header.retransmit);
        assert_eq!(
            (first.header.sequence, first.payload),
            (0x1_ffff, &b"one"[..])
        );
        assert_eq!(
            (second.header.sequence, second.payload),
            (0x2_0000, &b"two"[..])
        );
    }
}
