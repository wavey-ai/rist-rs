use super::advanced::{advanced_session_error, main_gre_payload};
use super::*;
use rist_core::advanced::{AdvancedControl, AdvancedEncapsulation};
use rist_core::packet::rtcp::{encode_echo, Echo, EchoKind};

impl MainMultiSenderPeerRuntime {
    pub(super) fn advanced_established(&self, peer: SocketAddr) -> bool {
        !peer.ip().is_multicast()
            && if self.srp.is_some() || self.srp_authenticator.is_some() {
                peer_authenticated(self)
            } else {
                self.sender.rx_peer_proven()
            }
    }

    pub(super) fn advanced_media(&self, peer: SocketAddr) -> bool {
        self.advanced
            .as_ref()
            .is_some_and(AdvancedSender::enabled_for_media)
            && self.advanced_established(peer)
    }

    pub(super) fn install_advanced_srp_keys(
        &mut self,
        request: bool,
    ) -> io::Result<Option<EapolFrame>> {
        let Some(advanced) = &mut self.advanced else {
            return Ok(None);
        };
        let passphrases = if let Some(session) = &self.srp {
            session.negotiated_v4().then(|| {
                let transmit = session
                    .tx_media_passphrase()
                    .filter(|_| session.pending_tx_passphrase_publication().is_none());
                (transmit, session.rx_passphrase())
            })
        } else if let Some(session) = &self.srp_authenticator {
            session
                .negotiated_v4()
                .then(|| (session.tx_media_passphrase(), session.rx_passphrase()))
        } else {
            None
        };
        let Some((transmit, receive)) = passphrases else {
            return Ok(None);
        };
        if self
            .sender
            .install_srp_media_keys(transmit, receive)
            .map_err(core_to_io_error)?
        {
            advanced.set_tx_key(self.sender.fresh_tx_key());
        }
        if request && receive.is_none() {
            if let Some(session) = &mut self.srp {
                return session.request_peer_passphrase().map_err(core_to_io_error);
            }
            if let Some(session) = &mut self.srp_authenticator {
                return session.request_peer_passphrase().map_err(core_to_io_error);
            }
        }
        Ok(None)
    }
}

impl MainMioMultiSender {
    /// Enable per-peer Advanced negotiation and one shared 32-bit history.
    pub fn enable_advanced(&mut self) {
        if self.advanced_compression.is_some() {
            return;
        }
        self.core
            .set_advanced_recovery_depth(rist_core::advanced::DEFAULT_ADVANCED_RECOVERY_DEPTH)
            .expect("the default Advanced depth is supported");
        self.advanced_compression = Some(false);
        for runtime in &mut self.peer_runtime {
            runtime.advanced = Some(AdvancedSender::new(
                self.flow_id,
                self.core.ports_for_peer(&runtime.sender),
                runtime.sender.fresh_tx_key(),
            ));
        }
        if self.auto_keepalive.is_none() {
            self.set_keepalive_mac([0; 6]);
        }
        self.next_timer_at = None;
    }

    pub fn set_advanced_recovery_depth(&mut self, depth: u8) -> rist_core::Result<()> {
        self.core.set_advanced_recovery_depth(depth)
    }

    pub fn set_peer_advanced_compression(&mut self, peer: usize, enabled: bool) -> bool {
        let Some(advanced) = self
            .peer_runtime
            .get_mut(peer)
            .and_then(|runtime| runtime.advanced.as_mut())
        else {
            return false;
        };
        advanced.set_compression(enabled);
        if enabled && self.shared_lz4.is_none() {
            self.shared_lz4 = Some((
                rist_core::advanced::Lz4Compressor::new(),
                Vec::with_capacity(MAX_RIST_DATAGRAM_SIZE),
            ));
        }
        true
    }

    pub fn set_advanced_compression(&mut self, enabled: bool) {
        if self.advanced_compression.is_some() {
            self.advanced_compression = Some(enabled);
            if enabled && self.shared_lz4.is_none() {
                self.shared_lz4 = Some((
                    rist_core::advanced::Lz4Compressor::new(),
                    Vec::with_capacity(MAX_RIST_DATAGRAM_SIZE),
                ));
            }
            for runtime in &mut self.peer_runtime {
                if let Some(advanced) = &mut runtime.advanced {
                    advanced.set_compression(enabled);
                }
            }
        }
    }

    pub fn peer_uses_advanced(&self, peer: usize) -> Option<bool> {
        Some(
            self.peer_runtime
                .get(peer)?
                .advanced_media(self.peers[peer].addr),
        )
    }

    pub(super) fn send_path_keepalive(
        &mut self,
        peer: usize,
        keepalive: GreKeepalive<'_>,
    ) -> io::Result<MainControlPacket> {
        let runtime = &mut self.peer_runtime[peer];
        let established = runtime.advanced_established(self.peers[peer].addr);
        if let Some(advanced) = &mut runtime.advanced {
            let pair_keepalive = advanced.needs_pair_keepalive(self.split_mode != SplitMode::Off);
            if established && advanced.uses_native_control() {
                let (native, attributes) = advanced.keepalive_packets(
                    keepalive.mac,
                    ntp_now(),
                    self.core.cname_for_peer(&runtime.sender),
                )?;
                let (packet, optional) = if pair_keepalive {
                    let marker = self.core.build_keepalive_for_peer(
                        &mut runtime.sender,
                        advanced_main_keepalive(keepalive),
                    );
                    (marker, Some(native))
                } else {
                    (native, None)
                };
                let pending_capacity = self.pending_capacity();
                self.enqueue_datagram(&packet.bytes, peer)?;
                for supplemental in optional.into_iter().chain(std::iter::once(attributes)) {
                    if self.pending.len().saturating_add(self.peers.len()) >= pending_capacity {
                        break;
                    }
                    self.enqueue_datagram(&supplemental.bytes, peer)?;
                }
                return Ok(packet);
            }
        }
        let keepalive = if runtime.advanced.is_some() {
            advanced_main_keepalive(keepalive)
        } else {
            keepalive
        };
        let packet = self
            .core
            .build_keepalive_for_peer(&mut runtime.sender, keepalive);
        self.enqueue_datagram(&packet.bytes, peer)?;
        Ok(packet)
    }

    pub(super) fn send_path_echo(&mut self, peer: usize, now_ntp: u64) -> io::Result<()> {
        let pending_capacity = self.pending_capacity();
        let runtime = &mut self.peer_runtime[peer];
        if !runtime.advanced_media(self.peers[peer].addr) || self.pending.len() >= pending_capacity
        {
            return Ok(());
        }
        let advanced = runtime.advanced.as_mut().expect("negotiated Advanced");
        if advanced.uses_native_control() {
            let packet = advanced.control(
                AdvancedControl::EchoRequest {
                    requester_ssrc: self.flow_id | 1,
                    ntp_timestamp: now_ntp,
                },
                now_ntp,
            )?;
            self.enqueue_datagram(&packet.bytes, peer)?;
        }
        Ok(())
    }

    pub(super) fn handle_path_advanced(
        &mut self,
        peer: usize,
        from: SocketAddr,
        datagram: &[u8],
    ) -> io::Result<Option<MainSenderEvent>> {
        if !self.peer_runtime[peer].advanced_media(from) {
            return Err(advanced_session_error());
        }
        let packet = AdvancedPacket::decode(datagram).map_err(core_to_io_error)?;
        if packet.header.encapsulation == AdvancedEncapsulation::MainGre {
            let path = self.peer_runtime[peer].path;
            let event = self.handle_datagram(path, from, main_gre_payload(packet)?, true)?;
            self.peer_runtime[peer]
                .advanced
                .as_mut()
                .expect("negotiated Advanced")
                .saw_native_control();
            return Ok(event);
        }
        let now = Instant::now();
        let now_ntp = ntp_now();
        let control = packet.control().map_err(core_to_io_error)?;
        let runtime = &mut self.peer_runtime[peer];
        runtime
            .advanced
            .as_mut()
            .expect("negotiated Advanced")
            .saw_native_control();
        runtime.timers.observe_peer_activity(now);
        let mut retries = Vec::new();
        match control {
            AdvancedControl::Nack(nack)
                if nack.media_ssrc & !1 == self.flow_id & !1
                    // librist 0.2.20 puts its own protected SSRC in the
                    // NACK body and its unprotected SSRC in the header.
                    || (packet.header.ssrc & 1 == 1
                        && nack.media_ssrc == packet.header.ssrc & !1) =>
            {
                self.update_paths(now);
                let sequences: Vec<_> = nack.sequences().collect();
                if self.retry_cadence.enabled() {
                    self.enqueue_paced_retries(peer, sequences, now);
                    retries = self.poll_paced_retries(now, Some(peer))?.packets;
                } else {
                    let egress = self.repair_egress(peer, now);
                    let (state, alternate) =
                        split_sender_peer_states(&mut self.peer_runtime, peer, egress);
                    retries = self
                        .core
                        .retransmit_advanced_routed_for_peer(state, alternate, &sequences, now);
                    self.send_path_retries(peer, egress, &mut retries, now)?;
                }
            }
            AdvancedControl::EchoRequest {
                requester_ssrc,
                ntp_timestamp,
            } => {
                let reply = runtime
                    .advanced
                    .as_mut()
                    .expect("negotiated Advanced")
                    .control(
                        AdvancedControl::EchoResponse {
                            requester_ssrc,
                            ntp_timestamp,
                            processing_delay_us: 0,
                        },
                        now_ntp,
                    )?;
                self.enqueue_datagram(&reply.bytes, peer)?;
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
                    .handle_reduced_feedback_outcome_for_peer(
                        &mut runtime.sender,
                        &rtcp,
                        now_ntp,
                        now,
                    )
                    .map_err(core_to_io_error)?;
            }
            _ => {}
        }
        self.flush_pending()?;
        Ok(Some(MainSenderEvent::Feedback { from, retries }))
    }

    pub(super) fn send_path_retries(
        &mut self,
        ingress: usize,
        egress: usize,
        retries: &mut Vec<MainOutboundPacket>,
        now: Instant,
    ) -> io::Result<()> {
        let mut sent = 0;
        let mut attempted = 0;
        let result = (|| {
            while attempted < retries.len() {
                if self.pending_room()? == 0 {
                    break;
                }
                let retry = &mut retries[attempted];
                match self.send_path_repair(ingress, egress, retry, 1, now)? {
                    DatagramWrite::Sent => {
                        retries.swap(sent, attempted);
                        sent += 1;
                    }
                    DatagramWrite::Dropped => self.core.retransmit_not_sent_wire_for_peer(
                        &mut self.peer_runtime[ingress].sender,
                        retry.rtp_sequence,
                        retry.bytes.len(),
                    ),
                }
                attempted += 1;
            }
            Ok(())
        })();
        for unsent in &retries[attempted..] {
            self.core.retransmit_not_sent_wire_for_peer(
                &mut self.peer_runtime[ingress].sender,
                unsent.rtp_sequence,
                unsent.bytes.len(),
            );
        }
        retries.truncate(sent);
        result
    }

    pub(super) fn send_path_repair(
        &mut self,
        ingress: usize,
        peer: usize,
        retry: &mut MainOutboundPacket,
        reserved: usize,
        now: Instant,
    ) -> io::Result<DatagramWrite> {
        let path = self.peer_runtime[peer].path;
        if self.socket.librist_socket_retries
            && self.pending.iter().any(|packet| packet.path == path)
        {
            self.flush_pending()?;
        }
        let capacity = self.pending_capacity();
        let runtime = &mut self.peer_runtime[peer];
        let destination = self.peers[peer].addr;
        if !runtime.advanced_media(destination) {
            let socket = path.map_or(&mut self.socket, |path| &mut self.paths[path].1);
            return write_multi_or_queue(
                socket,
                &mut self.pending,
                &mut self.spare,
                capacity,
                (path, destination),
                &retry.bytes,
                &[],
            );
        }
        let (saved_rtp, source_ntp, source_port) = self
            .core
            .saved_rtp_with_source_port(retry.rtp_sequence)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Advanced repair has no send history",
                )
            })?;
        let advanced = runtime.advanced.as_mut().expect("negotiated Advanced");
        let (announcement, bytes) =
            advanced.encode_repair(retry, saved_rtp, source_ntp, source_port)?;
        let socket = path.map_or(&mut self.socket, |path| &mut self.paths[path].1);
        send_announcement_on_path(
            socket,
            &mut self.pending,
            &mut self.spare,
            capacity,
            (path, destination),
            reserved,
            announcement,
        );
        let write = write_multi_or_queue(
            socket,
            &mut self.pending,
            &mut self.spare,
            capacity,
            (path, destination),
            bytes,
            &[],
        )?;
        if write == DatagramWrite::Dropped {
            return Ok(write);
        }
        let prepared_bytes = retry.bytes.len();
        retry.bytes.clear();
        retry.bytes.extend_from_slice(bytes);
        self.core.replace_peer_repair_bandwidth(
            &mut self.peer_runtime[ingress].sender,
            prepared_bytes,
            retry.bytes.len(),
        );
        self.core.record_primary_bandwidth_for_peer(
            &mut self.peer_runtime[peer].sender,
            now,
            retry.bytes.len(),
        );
        Ok(write)
    }
}

pub(super) fn send_announcement_on_path(
    socket: &mut RtpUdpSocket,
    pending: &mut VecDeque<PendingMultiDatagram>,
    spare: &mut Vec<Vec<u8>>,
    capacity: usize,
    destination: (Option<usize>, SocketAddr),
    reserved: usize,
    announcement: Option<MainControlPacket>,
) {
    if pending.len().saturating_add(reserved) < capacity {
        if let Some(announcement) = announcement {
            let _ = send_multi_or_queue(
                socket,
                pending,
                spare,
                capacity,
                destination,
                &announcement.bytes,
                &[],
            );
        }
    }
}
