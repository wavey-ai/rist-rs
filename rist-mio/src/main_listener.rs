use super::*;
use rist_core::auth::EAPOL_TYPE_START;
use rist_core::packet::gre::{decode_eapol_payload, decode_main_packet, GRE_PROTOCOL_TYPE_EAPOL};
use rist_core::packet::rtcp::{decode_compound, RtcpPacket};

const MAIN_LISTENER_SRP_CANDIDATES: usize = 16;

pub(crate) struct MainListeningGroup {
    configuration: MainMioListenerConfig,
    arrival_clock: Option<fn() -> u64>,
    authenticator: Option<EapSrpAuthenticatorSession>,
    cname: Option<String>,
    rx_key: Option<PskKey>,
    candidates: VecDeque<(SocketAddr, PskKey)>,
    srp_candidates: VecDeque<(SocketAddr, EapSrpAuthenticatorSession)>,
    pub(crate) representative: Option<usize>,
}

/// Settings shared by the receivers that connect to one Main listener.
#[derive(Debug, Clone, Default)]
pub struct MainMioListenerConfig {
    pub weight: u32,
    pub session: Option<MainSessionConfig>,
    pub recovery: Option<(RecoveryConfig, CongestionControlMode)>,
    pub ports: Option<VirtualPorts>,
    pub psk: Option<PskKey>,
    /// Require SRP authentication before a receiver can join the listener.
    pub srp: Option<SrpCredentialStore>,
    pub srp_compat_legacy: bool,
    pub advanced_compression: Option<bool>,
    pub rtt_mute: RttMuteConfig,
}

impl MainMioMultiSender {
    /// Actual bound addresses of the registered listeners, in bind order.
    pub fn listener_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.paths
            .iter()
            .enumerate()
            .filter(|(index, _)| self.listeners.contains_key(index))
            .map(|(_, (_, socket))| socket.local_addr())
            .collect()
    }

    /// Add a local Main socket that accepts independent receivers. Its weight
    /// is shared by the group of receivers that connect to this socket.
    pub fn add_listener(&mut self, local: SocketAddr, weight: u32) -> io::Result<SocketAddr> {
        self.add_listener_with_config(
            local,
            MainMioListenerConfig {
                weight,
                ..MainMioListenerConfig::default()
            },
        )
    }

    pub fn add_listener_with_config(
        &mut self,
        local: SocketAddr,
        configuration: MainMioListenerConfig,
    ) -> io::Result<SocketAddr> {
        self.add_listener_with_cname(local, configuration, None)
    }

    /// Adds a configured listener whose discovered peers use its CNAME.
    pub fn add_listener_with_cname(
        &mut self,
        local: SocketAddr,
        configuration: MainMioListenerConfig,
        cname: Option<String>,
    ) -> io::Result<SocketAddr> {
        self.add_listener_with_authenticator(local, configuration, cname, None)
    }

    /// Bind a listener using a shared application-backed authenticator or
    /// the credentials already in its configuration. Each remote receiver
    /// completes a separate SRP exchange.
    pub fn add_listener_with_authenticator(
        &mut self,
        local: SocketAddr,
        configuration: MainMioListenerConfig,
        cname: Option<String>,
        authenticator: Option<EapSrpAuthenticatorSession>,
    ) -> io::Result<SocketAddr> {
        self.add_listener_with_arrival_clock(local, configuration, cname, authenticator, None)
    }

    /// Bind a listener whose admitted peers share the given original-media clock.
    pub fn add_listener_with_arrival_clock(
        &mut self,
        local: SocketAddr,
        configuration: MainMioListenerConfig,
        cname: Option<String>,
        authenticator: Option<EapSrpAuthenticatorSession>,
        clock: Option<fn() -> u64>,
    ) -> io::Result<SocketAddr> {
        if authenticator.is_some() && configuration.srp.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "listener has two SRP authenticators",
            ));
        }
        if local.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a sender listener requires a unicast bind address",
            ));
        }
        let mut socket =
            RtpUdpSocket::bind_preserving_ports(local, self.flow_id, &self.configured_ports)?;
        socket.librist_socket_retries = self.socket.librist_socket_retries;
        let bound = socket.local_addr()?;
        if let Some(registration) = &self.registration {
            socket.register(
                &registration.registry,
                registration.token,
                registration.interests,
            )?;
        }
        let path = self.paths.len();
        self.paths.push((
            MainMioPeerNetwork {
                local,
                interface: NetworkInterface::Default,
                multicast_hop_limit: None,
            },
            socket,
        ));
        if let Some((recovery, _)) = &configuration.recovery {
            self.core.extend_history_for_listener(recovery);
        }
        self.retry_cadence
            .register(configuration.recovery.as_ref().map_or_else(
                || self.core.send_recovery_settings(None).0,
                |(recovery, _)| recovery,
            ));
        self.librist_buffer_offer.register(
            &self.core,
            None,
            configuration
                .recovery
                .as_ref()
                .map(|(recovery, _)| recovery),
        );
        self.listeners.insert(
            path,
            MainListeningGroup {
                rx_key: configuration.psk.as_ref().map(PskKey::receiver_for),
                configuration,
                arrival_clock: clock,
                authenticator,
                cname,
                candidates: VecDeque::new(),
                srp_candidates: VecDeque::new(),
                representative: None,
            },
        );
        Ok(bound)
    }

    pub(crate) fn accept_listener_peer(
        &mut self,
        path: usize,
        from: SocketAddr,
        datagram: &[u8],
    ) -> io::Result<Option<(usize, MainPacket)>> {
        let Some(group) = self.listeners.get_mut(&path) else {
            return Ok(None);
        };
        let Some((packet, key)) = group.check_feedback(&self.core, from, datagram)? else {
            return Ok(None);
        };
        Ok(self
            .add_listener_peer(path, from, key, None)
            .map(|peer| (peer, packet)))
    }

    pub(crate) fn handle_listener_eapol(
        &mut self,
        path: usize,
        from: SocketAddr,
        datagram: &[u8],
    ) -> io::Result<Option<MainSenderEvent>> {
        let (header, _) = GreHeader::decode(datagram).map_err(core_to_io_error)?;
        if header.protocol_type != GRE_PROTOCOL_TYPE_EAPOL {
            return Ok(None);
        }
        self.ensure_pending_capacity()?;
        let frame = decode_eapol_payload(datagram)
            .map_err(core_to_io_error)?
            .frame;
        let Some((response, session)) = self
            .listeners
            .get_mut(&path)
            .expect("known listener socket")
            .authenticate_candidate(from, &frame)?
        else {
            return Ok(None);
        };
        let packet = response
            .map(|frame| self.core.build_eapol(&frame))
            .transpose()
            .map_err(core_to_io_error)?;
        if let Some(session) = session {
            let peer = self
                .add_listener_peer(path, from, None, Some(session))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Main listener peer capacity is full",
                    )
                })?;
            if let Some(request) = self.peer_runtime[peer].install_advanced_srp_keys(true)? {
                self.send_eapol_frame_to(peer, &request)?;
            }
        }
        if let Some(packet) = packet {
            self.enqueue_datagram_on_path(&packet.bytes, Some(path), from)?;
            self.flush_pending()?;
        }
        Ok(Some(MainSenderEvent::Eapol { from, frame }))
    }

    fn add_listener_peer(
        &mut self,
        path: usize,
        from: SocketAddr,
        key: Option<PskKey>,
        srp: Option<EapSrpAuthenticatorSession>,
    ) -> Option<usize> {
        let weight = self.listeners[&path].configuration.weight;
        let total = self
            .peer_runtime
            .iter()
            .filter(|peer| {
                peer.path
                    .is_some_and(|path| self.listeners.contains_key(&path))
            })
            .count();
        let now = Instant::now();
        let peer = if total < DEFAULT_MAIN_PEER_CAPACITY {
            self.push_peer(from, weight, Some(path))
        } else {
            let slot = self.peer_runtime.iter().position(|peer| {
                peer.path
                    .is_some_and(|path| self.listeners.contains_key(&path))
                    && peer_hard_dead(peer, self.recovery_buffer, now)
            })?;
            let old_key = (self.peer_runtime[slot].path, self.peers[slot].addr);
            if self.peer_index.get(&old_key) == Some(&slot) {
                self.peer_index.remove(&old_key);
            }
            self.retry_cadence.discard_peer(slot);
            self.peers[slot] = MainMioPeer { addr: from, weight };
            self.peer_index.insert((Some(path), from), slot);
            self.peer_runtime[slot] = self.new_peer_runtime(from, Some(path));
            self.core.peer_history_changed();
            self.selector.set_weight(slot, weight);
            self.next_path_check = None;
            slot
        };
        let group = &self.listeners[&path];
        let configuration = &group.configuration;
        let runtime = &mut self.peer_runtime[peer];
        runtime.arrival_clock = group.arrival_clock;
        runtime.srp = None;
        runtime.srp_authenticator = srp;
        if let Some(cname) = &group.cname {
            runtime.sender.set_cname(cname.as_str());
        }
        if let Some(key) = &configuration.psk {
            runtime.own_psk = true;
            runtime.sender.set_tx_key(key.fresh_sender_copy());
        }
        let key = key.or_else(|| configuration.psk.as_ref().map(PskKey::receiver_for));
        if let Some(key) = key {
            runtime.sender.set_rx_key(key);
        }
        if let Some(session) = configuration.session {
            runtime.timers.set_config(session);
        }
        if let Some((recovery, congestion)) = &configuration.recovery {
            runtime.recovery_buffer = Some(recovery.length_max);
            runtime
                .sender
                .set_recovery_config(recovery.clone(), *congestion);
        }
        if let Some(ports) = configuration.ports {
            runtime.sender.set_ports(ports.src, ports.dst);
        }
        if let Some(advanced) = &mut runtime.advanced {
            advanced.set_ports(self.core.ports_for_peer(&runtime.sender));
            if configuration.psk.is_some() {
                advanced.set_tx_key(runtime.sender.fresh_tx_key());
            }
            if let Some(compress) = configuration.advanced_compression {
                advanced.set_compression(compress);
            }
        }
        runtime.mute_config = configuration.rtt_mute;
        runtime.timers.observe_peer_activity(now);
        self.retry_cadence
            .register(self.core.send_recovery_settings(Some(&runtime.sender)).0);
        self.librist_buffer_offer.register(
            &self.core,
            Some(peer),
            configuration
                .recovery
                .as_ref()
                .map(|(recovery, _)| recovery),
        );
        Some(peer)
    }

    pub(crate) fn refresh_listener_routes(&mut self, now: Instant) {
        for listener in self.listeners.values_mut() {
            listener.representative = None;
        }
        for (index, runtime) in self.peer_runtime.iter().enumerate() {
            let Some(group) = runtime.path.and_then(|path| self.listeners.get_mut(&path)) else {
                continue;
            };
            if group.representative.is_none()
                && !runtime.stalled
                && !runtime.mute.muted
                && !peer_hard_dead(runtime, self.recovery_buffer, now)
                && peer_authenticated(runtime)
            {
                group.representative = Some(index);
            }
        }
    }
}

impl MainListeningGroup {
    pub(crate) fn requires_srp(&self) -> bool {
        self.authenticator.is_some() || self.configuration.srp.is_some()
    }

    fn authenticate_candidate(
        &mut self,
        from: SocketAddr,
        frame: &EapolFrame,
    ) -> io::Result<Option<(Option<EapolFrame>, Option<EapSrpAuthenticatorSession>)>> {
        let mut session = if let Some(index) = self
            .srp_candidates
            .iter()
            .position(|(peer, _)| *peer == from)
        {
            self.srp_candidates
                .remove(index)
                .expect("candidate index exists")
                .1
        } else if frame.packet_type == EAPOL_TYPE_START {
            self.authenticator.clone().unwrap_or_else(|| {
                let credentials = self
                    .configuration
                    .srp
                    .as_ref()
                    .expect("SRP listener credentials");
                EapSrpAuthenticatorSession::new(credentials.clone())
                    .with_session_key_passphrase(false)
                    .with_srp_compat_legacy(self.configuration.srp_compat_legacy)
            })
        } else {
            return Ok(None);
        };
        let response = session.handle_frame(frame).map_err(core_to_io_error);
        if session.authenticated() {
            return response.map(|response| Some((response, Some(session))));
        }
        if self.srp_candidates.len() == MAIN_LISTENER_SRP_CANDIDATES {
            self.srp_candidates.pop_front();
        }
        self.srp_candidates.push_back((from, session));
        response.map(|response| Some((response, None)))
    }

    pub(crate) fn set_weight(&mut self, weight: u32) {
        self.configuration.weight = weight;
    }

    pub(crate) fn reset_default_key_candidates(&mut self) {
        if self.rx_key.is_none() {
            self.candidates.clear();
        }
    }

    fn check_feedback(
        &mut self,
        core: &MainSenderCore,
        peer: SocketAddr,
        datagram: &[u8],
    ) -> io::Result<Option<(MainPacket, Option<PskKey>)>> {
        let (header, _) = GreHeader::decode(datagram).map_err(core_to_io_error)?;
        if !matches!(
            header.protocol_type,
            GRE_PROTOCOL_TYPE_REDUCED | GRE_PROTOCOL_TYPE_VSF
        ) {
            return Ok(None);
        }
        let mut candidate = self
            .candidates
            .iter()
            .position(|(source, _)| *source == peer)
            .and_then(|index| self.candidates.remove(index).map(|(_, key)| key))
            .or_else(|| self.rx_key.as_ref().map(PskKey::fresh_copy))
            .or_else(|| core.fresh_rx_key());
        let result = decode_main_packet(datagram, candidate.as_mut());
        if let Ok(MainPacket::Reduced(reduced)) = result.as_ref() {
            if looks_like_rtcp(&reduced.payload)
                && candidate.as_ref().map_or(true, PskKey::receive_proven)
                && decode_compound(&reduced.payload)
                    .map_err(core_to_io_error)?
                    .into_iter()
                    .any(|rtcp| {
                        matches!(
                            rtcp,
                            RtcpPacket::ReceiverReport(_)
                                | RtcpPacket::EmptyReceiverReport { .. }
                                | RtcpPacket::Echo(_)
                        )
                    })
            {
                return result
                    .map(|packet| Some((packet, candidate)))
                    .map_err(core_to_io_error);
            }
        }
        if let Some(key) = candidate {
            if self.candidates.len() == MAIN_LISTENER_KEY_CANDIDATES {
                self.candidates.pop_front();
            }
            self.candidates.push_back((peer, key));
        }
        result.map(|_| None).map_err(core_to_io_error)
    }
}
