use super::*;

const CALLER_SRP_RETRY: Duration = Duration::from_millis(500);
const CALLER_SRP_START_COPIES: u8 = 6;
const MIN_CALLER_PROBE_INTERVAL: Duration = Duration::from_millis(5);

/// Settings for one local socket in a Main or Advanced receive bond.
#[derive(Clone, Default)]
pub struct MainReceiverBondPathConfig {
    /// This socket accepts datagrams only from this peer when configured.
    /// A listener discovers remote sources when this is absent.
    pub remote: Option<SocketAddr>,
    pub recovery_priority: u32,
    pub peer: MainReceiverPeerConfig,
    pub srp_client: Option<EapSrpClientSession>,
    pub srp_authenticator: Option<EapSrpAuthenticatorSession>,
}

pub(super) struct MainReceiverCallerStartup {
    pub(super) next_probe: Instant,
    start: Option<EapolFrame>,
    start_copies: u8,
}

impl MainReceiverCallerStartup {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            next_probe: now,
            start: None,
            start_copies: 0,
        }
    }

    pub(super) fn authenticated(&mut self, now: Instant) {
        self.start = None;
        self.start_copies = 0;
        self.next_probe = now;
    }
}

pub(super) fn receiver_caller_matches(
    configurations: &HashMap<usize, MainReceiverBondPathConfig>,
    legacy_peer: Option<SocketAddr>,
    path: MainReceiverPath,
) -> bool {
    receiver_caller_remote(configurations, legacy_peer, path.listener) == Some(path.peer)
}

pub(super) fn receiver_caller_remote(
    configurations: &HashMap<usize, MainReceiverBondPathConfig>,
    legacy_peer: Option<SocketAddr>,
    listener: usize,
) -> Option<SocketAddr> {
    configurations.get(&listener).map_or_else(
        || (listener == 0).then_some(legacy_peer).flatten(),
        |configuration| configuration.remote,
    )
}

pub(super) fn inherits_authenticator(
    configurations: &HashMap<usize, MainReceiverBondPathConfig>,
    path: MainReceiverPath,
) -> bool {
    configurations
        .get(&path.listener)
        .map_or(true, |configuration| {
            configuration.remote.is_none() && configuration.srp_authenticator.is_none()
        })
}

pub(super) fn either_path_configuration<'a>(
    configurations: &'a HashMap<usize, MainReceiverBondPathConfig>,
    sources: &'a HashMap<SocketAddr, MainReceiverPeerConfig>,
    path: MainReceiverPath,
) -> impl Iterator<Item = &'a MainReceiverPeerConfig> {
    configurations
        .get(&path.listener)
        .map(|configuration| &configuration.peer)
        .into_iter()
        .chain(sources.get(&path.peer))
}

pub(super) fn receiver_runtime_configuration(
    configurations: &HashMap<usize, MainReceiverBondPathConfig>,
    sources: &HashMap<SocketAddr, MainReceiverPeerConfig>,
    path: MainReceiverPath,
) -> Option<MainReceiverPeerConfig> {
    let mut configurations = either_path_configuration(configurations, sources, path);
    let first = configurations.next()?;
    let Some(fallback) = configurations.next() else {
        return Some(first.clone());
    };
    Some(MainReceiverPeerConfig {
        recovery: first
            .recovery
            .as_ref()
            .or(fallback.recovery.as_ref())
            .cloned(),
        session: first.session.or(fallback.session),
        psk: first.psk.as_ref().or(fallback.psk.as_ref()).cloned(),
        cname: first.cname.as_ref().or(fallback.cname.as_ref()).cloned(),
        advanced_virtual_destination_port: first
            .advanced_virtual_destination_port
            .or(fallback.advanced_virtual_destination_port),
    })
}

impl MainMioReceiver {
    /// Set the existing bound socket's role and policy within a receive bond.
    /// Configure the primary socket before processing incoming traffic.
    pub fn configure_primary_bond_path(
        &mut self,
        configuration: MainReceiverBondPathConfig,
    ) -> io::Result<()> {
        let local = self.local_addr()?;
        self.validate_bond_path(local, &configuration)?;
        if self.bond_path_configuration.contains_key(&0)
            || self.peer_runtime.keys().any(|path| path.listener == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the primary receive path is already configured or active",
            ));
        }
        self.add_bonded_listener(local, configuration.recovery_priority)?;
        self.install_bond_path(0, configuration);
        Ok(())
    }

    /// Bind an additional socket to the shared bond and return its actual address.
    /// Repeating a remote is supported by binding a separate local socket.
    pub fn add_bond_path(
        &mut self,
        local: SocketAddr,
        configuration: MainReceiverBondPathConfig,
    ) -> io::Result<SocketAddr> {
        self.validate_bond_path(local, &configuration)?;
        if local.port() != 0 && self.listener_addrs()?.contains(&local) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "a receive path already uses that local socket address",
            ));
        }
        let bound = self.add_bonded_listener(local, configuration.recovery_priority)?;
        self.install_bond_path(self.bonded_listeners.len(), configuration);
        Ok(bound)
    }

    fn validate_bond_path(
        &self,
        local: SocketAddr,
        configuration: &MainReceiverBondPathConfig,
    ) -> io::Result<()> {
        if local.ip().is_multicast()
            || configuration.remote.is_some_and(|remote| {
                remote.ip().is_multicast() || remote.ip().is_unspecified() || remote.port() == 0
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive bond paths require unicast addresses",
            ));
        }
        let wrong_role = if let Some(remote) = configuration.remote {
            ensure_same_address_family(local, remote)?;
            if self.peer_runtime.len() >= self.max_peers {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "receiver peer runtime limit reached",
                ));
            }
            configuration.srp_authenticator.is_some()
        } else {
            configuration.srp_client.is_some()
        };
        if wrong_role {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP role does not match the receive path",
            ));
        }
        Ok(())
    }

    fn install_bond_path(&mut self, listener: usize, configuration: MainReceiverBondPathConfig) {
        let remote = configuration.remote;
        self.bond_path_configuration.insert(listener, configuration);
        if let Some(peer) = remote {
            // The primary socket reserves ID 1 at bind. Adding another
            // socket already reserved the next ID from the shared counter.
            let peer_id = if listener == 0 {
                1
            } else {
                self.last_advanced_peer_id
            };
            self.bond_caller_peer_ids.insert(listener, peer_id);
            self.reset_bond_caller(MainReceiverPath { listener, peer }, Instant::now());
        }
    }

    pub(super) fn reset_bond_caller(&mut self, path: MainReceiverPath, now: Instant) {
        let configured = &self.bond_path_configuration[&path.listener];
        let options = receiver_runtime_configuration(
            &self.bond_path_configuration,
            &self.peer_configuration,
            path,
        );
        let ports = VirtualPorts {
            src: 32_768u16.wrapping_add(self.bond_caller_peer_ids[&path.listener]),
            dst: advanced_destination_port(
                self.advanced_virtual_destination_port,
                self.advanced_listener_virtual_destination_ports
                    .get(&path.listener),
                options
                    .as_ref()
                    .and_then(|config| config.advanced_virtual_destination_port),
            ),
        };
        let mut runtime = MainReceiverPeerRuntime::new(
            &self.core,
            self.timers.config(),
            None,
            configured.srp_client.clone(),
            options.as_ref(),
        )
        .with_implicit_advanced_ports(ports);
        runtime.caller_startup = Some(MainReceiverCallerStartup::new(now));
        self.peer_runtime.insert(path, runtime);
    }

    pub(super) fn restore_bond_callers(&mut self, now: Instant) {
        let missing: Vec<_> = self
            .bond_path_configuration
            .iter()
            .filter_map(|(&listener, configuration)| {
                let path = MainReceiverPath {
                    listener,
                    peer: configuration.remote?,
                };
                (!self.peer_runtime.contains_key(&path)).then_some(path)
            })
            .collect();
        for path in missing {
            self.reset_bond_caller(path, now);
        }
    }

    /// Enable timed startup and reauthentication for a standalone unicast caller.
    /// Callers in a typed bond already have this scheduling enabled.
    pub fn enable_caller_probes(&mut self, now: Instant) {
        let Some(peer) = self
            .configured_peer
            .filter(|peer| !peer.ip().is_multicast())
        else {
            return;
        };
        let path = MainReceiverPath::primary(peer);
        let runtime = self.peer_runtime.entry(path).or_insert_with(|| {
            let configuration = self.peer_configuration.get(&peer);
            let destination = advanced_destination_port(
                self.advanced_virtual_destination_port,
                self.advanced_listener_virtual_destination_ports.get(&0),
                configuration.and_then(|config| config.advanced_virtual_destination_port),
            );
            let ports = allocate_implicit_advanced_ports(
                &mut self.last_advanced_peer_id,
                true,
                destination,
            );
            MainReceiverPeerRuntime::new(
                &self.core,
                self.timers.config(),
                self.srp.clone(),
                self.srp_client.clone(),
                configuration,
            )
            .with_implicit_advanced_ports(ports)
        });
        runtime
            .caller_startup
            .get_or_insert_with(|| MainReceiverCallerStartup::new(now));
    }

    /// Poll startup and reauthentication independently on every caller socket.
    /// This is also driven by the receiver's all-peer RTCP poll.
    pub fn poll_bond_callers(&mut self, now: Instant) -> io::Result<usize> {
        let mut sent = 0;
        let mut error = None;
        for (&path, runtime) in &mut self.peer_runtime {
            let Some(startup) = &mut runtime.caller_startup else {
                continue;
            };
            if now < startup.next_probe {
                continue;
            }
            let session = runtime.timers.config();
            let probe_interval = session.keepalive_interval.max(MIN_CALLER_PROBE_INTERVAL);
            startup.next_probe = now + probe_interval;
            let socket =
                main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener);
            let mut send = |bytes: &[u8]| match socket.send_packet_to(path.peer, bytes) {
                Ok(_) => sent += 1,
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock || is_reported_icmp_error(&err) => {}
                Err(err) => error = Some(err),
            };
            let reauthenticate = runtime.timers.last_peer_activity().is_some_and(|last| {
                now.saturating_duration_since(last)
                    > session
                        .session_timeout
                        .max(session.keepalive_interval.saturating_mul(4))
            });
            if let Some(client) = &mut runtime.srp_client {
                if !client.authenticated() || reauthenticate {
                    if startup.start.is_none() || startup.start_copies >= CALLER_SRP_START_COPIES {
                        startup.start = Some(client.start());
                        startup.start_copies = 0;
                    }
                    let frame = startup.start.as_ref().expect("the caller has begun SRP");
                    send(
                        &runtime
                            .core
                            .build_eapol(frame)
                            .map_err(core_to_io_error)?
                            .bytes,
                    );
                    startup.start_copies += 1;
                    let interval = if startup.start_copies >= CALLER_SRP_START_COPIES {
                        session.session_timeout.max(CALLER_SRP_RETRY)
                    } else {
                        CALLER_SRP_RETRY
                    };
                    startup.next_probe = now + interval;
                    continue;
                }
            }
            if runtime.receive_flows.is_empty() {
                send(&runtime.core.build_feedback().bytes);
                if self.advanced {
                    send(
                        &runtime
                            .core
                            .build_keepalive(advanced_main_keepalive(
                                GreKeepalive::librist_default([0; 6]),
                            ))
                            .bytes,
                    );
                }
            }
        }
        match error {
            Some(error) if sent == 0 => Err(error),
            _ => Ok(sent),
        }
    }

    pub(super) fn note_configured_bond_window(
        &mut self,
        path: MainReceiverPath,
        flow_id: u32,
        now: Instant,
    ) {
        if self.bond_path_configuration.is_empty() {
            return;
        }
        let Some(runtime) = self.peer_runtime.get(&path) else {
            return;
        };
        let Some(flow) = runtime.receive_flows.get(&flow_id) else {
            return;
        };
        let cohort = MainReceiveCohort::new(flow_id, flow.framing);
        let variable = {
            let recovery = runtime.core.recovery_config().0;
            recovery.length_min < recovery.length_max
        };
        if let std::collections::hash_map::Entry::Vacant(entry) =
            self.configured_bond_windows.entry(cohort)
        {
            if let Some(window) = runtime.core.bonded_flow_buffer(flow_id) {
                entry.insert(window);
                self.bonded_core_mut_for_framing(cohort.framing)
                    .set_bonded_flow_buffer(flow_id, Some(window), now);
            }
        }
        if variable || self.adaptive_bond_flows.contains(&cohort) {
            self.refresh_bonded_buffer(now);
        }
    }
}
