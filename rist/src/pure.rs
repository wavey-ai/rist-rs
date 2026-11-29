//! Pure Rust RIST implementation surface.
//!
//! This module is available with the `pure-rust` feature. It exposes the
//! sans-I/O protocol core and the Mio UDP transport without going through
//! librist FFI.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

mod ordered;
mod pacer;
mod pairing;
mod playout;

pub mod core {
    pub use rist_core::*;
}

pub mod mio {
    pub use rist_mio::{
        MainMediaFlowTimedOut, MainMioMultiSend, MainMioMultiSender, MainMioPeer,
        MainMioPeerControlPacket, MainMioPeerPacket, MainMioReceiver, MainMioSender,
        MainMioSessionPoll, MainReceiverEvent, MainReceiverEventQueues, MainSenderEvent,
        MainSenderEventQueues, NetworkInterface, ReceivePeerId, RtpUdpSocket,
        ShardedMainMultiSender, SimpleMioReceiver, SimpleMioSender,
    };
}

pub use ordered::{
    BackgroundReceiver, BackgroundReceiverBuilder, FifoReceiver, OrderedReceiver,
    ReceiveBlockMetadata, ReceiveFlags, ReceiveFraming, ReceiveTimestamp, ReceiveTimestampClock,
    ReceivedBlock,
};
pub use rist_core::auth::SrpVerifierProvider;
pub use rist_core::pairing::{MergeMode, SplitMode};
pub use rist_core::{
    AesKeySize, CongestionControlMode, ConnectionConfig, EncryptionConfig, Endpoint,
    MainControlPacket, MainOutboundPacket, MainReceiverCore, MainReceiverFeedback, MainSenderCore,
    MainSessionConfig, MainSessionPoll, MultiplexMode, NullPacketSuppression, OutboundPacket,
    PeerConfig, PeerSelection, Profile, PskKey, ReceivedPayload, ReceiverStats, RecoveryConfig,
    RecoveryMode, RecoveryTuning, RtcpIntervals, SenderHistoryRtt, SenderStats, SimpleReceiverCore,
    SimpleSenderCore, SrpCredentialStore, SrpHashVersion, SrpUserRecord, TimingMode, VirtualPorts,
    WeightedPeerSelector,
};
pub use rist_mio::MainReceiverPeerConfig;
pub use rist_mio::ReceivePeerId;
pub use rist_mio::SocketBackpressureStats;
pub use rist_mio::WireReceivePath;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error(transparent)]
    Core(#[from] rist_core::Error),

    #[error("profile {0:?} is not implemented by the pure Rust transport")]
    UnsupportedProfile(Profile),

    /// Encryption (a PSK or SRP) was configured for a profile that has
    /// none: RIST Simple Profile cannot encrypt, so a keyed Simple endpoint
    /// is refused instead of sending and accepting clear packets.
    #[error("profile {0:?} does not support encryption (PSK or SRP); use the Main profile")]
    EncryptionUnsupported(Profile),

    #[error("RIST URL option {0} is not implemented by this pure Rust builder")]
    UnsupportedUrlOption(String),

    #[error("RIST URL profile {url:?} does not match builder profile {builder:?}")]
    UrlProfileMismatch { builder: Profile, url: Profile },

    #[error("sender peer address is missing")]
    MissingPeer,

    #[error("URL must be a sender peer URL")]
    ExpectedPeerUrl,

    #[error("URL must be a receiver listen URL")]
    ExpectedListenUrl,

    #[error("address did not resolve: {0}")]
    AddressResolution(String),

    #[error("invalid multicast configuration: {0}")]
    InvalidMulticastConfig(String),

    #[error(transparent)]
    OrderedOutput(#[from] rist_core::OrderedPayloadBufferError),

    #[error("ordered receive stream limit is {maximum}")]
    OrderedStreamCapacity { maximum: usize },

    #[error("Advanced playout buffer duration is too large")]
    InvalidAdvancedPlayoutDelay,

    #[error("receiver output FIFO size {0} must be a power of two between 1 and 65536")]
    InvalidOutputFifoSize(u32),

    #[error("background receiver stopped: {0}")]
    BackgroundReceiverStopped(#[source] std::sync::Arc<Self>),

    #[error("timing mode {0:?} is not implemented by the pure Rust receiver")]
    UnsupportedTimingMode(TimingMode),
}

#[derive(Clone)]
struct PskOptions {
    key_size_bits: u32,
    key_rotation: Option<u64>,
    password: Vec<u8>,
}

impl PskOptions {
    fn from_config(config: &EncryptionConfig) -> Self {
        Self {
            key_size_bits: u32::from(config.key_size_bits),
            key_rotation: config.key_rotation.map(u64::from),
            password: config.secret.as_bytes().to_vec(),
        }
    }

    fn tx_key(&self) -> Result<PskKey> {
        match self.key_rotation {
            Some(rotation) => Ok(PskKey::with_key_rotation(
                self.key_size_bits,
                rotation,
                &self.password,
            )?),
            None => Ok(PskKey::new(self.key_size_bits, &self.password)?),
        }
    }

    fn rx_key(&self) -> Result<PskKey> {
        Ok(PskKey::receiver(self.key_size_bits, &self.password)?)
    }
}

#[derive(Clone)]
pub struct SenderBuilder {
    profile: Profile,
    local: SocketAddr,
    local_explicit: bool,
    peer: Option<SocketAddr>,
    listening: bool,
    flow_id: u32,
    cname: Option<String>,
    history_packets: usize,
    virtual_ports: VirtualPorts,
    advanced_compression: bool,
    session_config: MainSessionConfig,
    advanced_recovery_depth: Option<u8>,
    network_interface: rist_mio::NetworkInterface,
    multicast_ttl: Option<u8>,
    multicast_loopback: bool,
    local_port: Option<u16>,
    initial_rtp_sequence: Option<u32>,
    timing_mode: TimingMode,
    split_mode: SplitMode,
    null_packet_suppression: bool,
    psk: Option<PskOptions>,
    srp_client: Option<(String, Vec<u8>)>,
    srp_store: Option<SrpCredentialStore>,
    srp_provider: Option<Arc<dyn SrpVerifierProvider>>,
    srp_compat_legacy: bool,
    recovery: RecoveryConfig,
    recovery_tuning: RecoveryTuning,
    congestion_control: CongestionControlMode,
}

impl SenderBuilder {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            local: loopback_any(),
            local_explicit: false,
            peer: None,
            listening: false,
            flow_id: 0x1122_3344,
            cname: None,
            history_packets: 1024,
            virtual_ports: VirtualPorts::default(),
            advanced_compression: false,
            session_config: MainSessionConfig::default(),
            advanced_recovery_depth: None,
            network_interface: rist_mio::NetworkInterface::Default,
            multicast_ttl: None,
            multicast_loopback: true,
            local_port: None,
            initial_rtp_sequence: None,
            timing_mode: TimingMode::Source,
            split_mode: SplitMode::Off,
            null_packet_suppression: false,
            psk: None,
            srp_client: None,
            srp_store: None,
            srp_provider: None,
            srp_compat_legacy: false,
            recovery: RecoveryConfig::default(),
            recovery_tuning: RecoveryTuning::default(),
            congestion_control: CongestionControlMode::default(),
        }
    }

    pub fn local_addr(mut self, local: SocketAddr) -> Self {
        self.local = local;
        self.local_explicit = true;
        self
    }

    pub fn peer_addr(mut self, peer: SocketAddr) -> Self {
        if !self.local_explicit {
            self.local = default_local_for_peer(peer);
        }
        self.peer = Some(peer);
        self.listening = false;
        self
    }

    pub fn listen_addr(mut self, local: SocketAddr) -> Self {
        self.local = local;
        self.local_explicit = true;
        self.peer = None;
        self.listening = true;
        self
    }

    pub fn peer_url(mut self, url: &str) -> Result<Self> {
        let config = PeerConfig::parse(url)?;
        if config.endpoint.listen {
            return Err(Error::ExpectedPeerUrl);
        }
        validate_url_options(
            &config,
            self.profile,
            &[
                "cname",
                "secret",
                "aes-type",
                "key-rotation",
                "username",
                "password",
                "srp-compat",
                "miface",
                "ttl",
                "local-port",
                "rtp-sequence",
                "timing-mode",
                "split",
                "virt-src-port",
                "virt-dst-port",
                "session-timeout",
                "keepalive-interval",
                "profile",
                "buffer",
                "bandwidth",
                "return-bandwidth",
                "buffer-min",
                "buffer-max",
                "reorder-buffer",
                "rtt",
                "rtt-min",
                "rtt-max",
                "min-retries",
                "max-retries",
                "congestion-control",
                "recovery-depth",
                "compression",
            ],
        )?;
        if config
            .specified_options
            .iter()
            .any(|key| key == "timing-mode")
        {
            self = self.timing_mode(config.connection.timing_mode)?;
        }
        self.advanced_compression = parse_advanced_compression(
            self.profile,
            config.advanced.compression,
            self.advanced_compression,
        )?;
        if let Some(cname) = config.cname {
            self.cname = Some(cname);
        }
        if let Some(encryption) = &config.encryption {
            self.psk = Some(PskOptions::from_config(encryption));
        }
        if let (Some(username), Some(password)) = (&config.srp_username, &config.srp_password) {
            self.srp_client = Some((username.clone(), password.as_bytes().to_vec()));
            self.srp_store = None;
        }
        self.srp_compat_legacy = config.srp_compat_legacy;
        self.network_interface = parse_network_interface(config.endpoint.miface.as_deref());
        self.multicast_ttl = config.endpoint.multicast_ttl;
        self.local_port = config.endpoint.local_port;
        self.initial_rtp_sequence = parse_nonnegative_i32(config.advanced.rtp_sequence);
        self.split_mode = config.advanced.split_mode;
        self.virtual_ports = config.virtual_ports;
        if let Some(depth) = config.advanced.recovery_depth {
            self = self.advanced_recovery_depth(depth)?;
        }
        self.session_config = config.connection.into();
        self.recovery = config.recovery;
        self.congestion_control = config.congestion_control;
        let peer = resolve_endpoint(&config.endpoint, self.local_explicit.then_some(self.local))?;
        self.peer = Some(peer);
        self.listening = false;
        Ok(self)
    }

    pub fn listen_url(mut self, url: &str) -> Result<Self> {
        let config = PeerConfig::parse(url)?;
        if !config.endpoint.listen {
            return Err(Error::ExpectedListenUrl);
        }
        validate_url_options(
            &config,
            self.profile,
            &[
                "cname",
                "secret",
                "aes-type",
                "key-rotation",
                "username",
                "password",
                "srp-compat",
                "rtp-sequence",
                "timing-mode",
                "split",
                "virt-src-port",
                "virt-dst-port",
                "session-timeout",
                "keepalive-interval",
                "profile",
                "buffer",
                "bandwidth",
                "return-bandwidth",
                "buffer-min",
                "buffer-max",
                "reorder-buffer",
                "rtt",
                "rtt-min",
                "rtt-max",
                "min-retries",
                "max-retries",
                "congestion-control",
                "recovery-depth",
                "compression",
            ],
        )?;
        if config
            .specified_options
            .iter()
            .any(|key| key == "timing-mode")
        {
            self = self.timing_mode(config.connection.timing_mode)?;
        }
        self.advanced_compression = parse_advanced_compression(
            self.profile,
            config.advanced.compression,
            self.advanced_compression,
        )?;
        if let Some(cname) = config.cname {
            self.cname = Some(cname);
        }
        if let Some(encryption) = &config.encryption {
            self.psk = Some(PskOptions::from_config(encryption));
        }
        if let (Some(username), Some(password)) = (&config.srp_username, &config.srp_password) {
            let mut store = SrpCredentialStore::new();
            store.stage_password(username, password.as_bytes())?;
            self.srp_store = Some(store);
            self.srp_client = None;
        }
        self.srp_compat_legacy = config.srp_compat_legacy;
        self.initial_rtp_sequence = parse_nonnegative_i32(config.advanced.rtp_sequence);
        self.split_mode = config.advanced.split_mode;
        self.virtual_ports = config.virtual_ports;
        if let Some(depth) = config.advanced.recovery_depth {
            self = self.advanced_recovery_depth(depth)?;
        }
        self.session_config = config.connection.into();
        self.recovery = config.recovery;
        self.congestion_control = config.congestion_control;
        self.local = resolve_endpoint(&config.endpoint, None)?;
        self.local_explicit = true;
        self.peer = None;
        self.listening = true;
        Ok(self)
    }

    pub fn flow_id(mut self, flow_id: u32) -> Self {
        self.flow_id = flow_id;
        self
    }

    pub fn cname(mut self, cname: impl Into<String>) -> Self {
        self.cname = Some(cname.into());
        self
    }

    pub fn history_packets(mut self, history_packets: usize) -> Self {
        self.history_packets = history_packets;
        self
    }

    /// Select the repair and sender history policy before opening the socket.
    pub fn recovery_tuning(mut self, tuning: RecoveryTuning) -> Self {
        self.recovery_tuning = tuning;
        self
    }

    pub fn virtual_ports(mut self, src: u16, dst: u16) -> Self {
        self.virtual_ports = VirtualPorts { src, dst };
        self
    }

    /// Set the native Advanced recovery history exponent before opening the socket.
    pub fn advanced_recovery_depth(mut self, depth: u8) -> Result<Self> {
        if self.profile != Profile::Advanced {
            return Err(Error::UnsupportedUrlOption("recovery-depth".to_string()));
        }
        rist_core::advanced::advanced_recovery_packets(depth)?;
        self.advanced_recovery_depth = Some(depth);
        Ok(self)
    }

    pub fn session_config(mut self, config: MainSessionConfig) -> Self {
        self.session_config = config;
        self
    }

    pub fn multicast_interface_v4(mut self, interface: Ipv4Addr) -> Self {
        self.network_interface = rist_mio::NetworkInterface::Address(IpAddr::V4(interface));
        self
    }

    pub fn network_interface(mut self, interface: rist_mio::NetworkInterface) -> Self {
        self.network_interface = interface;
        self
    }

    pub fn multicast_ttl(mut self, ttl: u8) -> Self {
        self.multicast_ttl = Some(ttl);
        self
    }

    pub fn multicast_loopback(mut self, enabled: bool) -> Self {
        self.multicast_loopback = enabled;
        self
    }

    pub fn local_port(mut self, port: u16) -> Self {
        self.local_port = Some(port);
        self
    }

    pub fn initial_rtp_sequence(mut self, sequence: u32) -> Self {
        self.initial_rtp_sequence = Some(sequence);
        self
    }

    /// Set the original media clock for this sender. Arrival timing
    /// samples the local monotonic clock at egress and keeps the supplied
    /// source timestamps for subsequent repairs.
    /// Source and RTC use the source timestamp for originals and repairs.
    pub fn timing_mode(mut self, mode: TimingMode) -> Result<Self> {
        self.timing_mode = mode;
        Ok(self)
    }

    pub fn split_mode(mut self, mode: SplitMode) -> Self {
        self.split_mode = mode;
        self
    }

    pub fn null_packet_suppression(mut self, enabled: bool) -> Self {
        self.null_packet_suppression = enabled;
        self
    }

    pub fn psk(mut self, key_size_bits: u32, password: impl AsRef<[u8]>) -> Self {
        self.psk = Some(PskOptions {
            key_size_bits,
            key_rotation: None,
            password: password.as_ref().to_vec(),
        });
        self
    }

    pub fn psk_with_rotation(
        mut self,
        key_size_bits: u32,
        key_rotation: u64,
        password: impl AsRef<[u8]>,
    ) -> Self {
        self.psk = Some(PskOptions {
            key_size_bits,
            key_rotation: Some(key_rotation),
            password: password.as_ref().to_vec(),
        });
        self
    }

    pub fn srp_client(mut self, username: impl Into<String>, password: impl AsRef<[u8]>) -> Self {
        self.srp_client = Some((username.into(), password.as_ref().to_vec()));
        self
    }

    pub fn srp_store(mut self, store: SrpCredentialStore) -> Self {
        self.srp_store = Some(store);
        self.srp_provider = None;
        self
    }

    /// Use an application verifier for the listener's independent SRP sessions.
    pub fn srp_verifier_provider(mut self, provider: impl SrpVerifierProvider) -> Self {
        self.srp_provider = Some(Arc::new(provider));
        self.srp_store = None;
        self.srp_client = None;
        self
    }

    pub fn connect(mut self) -> Result<Sender> {
        if self.srp_provider.is_some()
            && (!self.listening || self.srp_store.is_some() || self.srp_client.is_some())
        {
            return Err(Error::UnsupportedUrlOption(
                "SRP verifier provider requires a listener without other SRP credentials".into(),
            ));
        }
        if self.split_mode != SplitMode::Off && self.initial_rtp_sequence.is_some() {
            return Err(Error::UnsupportedUrlOption(
                "rtp-sequence cannot be used with split mode".to_string(),
            ));
        }
        let mut peer = if self.listening {
            None
        } else {
            Some(self.peer.ok_or(Error::MissingPeer)?)
        };
        if let Some(peer) = &mut peer {
            configure_peer_network(
                &mut self.local,
                self.local_explicit,
                peer,
                &self.network_interface,
                self.local_port,
            )?;
            if self.multicast_ttl.is_some() && !peer.ip().is_multicast() {
                return Err(Error::InvalidMulticastConfig(
                    "ttl requires a multicast peer".to_string(),
                ));
            }
        } else if let Some(port) = self.local_port {
            self.local.set_port(port);
        }
        if self.multicast_ttl == Some(0) {
            return Err(Error::InvalidMulticastConfig(
                "multicast TTL or hop limit must be between 1 and 255".to_string(),
            ));
        }
        match self.profile {
            Profile::Simple => {
                if self.psk.is_some()
                    || self.srp_client.is_some()
                    || self.srp_store.is_some()
                    || self.srp_provider.is_some()
                {
                    return Err(Error::EncryptionUnsupported(Profile::Simple));
                }
                let mut sender = match peer {
                    Some(peer) => rist_mio::SimpleMioSender::connect(
                        self.local,
                        peer,
                        self.flow_id,
                        self.history_packets,
                    )?,
                    None => rist_mio::SimpleMioSender::listen(
                        self.local,
                        self.flow_id,
                        self.history_packets,
                    )?,
                };
                if peer.is_some_and(|peer| peer.ip().is_multicast()) {
                    sender.configure_multicast(
                        &self.network_interface,
                        self.multicast_ttl,
                        self.multicast_loopback,
                    )?;
                }
                if let Some(sequence) = self.initial_rtp_sequence {
                    sender.set_next_sequence(sequence);
                }
                if let Some(cname) = self.cname {
                    sender.set_cname(cname);
                }
                sender.set_recovery_config(self.recovery, self.congestion_control);
                sender.set_recovery_tuning(self.recovery_tuning);
                sender.set_split_mode(self.split_mode);
                sender.set_arrival_clock(sender_arrival_clock(self.timing_mode));
                sender.set_sender_report_clock(Some(playout::arrival_timestamp_ntp));
                if self.null_packet_suppression {
                    sender.enable_null_packet_suppression();
                }
                Ok(Sender::Simple(sender))
            }
            Profile::Main | Profile::Advanced => {
                let mut sender = match peer {
                    Some(peer) => rist_mio::MainMioSender::connect(
                        self.local,
                        peer,
                        self.flow_id,
                        self.history_packets,
                    )?,
                    None => rist_mio::MainMioSender::listen(
                        self.local,
                        self.flow_id,
                        self.history_packets,
                    )?,
                };
                if self.profile == Profile::Advanced {
                    sender.enable_advanced(self.virtual_ports);
                    if let Some(depth) = self.advanced_recovery_depth {
                        sender.set_advanced_recovery_depth(depth)?;
                    }
                    sender.set_advanced_compression(self.advanced_compression);
                }
                sender.set_ports(self.virtual_ports.src, self.virtual_ports.dst);
                sender.set_arrival_clock(sender_arrival_clock(self.timing_mode));
                sender.set_sender_report_clock(Some(playout::arrival_timestamp_ntp));
                if let Some(cname) = self.cname {
                    sender.set_cname(cname);
                }
                sender.set_split_mode(self.split_mode);
                sender.set_session_config(self.session_config);
                sender.set_recovery_config(self.recovery, self.congestion_control);
                sender.set_recovery_tuning(self.recovery_tuning);
                if peer.is_some_and(|peer| peer.ip().is_multicast()) {
                    sender.configure_multicast(
                        &self.network_interface,
                        self.multicast_ttl,
                        self.multicast_loopback,
                    )?;
                }
                if let Some(sequence) = self.initial_rtp_sequence {
                    sender.set_next_rtp_sequence(sequence);
                }
                if self.null_packet_suppression {
                    sender.enable_null_packet_suppression();
                }
                if let Some(psk) = self.psk {
                    sender.set_tx_key(psk.tx_key()?);
                    sender.set_rx_key(psk.rx_key()?);
                }
                if let Some(provider) = self.srp_provider {
                    sender.set_srp_authenticator_session(
                        rist_core::EapSrpAuthenticatorSession::from_verifier_provider(provider)
                            .with_session_key_passphrase(false)
                            .with_srp_compat_legacy(self.srp_compat_legacy),
                    );
                } else if let Some(store) = self.srp_store {
                    sender.set_srp_authenticator_session(
                        rist_core::EapSrpAuthenticatorSession::new(store)
                            .with_session_key_passphrase(false)
                            .with_srp_compat_legacy(self.srp_compat_legacy),
                    );
                } else if let Some((username, password)) = self.srp_client {
                    sender.set_srp_client_session(
                        rist_core::EapSrpClientSession::new(username, password)
                            .with_session_key_passphrase(false)
                            .with_srp_compat_legacy(self.srp_compat_legacy),
                    );
                }
                sender.announce_registered_peer();
                Ok(Sender::Main(sender))
            }
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Sender {
    Simple(rist_mio::SimpleMioSender),
    Main(rist_mio::MainMioSender),
}

/// Source timing and optional caller-assigned RTP sequence for a media block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtpSendMetadata {
    /// NTP source timestamp. Zero samples the local monotonic media clock.
    pub timestamp: u64,
    /// RTP sequence for one Simple or Main block. Advanced uses its own
    /// 32-bit sequence counter. Split mode requires automatic sequences.
    pub sequence: Option<u16>,
}

impl RtpSendMetadata {
    fn source_timestamp(self) -> u64 {
        if self.timestamp == 0 {
            playout::arrival_timestamp_ntp()
        } else {
            self.timestamp
        }
    }
}

impl Sender {
    pub fn builder(profile: Profile) -> SenderBuilder {
        SenderBuilder::new(profile)
    }

    pub fn connect(profile: Profile, local: SocketAddr, peer: SocketAddr) -> Result<Self> {
        Self::builder(profile)
            .local_addr(local)
            .peer_addr(peer)
            .connect()
    }

    pub fn connect_url(profile: Profile, url: &str) -> Result<Self> {
        Self::builder(profile).peer_url(url)?.connect()
    }

    pub fn listen(profile: Profile, local: SocketAddr, flow_id: u32) -> Result<Self> {
        Self::builder(profile)
            .listen_addr(local)
            .flow_id(flow_id)
            .connect()
    }

    pub fn listen_url(profile: Profile, url: &str) -> Result<Self> {
        Self::builder(profile).listen_url(url)?.connect()
    }

    pub fn send(&mut self, payload: &[u8]) -> Result<usize> {
        self.send_with_rtp_metadata(payload, RtpSendMetadata::default())
    }

    pub fn send_at(&mut self, payload: &[u8], ntp_timestamp: u64, now: Instant) -> Result<usize> {
        self.send_at_with_rtp_sequence(payload, ntp_timestamp, ntp_timestamp, now, None)
    }

    /// Sends one media block with the specified source timestamp and RTP
    /// sequence. An explicit sequence does not advance the automatic counter.
    pub fn send_with_rtp_metadata(
        &mut self,
        payload: &[u8],
        metadata: RtpSendMetadata,
    ) -> Result<usize> {
        let control_ntp = rist_core::time::ntp_now();
        self.send_at_with_rtp_sequence(
            payload,
            metadata.source_timestamp(),
            control_ntp,
            Instant::now(),
            metadata.sequence,
        )
    }

    /// Overrides the virtual source port of one Main or Advanced media block.
    /// Retransmissions retain the original block's source port.
    pub fn send_with_virtual_source_port(
        &mut self,
        payload: &[u8],
        metadata: RtpSendMetadata,
        source_port: NonZeroU16,
    ) -> Result<usize> {
        let Self::Main(sender) = self else {
            return Err(Error::UnsupportedProfile(Profile::Simple));
        };
        let control_ntp = rist_core::time::ntp_now();
        sender.send_payload_block_with_rtp_sequence_and_virtual_source_port(
            payload,
            metadata.source_timestamp(),
            control_ntp,
            Instant::now(),
            metadata.sequence,
            Some(source_port),
        )?;
        Ok(payload.len())
    }

    fn send_at_with_rtp_sequence(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
    ) -> Result<usize> {
        match self {
            Self::Simple(sender) => {
                sender.send_payload_block_with_rtp_sequence(
                    payload,
                    ntp_timestamp,
                    control_ntp,
                    now,
                    sequence,
                )?;
            }
            Self::Main(sender) => {
                sender.send_payload_block_with_rtp_sequence(
                    payload,
                    ntp_timestamp,
                    control_ntp,
                    now,
                    sequence,
                )?;
            }
        }
        Ok(payload.len())
    }

    pub fn poll_rtcp(&mut self) -> Result<Option<usize>> {
        let now = Instant::now();
        let ntp = rist_core::time::ntp_now();
        match self {
            Self::Simple(sender) => Ok(sender.poll_rtcp_and_send(now, ntp)?),
            Self::Main(sender) => Ok(sender
                .poll_rtcp_and_send(now, ntp)?
                .map(|packet| packet.bytes.len())),
        }
    }

    pub fn poll_session(&mut self) -> Result<MainSessionPoll> {
        match self {
            Self::Main(sender) => Ok(sender.poll_session(Instant::now())),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    /// Read and process the next typed Main or Advanced sender event.
    pub fn recv_main_event(&mut self, buf: &mut [u8]) -> Result<Option<mio::MainSenderEvent>> {
        match self {
            Self::Main(sender) => Ok(sender.try_recv_event(buf)?),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn send_out_of_band(&mut self, payload: &[u8]) -> Result<usize> {
        match self {
            Self::Main(sender) => Ok(sender.send_oob(payload)?.bytes.len()),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn poll_keepalive(&mut self, mac: [u8; 6]) -> Result<Option<usize>> {
        match self {
            Self::Main(sender) => Ok(sender
                .poll_session_and_send_keepalive(
                    Instant::now(),
                    rist_core::packet::gre::GreKeepalive::librist_default(mac),
                )?
                .keepalive
                .map(|packet| packet.bytes.len())),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    /// Poll the application SRP verifier timers independently of media and RTCP.
    pub fn poll_srp_reauthentication(&mut self, now: Instant) -> Result<usize> {
        match self {
            Self::Main(sender) => Ok(sender.poll_srp_reauthentication(now)?),
            Self::Simple(_) => Ok(0),
        }
    }

    pub fn start_srp_authentication(&mut self) -> Result<Option<usize>> {
        match self {
            Self::Main(sender) => Ok(Some(sender.start_srp_authentication()?.bytes.len())),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn try_recv_eapol_and_respond(&mut self, buf: &mut [u8]) -> Result<Option<()>> {
        match self {
            Self::Main(sender) => Ok(sender.try_recv_eapol_and_respond(buf)?.map(|_| ())),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn srp_authenticated(&self) -> bool {
        match self {
            Self::Main(sender) => sender.srp_authenticated(),
            Self::Simple(_) => true,
        }
    }

    pub fn update_srp_client_password(&mut self, password: impl AsRef<[u8]>) -> Result<()> {
        match self {
            Self::Main(sender) => Ok(sender.update_srp_client_password(password)?),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn try_recv_feedback_and_retransmit(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        match self {
            Self::Simple(sender) => Ok(sender
                .try_recv_feedback_and_retransmit(buf)?
                .map(|packets| packets.len())),
            Self::Main(sender) => Ok(sender
                .try_recv_feedback_and_retransmit(buf)?
                .map(|packets| packets.len())),
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(match self {
            Self::Simple(sender) => sender.local_addr()?,
            Self::Main(sender) => sender.local_addr()?,
        })
    }

    pub fn stats(&self) -> SenderStats {
        match self {
            Self::Simple(sender) => sender.stats(),
            Self::Main(sender) => sender.stats(),
        }
    }

    /// Socket retries and drops when using librist's bounded backpressure policy.
    pub fn socket_backpressure_stats(&self) -> SocketBackpressureStats {
        match self {
            Self::Simple(sender) => sender.socket_backpressure_stats(),
            Self::Main(sender) => sender.socket_backpressure_stats(),
        }
    }
}

#[derive(Clone)]
struct MultiSenderPeer {
    srp_provider: Option<Arc<dyn SrpVerifierProvider>>,
    registration_order: usize,
    addr: SocketAddr,
    weight: u32,
    config: Option<PeerConfig>,
}

impl std::fmt::Debug for MultiSenderPeer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MultiSenderPeer")
            .field("addr", &self.addr)
            .field("weight", &self.weight)
            .field("config", &self.config)
            .field("has_srp_provider", &self.srp_provider.is_some())
            .finish()
    }
}

impl MultiSenderPeer {
    fn uses_dedicated_network(&self, may_choose_port: bool) -> bool {
        (may_choose_port && self.addr.ip().is_multicast())
            || self.config.as_ref().is_some_and(peer_uses_network_options)
    }

    fn network(
        &self,
        mut local: SocketAddr,
        local_explicit: bool,
        multicast_interface_v4: Option<Ipv4Addr>,
    ) -> Result<Option<(SocketAddr, rist_mio::MainMioPeerNetwork)>> {
        if !self.uses_dedicated_network(!local_explicit || local.port() == 0) {
            return Ok(None);
        }
        let mut addr = self.addr;
        let endpoint = self.config.as_ref().map(|config| &config.endpoint);
        let interface = scoped_interface(
            addr,
            parse_network_interface(endpoint.and_then(|endpoint| endpoint.miface.as_deref())),
        );
        let hop_limit = endpoint.and_then(|endpoint| endpoint.multicast_ttl);
        if hop_limit.is_some() && !addr.ip().is_multicast() {
            return Err(Error::InvalidMulticastConfig(
                "ttl requires a multicast peer".to_string(),
            ));
        }
        configure_peer_network(
            &mut local,
            local_explicit,
            &mut addr,
            &interface,
            endpoint.and_then(|endpoint| endpoint.local_port),
        )?;
        let interface = match (addr.ip().is_multicast(), interface, multicast_interface_v4) {
            (true, rist_mio::NetworkInterface::Default, Some(interface)) if addr.is_ipv4() => {
                rist_mio::NetworkInterface::Address(IpAddr::V4(interface))
            }
            (_, interface, _) => interface,
        };
        Ok(Some((
            addr,
            rist_mio::MainMioPeerNetwork {
                local,
                interface,
                multicast_hop_limit: hop_limit,
            },
        )))
    }
}

fn peer_uses_network_options(config: &PeerConfig) -> bool {
    config.endpoint.miface.is_some()
        || config.endpoint.multicast_ttl.is_some()
        || config.endpoint.local_port.is_some()
}

#[derive(Clone)]
pub struct MultiSenderBuilder {
    profile: Profile,
    local: SocketAddr,
    local_explicit: bool,
    peers: Vec<MultiSenderPeer>,
    listeners: Vec<MultiSenderPeer>,
    flow_id: u32,
    history_packets: usize,
    virtual_ports: VirtualPorts,
    session_config: MainSessionConfig,
    multicast_interface_v4: Option<Ipv4Addr>,
    initial_rtp_sequence: Option<u32>,
    null_packet_suppression: bool,
    split_mode: Option<SplitMode>,
    advanced_recovery_depth: Option<u8>,
    advanced_compression: bool,
    psk: Option<PskOptions>,
    srp_client: Option<(String, Vec<u8>)>,
    recovery: RecoveryConfig,
    recovery_tuning: RecoveryTuning,
    congestion_control: CongestionControlMode,
}

impl MultiSenderBuilder {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            local: loopback_any(),
            local_explicit: false,
            peers: Vec::new(),
            listeners: Vec::new(),
            flow_id: 0x1122_3344,
            history_packets: 1024,
            virtual_ports: VirtualPorts::default(),
            session_config: MainSessionConfig::default(),
            multicast_interface_v4: None,
            initial_rtp_sequence: None,
            null_packet_suppression: false,
            split_mode: None,
            advanced_recovery_depth: None,
            advanced_compression: false,
            psk: None,
            srp_client: None,
            recovery: RecoveryConfig::default(),
            recovery_tuning: RecoveryTuning::default(),
            congestion_control: CongestionControlMode::default(),
        }
    }

    pub fn local_addr(mut self, local: SocketAddr) -> Self {
        self.local = local;
        self.local_explicit = true;
        self
    }

    pub fn peer_addr(mut self, peer: SocketAddr, weight: u32) -> Self {
        if !self.local_explicit && self.peers.is_empty() {
            self.local = default_local_for_peer(peer);
        }
        self.peers.push(MultiSenderPeer {
            registration_order: self.peers.len() + self.listeners.len(),
            addr: peer,
            weight,
            config: None,
            srp_provider: None,
        });
        self
    }

    /// Listen for receivers on a separate socket or Simple pair. The weight applies
    /// to the listener and its connected receivers as one group.
    pub fn listener_addr(self, local: SocketAddr, weight: u32) -> Self {
        self.add_listener(local, weight, None)
    }

    fn add_listener(mut self, local: SocketAddr, weight: u32, config: Option<PeerConfig>) -> Self {
        if !self.local_explicit && self.peers.is_empty() && self.listeners.is_empty() {
            self.local = default_local_for_peer(local);
        }
        self.listeners.push(MultiSenderPeer {
            registration_order: self.peers.len() + self.listeners.len(),
            addr: local,
            weight,
            config,
            srp_provider: None,
        });
        self
    }

    pub fn listener_url(self, url: &str) -> Result<Self> {
        self.listener_config(PeerConfig::parse(url)?)
    }

    /// Add one listening path with its own application SRP verifier provider.
    pub fn listener_with_verifier_provider(
        self,
        url: &str,
        provider: impl SrpVerifierProvider,
    ) -> Result<Self> {
        if self.profile == Profile::Simple {
            return Err(Error::EncryptionUnsupported(Profile::Simple));
        }
        let configuration = PeerConfig::parse(url)?;
        if configuration.srp_username.is_some() || configuration.srp_password.is_some() {
            return Err(Error::UnsupportedUrlOption(
                "listener already has SRP credentials".into(),
            ));
        }
        let mut builder = self.listener_config(configuration)?;
        builder
            .listeners
            .last_mut()
            .expect("listener added")
            .srp_provider = Some(Arc::new(provider));
        Ok(builder)
    }

    /// Listen using a parsed peer configuration.
    pub fn listener_config(mut self, config: PeerConfig) -> Result<Self> {
        if !config.endpoint.listen {
            return Err(Error::ExpectedListenUrl);
        }
        validate_url_options(
            &config,
            self.profile,
            &[
                "profile",
                "weight",
                "cname",
                "secret",
                "aes-type",
                "key-rotation",
                "username",
                "password",
                "srp-compat",
                "timing-mode",
                "rtp-sequence",
                "session-timeout",
                "keepalive-interval",
                "virt-src-port",
                "virt-dst-port",
                "buffer",
                "bandwidth",
                "return-bandwidth",
                "buffer-min",
                "buffer-max",
                "reorder-buffer",
                "rtt",
                "rtt-min",
                "rtt-max",
                "min-retries",
                "max-retries",
                "congestion-control",
                "rtt-drop",
                "rtt-restore",
                "rtt-drop-settle",
                "rtt-drop-trickle",
                "split",
                "compression",
                "recovery-depth",
            ],
        )?;
        if self.profile == Profile::Simple {
            if config.srp_username.is_some() || config.srp_password.is_some() {
                return Err(Error::EncryptionUnsupported(Profile::Simple));
            }
            if config
                .specified_options
                .iter()
                .any(|option| option == "srp-compat")
            {
                return Err(Error::UnsupportedUrlOption("srp-compat".into()));
            }
        }
        self.configure_split(&config)?;
        self.configure_advanced(&config)?;
        self.configure_initial_rtp_sequence(&config)?;
        let local = resolve_endpoint(&config.endpoint, None)?;
        Ok(self.add_listener(local, config.advanced.weight, Some(config)))
    }

    pub fn peer_url(self, url: &str) -> Result<Self> {
        self.peer_config(PeerConfig::parse(url)?)
    }

    /// Add a configured caller or listener to the shared sender.
    pub fn peer_config(mut self, config: PeerConfig) -> Result<Self> {
        if config.endpoint.listen {
            return self.listener_config(config);
        }
        validate_url_options(
            &config,
            self.profile,
            &[
                "cname",
                "secret",
                "aes-type",
                "key-rotation",
                "username",
                "password",
                "srp-compat",
                "miface",
                "ttl",
                "local-port",
                "timing-mode",
                "rtp-sequence",
                "virt-src-port",
                "virt-dst-port",
                "session-timeout",
                "keepalive-interval",
                "weight",
                "split",
                "compression",
                "recovery-depth",
                "rtt-drop",
                "rtt-restore",
                "rtt-drop-settle",
                "rtt-drop-trickle",
                "profile",
                "buffer",
                "bandwidth",
                "return-bandwidth",
                "buffer-min",
                "buffer-max",
                "reorder-buffer",
                "rtt",
                "rtt-min",
                "rtt-max",
                "min-retries",
                "max-retries",
                "congestion-control",
            ],
        )?;
        if self.profile == Profile::Simple {
            if config.encryption.is_some()
                || config.srp_username.is_some()
                || config.srp_password.is_some()
            {
                return Err(Error::EncryptionUnsupported(Profile::Simple));
            }
            for option in &config.specified_options {
                if matches!(
                    option.as_str(),
                    "virt-src-port" | "virt-dst-port" | "srp-compat"
                ) {
                    return Err(Error::UnsupportedUrlOption(option.clone()));
                }
            }
        }
        self.configure_split(&config)?;
        self.configure_advanced(&config)?;
        self.configure_initial_rtp_sequence(&config)?;
        let preferred = if self.local_explicit {
            Some(self.local)
        } else {
            self.peers.first().map(|peer| peer.addr)
        };
        let peer = match resolve_endpoint(&config.endpoint, preferred) {
            Err(Error::AddressResolution(_))
                if !self.local_explicit && peer_uses_network_options(&config) =>
            {
                resolve_endpoint(&config.endpoint, None)?
            }
            resolved => resolved?,
        };
        if !self.local_explicit && self.peers.is_empty() {
            self.local = default_local_for_peer(peer);
        }
        self.peers.push(MultiSenderPeer {
            registration_order: self.peers.len() + self.listeners.len(),
            addr: peer,
            weight: config.advanced.weight,
            config: Some(config),
            srp_provider: None,
        });
        Ok(self)
    }

    fn configure_split(&mut self, config: &PeerConfig) -> Result<()> {
        if config
            .specified_options
            .iter()
            .any(|option| option == "split")
        {
            if self
                .split_mode
                .is_some_and(|mode| mode != config.advanced.split_mode)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bonded peers require a shared split mode",
                )
                .into());
            }
            self.split_mode = Some(config.advanced.split_mode);
        }
        Ok(())
    }

    fn configure_advanced(&mut self, config: &PeerConfig) -> Result<()> {
        parse_advanced_compression(
            self.profile,
            config.advanced.compression,
            self.advanced_compression,
        )?;
        if let Some(depth) = config.advanced.recovery_depth {
            if self
                .advanced_recovery_depth
                .is_some_and(|current| current != depth)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "all Advanced paths share one recovery depth",
                )
                .into());
            }
            self.validate_advanced_depth(depth)?;
            self.advanced_recovery_depth = Some(depth);
        }
        Ok(())
    }

    fn validate_advanced_depth(&self, depth: u8) -> Result<()> {
        if self.profile != Profile::Advanced {
            return Err(Error::UnsupportedUrlOption("recovery-depth".into()));
        }
        rist_core::advanced::advanced_recovery_packets(depth)?;
        Ok(())
    }

    /// Set the recovery history shared by all Advanced paths.
    pub fn advanced_recovery_depth(mut self, depth: u8) -> Result<Self> {
        self.validate_advanced_depth(depth)?;
        self.advanced_recovery_depth = Some(depth);
        Ok(self)
    }

    /// Set the default compression for negotiated Advanced paths.
    pub fn advanced_compression(mut self, enabled: bool) -> Result<Self> {
        self.advanced_compression =
            parse_advanced_compression(self.profile, Some(i32::from(enabled)), false)?;
        Ok(self)
    }

    pub fn flow_id(mut self, flow_id: u32) -> Self {
        self.flow_id = flow_id;
        self
    }

    fn configure_initial_rtp_sequence(&mut self, config: &PeerConfig) -> Result<()> {
        if let Some(sequence) = parse_nonnegative_i32(config.advanced.rtp_sequence) {
            if self
                .initial_rtp_sequence
                .is_some_and(|initial| initial != sequence)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bonded peers require a shared RTP sequence",
                )
                .into());
            }
            self.initial_rtp_sequence = Some(sequence);
        }
        Ok(())
    }

    pub fn history_packets(mut self, history_packets: usize) -> Self {
        self.history_packets = history_packets;
        self
    }

    /// Configure recovery policy for this multi-path sender.
    pub fn recovery_tuning(mut self, tuning: RecoveryTuning) -> Self {
        self.recovery_tuning = tuning;
        self
    }

    pub fn virtual_ports(mut self, src: u16, dst: u16) -> Self {
        self.virtual_ports = VirtualPorts { src, dst };
        self
    }

    pub fn session_config(mut self, config: MainSessionConfig) -> Self {
        self.session_config = config;
        self
    }

    pub fn multicast_interface_v4(mut self, interface: Ipv4Addr) -> Self {
        self.multicast_interface_v4 = Some(interface);
        self
    }

    pub fn initial_rtp_sequence(mut self, sequence: u32) -> Self {
        self.initial_rtp_sequence = Some(sequence);
        self
    }

    pub fn null_packet_suppression(mut self, enabled: bool) -> Self {
        self.null_packet_suppression = enabled;
        self
    }

    pub fn psk(mut self, key_size_bits: u32, password: impl AsRef<[u8]>) -> Self {
        self.psk = Some(PskOptions {
            key_size_bits,
            key_rotation: None,
            password: password.as_ref().to_vec(),
        });
        self
    }

    pub fn srp_client(mut self, username: impl Into<String>, password: impl AsRef<[u8]>) -> Self {
        self.srp_client = Some((username.into(), password.as_ref().to_vec()));
        self
    }

    pub fn connect(self) -> Result<MultiSender> {
        if self.peers.is_empty() && self.listeners.is_empty() {
            return Err(Error::MissingPeer);
        }
        let may_choose_port = !self.local_explicit || self.local.port() == 0;
        let mut shared_local = self.local;
        if self
            .peers
            .iter()
            .all(|peer| peer.uses_dedicated_network(may_choose_port))
        {
            shared_local.set_port(0);
        }
        let mut peer_routes = Vec::with_capacity(self.peers.len());
        for peer in &self.peers {
            let route = peer
                .network(self.local, self.local_explicit, self.multicast_interface_v4)?
                .map_or((peer.addr, None), |(addr, network)| (addr, Some(network)));
            if peer_routes.contains(&route) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "multiple RIST sender peers share the UDP route to {}",
                        route.0
                    ),
                )
                .into());
            }
            peer_routes.push(route);
        }
        let mut configured_ports: Vec<_> = peer_routes
            .iter()
            .filter_map(|(_, route)| route.as_ref().map(|route| route.local.port()))
            .chain(self.listeners.iter().map(|listener| listener.addr.port()))
            .filter(|&port| port != 0)
            .collect();
        configured_ports.sort_unstable();
        configured_ports.dedup();
        match self.profile {
            Profile::Simple => self.connect_simple(shared_local, peer_routes, configured_ports),
            Profile::Main | Profile::Advanced => {
                let mut sender = rist_mio::MainMioMultiSender::bind_preserving_ports(
                    shared_local,
                    self.flow_id,
                    self.history_packets,
                    configured_ports,
                )?;
                sender.set_ports(self.virtual_ports.src, self.virtual_ports.dst);
                sender.set_split_mode(self.split_mode.unwrap_or_default());
                if self.profile == Profile::Advanced {
                    sender.enable_advanced();
                    sender.set_advanced_compression(self.advanced_compression);
                    if let Some(depth) = self.advanced_recovery_depth {
                        sender.set_advanced_recovery_depth(depth)?;
                    }
                }
                sender.set_session_config(self.session_config);
                sender.set_recovery_config(self.recovery.clone(), self.congestion_control);
                sender.set_recovery_tuning(self.recovery_tuning);
                if let Some(interface) = self.multicast_interface_v4 {
                    sender.set_multicast_if_v4(interface)?;
                }
                if let Some(sequence) = self.initial_rtp_sequence {
                    sender.set_next_rtp_sequence(sequence);
                }
                if self.null_packet_suppression {
                    sender.enable_null_packet_suppression();
                }
                if let Some(psk) = &self.psk {
                    sender.set_tx_key(psk.tx_key()?);
                    sender.set_rx_key(psk.rx_key()?);
                }
                if let Some((username, password)) = &self.srp_client {
                    sender.set_srp_client_session(
                        rist_core::EapSrpClientSession::new(username.clone(), password.clone())
                            .with_session_key_passphrase(false),
                    );
                }
                let mut endpoints: Vec<_> = self
                    .peers
                    .iter()
                    .zip(peer_routes)
                    .map(|(peer, route)| (peer, Some(route)))
                    .chain(self.listeners.iter().map(|listener| (listener, None)))
                    .collect();
                if self.recovery_tuning.librist_session_buffer_offers {
                    endpoints.sort_unstable_by_key(|(endpoint, _)| endpoint.registration_order);
                }
                for (listener, route) in endpoints {
                    if let Some((addr, network)) = route {
                        let peer = listener;
                        let index = if let Some(network) = network {
                            sender.add_peer_with_network(addr, peer.weight, network)?
                        } else {
                            sender.add_peer(addr, peer.weight)?
                        };
                        let Some(config) = &peer.config else {
                            sender.announce_registered_peer(index);
                            continue;
                        };
                        if let Some(cname) = &config.cname {
                            sender.set_peer_cname(index, cname.as_str());
                        }
                        if let Some(compression) = config.advanced.compression {
                            sender.set_peer_advanced_compression(index, compression == 1);
                        }
                        sender.set_peer_arrival_clock(
                            index,
                            sender_arrival_clock(config.connection.timing_mode),
                        );
                        sender.set_peer_rtt_mute(index, config.advanced.rtt_mute);
                        sender.set_peer_session_config(index, self.session_for_peer(config));
                        let ports = self.ports_for_peer(config);
                        sender.set_peer_ports(index, ports.src, ports.dst);
                        let (recovery, congestion) = self.recovery_for_peer(config);
                        sender.set_peer_recovery_config(index, recovery, congestion);
                        if let Some(encryption) = &config.encryption {
                            let psk = PskOptions::from_config(encryption);
                            sender.set_peer_psk(index, psk.tx_key()?, psk.rx_key()?);
                        }
                        if let (Some(username), Some(password)) =
                            (&config.srp_username, &config.srp_password)
                        {
                            sender.set_peer_srp_client(
                                index,
                                rist_core::EapSrpClientSession::new(
                                    username.clone(),
                                    password.as_bytes(),
                                )
                                .with_session_key_passphrase(false)
                                .with_srp_compat_legacy(config.srp_compat_legacy),
                            );
                        }
                        sender.announce_registered_peer(index);
                        continue;
                    }
                    let mut settings = rist_mio::MainMioListenerConfig {
                        weight: listener.weight,
                        ..Default::default()
                    };
                    if let Some(config) = &listener.config {
                        settings.session = Some(self.session_for_peer(config));
                        settings.recovery = Some(self.recovery_for_peer(config));
                        settings.ports = Some(self.ports_for_peer(config));
                        settings.rtt_mute = config.advanced.rtt_mute;
                        settings.advanced_compression = config
                            .advanced
                            .compression
                            .map(|compression| compression == 1);
                        settings.psk = config
                            .encryption
                            .as_ref()
                            .map(|config| PskOptions::from_config(config).tx_key())
                            .transpose()?;
                        if let (Some(username), Some(password)) =
                            (&config.srp_username, &config.srp_password)
                        {
                            let mut credentials = SrpCredentialStore::new();
                            credentials.stage_password(username, password.as_bytes())?;
                            settings.srp = Some(credentials);
                            settings.srp_compat_legacy = config.srp_compat_legacy;
                        }
                    }
                    let cname = listener
                        .config
                        .as_ref()
                        .and_then(|config| config.cname.clone());
                    let authenticator = listener.srp_provider.as_ref().map(|provider| {
                        rist_core::EapSrpAuthenticatorSession::from_verifier_provider(Arc::clone(
                            provider,
                        ))
                        .with_session_key_passphrase(false)
                        .with_srp_compat_legacy(
                            listener
                                .config
                                .as_ref()
                                .is_some_and(|config| config.srp_compat_legacy),
                        )
                    });
                    let clock = listener
                        .config
                        .as_ref()
                        .and_then(|config| sender_arrival_clock(config.connection.timing_mode));
                    sender.add_listener_with_arrival_clock(
                        listener.addr,
                        settings,
                        cname,
                        authenticator,
                        clock,
                    )?;
                }
                sender.set_sender_report_clock(Some(playout::arrival_timestamp_ntp));
                Ok(MultiSender::Main(sender))
            }
        }
    }

    fn connect_simple(
        &self,
        shared_local: SocketAddr,
        peer_routes: Vec<(SocketAddr, Option<rist_mio::MainMioPeerNetwork>)>,
        configured_ports: Vec<u16>,
    ) -> Result<MultiSender> {
        if self.psk.is_some() || self.srp_client.is_some() {
            return Err(Error::EncryptionUnsupported(Profile::Simple));
        }
        let mut sender = rist_mio::SimpleMioMultiSender::bind_preserving_ports(
            shared_local,
            self.flow_id,
            self.history_packets,
            configured_ports,
        )?;
        sender.set_split_mode(self.split_mode.unwrap_or_default());
        let session = if self.session_config == MainSessionConfig::default() {
            MainSessionConfig {
                keepalive_interval: rist_core::simple::DEFAULT_RTCP_ECHO_INTERVAL,
                ..self.session_config
            }
        } else {
            self.session_config
        };
        sender.set_session_config(session);
        sender.set_recovery_config(self.recovery.clone(), self.congestion_control);
        sender.set_recovery_tuning(self.recovery_tuning);
        if let Some(interface) = self.multicast_interface_v4 {
            sender.set_multicast_if_v4(interface)?;
        }
        if let Some(sequence) = self.initial_rtp_sequence {
            sender.set_next_sequence(sequence);
        }
        if self.null_packet_suppression {
            sender.enable_null_packet_suppression();
        }
        for (peer, (addr, network)) in self.peers.iter().zip(peer_routes) {
            let index = if let Some(network) = network {
                sender.add_peer_with_network(addr, peer.weight, network)?
            } else {
                sender.add_peer(addr, peer.weight)?
            };
            if let Some(config) = &peer.config {
                if let Some(cname) = &config.cname {
                    sender.set_peer_cname(index, cname.as_str());
                }
                sender.set_peer_arrival_clock(
                    index,
                    sender_arrival_clock(config.connection.timing_mode),
                );
                let (recovery, congestion) = self.recovery_for_peer(config);
                sender.set_peer_recovery_config(index, recovery, congestion);
                sender.set_peer_session_config(
                    index,
                    Self::apply_peer_session_options(session, config),
                );
                sender.set_peer_rtt_mute(index, config.advanced.rtt_mute);
            }
        }
        for listener in &self.listeners {
            let mut settings = rist_mio::SimpleMioListenerConfig {
                weight: listener.weight,
                ..Default::default()
            };
            if let Some(config) = &listener.config {
                if config.encryption.is_some() {
                    return Err(Error::EncryptionUnsupported(Profile::Simple));
                }
                settings.session = Some(Self::apply_peer_session_options(session, config));
                settings.recovery = Some(self.recovery_for_peer(config));
                settings.rtt_mute = config.advanced.rtt_mute;
            }
            let cname = listener
                .config
                .as_ref()
                .and_then(|config| config.cname.clone());
            let clock = listener
                .config
                .as_ref()
                .and_then(|config| sender_arrival_clock(config.connection.timing_mode));
            sender.add_listener_with_arrival_clock(listener.addr, settings, cname, clock)?;
        }
        sender.set_sender_report_clock(Some(playout::arrival_timestamp_ntp));
        Ok(MultiSender::Simple(sender))
    }

    fn session_for_peer(&self, config: &PeerConfig) -> MainSessionConfig {
        Self::apply_peer_session_options(self.session_config, config)
    }

    fn apply_peer_session_options(
        mut session: MainSessionConfig,
        config: &PeerConfig,
    ) -> MainSessionConfig {
        for option in &config.specified_options {
            match option.as_str() {
                "session-timeout" => session.session_timeout = config.connection.session_timeout,
                "keepalive-interval" => {
                    session.keepalive_interval = config.connection.keepalive_interval
                }
                _ => {}
            }
        }
        session
    }

    fn ports_for_peer(&self, config: &PeerConfig) -> VirtualPorts {
        let mut ports = self.virtual_ports;
        for option in &config.specified_options {
            match option.as_str() {
                "virt-src-port" => ports.src = config.virtual_ports.src,
                "virt-dst-port" => ports.dst = config.virtual_ports.dst,
                _ => {}
            }
        }
        ports
    }

    fn recovery_for_peer(&self, config: &PeerConfig) -> (RecoveryConfig, CongestionControlMode) {
        let specified = |key: &str| config.specified_options.iter().any(|known| known == key);
        let mut recovery = self.recovery.clone();
        if specified("buffer") || specified("buffer-min") {
            recovery.length_min = config.recovery.length_min;
        }
        if specified("buffer") || specified("buffer-max") {
            recovery.length_max = config.recovery.length_max;
        }
        if specified("bandwidth") {
            recovery.max_bitrate = config.recovery.max_bitrate;
        }
        if specified("return-bandwidth") {
            recovery.return_max_bitrate = config.recovery.return_max_bitrate;
        }
        if specified("reorder-buffer") {
            recovery.reorder_buffer = config.recovery.reorder_buffer;
        }
        if specified("rtt") || specified("rtt-min") {
            recovery.rtt_min = config.recovery.rtt_min;
        }
        if specified("rtt") || specified("rtt-max") {
            recovery.rtt_max = config.recovery.rtt_max;
        }
        if specified("min-retries") {
            recovery.min_retries = config.recovery.min_retries;
        }
        if specified("max-retries") {
            recovery.max_retries = config.recovery.max_retries;
        }
        let congestion = if specified("congestion-control") {
            config.congestion_control
        } else {
            self.congestion_control
        };
        (recovery, congestion)
    }
}

#[allow(clippy::large_enum_variant)]
pub enum MultiSender {
    Simple(rist_mio::SimpleMioMultiSender),
    Main(rist_mio::MainMioMultiSender),
}

impl MultiSender {
    pub fn builder(profile: Profile) -> MultiSenderBuilder {
        MultiSenderBuilder::new(profile)
    }

    /// Returns the bound addresses of the configured listener sockets.
    pub fn listener_addrs(&self) -> Result<Vec<SocketAddr>> {
        match self {
            Self::Simple(sender) => Ok(sender.listener_addrs()?),
            Self::Main(sender) => Ok(sender.listener_addrs()?),
        }
    }

    pub fn send(&mut self, payload: &[u8]) -> Result<Vec<usize>> {
        self.send_with_rtp_metadata(payload, RtpSendMetadata::default())
    }

    pub fn send_at(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> Result<Vec<usize>> {
        let mut peers = Vec::new();
        self.send_at_with(payload, ntp_timestamp, now, |peer| peers.push(peer))?;
        Ok(peers)
    }

    /// Sends one media block using the same source timestamp and optional
    /// RTP sequence on every selected leg. Returns the selected peers.
    pub fn send_with_rtp_metadata(
        &mut self,
        payload: &[u8],
        metadata: RtpSendMetadata,
    ) -> Result<Vec<usize>> {
        let mut peers = Vec::new();
        self.send_with_rtp_metadata_with(payload, metadata, |peer| peers.push(peer))?;
        Ok(peers)
    }

    /// Sends one media block with RTP metadata and reports each selected peer.
    pub fn send_with_rtp_metadata_with(
        &mut self,
        payload: &[u8],
        metadata: RtpSendMetadata,
        observe: impl FnMut(usize),
    ) -> Result<usize> {
        let control_ntp = rist_core::time::ntp_now();
        self.send_at_with_rtp_sequence(
            payload,
            metadata.source_timestamp(),
            control_ntp,
            Instant::now(),
            metadata.sequence,
            observe,
        )
    }

    /// Reports each selected peer without allocating a destination list.
    /// A source port override applies to this Main or Advanced block and its repairs.
    pub fn send_with_virtual_source_port(
        &mut self,
        payload: &[u8],
        metadata: RtpSendMetadata,
        source_port: Option<NonZeroU16>,
        mut observe: impl FnMut(usize),
    ) -> Result<usize> {
        let Self::Main(sender) = self else {
            return Err(Error::UnsupportedProfile(Profile::Simple));
        };
        let control_ntp = rist_core::time::ntp_now();
        Ok(
            sender.send_payload_with_rtp_sequence_and_virtual_source_port(
                payload,
                metadata.source_timestamp(),
                control_ntp,
                Instant::now(),
                metadata.sequence,
                source_port,
                |peer, _, _, _| observe(peer),
            )?,
        )
    }

    /// Reports each selected peer without allocating a destination list.
    pub fn send_at_with(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        observe: impl FnMut(usize),
    ) -> Result<usize> {
        self.send_at_with_rtp_sequence(payload, ntp_timestamp, ntp_timestamp, now, None, observe)
    }

    fn send_at_with_rtp_sequence(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
        mut observe: impl FnMut(usize),
    ) -> Result<usize> {
        match self {
            Self::Simple(sender) => Ok(sender.send_payload_with_rtp_sequence(
                payload,
                ntp_timestamp,
                control_ntp,
                now,
                sequence,
                |peer, _, _| observe(peer),
            )?),
            Self::Main(sender) => Ok(sender.send_payload_with_rtp_sequence(
                payload,
                ntp_timestamp,
                control_ntp,
                now,
                sequence,
                |peer, _, _, _| observe(peer),
            )?),
        }
    }

    /// Flushes pending packets and handles feedback and timer work on each
    /// peer's socket, then returns the next timer deadline.
    pub fn service(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
        buf: &mut [u8],
    ) -> Result<Option<Instant>> {
        match self {
            Self::Simple(sender) => Ok(sender.service(now, ntp_timestamp, buf)?),
            Self::Main(sender) => Ok(sender.service(now, ntp_timestamp, buf)?),
        }
    }

    pub fn poll_keepalive(&mut self, mac: [u8; 6]) -> Result<Option<usize>> {
        match self {
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
            Self::Main(sender) => Ok(sender
                .poll_session_and_send_keepalive(
                    Instant::now(),
                    rist_core::packet::gre::GreKeepalive::librist_default(mac),
                )?
                .keepalive
                .map(|packet| packet.bytes.len())),
        }
    }

    /// Poll the application SRP verifier timers independently of media and RTCP.
    pub fn poll_srp_reauthentication(&mut self, now: Instant) -> Result<usize> {
        match self {
            Self::Main(sender) => Ok(sender.poll_srp_reauthentication(now)?),
            Self::Simple(_) => Ok(0),
        }
    }

    pub fn start_srp_authentication(&mut self) -> Result<Vec<usize>> {
        match self {
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
            Self::Main(sender) => Ok(sender
                .start_srp_authentication_all()?
                .into_iter()
                .map(|packet| packet.peer)
                .collect()),
        }
    }

    pub fn try_recv_event(&mut self, buf: &mut [u8]) -> Result<Option<rist_mio::MainSenderEvent>> {
        match self {
            Self::Simple(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Main control events are unavailable on Simple; poll RTCP feedback instead",
            )
            .into()),
            Self::Main(sender) => Ok(sender.try_recv_event(buf)?),
        }
    }

    pub fn try_recv_feedback_and_retransmit(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        match self {
            Self::Simple(sender) => Ok(sender
                .try_recv_feedback_and_retransmit(buf)?
                .map(|packets| packets.len())),
            Self::Main(sender) => Ok(sender
                .try_recv_feedback_and_retransmit(buf)?
                .map(|packets| packets.len())),
        }
    }

    pub fn peer_srp_authenticated(&self, peer: usize) -> Option<bool> {
        match self {
            Self::Simple(sender) => sender.peer_stats(peer).map(|_| true),
            Self::Main(sender) => sender.peer_srp_authenticated(peer),
        }
    }

    pub fn peer_path(&self, peer: usize) -> Option<rist_mio::MainMioPeerPath> {
        match self {
            Self::Simple(sender) => sender.peer_path(peer),
            Self::Main(sender) => sender.peer_path(peer),
        }
    }

    pub fn peer_stats(&self, peer: usize) -> Option<SenderStats> {
        match self {
            Self::Simple(sender) => sender.peer_stats(peer),
            Self::Main(sender) => sender.peer_stats(peer),
        }
    }

    pub fn peer_local_addr(&self, peer: usize) -> Result<Option<SocketAddr>> {
        match self {
            Self::Simple(sender) => Ok(sender.peer_local_addr(peer)?),
            Self::Main(sender) => Ok(sender.peer_local_addr(peer)?),
        }
    }

    pub fn set_peer_weight(&mut self, peer: usize, weight: u32) -> bool {
        match self {
            Self::Simple(sender) => sender.set_peer_weight(peer, weight),
            Self::Main(sender) => sender.set_peer_weight(peer, weight),
        }
    }

    pub fn srp_authenticated(&self) -> bool {
        match self {
            Self::Simple(_) => true,
            Self::Main(sender) => sender.srp_authenticated(),
        }
    }

    pub fn update_srp_client_password(&mut self, password: impl AsRef<[u8]>) -> Result<()> {
        match self {
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
            Self::Main(sender) => Ok(sender.update_srp_client_password(password)?),
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        match self {
            Self::Simple(sender) => Ok(sender.local_addr()?),
            Self::Main(sender) => Ok(sender.local_addr()?),
        }
    }

    pub fn stats(&self) -> SenderStats {
        match self {
            Self::Simple(sender) => sender.stats(),
            Self::Main(sender) => sender.stats(),
        }
    }

    /// Socket retries and drops across all paths in librist compatibility mode.
    pub fn socket_backpressure_stats(&self) -> SocketBackpressureStats {
        match self {
            Self::Simple(sender) => sender.socket_backpressure_stats(),
            Self::Main(sender) => sender.socket_backpressure_stats(),
        }
    }
}

#[derive(Clone, Copy)]
struct ReceiverListenerConfig {
    local: SocketAddr,
    recovery_priority: u32,
    advanced_virtual_destination_port: Option<u16>,
}

const RECEIVER_RECOVERY_OPTIONS: &[&str] = &[
    "buffer",
    "buffer-min",
    "buffer-max",
    "bandwidth",
    "return-bandwidth",
    "reorder-buffer",
    "rtt",
    "rtt-min",
    "rtt-max",
    "min-retries",
    "max-retries",
    "congestion-control",
];
const RECEIVER_SESSION_OPTIONS: &[&str] = &["session-timeout", "keepalive-interval"];

#[derive(Clone)]
struct ReceiverBondPath {
    local: SocketAddr,
    transport: rist_mio::MainReceiverBondPathConfig,
    timing: Option<TimingMode>,
}

#[derive(Clone)]
pub struct ReceiverBuilder {
    profile: Profile,
    local: SocketAddr,
    local_explicit: bool,
    peer: Option<SocketAddr>,
    bonded_peers: Vec<(SocketAddr, u32)>,
    bonded_listeners: Vec<ReceiverListenerConfig>,
    bond_paths: Vec<ReceiverBondPath>,
    source_peers: Vec<(SocketAddr, MainReceiverPeerConfig)>,
    simple_path_source_peers: Vec<(SocketAddr, SocketAddr, MainReceiverPeerConfig)>,
    simple_source_rtcp: Vec<(SocketAddr, SocketAddr)>,
    reflector: bool,
    merge_mode: MergeMode,
    listening: bool,
    flow_id: u32,
    cname: String,
    nack_mode: rist_core::packet::rtcp::NackMode,
    session_config: MainSessionConfig,
    advanced_recovery_depth: Option<u8>,
    advanced_virtual_destination_port: Option<u16>,
    psk: Option<PskOptions>,
    srp_store: Option<SrpCredentialStore>,
    srp_provider: Option<Arc<dyn SrpVerifierProvider>>,
    srp_client: Option<(String, Vec<u8>)>,
    srp_compat_legacy: bool,
    recovery: RecoveryConfig,
    recovery_tuning: RecoveryTuning,
    timing_mode: Option<TimingMode>,
    recovery_rtt_multiplier: Option<std::num::NonZeroU32>,
    congestion_control: CongestionControlMode,
    network_interface: rist_mio::NetworkInterface,
    multicast_group: Option<SocketAddr>,
    multicast_source: Option<Ipv4Addr>,
    multicast_ttl: Option<u8>,
    local_port: Option<u16>,
}

impl ReceiverBuilder {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            local: loopback_any(),
            local_explicit: false,
            peer: None,
            bonded_peers: Vec::new(),
            bonded_listeners: Vec::new(),
            bond_paths: Vec::new(),
            source_peers: Vec::new(),
            simple_path_source_peers: Vec::new(),
            simple_source_rtcp: Vec::new(),
            reflector: false,
            merge_mode: MergeMode::Off,
            listening: true,
            flow_id: 0x1122_3344,
            cname: "rust".to_string(),
            nack_mode: rist_core::packet::rtcp::NackMode::Range,
            session_config: MainSessionConfig::default(),
            advanced_recovery_depth: None,
            advanced_virtual_destination_port: None,
            psk: None,
            srp_store: None,
            srp_provider: None,
            srp_client: None,
            srp_compat_legacy: false,
            recovery: RecoveryConfig::default(),
            recovery_tuning: RecoveryTuning::default(),
            timing_mode: None,
            recovery_rtt_multiplier: None,
            congestion_control: CongestionControlMode::default(),
            network_interface: rist_mio::NetworkInterface::Default,
            multicast_group: None,
            multicast_source: None,
            multicast_ttl: None,
            local_port: None,
        }
    }

    pub fn local_addr(mut self, local: SocketAddr) -> Self {
        self.local = local;
        self.local_explicit = true;
        self
    }

    /// Select the receive feedback and startup recovery policy.
    pub fn recovery_tuning(mut self, tuning: RecoveryTuning) -> Self {
        self.recovery_tuning = tuning;
        self
    }

    /// Choose the clock used by ordered output with the configured recovery buffer.
    /// Realtime playout uses sender reports in Simple and Main and a sender
    /// clock reference in Advanced Direct. Direct media uses source-clock
    /// playout while waiting for its first usable reference.
    pub fn timing_mode(mut self, mode: TimingMode) -> Result<Self> {
        self.timing_mode = Some(mode);
        Ok(self)
    }

    /// Set the RTT multiplier for negotiated Main and Advanced receive buffers.
    /// The default is seven.
    pub fn recovery_rtt_multiplier(mut self, multiplier: std::num::NonZeroU32) -> Result<Self> {
        if self.profile == Profile::Simple {
            return Err(Error::UnsupportedProfile(self.profile));
        }
        self.recovery_rtt_multiplier = Some(multiplier);
        Ok(self)
    }

    pub fn merge_mode(mut self, mode: MergeMode) -> Self {
        self.merge_mode = mode;
        self
    }

    /// Set the destination port reported for Advanced Direct packets without a Flow ID.
    pub fn advanced_virtual_destination_port(mut self, port: u16) -> Result<Self> {
        if self.profile != Profile::Advanced {
            return Err(Error::UnsupportedProfile(self.profile));
        }
        self.advanced_virtual_destination_port = Some(port);
        Ok(self)
    }

    fn apply_advanced_virtual_destination_url(&mut self, config: &PeerConfig) -> Result<()> {
        let option = "virt-dst-port";
        if config.specified_options.iter().any(|key| key == option) {
            if self.profile != Profile::Advanced {
                return Err(Error::UnsupportedUrlOption(option.to_owned()));
            }
            if config.virtual_ports.dst != 0 {
                self.advanced_virtual_destination_port = Some(config.virtual_ports.dst);
            }
        }
        Ok(())
    }

    pub fn peer_addr(mut self, peer: SocketAddr) -> Self {
        if !self.local_explicit {
            self.local = default_local_for_peer(peer);
        }
        self.peer = Some(peer);
        self.listening = false;
        self.multicast_group = None;
        self
    }

    /// Adds a known incoming path to the receiver's shared recovery
    /// group. Paths carrying the same flow share NACKs and duplicate detection.
    pub fn bonded_peer(mut self, peer: SocketAddr, recovery_priority: u32) -> Self {
        if !self.local_explicit && self.bonded_peers.is_empty() {
            self.local = default_local_for_peer(peer);
        }
        self.bonded_peers.push((peer, recovery_priority));
        self
    }

    /// Receive the same flow on several local listeners and discover its
    /// senders from incoming traffic. Without an explicit local address,
    /// the first named listener becomes the primary address.
    pub fn bonded_listener_addr(mut self, local: SocketAddr, recovery_priority: u32) -> Self {
        self.bonded_listeners.push(ReceiverListenerConfig {
            local,
            recovery_priority,
            advanced_virtual_destination_port: None,
        });
        self
    }

    /// Add a bonded listen URL with optional recovery priority and Advanced destination port.
    pub fn bonded_listener_url(mut self, url: &str) -> Result<Self> {
        let config = PeerConfig::parse(url)?;
        if !config.endpoint.listen {
            return Err(Error::ExpectedListenUrl);
        }
        let options: &[_] = if self.profile == Profile::Advanced {
            &["profile", "recovery-priority", "virt-dst-port"]
        } else {
            &["profile", "recovery-priority"]
        };
        validate_url_options(&config, self.profile, options)?;
        let local = resolve_endpoint(&config.endpoint, None)?;
        self.bonded_listeners.push(ReceiverListenerConfig {
            local,
            recovery_priority: config.advanced.recovery_priority,
            advanced_virtual_destination_port: (config.virtual_ports.dst != 0
                && config
                    .specified_options
                    .iter()
                    .any(|key| key == "virt-dst-port"))
            .then_some(config.virtual_ports.dst),
        });
        Ok(self)
    }

    /// Configure a passive unicast receive bond from a list of listener URLs.
    ///
    /// Each listener has its own recovery priority and optional Advanced
    /// destination port. The remaining settings apply to the whole receiver.
    /// Specify a shared setting once or use the same value on each URL.
    pub fn bonded_listener_urls(mut self, urls: &[&str]) -> Result<Self> {
        use std::collections::{BTreeMap, HashSet};

        let Some(&first) = urls.first() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receiver bond requires at least one listen URL",
            )
            .into());
        };
        let mut addresses = HashSet::new();
        let mut shared = BTreeMap::new();
        self.bonded_listeners.clear();
        for url in urls {
            let (authority, query) = url.split_once('?').unwrap_or((url, ""));
            let mut listener_url = authority.to_owned();
            let mut separator = '?';
            let mut settings = BTreeMap::new();
            for option in query.split('&').filter(|option| !option.is_empty()) {
                let (key, value) = option.split_once('=').unwrap_or((option, ""));
                match key {
                    "profile" | "recovery-priority" | "virt-dst-port" => {
                        listener_url.push(separator);
                        listener_url.push_str(option);
                        separator = '&';
                    }
                    "buffer" => {
                        settings.insert("buffer-min", value);
                        settings.insert("buffer-max", value);
                    }
                    "rtt" => {
                        settings.insert("rtt-min", value);
                        settings.insert("rtt-max", value);
                    }
                    _ => {
                        settings.insert(key, value);
                    }
                }
            }
            self = self.bonded_listener_url(&listener_url)?;
            let local = self
                .bonded_listeners
                .last()
                .expect("listener added above")
                .local;
            if local.ip().is_multicast() {
                return Err(Error::InvalidMulticastConfig(
                    "bonded listen URLs require unicast addresses".into(),
                ));
            }
            if local.port() != 0 && !addresses.insert(local) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("duplicate receiver listener {local}"),
                )
                .into());
            }
            for (key, value) in settings {
                if shared
                    .insert(key, value)
                    .is_some_and(|previous| previous != value)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("receiver listeners disagree on shared option {key}"),
                    )
                    .into());
                }
            }
        }
        let mut common_url = first
            .split_once('?')
            .map_or(first, |(base, _)| base)
            .to_owned();
        let mut separator = '?';
        for (key, value) in shared {
            common_url.push(separator);
            common_url.push_str(key);
            common_url.push('=');
            common_url.push_str(value);
            separator = '&';
        }
        self = self.listen_url(&common_url)?;
        self.local_explicit = false;
        Ok(self)
    }

    /// Configure a unicast receive bond from active caller and passive listener URLs.
    /// Each path has its own session and recovery options. Main and Advanced
    /// also apply authentication settings to each path.
    /// Timing may differ by path. Main and Advanced use the clock policy of
    /// the first path to admit a flow. Simple correlates realtime clocks with
    /// each path's control session. Merge mode and Advanced recovery depth
    /// are shared by the bond.
    pub fn bonded_receive_urls(mut self, urls: &[&str]) -> Result<Self> {
        if urls.is_empty() {
            return Err(invalid_receive_bond(
                "receiver bond requires at least one RIST URL",
            ));
        }
        let mut allowed = vec![
            "profile",
            "recovery-priority",
            "cname",
            "miface",
            "local-port",
            "timing-mode",
            "merge",
        ];
        if self.profile != Profile::Simple {
            allowed.extend([
                "secret",
                "aes-type",
                "key-rotation",
                "username",
                "password",
                "srp-compat",
            ]);
        }
        if self.profile == Profile::Advanced {
            allowed.extend(["virt-dst-port", "recovery-depth"]);
        }
        allowed.extend_from_slice(RECEIVER_RECOVERY_OPTIONS);
        allowed.extend_from_slice(RECEIVER_SESSION_OPTIONS);

        let mut merge = None;
        let mut depth = None;
        let mut addresses = std::collections::HashSet::with_capacity(urls.len());
        let mut paths = Vec::with_capacity(urls.len());
        for (index, url) in urls.iter().enumerate() {
            let config = PeerConfig::parse(url)?;
            validate_url_options(&config, self.profile, &allowed)?;
            let specified = |option| receiver_option_specified(&config, &[option]);
            if specified("merge") {
                shared_bond_option(&mut merge, config.advanced.merge_mode, "merge")?;
            }
            if let Some(value) = config.advanced.recovery_depth {
                shared_bond_option(&mut depth, value, "recovery-depth")?;
            }
            let prefer_local = index == 0 && self.local_explicit && !config.endpoint.listen;
            let path = receiver_bond_path(&config, prefer_local.then_some(self.local))?;
            if path.local.port() != 0 && !addresses.insert(path.local) {
                return Err(invalid_receive_bond(format!(
                    "duplicate receiver bind {}",
                    path.local
                )));
            }
            paths.push(path);
        }
        let default = self.timing_mode.unwrap_or_default();
        let realtime = paths
            .iter()
            .filter(|path| path.timing.unwrap_or(default) == TimingMode::Rtc)
            .count();
        if realtime == paths.len() {
            self.timing_mode = Some(TimingMode::Rtc);
            for path in &mut paths {
                path.timing = None;
            }
        } else if realtime != 0 {
            for path in &mut paths {
                path.timing.get_or_insert(default);
            }
            self.timing_mode = Some(TimingMode::Source);
        } else if default == TimingMode::Rtc {
            self.timing_mode = Some(TimingMode::Source);
        }
        if let Some(merge) = merge {
            self.merge_mode = merge;
        }
        if let Some(depth) = depth {
            self = self.advanced_recovery_depth(depth)?;
        }
        self.bond_paths = paths;
        self.bonded_listeners.clear();
        self.local_port = None;
        self.multicast_group = None;
        self.multicast_source = None;
        self.multicast_ttl = None;
        self.peer = None;
        self.listening = true;
        Ok(self)
    }

    /// Current receiver-wide recovery settings.
    pub fn recovery_config(&self) -> &RecoveryConfig {
        &self.recovery
    }

    /// Forward Main datagrams between publishers and subscribers sharing
    /// this listener and its optional PSK.
    pub fn reflector(mut self, enabled: bool) -> Self {
        self.reflector = enabled;
        self
    }

    pub fn bonded_peer_url(self, url: &str) -> Result<Self> {
        let (builder, peer, priority) = self.apply_source_peer_url(url, true, None)?;
        Ok(builder.bonded_peer(peer, priority))
    }

    /// Override recovery and session settings for one source tuple.
    pub fn source_peer(mut self, peer: SocketAddr, configuration: MainReceiverPeerConfig) -> Self {
        if !self.local_explicit && self.source_peers.is_empty() && self.bonded_peers.is_empty() {
            self.local = default_local_for_peer(peer);
        }
        self.source_peers.push((peer, configuration));
        self
    }

    /// Associate a Simple RTP source with its exact RTCP endpoint.
    /// Configure this when the source binds media and control separately.
    pub fn simple_source_rtcp(mut self, rtp: SocketAddr, rtcp: SocketAddr) -> Result<Self> {
        if self.profile != Profile::Simple {
            return Err(Error::UnsupportedProfile(self.profile));
        }
        if !self.local_explicit
            && self.peer.is_none()
            && self.bonded_peers.is_empty()
            && self.bonded_listeners.is_empty()
            && self.simple_source_rtcp.is_empty()
        {
            self.local = default_local_for_peer(rtp);
        }
        if let Some((_, previous)) = self
            .simple_source_rtcp
            .iter_mut()
            .find(|(source, _)| *source == rtp)
        {
            *previous = rtcp;
        } else {
            self.simple_source_rtcp.push((rtp, rtcp));
        }
        Ok(self)
    }

    /// Configure a source tuple from a caller URL without bonding its flows.
    pub fn source_peer_url(self, url: &str) -> Result<Self> {
        let (builder, _, _) = self.apply_source_peer_url(url, false, None)?;
        Ok(builder)
    }

    /// Override one Simple source's settings on an exact configured local RTP bind.
    /// Fields left unset inherit the listener settings. For an ephemeral bind,
    /// configure the source after binding through the Simple transport.
    pub fn source_peer_on(
        mut self,
        local: SocketAddr,
        peer: SocketAddr,
        configuration: MainReceiverPeerConfig,
    ) -> Result<Self> {
        if self.profile != Profile::Simple {
            return Err(Error::UnsupportedProfile(self.profile));
        }
        if local.port() == 0 {
            return Err(invalid_receive_bond(
                "a scoped Simple source requires a fixed local RTP port",
            ));
        }
        self.simple_path_source_peers
            .push((local, peer, configuration));
        Ok(self)
    }

    /// Configure one Simple source from a caller URL on an exact local RTP bind.
    pub fn source_peer_url_on(self, local: SocketAddr, url: &str) -> Result<Self> {
        if self.profile != Profile::Simple {
            return Err(Error::UnsupportedProfile(self.profile));
        }
        let (builder, _, _) = self.apply_source_peer_url(url, false, Some(local))?;
        Ok(builder)
    }

    fn apply_source_peer_url(
        self,
        url: &str,
        bonded: bool,
        local: Option<SocketAddr>,
    ) -> Result<(Self, SocketAddr, u32)> {
        let config = PeerConfig::parse(url)?;
        if config.endpoint.listen {
            return Err(Error::ExpectedPeerUrl);
        }
        let mut allowed = vec!["profile", "secret", "aes-type", "key-rotation", "cname"];
        allowed.extend_from_slice(RECEIVER_RECOVERY_OPTIONS);
        allowed.extend_from_slice(RECEIVER_SESSION_OPTIONS);
        if self.profile == Profile::Advanced {
            allowed.push("virt-dst-port");
        }
        if bonded {
            allowed.push("recovery-priority");
        }
        validate_url_options(&config, self.profile, &allowed)?;
        let preferred = local.or_else(|| {
            (self.local_explicit || !self.bonded_peers.is_empty() || !self.source_peers.is_empty())
                .then_some(self.local)
        });
        let peer = resolve_endpoint(&config.endpoint, preferred)?;
        let configuration = main_receiver_peer_config(&config)?;
        let builder = match local {
            Some(local) => self.source_peer_on(local, peer, configuration)?,
            None => self.source_peer(peer, configuration),
        };
        Ok((builder, peer, config.advanced.recovery_priority))
    }

    pub fn listen_url(mut self, url: &str) -> Result<Self> {
        let config = PeerConfig::parse(url)?;
        if !config.endpoint.listen {
            return Err(Error::ExpectedListenUrl);
        }
        validate_url_options(
            &config,
            self.profile,
            &[
                "cname",
                "secret",
                "aes-type",
                "key-rotation",
                "username",
                "password",
                "srp-compat",
                "miface",
                "source",
                "ttl",
                "merge",
                "reflector",
                "session-timeout",
                "keepalive-interval",
                "profile",
                "buffer",
                "bandwidth",
                "return-bandwidth",
                "buffer-min",
                "buffer-max",
                "reorder-buffer",
                "rtt",
                "rtt-min",
                "rtt-max",
                "min-retries",
                "max-retries",
                "congestion-control",
                "recovery-depth",
                "timing-mode",
                "virt-dst-port",
            ],
        )?;
        self.apply_advanced_virtual_destination_url(&config)?;
        if config
            .specified_options
            .iter()
            .any(|option| option == "timing-mode")
        {
            self = self.timing_mode(config.connection.timing_mode)?;
        }
        if let Some(cname) = config.cname {
            self.cname = cname;
        }
        if let Some(encryption) = &config.encryption {
            self.psk = Some(PskOptions::from_config(encryption));
        }
        if let (Some(username), Some(password)) = (&config.srp_username, &config.srp_password) {
            let mut store = SrpCredentialStore::new();
            store.stage_password(username, password.as_bytes())?;
            self.srp_store = Some(store);
            self.srp_client = None;
        }
        self.srp_compat_legacy = config.srp_compat_legacy;
        if let Some(depth) = config.advanced.recovery_depth {
            self = self.advanced_recovery_depth(depth)?;
        }
        self.session_config = config.connection.into();
        self.recovery = config.recovery;
        self.congestion_control = config.congestion_control;
        self.network_interface = parse_network_interface(config.endpoint.miface.as_deref());
        if config
            .specified_options
            .iter()
            .any(|option| option == "reflector")
        {
            self.reflector = config.advanced.reflector;
        }
        self.merge_mode = config.advanced.merge_mode;
        self.multicast_source = config.endpoint.multicast_source;
        self.multicast_ttl = config.endpoint.multicast_ttl;
        let endpoint = resolve_endpoint(&config.endpoint, None)?;
        if endpoint.ip().is_multicast() {
            if endpoint.is_ipv6() && self.multicast_source.is_some() {
                return Err(Error::InvalidMulticastConfig(
                    "current librist supports source-specific multicast only for IPv4".to_string(),
                ));
            }
            self.multicast_group = Some(endpoint);
            self.local = unspecified_for(endpoint);
        } else {
            if self.multicast_source.is_some() {
                return Err(Error::InvalidMulticastConfig(
                    "source requires an IPv4 multicast listen address".to_string(),
                ));
            }
            if self.multicast_ttl.is_some() {
                return Err(Error::InvalidMulticastConfig(
                    "ttl requires a multicast listen address".to_string(),
                ));
            }
            if config.endpoint.miface.is_some() {
                return Err(Error::UnsupportedUrlOption("miface".to_string()));
            }
            self.multicast_group = None;
            self.local = endpoint;
        }
        self.local_explicit = true;
        self.peer = None;
        self.listening = true;
        Ok(self)
    }

    pub fn peer_url(mut self, url: &str) -> Result<Self> {
        let config = PeerConfig::parse(url)?;
        if config.endpoint.listen {
            return Err(Error::ExpectedPeerUrl);
        }
        validate_url_options(
            &config,
            self.profile,
            &[
                "cname",
                "secret",
                "aes-type",
                "key-rotation",
                "username",
                "password",
                "srp-compat",
                "miface",
                "local-port",
                "merge",
                "session-timeout",
                "keepalive-interval",
                "profile",
                "buffer",
                "bandwidth",
                "return-bandwidth",
                "buffer-min",
                "buffer-max",
                "reorder-buffer",
                "rtt",
                "rtt-min",
                "rtt-max",
                "min-retries",
                "max-retries",
                "congestion-control",
                "recovery-depth",
                "timing-mode",
                "virt-dst-port",
            ],
        )?;
        self.apply_advanced_virtual_destination_url(&config)?;
        if config
            .specified_options
            .iter()
            .any(|option| option == "timing-mode")
        {
            self = self.timing_mode(config.connection.timing_mode)?;
        }
        if let Some(cname) = config.cname {
            self.cname = cname;
        }
        if let Some(encryption) = &config.encryption {
            self.psk = Some(PskOptions::from_config(encryption));
        }
        if let (Some(username), Some(password)) = (&config.srp_username, &config.srp_password) {
            self.srp_client = Some((username.clone(), password.as_bytes().to_vec()));
            self.srp_store = None;
        }
        self.srp_compat_legacy = config.srp_compat_legacy;
        if let Some(depth) = config.advanced.recovery_depth {
            self = self.advanced_recovery_depth(depth)?;
        }
        self.session_config = config.connection.into();
        self.recovery = config.recovery;
        self.congestion_control = config.congestion_control;
        self.network_interface = parse_network_interface(config.endpoint.miface.as_deref());
        self.local_port = config.endpoint.local_port;
        self.merge_mode = config.advanced.merge_mode;
        let peer = resolve_endpoint(&config.endpoint, self.local_explicit.then_some(self.local))?;
        if peer.ip().is_multicast() {
            return Err(Error::InvalidMulticastConfig(
                "multicast receivers must use a listen URL".to_string(),
            ));
        }
        self.peer = Some(peer);
        self.listening = false;
        self.multicast_group = None;
        self.multicast_source = None;
        self.multicast_ttl = None;
        Ok(self)
    }

    pub fn flow_id(mut self, flow_id: u32) -> Self {
        self.flow_id = flow_id;
        self
    }

    pub fn cname(mut self, cname: impl Into<String>) -> Self {
        self.cname = cname.into();
        self
    }

    pub fn nack_mode(mut self, nack_mode: rist_core::packet::rtcp::NackMode) -> Self {
        self.nack_mode = nack_mode;
        self
    }

    /// Set the native Advanced recovery history exponent before opening the socket.
    pub fn advanced_recovery_depth(mut self, depth: u8) -> Result<Self> {
        if self.profile != Profile::Advanced {
            return Err(Error::UnsupportedUrlOption("recovery-depth".to_string()));
        }
        rist_core::advanced::advanced_recovery_packets(depth)?;
        self.advanced_recovery_depth = Some(depth);
        Ok(self)
    }

    pub fn session_config(mut self, config: MainSessionConfig) -> Self {
        self.session_config = config;
        self
    }

    pub fn network_interface(mut self, interface: rist_mio::NetworkInterface) -> Self {
        self.network_interface = interface;
        self
    }

    pub fn multicast_interface_v4(mut self, interface: Ipv4Addr) -> Self {
        self.network_interface = rist_mio::NetworkInterface::Address(IpAddr::V4(interface));
        self
    }

    pub fn multicast_source_v4(mut self, source: Ipv4Addr) -> Self {
        self.multicast_source = Some(source);
        self
    }

    pub fn multicast_ttl(mut self, ttl: u8) -> Self {
        self.multicast_ttl = Some(ttl);
        self
    }

    pub fn local_port(mut self, port: u16) -> Self {
        self.local_port = Some(port);
        self
    }

    pub fn listen_multicast(mut self, group: SocketAddr) -> Self {
        self.multicast_group = Some(group);
        self.local = unspecified_for(group);
        self.local_explicit = true;
        self.peer = None;
        self.listening = true;
        self
    }

    pub fn psk(mut self, key_size_bits: u32, password: impl AsRef<[u8]>) -> Self {
        self.psk = Some(PskOptions {
            key_size_bits,
            key_rotation: None,
            password: password.as_ref().to_vec(),
        });
        self
    }

    pub fn psk_with_rotation(
        mut self,
        key_size_bits: u32,
        key_rotation: u64,
        password: impl AsRef<[u8]>,
    ) -> Self {
        self.psk = Some(PskOptions {
            key_size_bits,
            key_rotation: Some(key_rotation),
            password: password.as_ref().to_vec(),
        });
        self
    }

    pub fn srp_password(
        mut self,
        username: impl Into<String>,
        password: impl AsRef<[u8]>,
    ) -> Result<Self> {
        let mut store = self.srp_store.unwrap_or_default();
        store.stage_password(username, password)?;
        self.srp_store = Some(store);
        self.srp_provider = None;
        Ok(self)
    }

    pub fn srp_store(mut self, store: SrpCredentialStore) -> Self {
        self.srp_store = Some(store);
        self.srp_provider = None;
        self
    }

    /// Use an application verifier for the listener's independent SRP sessions.
    pub fn srp_verifier_provider(mut self, provider: impl SrpVerifierProvider) -> Self {
        self.srp_provider = Some(Arc::new(provider));
        self.srp_store = None;
        self.srp_client = None;
        self
    }

    pub fn srp_client(mut self, username: impl Into<String>, password: impl AsRef<[u8]>) -> Self {
        self.srp_client = Some((username.into(), password.as_ref().to_vec()));
        self
    }

    pub fn bind(mut self) -> Result<Receiver> {
        if self.srp_provider.is_some() {
            let has_listener = if self.bond_paths.is_empty() {
                self.listening && self.multicast_group.is_none()
            } else {
                self.bond_paths
                    .iter()
                    .any(|path| path.transport.remote.is_none())
            };
            if !has_listener || self.srp_store.is_some() || self.srp_client.is_some() {
                return Err(Error::UnsupportedUrlOption(
                    "SRP verifier provider requires a listener without other SRP credentials"
                        .into(),
                ));
            }
        }
        let mut bond_paths = std::mem::take(&mut self.bond_paths).into_iter();
        let primary_path = bond_paths.next();
        if let Some(path) = &primary_path {
            if !self.listening
                || !self.bonded_listeners.is_empty()
                || self.multicast_group.is_some()
            {
                return Err(invalid_receive_bond(
                    "configured receive paths require a dedicated bond",
                ));
            }
            self.local = path.local;
        }
        let mut bonded_listeners = std::mem::take(&mut self.bonded_listeners).into_iter();
        if !bonded_listeners.as_slice().is_empty() && !self.listening {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bonded local addresses require a receiver listener",
            )
            .into());
        }
        let primary_bond = if self.local_explicit {
            None
        } else {
            bonded_listeners.next()
        };
        if let Some(listener) = primary_bond {
            self.local = listener.local;
        }
        if self.reflector
            && (self.profile != Profile::Main || !self.listening || self.multicast_group.is_some())
        {
            return Err(Error::UnsupportedUrlOption("reflector".into()));
        }
        let mut peer = if self.listening {
            None
        } else {
            Some(self.peer.ok_or(Error::MissingPeer)?)
        };
        if let Some(peer) = &mut peer {
            configure_peer_network(
                &mut self.local,
                self.local_explicit,
                peer,
                &self.network_interface,
                self.local_port,
            )?;
        } else if let Some(port) = self.local_port {
            self.local.set_port(port);
        }
        if self.multicast_source.is_some()
            && !self
                .multicast_group
                .is_some_and(|group| group.is_ipv4() && group.ip().is_multicast())
        {
            return Err(Error::InvalidMulticastConfig(
                "source requires an IPv4 multicast listen address".to_string(),
            ));
        }
        if self.multicast_ttl.is_some_and(|limit| {
            limit == 0
                || !self
                    .multicast_group
                    .is_some_and(|group| group.ip().is_multicast())
        }) {
            return Err(Error::InvalidMulticastConfig(
                "ttl requires a multicast listen address and a value from 1 to 255".to_string(),
            ));
        }
        if let Some(group) = self.multicast_group {
            self.network_interface = scoped_interface(group, self.network_interface);
        }
        let playout = self
            .timing_mode
            .map(|mode| rist_mio::ReceiverPlayoutConfig {
                mode,
                buffer: self.recovery.length_min
                    + self
                        .recovery
                        .length_max
                        .saturating_sub(self.recovery.length_min)
                        / 2,
            });
        match self.profile {
            Profile::Simple => {
                if self.psk.is_some()
                    || self.srp_client.is_some()
                    || self.srp_store.is_some()
                    || self.srp_provider.is_some()
                    || self
                        .source_peers
                        .iter()
                        .any(|(_, configuration)| configuration.psk.is_some())
                    || self
                        .simple_path_source_peers
                        .iter()
                        .any(|(_, _, configuration)| configuration.psk.is_some())
                {
                    return Err(Error::EncryptionUnsupported(Profile::Simple));
                }
                let caller_rtcp = peer.and_then(|peer| {
                    self.simple_source_rtcp
                        .iter()
                        .find_map(|&(source, control)| {
                            (source == peer || self.peer == Some(source)).then_some(control)
                        })
                });
                let mut receiver = match (peer, caller_rtcp) {
                    (Some(peer), Some(rtcp)) => rist_mio::SimpleMioReceiver::connect_with_rtcp(
                        self.local,
                        peer,
                        rtcp,
                        self.flow_id,
                        self.cname,
                        self.nack_mode,
                    )?,
                    (Some(peer), None) => rist_mio::SimpleMioReceiver::connect(
                        self.local,
                        peer,
                        self.flow_id,
                        self.cname,
                        self.nack_mode,
                    )?,
                    (None, _) if self.multicast_group.is_some() => {
                        rist_mio::SimpleMioReceiver::bind_reuse(
                            self.local,
                            self.flow_id,
                            self.cname,
                            self.nack_mode,
                        )?
                    }
                    (None, _) => rist_mio::SimpleMioReceiver::bind(
                        self.local,
                        self.flow_id,
                        self.cname,
                        self.nack_mode,
                    )?,
                };
                receiver.set_merge_mode(self.merge_mode, self.recovery.length_max);
                receiver.set_playout_config(playout);
                receiver.set_recovery_config(self.recovery, self.congestion_control);
                receiver.set_recovery_tuning(self.recovery_tuning);
                if let Some(listener) = primary_bond {
                    receiver
                        .add_bonded_listener(receiver.local_addr()?, listener.recovery_priority)?;
                }
                for listener in bonded_listeners {
                    receiver.add_bonded_listener(listener.local, listener.recovery_priority)?;
                }
                for (peer, priority) in self.bonded_peers {
                    receiver.add_bonded_peer(peer, priority)?;
                }
                if let Some(path) = primary_path {
                    receiver.configure_primary_bond_path(simple_receive_bond_path(
                        path.transport,
                        &self.simple_source_rtcp,
                    ))?;
                    if let Some(mode) = path.timing {
                        receiver.set_path_playout_mode(receiver.local_addr()?, mode)?;
                    }
                    for path in bond_paths {
                        let local = receiver.add_bonded_path(
                            path.local,
                            simple_receive_bond_path(path.transport, &self.simple_source_rtcp),
                        )?;
                        if let Some(mode) = path.timing {
                            receiver.set_path_playout_mode(local, mode)?;
                        }
                    }
                }
                for (source, control) in self.simple_source_rtcp {
                    if caller_rtcp.is_some() && (peer == Some(source) || self.peer == Some(source))
                    {
                        continue;
                    }
                    receiver.configure_source_rtcp(source, control)?;
                }
                for (source, options) in self.source_peers {
                    let source = if self.peer == Some(source) {
                        peer.unwrap_or(source)
                    } else {
                        source
                    };
                    receiver.configure_source_peer(source, options)?;
                }
                for (local, source, options) in self.simple_path_source_peers {
                    receiver.configure_source_peer_on(local, source, options)?;
                }
                if let Some(group) = self.multicast_group {
                    receiver.join_multicast(
                        group.ip(),
                        &self.network_interface,
                        self.multicast_source,
                    )?;
                    if let Some(ttl) = self.multicast_ttl {
                        receiver.set_multicast_hop_limit(ttl)?;
                    }
                }
                Ok(Receiver::Simple(receiver))
            }
            Profile::Main | Profile::Advanced => {
                let mut receiver = match peer {
                    Some(peer) => rist_mio::MainMioReceiver::connect(
                        self.local,
                        peer,
                        self.flow_id,
                        self.cname,
                        self.nack_mode,
                    )?,
                    None if self.multicast_group.is_some() => {
                        rist_mio::MainMioReceiver::bind_reuse(
                            self.local,
                            self.flow_id,
                            self.cname,
                            self.nack_mode,
                        )?
                    }
                    None => rist_mio::MainMioReceiver::bind(
                        self.local,
                        self.flow_id,
                        self.cname,
                        self.nack_mode,
                    )?,
                };
                if self.profile == Profile::Advanced && self.multicast_group.is_none() {
                    receiver.enable_advanced();
                    if let Some(port) = self.advanced_virtual_destination_port {
                        receiver.set_advanced_virtual_destination_port(port);
                    }
                    if let Some(depth) = self.advanced_recovery_depth {
                        receiver.set_advanced_recovery_depth(depth)?;
                    }
                }
                for (local, listener) in primary_bond
                    .map(|listener| receiver.local_addr().map(|local| (local, listener)))
                    .transpose()?
                    .into_iter()
                    .chain(bonded_listeners.map(|listener| (listener.local, listener)))
                {
                    let local = receiver.add_bonded_listener(local, listener.recovery_priority)?;
                    if let Some(port) = listener.advanced_virtual_destination_port {
                        receiver.set_advanced_listener_virtual_destination_port(local, port)?;
                    }
                }
                for (peer, recovery_priority) in self.bonded_peers {
                    receiver.add_bonded_peer(peer, recovery_priority)?;
                }
                receiver.set_session_config(self.session_config);
                receiver.set_merge_mode(self.merge_mode, self.recovery.length_max)?;
                receiver.set_playout_config(playout);
                receiver.set_recovery_config(self.recovery, self.congestion_control);
                receiver.set_recovery_tuning(self.recovery_tuning);
                if let Some(multiplier) = self.recovery_rtt_multiplier {
                    receiver.set_recovery_rtt_multiplier(multiplier);
                }
                for (peer, configuration) in self.source_peers {
                    receiver.configure_peer(peer, configuration)?;
                }
                if let Some(group) = self.multicast_group {
                    receiver.join_multicast(
                        group.ip(),
                        &self.network_interface,
                        self.multicast_source,
                    )?;
                    if let Some(ttl) = self.multicast_ttl {
                        receiver.set_multicast_hop_limit(ttl)?;
                    }
                }
                if let Some(psk) = self.psk {
                    receiver.set_tx_key(psk.tx_key()?);
                    receiver.set_rx_key(psk.rx_key()?);
                }
                if let Some((username, password)) = self.srp_client {
                    receiver.set_srp_client_session(
                        rist_core::EapSrpClientSession::new(username, password)
                            .with_session_key_passphrase(false)
                            .with_srp_compat_legacy(self.srp_compat_legacy),
                    );
                } else if let Some(provider) = self.srp_provider {
                    receiver.set_srp_authenticator_session(
                        rist_core::EapSrpAuthenticatorSession::from_verifier_provider(provider)
                            .with_session_key_passphrase(false)
                            .with_srp_compat_legacy(self.srp_compat_legacy),
                    );
                } else if let Some(store) = self.srp_store {
                    receiver.set_srp_authenticator_session(
                        rist_core::EapSrpAuthenticatorSession::new(store)
                            .with_session_key_passphrase(false)
                            .with_srp_compat_legacy(self.srp_compat_legacy),
                    );
                }
                receiver.set_reflector(self.reflector)?;
                if let Some(path) = primary_path {
                    receiver.configure_primary_bond_path(path.transport)?;
                    if let Some(mode) = path.timing {
                        receiver.set_path_playout_mode(receiver.local_addr()?, mode)?;
                    }
                    for path in bond_paths {
                        let local = receiver.add_bond_path(path.local, path.transport)?;
                        if let Some(mode) = path.timing {
                            receiver.set_path_playout_mode(local, mode)?;
                        }
                    }
                }
                Ok(Receiver::Main(receiver))
            }
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Receiver {
    Simple(rist_mio::SimpleMioReceiver),
    Main(rist_mio::MainMioReceiver),
}

impl Receiver {
    pub fn builder(profile: Profile) -> ReceiverBuilder {
        ReceiverBuilder::new(profile)
    }

    /// The bound media addresses, starting with the primary listener.
    pub fn listener_addrs(&self) -> Result<Vec<SocketAddr>> {
        match self {
            Self::Simple(receiver) => Ok(receiver.listener_addrs()?),
            Self::Main(receiver) => Ok(receiver.listener_addrs()?),
        }
    }

    pub fn bind(profile: Profile, local: SocketAddr, flow_id: u32) -> Result<Self> {
        Self::builder(profile)
            .local_addr(local)
            .flow_id(flow_id)
            .bind()
    }

    pub fn bind_url(profile: Profile, url: &str) -> Result<Self> {
        Self::builder(profile).listen_url(url)?.bind()
    }

    pub fn connect(
        profile: Profile,
        local: SocketAddr,
        peer: SocketAddr,
        flow_id: u32,
    ) -> Result<Self> {
        Self::builder(profile)
            .local_addr(local)
            .peer_addr(peer)
            .flow_id(flow_id)
            .bind()
    }

    pub fn connect_url(profile: Profile, url: &str) -> Result<Self> {
        Self::builder(profile).peer_url(url)?.bind()
    }

    /// Converts packet-arrival output into deadline-aware wire-order output.
    /// The pending packet limit is shared across active streams and pair halves.
    pub fn into_ordered(
        self,
        max_pending_packets: usize,
        reorder_delay: Duration,
    ) -> OrderedReceiver {
        OrderedReceiver::new(self, max_pending_packets, reorder_delay)
    }

    fn read_ordering_input(&mut self, buf: &mut [u8]) -> Result<Option<rist_mio::WireOrderInput>> {
        match self {
            Self::Simple(receiver) => Ok(receiver.try_recv_payload_for_ordering(buf)?),
            Self::Main(receiver) => Ok(receiver.try_recv_payload_for_ordering(buf)?),
        }
    }

    pub fn recv_from(&mut self, buf: &mut [u8]) -> Result<Option<(SocketAddr, ReceivedPayload)>> {
        match self {
            Self::Simple(receiver) => Ok(receiver.try_recv_payload(buf)?),
            Self::Main(receiver) => Ok(receiver.try_recv_payload(buf)?),
        }
    }

    pub fn recv(&mut self, buf: &mut [u8]) -> Result<Option<ReceivedPayload>> {
        Ok(self.recv_from(buf)?.map(|(_from, payload)| payload))
    }

    /// Find the retained media path of a peer reported by ordered reception.
    pub fn receive_peer_path(&self, peer_id: ReceivePeerId) -> Option<rist_mio::WireReceivePath> {
        match self {
            Self::Simple(receiver) => receiver.receive_peer_path(peer_id),
            Self::Main(receiver) => receiver.receive_peer_path(peer_id),
        }
    }

    /// Read and process the next typed Main or Advanced receiver event.
    pub fn recv_main_event(&mut self, buf: &mut [u8]) -> Result<Option<mio::MainReceiverEvent>> {
        match self {
            Self::Main(receiver) => Ok(receiver.try_recv_event(buf)?),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn send_out_of_band(&mut self, peer: SocketAddr, payload: &[u8]) -> Result<usize> {
        match self {
            Self::Main(receiver) => Ok(receiver.send_oob_to(peer, payload)?.bytes.len()),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn source_peer_configuration(&self, peer: SocketAddr) -> Option<&MainReceiverPeerConfig> {
        match self {
            Self::Main(receiver) => receiver.peer_configuration(peer),
            Self::Simple(receiver) => receiver.peer_configuration(peer),
        }
    }

    /// Explicit overrides for a Simple source on an exact local RTP bind.
    pub fn simple_source_peer_configuration_on(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> Option<&MainReceiverPeerConfig> {
        match self {
            Self::Simple(receiver) => receiver.path_peer_configuration(local, peer),
            Self::Main(_) => None,
        }
    }

    pub fn peer_flow_stats(&self, peer: SocketAddr, flow_id: u32) -> Option<ReceiverStats> {
        match self {
            Self::Main(receiver) => receiver.peer_flow_stats(peer, flow_id),
            Self::Simple(receiver) => receiver.peer_flow_stats(peer, flow_id),
        }
    }

    /// Statistics for a flow on a receive path identified by its local and
    /// remote addresses.
    pub fn path_flow_stats(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        flow_id: u32,
    ) -> Option<ReceiverStats> {
        match self {
            Self::Simple(receiver) => receiver.path_flow_stats(local, peer, flow_id),
            Self::Main(receiver) => receiver.path_flow_stats(local, peer, flow_id),
        }
    }

    /// Current recovery window negotiated for this peer and flow.
    pub fn negotiated_peer_flow_buffer(&self, peer: SocketAddr, flow_id: u32) -> Option<Duration> {
        match self {
            Self::Main(receiver) => receiver.negotiated_peer_flow_buffer(peer, flow_id),
            Self::Simple(_) => None,
        }
    }

    /// Metadata of the last native Advanced datagram received from this peer.
    pub fn advanced_media_metadata(
        &self,
        peer: SocketAddr,
    ) -> Option<rist_mio::AdvancedMediaMetadata> {
        match self {
            Self::Main(receiver) => receiver.advanced_media_metadata(peer),
            Self::Simple(_) => None,
        }
    }

    /// Enable the bounded timeout-notification queue on a Main or Advanced receiver.
    pub fn enable_media_flow_timeout_events(&mut self) -> Result<()> {
        match self {
            Self::Main(receiver) => receiver.enable_media_flow_timeout_events(),
            Self::Simple(_) => return Err(Error::UnsupportedProfile(Profile::Simple)),
        }
        Ok(())
    }

    /// Take the next Main or Advanced media flow retirement notification, if available.
    pub fn try_recv_media_flow_timeout(&mut self) -> Option<mio::MainMediaFlowTimedOut> {
        match self {
            Self::Main(receiver) => receiver.try_recv_media_flow_timeout(),
            Self::Simple(_) => None,
        }
    }

    /// The latest native Advanced JSON flow attributes from this peer.
    pub fn advanced_flow_attributes(&self, peer: SocketAddr) -> Option<&[u8]> {
        match self {
            Self::Main(receiver) => receiver.advanced_flow_attributes(peer),
            Self::Simple(_) => None,
        }
    }

    pub fn send_feedback(&mut self) -> Result<Option<usize>> {
        match self {
            Self::Simple(receiver) => Ok(receiver.send_feedback()?),
            Self::Main(receiver) => Ok(receiver.send_feedback()?),
        }
    }

    pub fn poll_rtcp(&mut self) -> Result<Option<usize>> {
        let now = Instant::now();
        let ntp = rist_core::time::ntp_now();
        match self {
            Self::Simple(receiver) => Ok(receiver.poll_rtcp_and_send(now, ntp)?),
            Self::Main(receiver) => Ok(receiver
                .poll_rtcp_and_send(now, ntp)?
                .map(|packet| packet.bytes.len())),
        }
    }

    /// Poll and send due RTCP / NACK feedback across every active receive peer.
    pub fn poll_all_rtcp(&mut self) -> Result<usize> {
        let now = Instant::now();
        let ntp = rist_core::time::ntp_now();
        match self {
            Self::Simple(receiver) => Ok(usize::from(
                receiver.poll_rtcp_and_send(now, ntp)?.is_some(),
            )),
            Self::Main(receiver) => Ok(receiver.poll_all_rtcp_and_send(now, ntp)?),
        }
    }

    pub fn poll_session(&mut self) -> Result<MainSessionPoll> {
        match self {
            Self::Main(receiver) => Ok(receiver.poll_session(Instant::now())),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn poll_keepalive(&mut self, mac: [u8; 6]) -> Result<Option<usize>> {
        match self {
            Self::Main(receiver) => Ok(receiver
                .poll_session_and_send_keepalive(
                    Instant::now(),
                    rist_core::packet::gre::GreKeepalive::librist_default(mac),
                )?
                .keepalive
                .map(|packet| packet.bytes.len())),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    /// Poll and send due keepalives across every active receive peer.
    pub fn poll_all_keepalives(&mut self, mac: [u8; 6]) -> Result<usize> {
        match self {
            Self::Main(receiver) => Ok(receiver.poll_keepalive_all(
                Instant::now(),
                rist_core::packet::gre::GreKeepalive::librist_default(mac),
            )?),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    /// Evict unbonded Main/Advanced receive peers that have been idle for at
    /// least `idle`.
    pub fn evict_idle_peers(&mut self, idle: Duration) -> usize {
        match self {
            Self::Main(receiver) => receiver.evict_idle_peers(Instant::now(), idle),
            Self::Simple(_) => 0,
        }
    }

    pub fn try_recv_eapol_and_respond(&mut self, buf: &mut [u8]) -> Result<Option<()>> {
        match self {
            Self::Main(receiver) => Ok(receiver.try_recv_eapol_and_respond(buf)?.map(|_| ())),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    /// Poll the application SRP verifier timers independently of media and RTCP.
    pub fn poll_srp_reauthentication(&mut self, now: Instant) -> Result<usize> {
        match self {
            Self::Main(receiver) => Ok(receiver.poll_srp_reauthentication(now)?),
            Self::Simple(_) => Ok(0),
        }
    }

    pub fn start_srp_authentication(&mut self) -> Result<usize> {
        match self {
            Self::Main(receiver) => Ok(receiver.start_srp_authentication()?.bytes.len()),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn update_srp_client_password(&mut self, password: impl AsRef<[u8]>) -> Result<()> {
        match self {
            Self::Main(receiver) => Ok(receiver.update_srp_client_password(password)?),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn srp_authenticated(&self) -> bool {
        match self {
            Self::Main(receiver) => receiver.srp_authenticated(),
            Self::Simple(_) => true,
        }
    }

    pub fn stage_srp_password(
        &mut self,
        username: impl Into<String>,
        password: impl AsRef<[u8]>,
    ) -> Result<SrpUserRecord> {
        match self {
            Self::Main(receiver) => Ok(receiver.stage_srp_password(username, password)?),
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn retire_srp_generations_before(&mut self, username: &str, generation: u64) -> Result<()> {
        match self {
            Self::Main(receiver) => {
                Ok(receiver.retire_srp_generations_before(username, generation)?)
            }
            Self::Simple(_) => Err(Error::UnsupportedProfile(Profile::Simple)),
        }
    }

    pub fn current_srp_generation(&self, username: &str) -> Option<u64> {
        match self {
            Self::Main(receiver) => receiver.current_srp_generation(username),
            Self::Simple(_) => None,
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(match self {
            Self::Simple(receiver) => receiver.local_addr()?,
            Self::Main(receiver) => receiver.local_addr()?,
        })
    }

    pub fn missing_sequences(&self) -> Vec<u32> {
        match self {
            Self::Simple(receiver) => receiver.missing_sequences(),
            Self::Main(receiver) => receiver.missing_sequences(),
        }
    }

    pub fn stats(&self) -> ReceiverStats {
        match self {
            Self::Simple(receiver) => receiver.stats(),
            Self::Main(receiver) => receiver.stats(),
        }
    }
}

fn loopback_any() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn default_local_for_peer(peer: SocketAddr) -> SocketAddr {
    let ip = match peer.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(ip) if ip.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    SocketAddr::new(ip, 0)
}

fn unspecified_for(address: SocketAddr) -> SocketAddr {
    let ip = if address.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    SocketAddr::new(ip, address.port())
}

fn resolve_endpoint(endpoint: &Endpoint, preferred: Option<SocketAddr>) -> Result<SocketAddr> {
    let address = format_endpoint(endpoint);
    let addresses = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()?
        .collect::<Vec<_>>();
    if let Some(preferred) = preferred {
        return addresses
            .into_iter()
            .find(|address| address.is_ipv4() == preferred.is_ipv4())
            .ok_or(Error::AddressResolution(address));
    }
    addresses
        .into_iter()
        .next()
        .ok_or(Error::AddressResolution(address))
}

fn format_endpoint(endpoint: &Endpoint) -> String {
    if endpoint.host.contains(':') {
        format!("[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    }
}

fn parse_network_interface(miface: Option<&str>) -> rist_mio::NetworkInterface {
    miface.map_or(rist_mio::NetworkInterface::Default, |value| {
        rist_mio::NetworkInterface::from_miface(value)
    })
}

fn scoped_interface(
    address: SocketAddr,
    interface: rist_mio::NetworkInterface,
) -> rist_mio::NetworkInterface {
    if matches!(interface, rist_mio::NetworkInterface::Default) {
        if let SocketAddr::V6(address) = address {
            if address.scope_id() != 0 {
                return rist_mio::NetworkInterface::Index(address.scope_id());
            }
        }
    }
    interface
}

fn invalid_receive_bond(message: impl Into<String>) -> Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into()).into()
}

fn shared_bond_option<T: Copy + Eq>(setting: &mut Option<T>, value: T, name: &str) -> Result<()> {
    if setting.is_some_and(|previous| previous != value) {
        return Err(invalid_receive_bond(format!(
            "receiver paths disagree on shared option {name}"
        )));
    }
    *setting = Some(value);
    Ok(())
}

fn receiver_option_specified(config: &PeerConfig, options: &[&str]) -> bool {
    config
        .specified_options
        .iter()
        .any(|key| options.contains(&key.as_str()))
}

fn main_receiver_peer_config(config: &PeerConfig) -> Result<MainReceiverPeerConfig> {
    Ok(MainReceiverPeerConfig {
        recovery: receiver_option_specified(config, RECEIVER_RECOVERY_OPTIONS)
            .then(|| (config.recovery.clone(), config.congestion_control)),
        session: receiver_option_specified(config, RECEIVER_SESSION_OPTIONS)
            .then(|| config.connection.into()),
        advanced_virtual_destination_port: (receiver_option_specified(config, &["virt-dst-port"])
            && config.virtual_ports.dst != 0)
            .then_some(config.virtual_ports.dst),
        psk: config
            .encryption
            .as_ref()
            .map(|encryption| PskOptions::from_config(encryption).tx_key())
            .transpose()?,
        cname: config.cname.clone(),
    })
}

fn receiver_bond_path(
    config: &PeerConfig,
    caller_bind: Option<SocketAddr>,
) -> Result<ReceiverBondPath> {
    let endpoint = &config.endpoint;
    let mut address = resolve_endpoint(endpoint, caller_bind)?;
    if address.ip().is_multicast() {
        return Err(Error::InvalidMulticastConfig(
            "configured receive bonds require unicast addresses".into(),
        ));
    }
    let interface = parse_network_interface(endpoint.miface.as_deref());
    let (local, remote) = if endpoint.listen {
        let mut local = address;
        let explicitly_bound = !local.ip().is_unspecified();
        let local_port = endpoint.local_port.unwrap_or(local.port());
        configure_peer_network(
            &mut local,
            explicitly_bound,
            &mut address,
            &interface,
            Some(local_port),
        )?;
        if let (SocketAddr::V6(local), SocketAddr::V6(address)) = (&mut local, address) {
            if local.scope_id() == 0 && local.ip() == address.ip() {
                local.set_scope_id(address.scope_id());
            }
        }
        (local, None)
    } else {
        if address.ip().is_unspecified() || address.port() == 0 {
            return Err(invalid_receive_bond(
                "receive bond caller requires a remote address and nonzero port",
            ));
        }
        let mut local = caller_bind.unwrap_or_else(|| default_local_for_peer(address));
        configure_peer_network(
            &mut local,
            caller_bind.is_some(),
            &mut address,
            &interface,
            endpoint.local_port,
        )?;
        (local, Some(address))
    };
    let mut path = rist_mio::MainReceiverBondPathConfig {
        remote,
        recovery_priority: config.advanced.recovery_priority,
        peer: main_receiver_peer_config(config)?,
        ..Default::default()
    };
    if let (Some(username), Some(password)) = (&config.srp_username, &config.srp_password) {
        if endpoint.listen {
            let mut store = SrpCredentialStore::new();
            store.stage_password(username, password.as_bytes())?;
            path.srp_authenticator = Some(
                rist_core::EapSrpAuthenticatorSession::new(store)
                    .with_session_key_passphrase(false)
                    .with_srp_compat_legacy(config.srp_compat_legacy),
            );
        } else {
            path.srp_client = Some(
                rist_core::EapSrpClientSession::new(username.clone(), password.as_bytes())
                    .with_session_key_passphrase(false)
                    .with_srp_compat_legacy(config.srp_compat_legacy),
            );
        }
    }
    Ok(ReceiverBondPath {
        local,
        transport: path,
        timing: receiver_option_specified(config, &["timing-mode"])
            .then_some(config.connection.timing_mode),
    })
}

fn simple_receive_bond_path(
    path: rist_mio::MainReceiverBondPathConfig,
    rtcp_mappings: &[(SocketAddr, SocketAddr)],
) -> rist_mio::SimpleReceiverBondPathConfig {
    let remote_rtcp = path.remote.and_then(|remote| {
        rtcp_mappings
            .iter()
            .find_map(|&(rtp, rtcp)| (rtp == remote).then_some(rtcp))
    });
    rist_mio::SimpleReceiverBondPathConfig {
        remote: path.remote,
        remote_rtcp,
        recovery_priority: path.recovery_priority,
        recovery: path.peer.recovery,
        session: path.peer.session,
        cname: path.peer.cname,
    }
}

fn configure_peer_network(
    local: &mut SocketAddr,
    local_explicit: bool,
    peer: &mut SocketAddr,
    interface: &rist_mio::NetworkInterface,
    local_port: Option<u16>,
) -> Result<()> {
    if let SocketAddr::V6(peer_v6) = peer {
        if (peer_v6.ip().is_multicast() || ipv6_link_local(*peer_v6.ip()))
            && peer_v6.scope_id() == 0
        {
            let interface_index = rist_mio::network_interface_index(interface)?;
            if interface_index != 0 {
                peer_v6.set_scope_id(interface_index);
            }
        }
    }
    if !local_explicit {
        *local = if matches!(interface, rist_mio::NetworkInterface::Default) {
            default_local_for_peer(*peer)
        } else {
            match rist_mio::network_interface_address(interface, peer.is_ipv4())? {
                IpAddr::V6(ip) if ipv6_link_local(ip) => {
                    let index = rist_mio::network_interface_index(interface)?;
                    std::net::SocketAddrV6::new(ip, 0, 0, index).into()
                }
                ip => SocketAddr::new(ip, 0),
            }
        };
    }
    if let Some(port) = local_port {
        local.set_port(port);
    }
    Ok(())
}

fn ipv6_link_local(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

fn parse_nonnegative_i32(value: Option<i32>) -> Option<u32> {
    value.and_then(|value| u32::try_from(value).ok())
}

fn parse_advanced_compression(profile: Profile, value: Option<i32>, current: bool) -> Result<bool> {
    match (profile, value) {
        (_, None) => Ok(current),
        (Profile::Advanced, Some(0)) => Ok(false),
        (Profile::Advanced, Some(1)) => Ok(true),
        _ => Err(Error::UnsupportedUrlOption("compression".to_string())),
    }
}

fn sender_arrival_clock(mode: TimingMode) -> Option<fn() -> u64> {
    if mode == TimingMode::Arrival {
        Some(playout::arrival_timestamp_ntp)
    } else {
        None
    }
}

fn validate_url_options(
    config: &PeerConfig,
    builder_profile: Profile,
    supported: &[&str],
) -> Result<()> {
    if let Some(url_profile) = config.advanced.profile {
        if url_profile != builder_profile {
            return Err(Error::UrlProfileMismatch {
                builder: builder_profile,
                url: url_profile,
            });
        }
    }
    if let Some(option) = config
        .specified_options
        .iter()
        .find(|option| !supported.contains(&option.as_str()))
    {
        return Err(Error::UnsupportedUrlOption(option.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rist_core::packet::gre::{KeepalivePacket, ReducedPacket};
    use rist_core::packet::rtp::RtpPacket;
    use std::net::UdpSocket;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn sender_cname_url_is_used_in_native_rtcp() {
        use rist_core::packet::rtcp::{decode_compound, RtcpPacket};

        let port = next_even_port_pair();
        let data = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        let control = UdpSocket::bind((Ipv4Addr::LOCALHOST, port + 1)).unwrap();
        for (profile, socket) in [(Profile::Simple, &control), (Profile::Main, &data)] {
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut sender = Sender::connect_url(
                profile,
                &format!("rist://127.0.0.1:{port}?cname=source-clock"),
            )
            .unwrap();
            let now = Instant::now();
            let ntp = rist_core::time::ntp_now();
            sender.send_at(b"start", ntp, now).unwrap();
            sender
                .send_at(b"report", ntp, now + Duration::from_secs(2))
                .unwrap();
            let mut bytes = [0; 1500];
            loop {
                let (length, _) = socket.recv_from(&mut bytes).unwrap();
                let packet = &bytes[..length];
                let reduced = ReducedPacket::decode(packet).ok();
                let packet = reduced.as_ref().map_or(packet, |packet| packet.payload);
                if let Ok(packets) = decode_compound(packet) {
                    if packets.into_iter().any(|packet| {
                        matches!(
                            packet,
                            RtcpPacket::SourceDescription { cname, .. } if cname == "source-clock"
                        )
                    }) {
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn multi_sender_peers_advertise_distinct_cnames_in_control() {
        use rist_core::advanced::{
            AdvancedControl, AdvancedEncapsulation, AdvancedPacket, ADVANCED_CAPABLE,
            MAIN_ADVANCED_CAPABILITIES,
        };
        use rist_core::packet::gre::{encode_reduced_payload, GreKeepalive, ReducedHeader};
        use rist_core::packet::rtcp::{decode_compound, Echo, EchoKind, NackMode, RtcpPacket};

        let flow = 42;
        for profile in [Profile::Main, Profile::Advanced, Profile::Simple] {
            let sinks = [(); 2].map(|()| {
                let port = next_even_port_pair();
                (
                    UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap(),
                    UdpSocket::bind((Ipv4Addr::LOCALHOST, port + 1)).unwrap(),
                )
            });
            let mut caller = PeerConfig::parse(&format!(
                "rist://{}?cname=caller",
                sinks[0].0.local_addr().unwrap()
            ))
            .unwrap();
            let caller_cname = "caller\"rack\\α";
            caller.cname = Some(caller_cname.into());
            let mut sender = MultiSender::builder(profile)
                .flow_id(flow)
                .peer_config(caller)
                .unwrap()
                .peer_url("rist://@127.0.0.1:0?cname=listener")
                .unwrap()
                .connect()
                .unwrap();
            let mut routes = [
                sender.peer_local_addr(0).unwrap().unwrap(),
                sender.listener_addrs().unwrap()[0],
            ];
            let simple = profile == Profile::Simple;
            let advanced = profile == Profile::Advanced;
            let now = Instant::now();
            let ntp = rist_core::time::ntp_now();
            let echo = SimpleSenderCore::new(flow, 0).build_echo_request(ntp);
            let echo = if simple {
                for route in &mut routes {
                    route.set_port(route.port() + 1);
                }
                echo
            } else {
                encode_reduced_payload(
                    2,
                    0,
                    ReducedHeader {
                        src_port: 1969,
                        dst_port: 1971,
                    },
                    &echo,
                )
            };
            for ((rtp, rtcp), target) in sinks.iter().zip(routes) {
                let socket = if simple { rtcp } else { rtp };
                socket.send_to(&echo, target).unwrap();
                if advanced {
                    let mut keepalive = GreKeepalive::librist_default([0; 6]);
                    keepalive.json = &MAIN_ADVANCED_CAPABILITIES;
                    let mut core = MainReceiverCore::new(flow, "receiver", NackMode::Range);
                    socket
                        .send_to(&core.build_keepalive(keepalive).bytes, target)
                        .unwrap();
                    let mut native = Vec::new();
                    AdvancedControl::Keepalive {
                        mac: [0; 6],
                        capabilities: ADVANCED_CAPABLE,
                        json: &[],
                    }
                    .encode_packet(0, ntp, flow, &mut native)
                    .unwrap();
                    socket.send_to(&native, target).unwrap();
                }
            }
            let mut buf = [0; 1500];
            sender.service(now, ntp, &mut buf).unwrap();
            sender
                .service(now + Duration::from_millis(1100), ntp, &mut buf)
                .unwrap();

            let waiting_since = Instant::now();
            let service_since = now + Duration::from_millis(1100);
            for ((rtp, rtcp), (cname, session)) in sinks.into_iter().zip([
                (caller_cname, r#"{"session":"caller\"rack\\α""#),
                ("listener", r#"{"session":"listener""#),
            ]) {
                let socket = if simple { rtcp } else { rtp };
                socket
                    .set_read_timeout(Some(Duration::from_millis(10)))
                    .unwrap();
                let (mut report, mut echo, mut attributes) = (false, false, !advanced);
                while !(report && echo && attributes) {
                    let (len, _) = match socket.recv_from(&mut buf) {
                        Ok(packet) => packet,
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            let waited = waiting_since.elapsed();
                            assert!(
                                waited < Duration::from_secs(2),
                                "{profile:?} {cname} report={report} echo={echo} attributes={attributes}"
                            );
                            sender
                                .service(service_since + waited, ntp, &mut buf)
                                .unwrap();
                            continue;
                        }
                        Err(error) => panic!("reading control for {profile:?} {cname}: {error}"),
                    };
                    let mut wire = &buf[..len];
                    let mut type8 = false;
                    if AdvancedPacket::looks_like(wire) {
                        let packet = AdvancedPacket::decode(wire).unwrap();
                        if let Ok(AdvancedControl::FlowAttribute { json }) = packet.control() {
                            assert!(json.starts_with(session.as_bytes()), "{json:?}");
                            attributes = true;
                        }
                        type8 = packet.header.encapsulation == AdvancedEncapsulation::MainGre;
                        if !type8 {
                            continue;
                        }
                        wire = packet.payload;
                    }
                    let reduced = ReducedPacket::decode(wire).ok();
                    let payload = reduced.as_ref().map_or(wire, |packet| packet.payload);
                    let Ok(packets) = decode_compound(payload) else {
                        continue;
                    };
                    let actual = packets.iter().find_map(|packet| match packet {
                        RtcpPacket::SourceDescription { cname, .. } => Some(cname.as_str()),
                        _ => None,
                    });
                    if let Some(actual) = actual {
                        assert_eq!(actual, cname);
                    }
                    if packets
                        .iter()
                        .any(|packet| matches!(packet, RtcpPacket::SenderReport(_)))
                    {
                        assert_eq!(type8, advanced);
                        assert_eq!(actual, Some(cname));
                        report = true;
                    }
                    if packets.iter().any(|packet| {
                        matches!(
                            packet,
                            RtcpPacket::Echo(Echo {
                                kind: EchoKind::Response { .. },
                                ..
                            })
                        )
                    }) {
                        assert_eq!(actual, Some(cname));
                        echo = true;
                    }
                }
            }
        }
    }

    #[test]
    fn main_listener_urls_use_independent_passphrases() {
        let reserved = [(); 2].map(|()| UdpSocket::bind(loopback_any()).unwrap());
        let addresses = [
            reserved[0].local_addr().unwrap(),
            reserved[1].local_addr().unwrap(),
        ];
        let builder = MultiSender::builder(Profile::Main)
            .psk(128, b"unused context default")
            .listener_url(&format!(
                "rist://@{}?secret=first&aes-type=128",
                addresses[0]
            ))
            .unwrap()
            .peer_config(
                PeerConfig::parse(&format!(
                    "rist://@{}?secret=second&aes-type=256",
                    addresses[1]
                ))
                .unwrap(),
            )
            .unwrap();
        drop(reserved);
        let MultiSender::Main(mut sender) = builder.connect().unwrap() else {
            panic!("expected a Main sender");
        };
        let mut receivers = [
            (0, 128, b"first".as_slice()),
            (1, 256, b"second".as_slice()),
        ]
        .map(|(index, bits, password)| {
            let mut receiver = Receiver::builder(Profile::Main)
                .peer_addr(addresses[index])
                .psk(bits, password)
                .bind()
                .unwrap();
            receiver.send_feedback().unwrap();
            receiver
        });
        let mut buf = [0; 1500];
        let deadline = Instant::now() + Duration::from_secs(2);
        while sender.peers().len() != receivers.len() {
            sender
                .service(Instant::now(), rist_core::time::ntp_now(), &mut buf)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "sender did not accept both passphrases"
            );
            thread::yield_now();
        }
        let replacement = PskOptions {
            key_size_bits: 256,
            key_rotation: None,
            password: b"new default".to_vec(),
        };
        sender.set_tx_key(replacement.tx_key().unwrap());
        sender.set_rx_key(replacement.rx_key().unwrap());
        sender
            .send_payload(b"per listener", rist_core::time::ntp_now(), Instant::now())
            .unwrap();
        for receiver in &mut receivers {
            let packet = loop {
                if let Some(packet) = receiver.recv(&mut buf).unwrap() {
                    break packet;
                }
                assert!(
                    Instant::now() < deadline,
                    "listener did not retain its own key"
                );
                thread::yield_now();
            };
            assert_eq!(packet.payload, b"per listener");
        }
    }

    #[test]
    fn main_source_urls_apply_independent_session_and_recovery_settings() {
        let first = UdpSocket::bind(loopback_any()).unwrap();
        let second = UdpSocket::bind(loopback_any()).unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        let Receiver::Main(mut receiver) = Receiver::builder(Profile::Main)
            .source_peer_url(&format!("rist://{first_addr}?buffer=65&session-timeout=50"))
            .unwrap()
            .source_peer_url(&format!(
                "rist://{second_addr}?buffer=900&session-timeout=5000"
            ))
            .unwrap()
            .bind()
            .unwrap()
        else {
            panic!("expected a Main receiver");
        };
        let destination = receiver.local_addr().unwrap();
        let inspect = |address| {
            let config = receiver.peer_configuration(address).unwrap();
            config.recovery.as_ref().unwrap().0.length_max
        };
        assert_eq!(inspect(first_addr), Duration::from_millis(65));
        assert_eq!(inspect(second_addr), Duration::from_millis(900));

        let mut wire = MainSenderCore::new(30, 4);
        let packet = wire.send_payload(b"source", rist_core::time::ntp_now(), Instant::now());
        first.send_to(&packet.bytes, destination).unwrap();
        second.send_to(&packet.bytes, destination).unwrap();
        let mut buffer = [0; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while receiver.peer_flow_stats(first_addr, 30).is_none()
            || receiver.peer_flow_stats(second_addr, 30).is_none()
        {
            receiver.try_recv_payload(&mut buffer).unwrap();
            assert!(
                Instant::now() < deadline,
                "receiver did not see both sources"
            );
        }
        let later = Instant::now() + Duration::from_millis(100);
        assert!(
            receiver
                .poll_peer_session(first_addr, later)
                .unwrap()
                .timed_out
        );
        assert!(
            !receiver
                .poll_peer_session(second_addr, later)
                .unwrap()
                .timed_out
        );
    }

    #[test]
    fn main_source_urls_keep_each_psk_isolated_from_defaults() {
        use rist_core::packet::gre::BufferNegotiation;

        let first = UdpSocket::bind(loopback_any()).unwrap();
        let second = UdpSocket::bind(loopback_any()).unwrap();
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        let Receiver::Main(mut receiver) = Receiver::builder(Profile::Main)
            .source_peer_url(&format!("rist://{first_addr}?secret=first&aes-type=128"))
            .unwrap()
            .source_peer_url(&format!("rist://{second_addr}?secret=second&aes-type=128"))
            .unwrap()
            .bind()
            .unwrap()
        else {
            panic!("expected a Main receiver");
        };
        receiver.set_tx_key(PskKey::new(128, b"default").unwrap());
        receiver.set_rx_key(PskKey::receiver(128, b"default").unwrap());
        let destination = receiver.local_addr().unwrap();

        let mut clear = MainSenderCore::new(30, 4);
        let packet = clear.send_payload(b"clear", rist_core::time::ntp_now(), Instant::now());
        first.send_to(&packet.bytes, destination).unwrap();
        let mut buffer = [0; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match receiver.try_recv_event(&mut buffer) {
                Ok(None) => assert!(Instant::now() < deadline),
                Err(error) => {
                    assert_eq!(
                        error.get_ref().unwrap().downcast_ref::<rist_core::Error>(),
                        Some(&rist_core::Error::ClearPacketWithPsk),
                    );
                    break;
                }
                Ok(Some(event)) => panic!("keyed source accepted clear data: {event:?}"),
            }
        }
        let first_key = PskKey::new(128, b"first").unwrap();
        let second_key = PskKey::new(128, b"second").unwrap();
        let mut sender_a = MainSenderCore::new(30, 4).with_tx_key(first_key);
        let mut sender_b = MainSenderCore::new(32, 4).with_tx_key(second_key);
        for (socket, sender) in [(&first, &mut sender_a), (&second, &mut sender_b)] {
            let packet =
                sender.send_payload(b"protected", rist_core::time::ntp_now(), Instant::now());
            socket.send_to(&packet.bytes, destination).unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                if let Some((from, payload)) = receiver.try_recv_payload(&mut buffer).unwrap() {
                    assert_eq!(from, socket.local_addr().unwrap());
                    assert_eq!(payload.payload, b"protected");
                    break;
                }
                assert!(Instant::now() < deadline);
            }
            let negotiation = receiver
                .send_buffer_negotiation_to(
                    socket.local_addr().unwrap(),
                    BufferNegotiation::session(0, 400),
                )
                .unwrap();
            let decoded = sender
                .accept_buffer_negotiation(&negotiation.bytes)
                .unwrap();
            assert_eq!(decoded.negotiation.receiver_current_buffer_ms, 400);
        }
        assert_eq!(receiver.psk_receive_counters().clear_packets_dropped, 1);
    }

    fn recv_eventually(receiver: &mut Receiver, buf: &mut [u8]) -> ReceivedPayload {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(payload) = receiver.recv(buf).unwrap() {
                return payload;
            }
            assert!(Instant::now() < deadline, "timed out waiting for payload");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn loopback_miface() -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "lo0"
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            "lo"
        }
        #[cfg(not(unix))]
        {
            "127.0.0.1"
        }
    }

    fn next_even_port_pair() -> u16 {
        for _ in 0..128 {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = socket.local_addr().unwrap().port();
            drop(socket);
            let base = if port % 2 == 0 {
                port
            } else {
                port.saturating_add(1)
            };
            if base == u16::MAX {
                continue;
            }
            if let (Ok(_rtp), Ok(_rtcp)) = (
                UdpSocket::bind((Ipv4Addr::LOCALHOST, base)),
                UdpSocket::bind((Ipv4Addr::LOCALHOST, base + 1)),
            ) {
                return base;
            }
        }
        panic!("failed to allocate an even UDP port pair");
    }

    fn drive_srp_authentication(
        sender: &mut Sender,
        receiver: &mut Receiver,
        sender_buf: &mut [u8],
        receiver_buf: &mut [u8],
    ) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !sender.srp_authenticated() || !receiver.srp_authenticated() {
            receiver.try_recv_eapol_and_respond(receiver_buf).unwrap();
            sender.try_recv_eapol_and_respond(sender_buf).unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for SRP authentication"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn assert_encryption_refused<T>(result: Result<T>) {
        match result {
            Err(Error::EncryptionUnsupported(Profile::Simple)) => {}
            Err(error) => panic!("expected EncryptionUnsupported(Simple), got {error}"),
            Ok(_) => panic!("a keyed Simple endpoint was built; it would send and accept clear"),
        }
    }

    #[test]
    fn simple_sender_with_a_key_is_refused() {
        let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = sink.local_addr().unwrap();
        assert_encryption_refused(
            Sender::builder(Profile::Simple)
                .peer_addr(peer)
                .psk(128, b"12345678")
                .connect(),
        );
        assert_encryption_refused(
            Sender::builder(Profile::Simple)
                .peer_addr(peer)
                .psk_with_rotation(256, 100, b"12345678")
                .connect(),
        );
        assert_encryption_refused(
            Sender::builder(Profile::Simple)
                .peer_addr(peer)
                .srp_client("user", b"password")
                .connect(),
        );
        assert_encryption_refused(
            Sender::builder(Profile::Simple)
                .listen_addr(loopback_any())
                .srp_store(SrpCredentialStore::default())
                .connect(),
        );
        // URL path: a secret in the URL is refused too, and nothing reaches
        // the wire.
        let port = peer.port();
        assert_encryption_refused(Sender::connect_url(
            Profile::Simple,
            &format!("rist://127.0.0.1:{port}?secret=12345678&aes-type=128"),
        ));
        assert_encryption_refused(Sender::listen_url(
            Profile::Simple,
            "rist://@127.0.0.1:0?secret=12345678&aes-type=256",
        ));
        sink.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut buf = [0u8; 2048];
        assert!(
            sink.recv_from(&mut buf).is_err(),
            "a refused sender sent a datagram"
        );
        // Without a key the Simple sender still builds.
        Sender::builder(Profile::Simple)
            .peer_addr(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                next_even_port_pair(),
            )))
            .connect()
            .unwrap();
    }

    #[test]
    fn simple_receiver_with_a_key_is_refused() {
        assert_encryption_refused(
            Receiver::builder(Profile::Simple)
                .psk(128, b"12345678")
                .bind(),
        );
        assert_encryption_refused(
            Receiver::builder(Profile::Simple)
                .psk_with_rotation(192, 100, b"12345678")
                .bind(),
        );
        assert_encryption_refused(
            Receiver::builder(Profile::Simple)
                .srp_password("user", b"password")
                .unwrap()
                .bind(),
        );
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert_encryption_refused(
            Receiver::builder(Profile::Simple)
                .peer_addr(sender.local_addr().unwrap())
                .srp_client("user", b"password")
                .bind(),
        );
        // URL path.
        assert_encryption_refused(Receiver::bind_url(
            Profile::Simple,
            "rist://@127.0.0.1:0?secret=12345678&aes-type=128",
        ));
        let port = sender.local_addr().unwrap().port();
        assert_encryption_refused(Receiver::connect_url(
            Profile::Simple,
            &format!("rist://127.0.0.1:{port}?secret=12345678&aes-type=256"),
        ));
        // The Main profile still takes the same key.
        Receiver::bind_url(
            Profile::Main,
            "rist://@127.0.0.1:0?secret=12345678&aes-type=128",
        )
        .unwrap();
    }

    #[test]
    fn simple_sender_receiver_round_trip_through_builder() {
        let flow_id = 0x1122_3344;
        let mut receiver = Receiver::builder(Profile::Simple)
            .flow_id(flow_id)
            .bind()
            .unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender = Sender::builder(Profile::Simple)
            .peer_addr(receiver_addr)
            .flow_id(flow_id)
            .connect()
            .unwrap();

        assert_eq!(sender.send(b"payload").unwrap(), 7);

        let mut buf = [0; 1500];
        let payload = recv_eventually(&mut receiver, &mut buf);
        assert_eq!(payload.payload, b"payload");
    }

    #[test]
    fn simple_receiver_caller_round_trip_through_builder() {
        let flow_id = 0x1122_3344;
        let mut sender = Sender::builder(Profile::Simple)
            .listen_addr(loopback_any())
            .flow_id(flow_id)
            .connect()
            .unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let mut receiver = Receiver::builder(Profile::Simple)
            .peer_addr(sender_addr)
            .flow_id(flow_id)
            .bind()
            .unwrap();

        receiver.send_feedback().unwrap().unwrap();
        let mut feedback_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            sender
                .try_recv_feedback_and_retransmit(&mut feedback_buf)
                .unwrap();
            match sender.send(b"reverse-payload") {
                Ok(length) => {
                    assert_eq!(length, 15);
                    break;
                }
                Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotConnected => {}
                Err(error) => panic!("reverse Simple send failed: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "timed out discovering the Simple receiver caller"
            );
            thread::sleep(Duration::from_millis(1));
        }

        let mut buf = [0; 1500];
        let payload = recv_eventually(&mut receiver, &mut buf);
        assert_eq!(payload.payload, b"reverse-payload");
    }

    #[test]
    fn simple_multi_sender_listener_url_discovers_receiver_callers() {
        let mut sender = MultiSender::builder(Profile::Simple)
            .peer_url("rist://@127.0.0.1:0?weight=2&keepalive-interval=50&split=half")
            .unwrap()
            .connect()
            .unwrap();
        let listener = sender.local_addr().unwrap();
        let mut receiver =
            Receiver::connect_url(Profile::Simple, &format!("rist://{listener}?merge=pairs"))
                .unwrap();
        receiver.send_feedback().unwrap().unwrap();
        let mut buf = [0; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while sender.peer_local_addr(0).unwrap().is_none() {
            sender
                .service(Instant::now(), rist_core::time::ntp_now(), &mut buf)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out discovering receiver caller"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.send(b"reverse multipath").unwrap(), [0, 0]);
        assert_eq!(
            recv_eventually(&mut receiver, &mut buf).payload,
            b"reverse multipath"
        );
    }

    #[test]
    fn ipv6_urls_select_ipv6_local_sockets_for_both_profiles() {
        for profile in [Profile::Simple, Profile::Main] {
            let mut receiver = Receiver::builder(profile)
                .listen_url("rist://@[::1]:0")
                .unwrap()
                .bind()
                .unwrap();
            let receiver_addr = receiver.local_addr().unwrap();
            assert!(receiver_addr.is_ipv6());

            let url = format!("rist://[::1]:{}", receiver_addr.port());
            let mut sender = Sender::builder(profile)
                .peer_url(&url)
                .unwrap()
                .connect()
                .unwrap();
            assert!(sender.local_addr().unwrap().is_ipv6());

            sender.send(b"ipv6-builder").unwrap();
            let mut buf = [0u8; 1500];
            let payload = recv_eventually(&mut receiver, &mut buf);
            assert_eq!(payload.payload, b"ipv6-builder");
        }
    }

    #[test]
    fn multicast_urls_round_trip_ipv4_asm_for_both_profiles() {
        for profile in [Profile::Simple, Profile::Main] {
            let port = next_even_port_pair();
            let group = Ipv4Addr::new(239, 254, (port >> 8) as u8, port as u8);
            let listener_url = format!("rist://@{group}:{port}?miface={}&ttl=1", loopback_miface());
            let mut receiver = Receiver::builder(profile)
                .listen_url(&listener_url)
                .unwrap()
                .bind()
                .unwrap();

            let local_port = next_even_port_pair();
            let sender_url = format!(
                "rist://{group}:{port}?miface={}&ttl=1&local-port={local_port}",
                loopback_miface()
            );
            let mut sender = Sender::builder(profile)
                .peer_url(&sender_url)
                .unwrap()
                .connect()
                .unwrap();
            assert_eq!(sender.local_addr().unwrap().port(), local_port);

            for _ in 0..5 {
                sender.send(b"ipv4-asm").unwrap();
                thread::sleep(Duration::from_millis(10));
            }
            let mut buf = [0u8; 1500];
            let payload = recv_eventually(&mut receiver, &mut buf);
            assert_eq!(payload.payload, b"ipv4-asm");
        }
    }

    #[test]
    fn split_and_merge_urls_round_trip_complete_application_blocks() {
        let block = b"librist splits odd byte counts into uneven halves";
        for (profile, split, merge, keyed) in [
            (Profile::Simple, "half", "pairs", false),
            (Profile::Main, "auto", "auto", false),
            (Profile::Main, "half", "auto", true),
        ] {
            let port = next_even_port_pair();
            let mut receiver = Receiver::builder(profile)
                .listen_url(&format!("rist://@127.0.0.1:{port}?merge={merge}&buffer=50"))
                .unwrap();
            let mut sender = Sender::builder(profile)
                .peer_url(&format!("rist://127.0.0.1:{port}?split={split}"))
                .unwrap();
            if keyed {
                receiver = receiver.psk(128, b"split test key");
                sender = sender.psk(128, b"split test key");
            }
            let mut receiver = receiver.bind().unwrap();
            let mut sender = sender.connect().unwrap();
            assert_eq!(sender.send(block).unwrap(), block.len());
            let mut buf = [0u8; 1500];
            let received = recv_eventually(&mut receiver, &mut buf);
            assert_eq!(received.payload, block);
            assert_eq!(received.sequence, 0);
            assert_eq!(sender.stats().sent_packets, 2);
        }
    }

    #[test]
    fn ordering_preserves_colliding_orphan_and_merged_sequences() {
        let hold = Duration::from_millis(30);
        for (profile, merge, keyed, paced) in [
            (Profile::Simple, "pairs", false, false),
            (Profile::Main, "auto", false, false),
            (Profile::Main, "pairs", true, true),
        ] {
            let port = next_even_port_pair();
            let mut receiver = Receiver::builder(profile)
                .listen_url(&format!("rist://@127.0.0.1:{port}?merge={merge}&buffer=50"))
                .unwrap();
            let mut sender =
                Sender::builder(profile).peer_addr(SocketAddr::from(([127, 0, 0, 1], port)));
            if keyed {
                receiver = receiver.psk(128, b"ordered split test key");
                sender = sender.psk(128, b"ordered split test key");
            }
            let mut receiver = receiver.bind().unwrap().into_ordered(16, hold);
            if paced {
                receiver = receiver.with_cbr_output(hold);
            }
            let mut sender = sender.connect().unwrap();
            if merge == "auto" {
                let Sender::Main(sender) = &mut sender else {
                    unreachable!("Main carries pair advertisements");
                };
                sender
                    .send_keepalive(
                        rist_core::packet::gre::GreKeepalive::librist_default([0; 6])
                            .with_pair_split(true),
                    )
                    .unwrap();
            }
            for (sequence, bytes) in [(1, b"orphan"), (3, b"latter"), (2, b"former")] {
                let now = Instant::now();
                match &mut sender {
                    Sender::Simple(sender) => {
                        let packet = sender.build_payload_with_sequence(sequence, bytes, 0, now);
                        sender.send_outbound(&packet).unwrap();
                    }
                    Sender::Main(sender) => {
                        sender.set_next_rtp_sequence(sequence);
                        let packet = sender.build_payload(bytes, 0, now);
                        sender.send_outbound(&packet).unwrap();
                    }
                }
            }
            let mut received = Vec::new();
            let mut buf = [0u8; 1500];
            let deadline = Instant::now() + Duration::from_secs(1);
            while received.len() < 2 {
                if let Some(payload) = receiver.recv(&mut buf).unwrap() {
                    received.push((payload.sequence, payload.payload));
                }
                assert!(
                    Instant::now() < deadline,
                    "{profile:?} output: {received:?}"
                );
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(
                received,
                [(1, b"orphan".to_vec()), (1, b"formerlatter".to_vec())]
            );
        }
    }

    #[test]
    fn ordered_merge_does_not_drop_a_half_already_waiting_in_the_receiver() {
        let port = next_even_port_pair();
        let mut receiver = Receiver::bind_url(
            Profile::Simple,
            &format!("rist://@127.0.0.1:{port}?merge=pairs&buffer=100"),
        )
        .unwrap();
        let mut sender = rist_mio::SimpleMioSender::connect(
            loopback_any(),
            receiver.local_addr().unwrap(),
            0x1122_3344,
            16,
        )
        .unwrap();
        let packet = sender.build_payload_with_sequence(0, b"first", 0, Instant::now());
        sender.send_outbound(&packet).unwrap();
        let mut buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while receiver.stats().received_packets == 0 {
            assert!(receiver.recv(&mut buf).unwrap().is_none());
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }

        let mut ordered = receiver.into_ordered(8, Duration::ZERO);
        let packet = sender.build_payload_with_sequence(1, b"last", 0, Instant::now());
        sender.send_outbound(&packet).unwrap();
        loop {
            if let Some(payload) = ordered.recv(&mut buf).unwrap() {
                assert_eq!(payload.sequence, 0);
                assert_eq!(payload.payload, b"firstlast");
                break;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
    }

    #[test]
    fn ordered_merge_exposes_the_deadline_of_an_unmatched_first_half() {
        let port = next_even_port_pair();
        let receiver = Receiver::bind_url(
            Profile::Simple,
            &format!("rist://@127.0.0.1:{port}?merge=pairs&buffer=30"),
        )
        .unwrap();
        let mut sender = rist_mio::SimpleMioSender::connect(
            loopback_any(),
            receiver.local_addr().unwrap(),
            0x1122_3344,
            16,
        )
        .unwrap();
        let mut ordered = receiver.into_ordered(8, Duration::ZERO);
        let packet = sender.build_payload_with_sequence(0, b"unmatched", 0, Instant::now());
        sender.send_outbound(&packet).unwrap();
        let mut buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        let release_at = loop {
            assert!(ordered.recv(&mut buf).unwrap().is_none());
            if let Some(at) = ordered.next_output_deadline() {
                break at;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        };
        thread::sleep(release_at.saturating_duration_since(Instant::now()));
        let orphan = ordered.recv(&mut buf).unwrap().unwrap();
        assert_eq!(orphan.sequence, 0);
        assert_eq!(orphan.payload, b"unmatched");
        assert!(ordered.next_output_deadline().is_none());
    }

    #[test]
    fn multicast_urls_round_trip_ipv4_ssm() {
        for (profile, encryption) in [
            (Profile::Main, ""),
            (Profile::Advanced, "&secret=group-key&aes-type=128"),
        ] {
            let port = next_even_port_pair();
            let group = Ipv4Addr::new(232, 254, (port >> 8) as u8, port as u8);
            let listener_url =
                format!("rist://@{group}:{port}?miface=127.0.0.1&source=127.0.0.1{encryption}");
            let mut receiver = Receiver::bind_url(profile, &listener_url).unwrap();
            let sender_url = format!("rist://{group}:{port}?miface=127.0.0.1&ttl=1{encryption}");
            let mut sender = Sender::connect_url(profile, &sender_url).unwrap();

            sender.send(b"ipv4-ssm").unwrap();
            let mut buf = [0u8; 1500];
            let payload = recv_eventually(&mut receiver, &mut buf);
            assert_eq!(payload.payload, b"ipv4-ssm");
        }
    }

    #[cfg(unix)]
    #[test]
    fn multicast_urls_round_trip_ipv6_asm_for_both_profiles() {
        let group = "ff02::114".parse::<Ipv6Addr>().unwrap();
        let interface = rist_mio::NetworkInterface::from_miface(loopback_miface());
        let index = rist_mio::network_interface_index(&interface).unwrap();
        let probe = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let destination = std::net::SocketAddrV6::new(group, next_even_port_pair(), 0, index);
        if let Err(error) = probe.send_to(b"", destination) {
            eprintln!("IPv6 multicast route is unavailable on the loopback interface: {error}");
            return;
        }
        for profile in [Profile::Simple, Profile::Main] {
            let port = next_even_port_pair();
            let listener_url = format!("rist://@[{group}%{index}]:{port}?ttl=1");
            let mut receiver = Receiver::builder(profile)
                .listen_url(&listener_url)
                .unwrap()
                .bind()
                .unwrap();
            let sender_url = format!("rist://[{group}]:{port}?miface={}&ttl=1", loopback_miface());
            let mut sender = Sender::builder(profile)
                .peer_url(&sender_url)
                .unwrap()
                .connect()
                .unwrap();

            for _ in 0..5 {
                sender.send(b"ipv6-asm").unwrap();
                thread::sleep(Duration::from_millis(10));
            }
            let mut buf = [0u8; 1500];
            let payload = recv_eventually(&mut receiver, &mut buf);
            assert_eq!(payload.payload, b"ipv6-asm");
        }
    }

    #[test]
    fn multicast_builders_reject_invalid_role_and_option_combinations() {
        assert!(matches!(
            Sender::builder(Profile::Main)
                .peer_url("rist://127.0.0.1:9000?ttl=1")
                .unwrap()
                .connect(),
            Err(Error::InvalidMulticastConfig(_))
        ));
        assert!(matches!(
            Receiver::builder(Profile::Main).listen_url("rist://@127.0.0.1:9000?source=127.0.0.1"),
            Err(Error::InvalidMulticastConfig(_))
        ));
        assert!(matches!(
            Receiver::builder(Profile::Main).peer_url("rist://239.0.0.1:9000"),
            Err(Error::InvalidMulticastConfig(_))
        ));
    }

    #[test]
    fn local_port_urls_bind_sender_and_receiver_callers_for_both_profiles() {
        for profile in [Profile::Simple, Profile::Main] {
            let mut receiver = Receiver::builder(profile).bind().unwrap();
            let receiver_addr = receiver.local_addr().unwrap();
            let sender_port = next_even_port_pair();
            let sender_url = format!(
                "rist://127.0.0.1:{}?local-port={sender_port}",
                receiver_addr.port()
            );
            let mut sender = Sender::builder(profile)
                .peer_url(&sender_url)
                .unwrap()
                .connect()
                .unwrap();
            assert_eq!(sender.local_addr().unwrap().port(), sender_port);
            sender.send(b"sender-local-port").unwrap();
            let mut buf = [0u8; 1500];
            assert_eq!(
                recv_eventually(&mut receiver, &mut buf).payload,
                b"sender-local-port"
            );

            let mut listener = Sender::builder(profile)
                .listen_addr(loopback_any())
                .connect()
                .unwrap();
            let listener_addr = listener.local_addr().unwrap();
            let caller_port = next_even_port_pair();
            let caller_url = format!(
                "rist://127.0.0.1:{}?local-port={caller_port}",
                listener_addr.port()
            );
            let mut caller = Receiver::builder(profile)
                .peer_url(&caller_url)
                .unwrap()
                .bind()
                .unwrap();
            assert_eq!(caller.local_addr().unwrap().port(), caller_port);
            caller.send_feedback().unwrap().unwrap();

            let mut control = [0u8; 1500];
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                listener
                    .try_recv_feedback_and_retransmit(&mut control)
                    .unwrap();
                match listener.send(b"receiver-local-port") {
                    Ok(_) => break,
                    Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotConnected => {}
                    Err(error) => panic!("listener send failed: {error}"),
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out discovering the receiver caller"
                );
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(
                recv_eventually(&mut caller, &mut buf).payload,
                b"receiver-local-port"
            );
        }
    }

    #[test]
    fn builders_reject_mixed_ip_address_families() {
        let ipv4 = SocketAddr::from(([127, 0, 0, 1], 0));
        let ipv6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9000);

        for profile in [Profile::Simple, Profile::Main] {
            let error = match Sender::builder(profile)
                .local_addr(ipv4)
                .peer_addr(ipv6)
                .connect()
            {
                Ok(_) => panic!("mixed-family sender unexpectedly connected"),
                Err(error) => error,
            };
            assert!(matches!(
                error,
                Error::Io(ref error) if error.kind() == io::ErrorKind::InvalidInput
            ));

            let error = match Receiver::builder(profile)
                .local_addr(ipv4)
                .peer_addr(ipv6)
                .bind()
            {
                Ok(_) => panic!("mixed-family receiver unexpectedly connected"),
                Err(error) => error,
            };
            assert!(matches!(
                error,
                Error::Io(ref error) if error.kind() == io::ErrorKind::InvalidInput
            ));
        }

        let error = match MultiSender::builder(Profile::Main)
            .peer_addr(SocketAddr::from(([127, 0, 0, 1], 9000)), 1)
            .peer_addr(ipv6, 1)
            .connect()
        {
            Ok(_) => panic!("mixed-family multipath sender unexpectedly connected"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            Error::Io(ref error) if error.kind() == io::ErrorKind::InvalidInput
        ));
    }

    #[test]
    fn main_sender_receiver_round_trip_with_url_psk() {
        let flow_id = 0x1122_3344;
        let mut receiver = Receiver::builder(Profile::Main)
            .flow_id(flow_id)
            .psk(256, b"secret")
            .bind()
            .unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let url = format!(
            "rist://127.0.0.1:{}?secret=secret&aes-type=256",
            receiver_addr.port()
        );
        let mut sender = Sender::builder(Profile::Main)
            .peer_url(&url)
            .unwrap()
            .flow_id(flow_id)
            .connect()
            .unwrap();

        assert_eq!(sender.send(b"payload").unwrap(), 7);

        let mut buf = [0; 1500];
        let payload = recv_eventually(&mut receiver, &mut buf);
        assert_eq!(payload.payload, b"payload");
    }

    #[test]
    fn advanced_builders_switch_from_main_to_native_after_keepalive() {
        use rist_core::advanced::AdvancedPacket;
        let mut receiver = Receiver::builder(Profile::Advanced)
            .listen_url("rist://@127.0.0.1:0?recovery-depth=0")
            .unwrap()
            .bind()
            .unwrap();
        let mut sender = Sender::builder(Profile::Advanced)
            .peer_url(&format!(
                "rist://{}?recovery-depth=4",
                receiver.local_addr().unwrap()
            ))
            .unwrap()
            .initial_rtp_sequence(0x0010_fffe)
            .connect()
            .unwrap();
        let Sender::Main(sender) = &mut sender else {
            panic!("expected a Main-compatible sender")
        };
        let first = sender
            .send_payload(b"fallback", rist_core::time::ntp_now(), Instant::now())
            .unwrap();
        assert!(!AdvancedPacket::looks_like(&first.bytes));
        let mut buf = [0; 1500];
        assert_eq!(
            recv_eventually(&mut receiver, &mut buf).payload,
            b"fallback"
        );
        sender
            .send_keepalive(rist_core::packet::gre::GreKeepalive::librist_default(
                [1; 6],
            ))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            receiver.recv(&mut buf).unwrap();
            sender.try_recv_feedback_and_retransmit(&mut buf).unwrap();
            let packet = sender
                .send_payload(b"direct", rist_core::time::ntp_now(), Instant::now())
                .unwrap();
            if let Ok(packet) = AdvancedPacket::decode(&packet.bytes) {
                assert!(packet.header.sequence >= 0x0010_ffff);
                assert_eq!(packet.payload, b"direct");
                break;
            }
            assert!(Instant::now() < deadline, "Advanced negotiation timed out");
            thread::sleep(Duration::from_millis(1));
        }
        loop {
            if let Some((from, payload)) = receiver.recv_from(&mut buf).unwrap() {
                if payload.payload == b"direct"
                    && receiver
                        .advanced_media_metadata(from)
                        .is_some_and(|metadata| metadata.header.sequence == payload.sequence)
                {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "native Advanced media did not arrive"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let maximum = rist_core::advanced::MAX_ADVANCED_RECOVERY_DEPTH;
        let requested = maximum + 1;
        assert!(Receiver::builder(Profile::Advanced)
            .listen_url(&format!("rist://@127.0.0.1:5000?recovery-depth={maximum}"))
            .is_ok());
        assert!(matches!(
            Receiver::builder(Profile::Advanced)
                .advanced_recovery_depth(requested),
            Err(Error::Core(rist_core::Error::UnsupportedAdvancedRecoveryDepth {
                requested: actual,
                maximum: supported,
            })) if actual == requested && supported == maximum
        ));
    }

    #[test]
    fn sender_accepts_rtc_timing_for_callers_and_listeners() {
        for profile in [Profile::Simple, Profile::Main, Profile::Advanced] {
            assert!(Sender::builder(profile)
                .timing_mode(TimingMode::Rtc)
                .is_ok());
            assert!(Sender::builder(profile)
                .peer_url("rist://127.0.0.1:9000?timing-mode=rtc")
                .is_ok());
            assert!(Sender::builder(profile)
                .listen_url("rist://@127.0.0.1:9000?timing-mode=2")
                .is_ok());
            assert!(MultiSender::builder(profile)
                .peer_url("rist://127.0.0.1:9000?timing-mode=2")
                .is_ok());
            assert!(MultiSender::builder(profile)
                .listener_url("rist://@127.0.0.1:9000?timing-mode=rtc")
                .is_ok());
        }
    }

    #[test]
    fn unsupported_url_options_fail_explicitly() {
        let sender_error = Sender::builder(Profile::Main)
            .peer_url("rist://127.0.0.1:9000?rtp-ptype=98")
            .err()
            .expect("unsupported sender option must fail");
        assert!(matches!(
            sender_error,
            Error::UnsupportedUrlOption(option) if option == "rtp-ptype"
        ));

        let receiver_error = Receiver::builder(Profile::Main)
            .listen_url("rist://@:9000?miface=127.0.0.1")
            .err()
            .expect("unsupported receiver option must fail");
        assert!(matches!(
            receiver_error,
            Error::UnsupportedUrlOption(option) if option == "miface"
        ));
    }

    #[test]
    fn url_profile_must_match_the_pure_builder_profile() {
        let error = Sender::builder(Profile::Main)
            .peer_url("rist://127.0.0.1:9000?profile=simple")
            .err()
            .expect("mismatched profile must fail");
        assert!(matches!(
            error,
            Error::UrlProfileMismatch {
                builder: Profile::Main,
                url: Profile::Simple,
            }
        ));
    }

    #[test]
    fn main_sender_receiver_round_trip_with_url_srp() {
        let flow_id = 0x1122_3344;
        let mut receiver = Receiver::builder(Profile::Main)
            .listen_url("rist://@:0?username=rist&password=secret")
            .unwrap()
            .flow_id(flow_id)
            .bind()
            .unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let url = format!(
            "rist://127.0.0.1:{}?username=rist&password=secret",
            receiver_addr.port()
        );
        let mut sender = Sender::builder(Profile::Main)
            .peer_url(&url)
            .unwrap()
            .flow_id(flow_id)
            .connect()
            .unwrap();

        assert!(sender.send(b"too-early").is_err());
        sender.start_srp_authentication().unwrap();
        let mut sender_buf = [0u8; 1500];
        let mut receiver_buf = [0u8; 1500];
        drive_srp_authentication(
            &mut sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );

        assert_eq!(sender.send(b"payload").unwrap(), 7);

        let mut buf = [0; 1500];
        let payload = recv_eventually(&mut receiver, &mut buf);
        assert_eq!(payload.payload, b"payload");
    }

    #[test]
    fn main_receiver_caller_round_trip_with_url_srp() {
        let flow_id = 0x1122_3344;
        let mut sender = Sender::builder(Profile::Main)
            .listen_url("rist://@:0?username=rist&password=reverse")
            .unwrap()
            .flow_id(flow_id)
            .connect()
            .unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let url = format!(
            "rist://127.0.0.1:{}?username=rist&password=reverse",
            sender_addr.port()
        );
        let mut receiver = Receiver::builder(Profile::Main)
            .peer_url(&url)
            .unwrap()
            .flow_id(flow_id)
            .bind()
            .unwrap();

        assert!(sender.send(b"too-early").is_err());
        receiver.start_srp_authentication().unwrap();
        let mut sender_buf = [0u8; 1500];
        let mut receiver_buf = [0u8; 1500];
        drive_srp_authentication(
            &mut sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );

        assert_eq!(sender.send(b"reverse-main").unwrap(), 12);
        let payload = recv_eventually(&mut receiver, &mut receiver_buf);
        assert_eq!(payload.payload, b"reverse-main");
    }

    #[test]
    fn main_sender_url_virtual_ports_affect_reduced_header() {
        let raw_receiver = std::net::UdpSocket::bind(loopback_any()).unwrap();
        raw_receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let url = format!(
            "rist://127.0.0.1:{}?virt-src-port=9000&virt-dst-port=9001&rtp-sequence=77",
            raw_receiver.local_addr().unwrap().port()
        );
        let mut sender = Sender::builder(Profile::Main)
            .peer_url(&url)
            .unwrap()
            .connect()
            .unwrap();

        sender.send(b"payload").unwrap();

        let mut buf = [0u8; 1500];
        let (len, _) = raw_receiver.recv_from(&mut buf).unwrap();
        let reduced = ReducedPacket::decode(&buf[..len]).unwrap();
        assert_eq!(reduced.reduced.src_port, 9000);
        assert_eq!(reduced.reduced.dst_port, 9001);
        let rtp = RtpPacket::decode(reduced.payload).unwrap();
        assert_eq!(rtp.header.sequence_number, 77);
    }

    #[test]
    fn main_sender_url_keepalive_interval_drives_poll_keepalive() {
        let raw_receiver = std::net::UdpSocket::bind(loopback_any()).unwrap();
        raw_receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let url = format!(
            "rist://127.0.0.1:{}?keepalive-interval=0&session-timeout=50",
            raw_receiver.local_addr().unwrap().port()
        );
        let mut sender = Sender::builder(Profile::Main)
            .peer_url(&url)
            .unwrap()
            .connect()
            .unwrap();

        assert!(sender.poll_keepalive([1, 2, 3, 4, 5, 6]).unwrap().is_some());

        let mut buf = [0u8; 1500];
        let (len, _) = raw_receiver.recv_from(&mut buf).unwrap();
        let keepalive = KeepalivePacket::decode(&buf[..len]).unwrap();
        assert_eq!(keepalive.gre.sequence, Some(0));
        assert_eq!(keepalive.keepalive.mac, [1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn main_multi_sender_uses_peer_weights_and_shared_rtp_metadata() {
        let rx_a = std::net::UdpSocket::bind(loopback_any()).unwrap();
        let rx_b = std::net::UdpSocket::bind(loopback_any()).unwrap();
        rx_a.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        rx_b.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let url_a = format!(
            "rist://127.0.0.1:{}?weight=0",
            rx_a.local_addr().unwrap().port()
        );
        let url_b = format!(
            "rist://127.0.0.1:{}?weight=0",
            rx_b.local_addr().unwrap().port()
        );
        let mut sender = MultiSender::builder(Profile::Main)
            .peer_url(&url_a)
            .unwrap()
            .peer_config(PeerConfig::parse(&url_b).unwrap())
            .unwrap()
            .connect()
            .unwrap();

        let metadata = RtpSendMetadata {
            timestamp: rist_core::time::ntp_from_unix_duration(Duration::from_secs(123)),
            sequence: Some(439),
        };
        let mut selected = Vec::new();
        assert_eq!(
            sender
                .send_with_rtp_metadata_with(b"duplicate", metadata, |peer| selected.push(peer))
                .unwrap(),
            2
        );
        assert_eq!(selected, [0, 1]);
        for receiver in [rx_a, rx_b] {
            let mut buf = [0; 1500];
            let (len, _) = receiver.recv_from(&mut buf).unwrap();
            let reduced = ReducedPacket::decode(&buf[..len]).unwrap();
            let packet = RtpPacket::decode(reduced.payload).unwrap();
            assert_eq!(packet.header.sequence_number, 439);
            assert_eq!(
                packet.header.timestamp,
                rist_core::time::mpegts_rtp_timestamp(metadata.timestamp)
            );
            assert_eq!(packet.payload, b"duplicate");
        }
    }

    #[test]
    fn multi_sender_rejects_duplicate_callers_on_the_same_source_socket() {
        let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        for profile in [Profile::Simple, Profile::Main, Profile::Advanced] {
            let base = MultiSender::builder(profile)
                .peer_addr(peer, 0)
                .peer_url("rist://127.0.0.1:9000?weight=1")
                .unwrap();
            let dedicated = MultiSender::builder(profile)
                .peer_url("rist://127.0.0.1:9000?miface=127.0.0.1")
                .unwrap()
                .peer_url("rist://127.0.0.1:9000?miface=127.0.0.1&weight=1")
                .unwrap();
            for builder in [base, dedicated] {
                assert!(matches!(builder.connect(), Err(Error::Io(error))
                    if error.kind() == io::ErrorKind::InvalidInput
                        && error.to_string().contains("share the UDP route")));
            }
        }
    }

    #[test]
    fn main_multi_sender_uses_url_source_port_per_route_to_same_peer() {
        let receiver = std::net::UdpSocket::bind(loopback_any()).unwrap();
        let dedicated = std::net::UdpSocket::bind(loopback_any())
            .unwrap()
            .local_addr()
            .unwrap();
        let url = format!("rist://{}?weight=0", receiver.local_addr().unwrap());
        let mut sender = MultiSender::builder(Profile::Main)
            .peer_url(&url)
            .unwrap()
            .peer_url(&format!(
                "{url}&local-port={}&miface=127.0.0.1",
                dedicated.port()
            ))
            .unwrap()
            .connect()
            .unwrap();
        assert_ne!(sender.peer_local_addr(0).unwrap(), Some(dedicated));
        assert_eq!(sender.peer_local_addr(1).unwrap(), Some(dedicated));
        assert_eq!(sender.send(b"stream").unwrap(), vec![0, 1]);
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sources = [(); 2].map(|()| receiver.recv_from(&mut [0; 1024]).unwrap().1);
        assert!(sources.contains(&dedicated));
        assert_ne!(sources[0], sources[1]);
    }

    #[test]
    fn simple_multi_sender_uses_the_public_builder() {
        let mut receiver = Receiver::builder(Profile::Simple)
            .flow_id(2)
            .bind()
            .unwrap();
        let mut sender = MultiSender::builder(Profile::Simple)
            .flow_id(2)
            .peer_url(&format!(
                "rist://{}?weight=3&rtp-sequence=20",
                receiver.local_addr().unwrap()
            ))
            .unwrap()
            .connect()
            .unwrap();
        assert_eq!(sender.send(b"simple multipath").unwrap(), [0]);
        let packet = recv_eventually(&mut receiver, &mut [0u8; 1500]);
        assert_eq!(packet.payload, b"simple multipath");
        assert_eq!(packet.sequence, 20);
        assert_eq!(sender.peer_stats(0).unwrap().sent_packets, 1);
        assert!(matches!(
            MultiSender::builder(Profile::Simple)
                .peer_url("rist://127.0.0.1:9000?secret=do-not-send-clear"),
            Err(Error::EncryptionUnsupported(Profile::Simple))
        ));
    }
}
