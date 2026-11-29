use crate::bonding::RttMuteConfig;
use crate::main_profile::{DEFAULT_VIRT_DST_PORT, DEFAULT_VIRT_SRC_PORT};
use crate::{Error, MergeMode, Profile, Result, SplitMode};
use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub listen: bool,
    pub miface: Option<String>,
    pub multicast_ttl: Option<u8>,
    pub multicast_source: Option<Ipv4Addr>,
    pub local_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryConfig {
    pub mode: RecoveryMode,
    pub max_bitrate: u32,
    pub return_max_bitrate: u32,
    pub length_min: Duration,
    pub length_max: Duration,
    pub reorder_buffer: Duration,
    pub rtt_min: Duration,
    pub rtt_max: Duration,
    pub min_retries: u32,
    pub max_retries: u32,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            mode: RecoveryMode::Time,
            max_bitrate: 100_000,
            return_max_bitrate: 0,
            length_min: Duration::from_millis(1000),
            length_max: Duration::from_millis(1000),
            reorder_buffer: Duration::from_millis(15),
            rtt_min: Duration::from_millis(5),
            rtt_max: Duration::from_millis(500),
            min_retries: 6,
            max_retries: 20,
        }
    }
}

/// When a sender resends the last packet of a burst on its own (B4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TailProbe {
    /// Never.
    Off,
    /// Only while the peer is losing packets: within
    /// [`RecoveryTuning::tail_probe_loss_window`] of the last NACK received.
    #[default]
    Auto,
    /// After every burst.
    On,
}

/// Which RTT contributes to the sender's time-based packet history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SenderHistoryRtt {
    /// Use the larger of the smoothed and last RTT sample, bounded by the
    /// configured RTT range. Use the configured maximum before measuring
    /// RTT and when the samples have gone stale.
    #[default]
    Adaptive,
    /// Use twice the configured minimum RTT beyond the maximum recovery
    /// buffer, as librist 0.2.20 does. Retire oldest packets as originals
    /// arrive and the history reaches that age.
    ConfiguredMinimum,
    /// Use twice the configured maximum RTT beyond the maximum recovery
    /// buffer throughout the session.
    ConfiguredMaximum,
}

/// Recovery behaviour beyond what [`RecoveryConfig`] (the librist URL
/// parameters) describes. Every field keeps the wire format: a librist peer
/// sees only packets it already understands (echo requests, NACKs,
/// retransmissions marked with the SSRC retry bit, duplicates). The defaults
/// are the settings that win under loss with the product configuration;
/// `RecoveryTuning::librist_like()` turns the extras off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryTuning {
    /// Receiver: send echo requests (every `RtcpIntervals::echo`, first one
    /// with the first report) and take RTT samples from echo responses and
    /// from retry-marked repairs of holes NACKed once (Karn's rule). The
    /// re-NACK interval follows the measured RTT.
    pub measure_rtt: bool,
    /// Receiver: added to every re-NACK interval, so a re-request clears a
    /// sender's spacing check measured with a slightly larger RTT.
    pub renack_margin: Duration,
    /// Receiver: first NACK after `clamp(1.5 x observed reordering + 1 ms,
    /// first_nack_floor, reorder_buffer)` instead of always `reorder_buffer`.
    pub adaptive_first_nack: bool,
    pub first_nack_floor: Duration,
    /// Receiver: delay the re-NACK of a hole by the time the sender needs to
    /// send the repairs NACKed ahead of it in the same batch (its place in
    /// the batch x the packet gap measured inside bursts, at most twice the
    /// re-NACK interval), so the holes at the back of a large batch are not
    /// asked for again while their first repair is still queued.
    pub renack_drain: bool,
    /// Receiver: send every NACK attempt a second time a few milliseconds
    /// later (not counted as an attempt), unless congestion control is off.
    /// The sender's spacing check discards the copy when the first arrived.
    pub redundant_nacks: bool,
    /// Sender: send a repair twice, `duplicate_gap` apart, when the previous
    /// repair of that sequence was lost or no later attempt could arrive in
    /// time.
    pub duplicate_late_repairs: bool,
    pub duplicate_gap: Duration,
    /// Sender (with `duplicate_late_repairs`): the first data packet of a
    /// flow goes out again, retry-marked, `duplicate_gap` after it and once
    /// more this long after it, so a loss burst that takes the first packets
    /// and the first copy still leaves one. Zero: only the first copy.
    pub first_packet_late_copy: Duration,
    /// Receiver: during the first
    /// [`crate::recovery::DEFAULT_STARTUP_HOLD`] of a stream (at most the
    /// recovery buffer), take a packet up to
    /// [`crate::recovery::STARTUP_REACH`] below the first sequence seen as
    /// the new start of the stream and NACK the sequences between it and
    /// the old start like any hole; a stream whose first sequence seen is
    /// at most [`crate::recovery::ZERO_START_REACH`] is taken to start at 0
    /// (librist and rist-rs number from 0), so a loss of its first packets
    /// is NACKed too. [`Self::ordered_startup_hold`] is the matching hold
    /// for an [`crate::OrderedPayloadBuffer`].
    pub startup_recovery: bool,
    /// Sender: resend the last packet of a burst once the sender has been
    /// idle for a few packet gaps, so a lost frame tail is repaired without
    /// waiting for the next frame. While the sender stays idle the probe is
    /// repeated with backoff (idle, 2 x idle, 4 x idle after the last
    /// packet, three at most), so a short outage that takes the first probe
    /// does not hide the tail until the next burst.
    pub tail_probe: TailProbe,
    /// Upper bound of tail probes, per mille of the data packets sent.
    pub tail_probe_max_per_mille: u32,
    /// [`TailProbe::Auto`]: how long after the last NACK probes stay on.
    pub tail_probe_loss_window: Duration,
    /// Sender: size the packet history by the recovery buffer and
    /// [`Self::sender_history_rtt`], subject to `max_history_packets`.
    pub history_by_time: bool,
    pub sender_history_rtt: SenderHistoryRtt,
    pub max_history_packets: usize,
    /// Share one buffer-offer target across Main and Advanced sender paths,
    /// with librist 0.2.20 registration order and GRE v2 renegotiation.
    /// With configured-minimum history, use that same target for retirement.
    pub librist_session_buffer_offers: bool,
    /// Use librist's smoothed data-plus-repair rate to limit sender retries.
    /// Librist 0.2.20 does not enforce the receiver return-bandwidth option.
    pub librist_bandwidth: bool,
    /// Drain sender retry requests in librist's shared 5 ms protocol cycles.
    pub librist_retry_pacing: bool,
    /// Use librist's bounded immediate retries of a fully encoded datagram
    /// on socket backpressure. Exhausted writes are left for protocol recovery.
    pub librist_socket_retries: bool,
}

impl Default for RecoveryTuning {
    fn default() -> Self {
        Self {
            measure_rtt: true,
            renack_margin: Duration::from_millis(1),
            adaptive_first_nack: true,
            first_nack_floor: Duration::from_millis(2),
            renack_drain: true,
            redundant_nacks: true,
            duplicate_late_repairs: true,
            duplicate_gap: Duration::from_millis(1),
            first_packet_late_copy: Duration::from_millis(12),
            startup_recovery: true,
            tail_probe: TailProbe::Auto,
            tail_probe_max_per_mille: 20,
            tail_probe_loss_window: Duration::from_secs(10),
            history_by_time: true,
            sender_history_rtt: SenderHistoryRtt::Adaptive,
            max_history_packets: crate::recovery::MAX_ADDRESSABLE_HISTORY,
            librist_session_buffer_offers: false,
            librist_bandwidth: false,
            librist_retry_pacing: false,
            librist_socket_retries: false,
        }
    }
}

impl RecoveryTuning {
    /// RTT measurement and librist's configured-minimum history stay on.
    /// The extras (adaptive
    /// first NACK, re-NACK drain, NACK copies, duplicate repairs, copies of
    /// the first packet, startup recovery, tail probes) are off.
    pub fn librist_like() -> Self {
        Self {
            adaptive_first_nack: false,
            renack_drain: false,
            redundant_nacks: false,
            duplicate_late_repairs: false,
            first_packet_late_copy: Duration::ZERO,
            startup_recovery: false,
            sender_history_rtt: SenderHistoryRtt::ConfiguredMinimum,
            librist_session_buffer_offers: true,
            librist_bandwidth: true,
            librist_retry_pacing: true,
            librist_socket_retries: true,
            tail_probe: TailProbe::Off,
            ..Self::default()
        }
    }

    /// The first-payload hold for an [`crate::OrderedPayloadBuffer`] that
    /// delivers this receiver's payloads with gap deadline `reorder_delay`:
    /// [`crate::recovery::DEFAULT_STARTUP_HOLD`] capped at `reorder_delay`
    /// with `startup_recovery`, zero without. It is what
    /// [`crate::OrderedPayloadBuffer::with_deadline`] uses by default.
    pub fn ordered_startup_hold(&self, reorder_delay: Duration) -> Duration {
        if self.startup_recovery {
            crate::recovery::DEFAULT_STARTUP_HOLD.min(reorder_delay)
        } else {
            Duration::ZERO
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
    Disabled,
    Time,
}

#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionConfig {
    pub secret: String,
    pub key_size_bits: u16,
    pub key_rotation: Option<u32>,
}

impl fmt::Debug for EncryptionConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptionConfig")
            .field("secret", &"<redacted>")
            .field("key_size_bits", &self.key_size_bits)
            .field("key_rotation", &self.key_rotation)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualPorts {
    pub src: u16,
    pub dst: u16,
}

impl Default for VirtualPorts {
    fn default() -> Self {
        Self {
            src: DEFAULT_VIRT_SRC_PORT,
            dst: DEFAULT_VIRT_DST_PORT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControlMode {
    Off,
    #[default]
    Normal,
    Aggressive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimingMode {
    #[default]
    Source,
    Arrival,
    Rtc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionConfig {
    pub session_timeout: Duration,
    pub keepalive_interval: Duration,
    pub timing_mode: TimingMode,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            session_timeout: Duration::from_millis(2000),
            keepalive_interval: Duration::from_millis(1000),
            timing_mode: TimingMode::Source,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdvancedUrlConfig {
    pub profile: Option<Profile>,
    pub weight: u32,
    pub recovery_priority: u32,
    pub recovery_depth: Option<u8>,
    pub reflector: bool,
    pub rtt_mute: RttMuteConfig,
    pub compression: Option<i32>,
    pub split_mode: SplitMode,
    pub merge_mode: MergeMode,
    pub stream_id: Option<u16>,
    pub rtp_timestamp: Option<i32>,
    pub rtp_sequence: Option<i32>,
    pub rtp_output_payload_type: Option<u8>,
    pub multiplex_mode: Option<MultiplexMode>,
    pub multiplex_filter: Option<String>,
    pub verbose_level: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultiplexMode {
    Auto,
    VirtualDestinationPort,
    VirtualSourcePort,
    Ipv4,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub endpoint: Endpoint,
    pub virtual_ports: VirtualPorts,
    pub recovery: RecoveryConfig,
    pub congestion_control: CongestionControlMode,
    pub connection: ConnectionConfig,
    pub advanced: AdvancedUrlConfig,
    pub encryption: Option<EncryptionConfig>,
    pub cname: Option<String>,
    pub srp_username: Option<String>,
    pub srp_password: Option<String>,
    pub srp_compat_legacy: bool,
    /// Query option names explicitly supplied by the URL.
    ///
    /// Consumers use this to reject parsed options that their runtime does not
    /// implement instead of silently accepting them as no-ops.
    pub specified_options: Vec<String>,
}

impl fmt::Debug for PeerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerConfig")
            .field("endpoint", &self.endpoint)
            .field("virtual_ports", &self.virtual_ports)
            .field("recovery", &self.recovery)
            .field("congestion_control", &self.congestion_control)
            .field("connection", &self.connection)
            .field("advanced", &self.advanced)
            .field("encryption", &self.encryption)
            .field("cname", &self.cname)
            .field("srp_username", &self.srp_username)
            .field(
                "srp_password",
                &self.srp_password.as_ref().map(|_| "<redacted>"),
            )
            .field("srp_compat_legacy", &self.srp_compat_legacy)
            .field("specified_options", &self.specified_options)
            .finish()
    }
}

impl PeerConfig {
    pub fn parse(url: &str) -> Result<Self> {
        let parsed = parse_rist_url(url)?;
        let mut miface = None;
        let mut multicast_ttl = None;
        let mut multicast_source = None;
        let mut local_port = None;
        let mut virtual_ports = VirtualPorts::default();
        let mut recovery = RecoveryConfig::default();
        let mut congestion_control = CongestionControlMode::default();
        let mut connection = ConnectionConfig::default();
        let mut advanced = AdvancedUrlConfig::default();
        let mut secret = None;
        let mut key_size_bits = None;
        let mut key_rotation = None;
        let mut cname = None;
        let mut srp_username = None;
        let mut srp_password = None;
        let mut srp_compat_legacy = false;
        let mut specified_options = Vec::new();

        for (key, raw_value) in parse_query(parsed.query) {
            let decoded = percent_decode(key, raw_value)?;
            let value = decoded.as_ref();
            match key {
                "buffer" => {
                    let duration = parse_millis(key, value)?;
                    recovery.length_min = duration;
                    recovery.length_max = duration;
                }
                "bandwidth" => {
                    let bitrate = parse_u32(key, value)?;
                    if bitrate > 0 {
                        recovery.max_bitrate = bitrate;
                    }
                }
                "return-bandwidth" => recovery.return_max_bitrate = parse_u32(key, value)?,
                "buffer-min" => recovery.length_min = parse_millis(key, value)?,
                "buffer-max" => recovery.length_max = parse_millis(key, value)?,
                "reorder-buffer" => recovery.reorder_buffer = parse_millis(key, value)?,
                "rtt" => {
                    let duration = parse_millis(key, value)?;
                    recovery.rtt_min = duration;
                    recovery.rtt_max = duration;
                }
                "rtt-min" => recovery.rtt_min = parse_millis(key, value)?,
                "rtt-max" => recovery.rtt_max = parse_millis(key, value)?,
                "min-retries" => recovery.min_retries = parse_u32(key, value)?,
                "max-retries" => recovery.max_retries = parse_u32(key, value)?,
                "secret" => secret = Some(value.to_string()),
                "aes-type" => key_size_bits = Some(parse_aes_key_size(value)?),
                "key-rotation" => key_rotation = Some(parse_u32(key, value)?),
                "cname" => cname = Some(value.to_string()),
                "virt-src-port" => virtual_ports.src = parse_u16(key, value)?,
                "virt-dst-port" => virtual_ports.dst = parse_u16(key, value)?,
                "miface" => miface = non_empty_string(value),
                "ttl" => multicast_ttl = Some(parse_nonzero_u8(key, value)?),
                "source" => multicast_source = Some(parse_ipv4(key, value)?),
                "local-port" => local_port = Some(parse_nonzero_u16(key, value)?),
                "weight" => advanced.weight = parse_u32(key, value)?,
                "recovery-priority" => advanced.recovery_priority = parse_u32(key, value)?,
                "recovery-depth" => {
                    let depth = parse_u8(key, value)?;
                    if depth > 16 {
                        return Err(Error::InvalidQueryValue {
                            key: key.to_string(),
                            value: value.to_string(),
                        });
                    }
                    advanced.recovery_depth = Some(depth);
                }
                "reflector" => advanced.reflector = parse_zero_or_one(key, value)?,
                "rtt-drop" => advanced.rtt_mute.drop = parse_millis(key, value)?,
                "rtt-restore" => advanced.rtt_mute.restore = parse_millis(key, value)?,
                "rtt-drop-settle" => advanced.rtt_mute.settle = parse_millis(key, value)?,
                "rtt-drop-trickle" => advanced.rtt_mute.trickle = parse_u32(key, value)?,
                "compression" => advanced.compression = Some(parse_i32(key, value)?),
                "split" => advanced.split_mode = parse_split_mode(value)?,
                "merge" => advanced.merge_mode = parse_merge_mode(value)?,
                "session-timeout" => connection.session_timeout = parse_millis(key, value)?,
                "keepalive-interval" => connection.keepalive_interval = parse_millis(key, value)?,
                "congestion-control" => congestion_control = parse_congestion_control(value)?,
                "timing-mode" => connection.timing_mode = parse_timing_mode(value)?,
                "username" => srp_username = Some(value.to_string()),
                "password" => srp_password = Some(value.to_string()),
                "srp-compat" => srp_compat_legacy = parse_zero_or_one(key, value)?,
                "stream-id" => advanced.stream_id = Some(parse_u16(key, value)?),
                "rtp-timestamp" => advanced.rtp_timestamp = Some(parse_i32(key, value)?),
                "rtp-sequence" => advanced.rtp_sequence = Some(parse_i32(key, value)?),
                "rtp-ptype" => {
                    let ptype = parse_u8(key, value)?;
                    if ptype > 127 {
                        return Err(Error::InvalidQueryValue {
                            key: key.to_string(),
                            value: value.to_string(),
                        });
                    }
                    advanced.rtp_output_payload_type = Some(ptype);
                }
                "multiplex-mode" => advanced.multiplex_mode = Some(parse_multiplex_mode(value)?),
                "multiplex-filter" => advanced.multiplex_filter = non_empty_string(value),
                "profile" => advanced.profile = Some(parse_profile(value)?),
                "verbose-level" => advanced.verbose_level = Some(parse_i32(key, value)?),
                _ => return Err(Error::UnsupportedQueryOption(key.to_string())),
            }
            if !specified_options.iter().any(|existing| existing == key) {
                specified_options.push(key.to_string());
            }
        }

        if secret.is_none() {
            if key_size_bits.is_some_and(|bits| bits != 0) {
                return Err(Error::MissingQueryOption {
                    option: "aes-type".to_string(),
                    required: "secret".to_string(),
                });
            }
            if key_rotation.is_some() {
                return Err(Error::MissingQueryOption {
                    option: "key-rotation".to_string(),
                    required: "secret".to_string(),
                });
            }
        }
        match (srp_username.is_some(), srp_password.is_some()) {
            (true, false) => {
                return Err(Error::MissingQueryOption {
                    option: "username".to_string(),
                    required: "password".to_string(),
                })
            }
            (false, true) => {
                return Err(Error::MissingQueryOption {
                    option: "password".to_string(),
                    required: "username".to_string(),
                })
            }
            _ => {}
        }
        if recovery.length_min.is_zero() || recovery.length_min > recovery.length_max {
            return Err(Error::InvalidRecoveryConfig(
                "buffer-min must be nonzero and no greater than buffer-max",
            ));
        }
        if recovery.rtt_min > recovery.rtt_max {
            return Err(Error::InvalidRecoveryConfig(
                "rtt-min must be no greater than rtt-max",
            ));
        }
        if recovery.min_retries > recovery.max_retries {
            return Err(Error::InvalidRecoveryConfig(
                "min-retries must be no greater than max-retries",
            ));
        }

        let encryption = match (secret, key_size_bits) {
            (_, Some(0)) => None,
            (Some(secret), Some(key_size_bits)) => Some(EncryptionConfig {
                secret,
                key_size_bits,
                key_rotation,
            }),
            (Some(secret), None) => Some(EncryptionConfig {
                secret,
                key_size_bits: 128,
                key_rotation,
            }),
            (None, Some(_)) => unreachable!("nonzero aes-type without secret was rejected"),
            (None, None) => None,
        };

        Ok(Self {
            endpoint: Endpoint {
                host: parsed.host,
                port: parsed.port,
                listen: parsed.listen,
                miface,
                multicast_ttl,
                multicast_source,
                local_port,
            },
            virtual_ports,
            recovery,
            congestion_control,
            connection,
            advanced,
            encryption,
            cname,
            srp_username,
            srp_password,
            srp_compat_legacy,
            specified_options,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RistUrlParts<'a> {
    host: String,
    port: u16,
    listen: bool,
    query: &'a str,
}

fn parse_rist_url(input: &str) -> Result<RistUrlParts<'_>> {
    let Some((scheme, rest)) = input.split_once("://") else {
        return Err(Error::InvalidUrl("scheme must be rist".to_string()));
    };
    if !scheme.eq_ignore_ascii_case("rist") {
        return Err(Error::InvalidUrl("scheme must be rist".to_string()));
    }

    let (authority, query) = rest.split_once('?').unwrap_or((rest, ""));
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let listen = authority.starts_with('@');
    let authority = if listen { &authority[1..] } else { authority };
    let (host, port) = parse_authority(authority, listen)?;

    Ok(RistUrlParts {
        host,
        port,
        listen,
        query,
    })
}

fn parse_authority(authority: &str, listen: bool) -> Result<(String, u16)> {
    if authority.is_empty() {
        return Err(Error::MissingHost);
    }

    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, rest)) = rest.split_once(']') else {
            return Err(Error::InvalidUrl("unterminated IPv6 address".to_string()));
        };
        let Some(port) = rest.strip_prefix(':') else {
            return Err(Error::MissingPort);
        };
        (host, port)
    } else if let Some(port) = authority.strip_prefix(':') {
        if !listen {
            return Err(Error::MissingHost);
        }
        ("0.0.0.0", port)
    } else {
        authority.rsplit_once(':').ok_or(Error::MissingPort)?
    };

    if host.is_empty() {
        return Err(Error::MissingHost);
    }

    Ok((
        host.to_string(),
        port.parse().map_err(|_| Error::InvalidQueryValue {
            key: "port".to_string(),
            value: port.to_string(),
        })?,
    ))
}

fn parse_query(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| part.split_once('=').unwrap_or((part, "")))
}

fn percent_decode<'a>(key: &str, value: &'a str) -> Result<std::borrow::Cow<'a, str>> {
    if !value.as_bytes().contains(&b'%') {
        return Ok(std::borrow::Cow::Borrowed(value));
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(Error::InvalidQueryValue {
                    key: key.to_string(),
                    value: value.to_string(),
                });
            }
            let hi = hex_nibble(bytes[i + 1]);
            let lo = hex_nibble(bytes[i + 2]);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(Error::InvalidQueryValue {
                    key: key.to_string(),
                    value: value.to_string(),
                });
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map(std::borrow::Cow::Owned)
        .map_err(|_| Error::InvalidQueryValue {
            key: key.to_string(),
            value: value.to_string(),
        })
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_millis(key: &str, value: &str) -> Result<Duration> {
    Ok(Duration::from_millis(parse_u64(key, value)?))
}

fn parse_u32(key: &str, value: &str) -> Result<u32> {
    value.parse().map_err(|_| Error::InvalidQueryValue {
        key: key.to_string(),
        value: value.to_string(),
    })
}

fn parse_i32(key: &str, value: &str) -> Result<i32> {
    value.parse().map_err(|_| Error::InvalidQueryValue {
        key: key.to_string(),
        value: value.to_string(),
    })
}

fn parse_u16(key: &str, value: &str) -> Result<u16> {
    value.parse().map_err(|_| Error::InvalidQueryValue {
        key: key.to_string(),
        value: value.to_string(),
    })
}

fn parse_u8(key: &str, value: &str) -> Result<u8> {
    value.parse().map_err(|_| Error::InvalidQueryValue {
        key: key.to_string(),
        value: value.to_string(),
    })
}

fn parse_nonzero_u8(key: &str, value: &str) -> Result<u8> {
    let parsed = parse_u8(key, value)?;
    if parsed == 0 {
        return Err(Error::InvalidQueryValue {
            key: key.to_string(),
            value: value.to_string(),
        });
    }
    Ok(parsed)
}

fn parse_nonzero_u16(key: &str, value: &str) -> Result<u16> {
    let parsed = parse_u16(key, value)?;
    if parsed == 0 {
        return Err(Error::InvalidQueryValue {
            key: key.to_string(),
            value: value.to_string(),
        });
    }
    Ok(parsed)
}

fn parse_ipv4(key: &str, value: &str) -> Result<Ipv4Addr> {
    value.parse().map_err(|_| Error::InvalidQueryValue {
        key: key.to_string(),
        value: value.to_string(),
    })
}

fn parse_u64(key: &str, value: &str) -> Result<u64> {
    value.parse().map_err(|_| Error::InvalidQueryValue {
        key: key.to_string(),
        value: value.to_string(),
    })
}

fn parse_zero_or_one(key: &str, value: &str) -> Result<bool> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(Error::InvalidQueryValue {
            key: key.to_string(),
            value: value.to_string(),
        }),
    }
}

fn parse_aes_key_size(value: &str) -> Result<u16> {
    let value = value.parse().map_err(|_| Error::InvalidQueryValue {
        key: "aes-type".to_string(),
        value: value.to_string(),
    })?;
    match value {
        0 | 128 | 192 | 256 => Ok(value),
        other => Err(Error::UnsupportedAesKeySize(other)),
    }
}

fn parse_congestion_control(value: &str) -> Result<CongestionControlMode> {
    match value {
        "0" | "off" | "disabled" | "disable" => Ok(CongestionControlMode::Off),
        "1" | "normal" => Ok(CongestionControlMode::Normal),
        "2" | "aggressive" => Ok(CongestionControlMode::Aggressive),
        _ => Err(Error::InvalidQueryValue {
            key: "congestion-control".to_string(),
            value: value.to_string(),
        }),
    }
}

fn parse_timing_mode(value: &str) -> Result<TimingMode> {
    match value {
        "0" | "source" => Ok(TimingMode::Source),
        "1" | "arrival" => Ok(TimingMode::Arrival),
        "2" | "rtc" => Ok(TimingMode::Rtc),
        _ => Err(Error::InvalidQueryValue {
            key: "timing-mode".to_string(),
            value: value.to_string(),
        }),
    }
}

fn parse_multiplex_mode(value: &str) -> Result<MultiplexMode> {
    match value {
        "-1" | "auto" => Ok(MultiplexMode::Auto),
        "0" | "virt-dst-port" | "virtual-destination-port" => {
            Ok(MultiplexMode::VirtualDestinationPort)
        }
        "1" | "virt-src-port" | "virtual-source-port" => Ok(MultiplexMode::VirtualSourcePort),
        "2" | "ipv4" => Ok(MultiplexMode::Ipv4),
        _ => Err(Error::InvalidQueryValue {
            key: "multiplex-mode".to_string(),
            value: value.to_string(),
        }),
    }
}

fn parse_split_mode(value: &str) -> Result<SplitMode> {
    match value {
        "off" => Ok(SplitMode::Off),
        "auto" | "ts" => Ok(SplitMode::Auto),
        "half" => Ok(SplitMode::Half),
        _ => Err(Error::InvalidQueryValue {
            key: "split".to_string(),
            value: value.to_string(),
        }),
    }
}

fn parse_merge_mode(value: &str) -> Result<MergeMode> {
    match value {
        "off" => Ok(MergeMode::Off),
        "pairs" => Ok(MergeMode::Pairs),
        "auto" => Ok(MergeMode::Auto),
        _ => Err(Error::InvalidQueryValue {
            key: "merge".to_string(),
            value: value.to_string(),
        }),
    }
}

fn parse_profile(value: &str) -> Result<Profile> {
    match value {
        "0" | "simple" => Ok(Profile::Simple),
        "1" | "main" => Ok(Profile::Main),
        "2" | "advanced" => Ok(Profile::Advanced),
        _ => Err(Error::InvalidQueryValue {
            key: "profile".to_string(),
            value: value.to_string(),
        }),
    }
}

fn non_empty_string(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_listen_url() {
        let config = PeerConfig::parse("rist://@:5000").unwrap();
        assert_eq!(config.endpoint.host, "0.0.0.0");
        assert_eq!(config.endpoint.port, 5000);
        assert!(config.endpoint.listen);
        assert_eq!(config.endpoint.miface, None);
        assert_eq!(config.endpoint.multicast_ttl, None);
        assert_eq!(config.endpoint.multicast_source, None);
        assert_eq!(config.endpoint.local_port, None);
    }

    #[test]
    fn parses_peer_url_with_recovery_and_crypto_options() {
        let config = PeerConfig::parse(
            "rist://127.0.0.1:6001?buffer=200&rtt-min=1&rtt-max=10&secret=s&aes-type=256&cname=test&bandwidth=2000&return-bandwidth=300&min-retries=2&max-retries=8",
        )
        .unwrap();
        assert_eq!(config.endpoint.host, "127.0.0.1");
        assert!(!config.endpoint.listen);
        assert_eq!(config.recovery.length_min, Duration::from_millis(200));
        assert_eq!(config.recovery.rtt_max, Duration::from_millis(10));
        assert_eq!(config.recovery.max_bitrate, 2000);
        assert_eq!(config.recovery.return_max_bitrate, 300);
        assert_eq!(config.recovery.min_retries, 2);
        assert_eq!(config.recovery.max_retries, 8);
        assert_eq!(config.encryption.unwrap().key_size_bits, 256);
        assert_eq!(config.cname.as_deref(), Some("test"));
    }

    #[test]
    fn parses_bracketed_ipv6_url() {
        let config = PeerConfig::parse("rist://@[::1]:5000?rtt-min=1").unwrap();
        assert_eq!(config.endpoint.host, "::1");
        assert_eq!(config.endpoint.port, 5000);
        assert!(config.endpoint.listen);
    }

    #[test]
    fn parses_extended_librist_url_options() {
        let config = PeerConfig::parse(
            "rist://example.com:8000?virt-src-port=9000&virt-dst-port=9001&miface=en0&ttl=42&source=192.0.2.1&local-port=7000&session-timeout=5000&keepalive-interval=700&congestion-control=aggressive&timing-mode=arrival&weight=4&compression=1&stream-id=3&rtp-timestamp=11&rtp-sequence=12&rtp-ptype=98&multiplex-mode=virt-src-port&multiplex-filter=abcd&profile=advanced&verbose-level=7&username=user&password=pass",
        )
        .unwrap();

        assert_eq!(config.virtual_ports.src, 9000);
        assert_eq!(config.virtual_ports.dst, 9001);
        assert_eq!(config.endpoint.miface.as_deref(), Some("en0"));
        assert_eq!(config.endpoint.multicast_ttl, Some(42));
        assert_eq!(
            config.endpoint.multicast_source,
            Some(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(config.endpoint.local_port, Some(7000));
        assert_eq!(
            config.connection.session_timeout,
            Duration::from_millis(5000)
        );
        assert_eq!(
            config.connection.keepalive_interval,
            Duration::from_millis(700)
        );
        assert_eq!(config.connection.timing_mode, TimingMode::Arrival);
        assert_eq!(config.congestion_control, CongestionControlMode::Aggressive);
        assert_eq!(config.advanced.weight, 4);
        assert_eq!(config.advanced.compression, Some(1));
        assert_eq!(config.advanced.stream_id, Some(3));
        assert_eq!(config.advanced.rtp_timestamp, Some(11));
        assert_eq!(config.advanced.rtp_sequence, Some(12));
        assert_eq!(config.advanced.rtp_output_payload_type, Some(98));
        assert_eq!(
            config.advanced.multiplex_mode,
            Some(MultiplexMode::VirtualSourcePort)
        );
        assert_eq!(config.advanced.multiplex_filter.as_deref(), Some("abcd"));
        assert_eq!(config.advanced.profile, Some(Profile::Advanced));
        assert_eq!(config.advanced.verbose_level, Some(7));
        assert_eq!(config.srp_username.as_deref(), Some("user"));
        assert_eq!(config.srp_password.as_deref(), Some("pass"));
    }

    #[test]
    fn rejects_invalid_multicast_and_local_binding_options() {
        for url in [
            "rist://239.0.0.1:8000?ttl=0",
            "rist://239.0.0.1:8000?ttl=256",
            "rist://239.0.0.1:8000?source=not-an-ip",
            "rist://127.0.0.1:8000?local-port=0",
            "rist://127.0.0.1:8000?local-port=65536",
        ] {
            assert!(matches!(
                PeerConfig::parse(url),
                Err(Error::InvalidQueryValue { .. })
            ));
        }
    }

    #[test]
    fn rejects_unknown_query_options() {
        let error = PeerConfig::parse("rist://127.0.0.1:8000?made-up=1").unwrap_err();
        assert_eq!(error, Error::UnsupportedQueryOption("made-up".to_string()));
    }

    #[test]
    fn requires_complete_crypto_and_srp_credentials() {
        assert_eq!(
            PeerConfig::parse("rist://127.0.0.1:8000?aes-type=256").unwrap_err(),
            Error::MissingQueryOption {
                option: "aes-type".to_string(),
                required: "secret".to_string(),
            }
        );
        assert_eq!(
            PeerConfig::parse("rist://127.0.0.1:8000?username=rist").unwrap_err(),
            Error::MissingQueryOption {
                option: "username".to_string(),
                required: "password".to_string(),
            }
        );
    }

    #[test]
    fn parses_current_librist_crypto_options() {
        let config = PeerConfig::parse(
            "rist://127.0.0.1:8000?secret=secret&aes-type=192&username=rist&password=pass&srp-compat=1",
        )
        .unwrap();
        assert_eq!(config.encryption.unwrap().key_size_bits, 192);
        assert!(config.srp_compat_legacy);
    }

    #[test]
    fn percent_decodes_url_options_handles_aes_type_zero_and_case_insensitive_scheme() {
        let config = PeerConfig::parse(
            "RIST://127.0.0.1:8000/?secret=my%20sec%26ret%3D1&cname=node%20a&username=u%2F1&password=p%252&buffer=100&buffer=150",
        )
        .unwrap();
        assert_eq!(config.encryption.as_ref().unwrap().secret, "my sec&ret=1");
        assert_eq!(config.cname.as_deref(), Some("node a"));
        assert_eq!(config.srp_username.as_deref(), Some("u/1"));
        assert_eq!(config.srp_password.as_deref(), Some("p%2"));
        assert_eq!(config.recovery.length_max, Duration::from_millis(150));
        assert_eq!(
            config
                .specified_options
                .iter()
                .filter(|opt| opt.as_str() == "buffer")
                .count(),
            1
        );

        let clear = PeerConfig::parse("rist://127.0.0.1:8000?aes-type=0").unwrap();
        assert!(clear.encryption.is_none());
        let disabled = PeerConfig::parse("rist://127.0.0.1:8000?secret=abc&aes-type=0").unwrap();
        assert!(disabled.encryption.is_none());

        assert!(matches!(
            PeerConfig::parse("rist://127.0.0.1:8000?rtp-ptype=128"),
            Err(Error::InvalidQueryValue { .. })
        ));
    }
}
