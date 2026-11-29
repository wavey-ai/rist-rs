use mio::{Events, Interest, Poll, Token};
use rist::pure::{self, MultiSender, Profile, Receiver, RtpSendMetadata};
use rist_core::time::ntp_now;
use rist_mio::{NetworkInterface, RtpUdpSocket, MAX_RIST_DATAGRAM_SIZE};
use rist_tools::udp_rtp::{decode_ingress, ingress_source_port, UdpBlockMetadata, UdpEgress};
use rist_tools::{UdpEndpoint, UdpMultiplexMode};
use std::collections::HashSet;
use std::env;
use std::error::Error;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const BATCH: usize = 256;
const JITTER: Duration = Duration::from_millis(5);
const RIST_SOCKET: Token = Token(0);
const UDP_INPUT: Token = Token(1);
const FIRST_CALLER_SOURCE_PORT: u16 = 32769;
const USAGE: &str = "Usage: rist-udp send <simple|main|advanced> <udp-or-rtp-input>... <rist-url>[,<rist-url>...]\n       rist-udp receive <simple|main|advanced> <rist-url>[,<rist-url>...] <udp-or-rtp-output>...";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> ExitCode {
    match run(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rist-udp: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    match args {
        [help] if help == "--help" || help == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [mode, profile, inputs @ .., destination] if mode == "send" && !inputs.is_empty() => {
            let inputs = inputs
                .iter()
                .map(|url| UdpEndpoint::parse(url))
                .collect::<io::Result<Vec<_>>>()?;
            run_sender(parse_profile(profile)?, &inputs, &peer_urls(destination)?)
        }
        [mode, profile, source, outputs @ ..] if mode == "receive" && !outputs.is_empty() => {
            let outputs = outputs
                .iter()
                .map(|url| UdpEndpoint::parse(url))
                .collect::<io::Result<Vec<_>>>()?;
            run_receiver(parse_profile(profile)?, &peer_urls(source)?, outputs)
        }
        _ => Err(invalid(USAGE).into()),
    }
}

fn peer_urls(list: &str) -> io::Result<Vec<&str>> {
    let urls: Vec<_> = list
        .split(',')
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .collect();
    if urls.is_empty() {
        return Err(invalid("at least one RIST URL is required"));
    }
    Ok(urls)
}

fn parse_profile(profile: &str) -> io::Result<Profile> {
    match profile {
        "simple" | "0" => Ok(Profile::Simple),
        "main" | "1" => Ok(Profile::Main),
        "advanced" | "2" => Ok(Profile::Advanced),
        _ => Err(invalid("profile must be simple, main, or advanced")),
    }
}

fn specifies_option(config: &pure::PeerConfig, name: &str) -> bool {
    config.specified_options.iter().any(|key| key == name)
}

struct SendSession {
    sender: MultiSender,
    caller_count: usize,
}

impl SendSession {
    fn connect(profile: Profile, inputs: &[UdpEndpoint], urls: &[&str]) -> Result<Vec<Self>> {
        let mut stream_ids = HashSet::with_capacity(inputs.len());
        for input in inputs {
            if !stream_ids.insert(input.stream_id) {
                return Err(invalid("UDP inputs require unique stream-id values").into());
            }
        }
        let configs: Vec<_> = urls
            .iter()
            .map(|url| pure::PeerConfig::parse(url))
            .collect::<std::result::Result<_, _>>()?;
        let has_listener = configs.iter().any(|config| config.endpoint.listen);
        if !has_listener || inputs.len() == 1 {
            return inputs
                .iter()
                .enumerate()
                .map(|(index, input)| Self::connect_multi(profile, input, &configs, index))
                .collect();
        }
        if inputs.iter().any(|input| {
            !matches!(
                input.multiplex_mode,
                UdpMultiplexMode::VirtualSourcePort | UdpMultiplexMode::Ipv4
            )
        }) {
            return Err(invalid("shared UDP inputs require multiplex-mode=1 or 2").into());
        }
        Ok(vec![Self::connect_multi(profile, &inputs[0], &configs, 0)?])
    }

    fn connect_multi(
        profile: Profile,
        first_input: &UdpEndpoint,
        configs: &[pure::PeerConfig],
        index: usize,
    ) -> Result<Self> {
        // Each new RIST context uses this ID for its configured destination
        // port. Further shared inputs may use odd per-packet source IDs.
        if first_input.stream_id % 2 != 0 {
            return Err(
                invalid("UDP input opening a RIST context requires an even stream-id").into(),
            );
        }
        let mut caller_count = 0;
        let mut has_srp_caller = false;
        let mut builder = MultiSender::builder(profile);
        if index != 0 {
            builder = builder.flow_id(0x1122_3344 + 2 * index as u32);
        }
        for (position, config) in configs.iter().enumerate() {
            let mut config = config.clone();
            if !config.endpoint.listen {
                caller_count += 1;
                has_srp_caller |= config.srp_username.is_some() && config.srp_password.is_some();
                if profile != Profile::Simple && !specifies_option(&config, "virt-src-port") {
                    // Pinned librist uses 32768 plus the one-based peer ID
                    // for a caller when the media block has no source override.
                    config.virtual_ports.src =
                        FIRST_CALLER_SOURCE_PORT.wrapping_add(position as u16);
                    config.specified_options.push("virt-src-port".into());
                }
            }
            if profile != Profile::Simple && first_input.stream_id != 0 {
                config.virtual_ports.dst = first_input.stream_id;
                if !specifies_option(&config, "virt-dst-port") {
                    config.specified_options.push("virt-dst-port".into());
                }
            }
            builder = builder.peer_config(config)?;
        }
        let mut sender = builder.connect()?;
        if has_srp_caller {
            sender.start_srp_authentication()?;
        }
        Ok(Self {
            sender,
            caller_count,
        })
    }

    fn register(&mut self, poll: &Poll) -> Result<()> {
        match &mut self.sender {
            MultiSender::Simple(sender) => {
                poll.registry()
                    .register(sender, RIST_SOCKET, Interest::READABLE)?
            }
            MultiSender::Main(sender) => {
                poll.registry()
                    .register(sender, RIST_SOCKET, Interest::READABLE)?
            }
        }
        for address in self.sender.listener_addrs()? {
            println!("RIST sender {address}");
        }
        for peer in 0..self.caller_count {
            if let Some(address) = self.sender.peer_local_addr(peer)? {
                println!("RIST sender {address}");
            }
        }
        Ok(())
    }

    fn send(
        &mut self,
        endpoint: &UdpEndpoint,
        payload: &[u8],
        metadata: RtpSendMetadata,
    ) -> pure::Result<usize> {
        match ingress_source_port(endpoint).and_then(NonZeroU16::new) {
            Some(source) if matches!(self.sender, MultiSender::Main(_)) => self
                .sender
                .send_with_virtual_source_port(payload, metadata, Some(source), |_| {}),
            _ => self
                .sender
                .send_with_rtp_metadata_with(payload, metadata, |_| {}),
        }
    }
}

fn run_sender(profile: Profile, endpoints: &[UdpEndpoint], urls: &[&str]) -> Result<()> {
    let mut inputs = endpoints
        .iter()
        .map(bind_input)
        .collect::<io::Result<Vec<_>>>()?;
    let mut sessions = SendSession::connect(profile, endpoints, urls)?;
    let mut poll = Poll::new()?;
    for input in &mut inputs {
        input.register(poll.registry(), UDP_INPUT, Interest::READABLE)?;
        println!("UDP input {}", input.local_addr()?);
    }
    for session in &mut sessions {
        session.register(&poll)?;
    }
    io::stdout().flush()?;

    let mut events = Events::with_capacity(8);
    let mut media = [0; MAX_RIST_DATAGRAM_SIZE + 1];
    let mut control = [0; MAX_RIST_DATAGRAM_SIZE + 1];
    let mut scratch = Vec::new();
    loop {
        let mut deadline = None;
        let now = Instant::now();
        let ntp = ntp_now();
        for session in &mut sessions {
            deadline = deadline
                .into_iter()
                .chain(session.sender.service(now, ntp, &mut control)?)
                .min();
        }
        let mut more = false;
        for (index, (endpoint, input)) in endpoints.iter().zip(&mut inputs).enumerate() {
            let session_index = if sessions.len() == 1 { 0 } else { index };
            for step in 0..BATCH {
                let (source, datagram) = match input.recv_datagram(&mut media) {
                    Ok(Some(datagram)) => datagram,
                    Ok(None) => break,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                    Err(error) => return Err(error.into()),
                };
                more |= step + 1 == BATCH;
                if endpoint.source.is_some_and(|ip| ip != source.ip()) {
                    continue;
                }
                let packet = match decode_ingress(endpoint, datagram, &mut scratch) {
                    Ok(packet) if !packet.payload.is_empty() => packet,
                    Ok(_) => continue,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                    Err(error) => return Err(error.into()),
                };
                let metadata = RtpSendMetadata {
                    timestamp: packet.timestamp_ntp.unwrap_or_default(),
                    sequence: if profile == Profile::Advanced {
                        None
                    } else {
                        packet.sequence
                    },
                };
                ignore_transient(sessions[session_index].send(endpoint, packet.payload, metadata))?;
            }
        }
        wait(&mut poll, &mut events, deadline, more)?;
    }
}

fn bind_input(endpoint: &UdpEndpoint) -> io::Result<RtpUdpSocket> {
    let group = endpoint.resolve()?;
    if !group.ip().is_multicast() {
        return RtpUdpSocket::bind(group, 0);
    }
    let socket = RtpUdpSocket::bind_reuse(SocketAddr::new(wildcard(group), group.port()), 0)?;
    let source = match endpoint.source {
        Some(IpAddr::V4(source)) => Some(source),
        Some(IpAddr::V6(_)) => return Err(invalid("multicast source filtering requires IPv4")),
        None => None,
    };
    socket.join_multicast(group.ip(), &interface(endpoint), source)?;
    Ok(socket)
}

struct Output {
    endpoint: UdpEndpoint,
    socket: RtpUdpSocket,
    encoder: UdpEgress,
    scratch: Vec<u8>,
}

impl Output {
    fn new(endpoint: UdpEndpoint) -> io::Result<Self> {
        let target = endpoint.resolve()?;
        if target.ip().is_unspecified() || target.port() == 0 {
            return Err(invalid(
                "UDP output requires a destination address and nonzero port",
            ));
        }
        let socket = RtpUdpSocket::connect(SocketAddr::new(wildcard(target), 0), target, 0)?;
        if target.ip().is_multicast() {
            socket.set_multicast_interface(&interface(&endpoint))?;
            if let Some(ttl) = endpoint.ttl {
                if target.is_ipv4() {
                    socket.set_multicast_ttl_v4(u32::from(ttl))?;
                } else {
                    socket.set_multicast_hops_v6(u32::from(ttl))?;
                }
            }
        }
        Ok(Self {
            endpoint,
            socket,
            encoder: UdpEgress::default(),
            scratch: Vec::new(),
        })
    }
}

fn run_receiver(profile: Profile, rist_urls: &[&str], outputs: Vec<UdpEndpoint>) -> Result<()> {
    let configured_cbr = outputs
        .iter()
        .filter_map(|endpoint| endpoint.cbr_output)
        .next();
    if outputs
        .iter()
        .filter_map(|endpoint| endpoint.cbr_output)
        .any(|enabled| Some(enabled) != configured_cbr)
    {
        return Err(invalid("UDP outputs disagree on the receiver-wide cbr-output setting").into());
    }
    let builder = Receiver::builder(profile);
    let (builder, caller) = if let [url] = rist_urls {
        let config = pure::PeerConfig::parse(url)?;
        let timing_mode = config.connection.timing_mode;
        let (builder, caller) = if config.endpoint.listen {
            (builder.listen_url(url)?, None)
        } else {
            (builder.peer_url(url)?, Some(config))
        };
        (builder.timing_mode(timing_mode)?, caller)
    } else {
        // Explicit timing options on any path override the source-clock default.
        let builder = builder.timing_mode(pure::TimingMode::Source)?;
        (builder.bonded_receive_urls(rist_urls)?, None)
    };
    let reorder_delay = builder.recovery_config().length_max;
    let mut transport = builder.bind()?;
    let mut outputs = outputs
        .into_iter()
        .map(Output::new)
        .collect::<io::Result<Vec<_>>>()?;
    let mut poll = Poll::new()?;
    match &mut transport {
        Receiver::Simple(receiver) => {
            poll.registry()
                .register(receiver, RIST_SOCKET, Interest::READABLE)?
        }
        Receiver::Main(receiver) => {
            poll.registry()
                .register(receiver, RIST_SOCKET, Interest::READABLE)?
        }
    }
    if caller
        .as_ref()
        .is_some_and(|config| config.srp_username.is_some() && config.srp_password.is_some())
    {
        transport.start_srp_authentication()?;
    }
    let advertise_caller = caller.is_some()
        && matches!(&transport, Receiver::Main(receiver)
            if receiver.peer_addr().is_some_and(|peer| !peer.ip().is_multicast()));
    let mut next_advertisement = Instant::now();
    let advertisement_interval = caller.as_ref().map_or(JITTER, |config| {
        config.connection.keepalive_interval.max(JITTER)
    });
    if caller.is_some() {
        println!("RIST receiver {}", transport.local_addr()?);
    } else {
        for addr in transport.listener_addrs()? {
            println!("RIST receiver {addr}");
        }
    }
    io::stdout().flush()?;
    let mut receiver = transport.into_ordered(65_536, reorder_delay);
    if configured_cbr == Some(true) {
        receiver = receiver.with_cbr_output(JITTER);
    }
    let mut receiver = receiver.with_output_fifo(1024)?;
    let mut events = Events::with_capacity(8);
    let mut scratch = [0; MAX_RIST_DATAGRAM_SIZE + 1];

    loop {
        if let Receiver::Simple(transport) = receiver.ordered_mut().receiver_mut() {
            for _ in 0..BATCH {
                match transport.try_recv_rtcp_and_respond(&mut scratch) {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let continue_reading = match receiver.service(&mut scratch, BATCH) {
            Ok(processed) => processed == BATCH,
            Err(pure::Error::Io(error)) if error.kind() == io::ErrorKind::InvalidData => true,
            Err(error) => return Err(error.into()),
        };
        while let Some(block) = receiver.try_read() {
            let metadata = UdpBlockMetadata {
                simple: profile == Profile::Simple,
                ports: block.metadata.virtual_ports,
                flow_id: block.metadata.flow_id,
                sequence: block.metadata.sequence,
                timestamp_ntp: block.metadata.timestamp.value,
            };
            for output in &mut outputs {
                if let Some(datagram) = output.encoder.encode(
                    &output.endpoint,
                    &block.payload.payload,
                    metadata,
                    &mut output.scratch,
                )? {
                    match output.socket.send_packet(datagram) {
                        Ok(_) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::ConnectionRefused
                            ) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
        let now = Instant::now();
        let transport_deadline = match receiver.ordered_mut().receiver_mut() {
            Receiver::Simple(receiver) => {
                receiver.poll_rtcp_and_send(now, ntp_now())?;
                receiver.next_timeout()
            }
            Receiver::Main(receiver) => {
                if advertise_caller && now >= next_advertisement {
                    if receiver.next_receive_flow_expiry().is_none() && receiver.srp_authenticated()
                    {
                        ignore_transient(receiver.send_feedback().map_err(pure::Error::from))?;
                    }
                    next_advertisement = now + advertisement_interval;
                }
                receiver.poll_rtcp_and_send_all(now, ntp_now())?;
                receiver.poll_session_and_send_keepalive(
                    now,
                    rist_core::packet::gre::GreKeepalive::librist_default([0; 6]),
                )?;
                receiver.next_timeout()
            }
        };
        wait(
            &mut poll,
            &mut events,
            receiver
                .next_timeout()
                .into_iter()
                .chain(transport_deadline)
                .chain(advertise_caller.then_some(next_advertisement))
                .min(),
            continue_reading,
        )?;
    }
}

fn wait(
    poll: &mut Poll,
    events: &mut Events,
    deadline: Option<Instant>,
    more: bool,
) -> io::Result<()> {
    if more {
        return Ok(());
    }
    let timeout = deadline.map_or(JITTER, |at| {
        at.saturating_duration_since(Instant::now()).min(JITTER)
    });
    match poll.poll(events, Some(timeout)) {
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(()),
        result => result,
    }
}

fn ignore_transient<T>(result: pure::Result<T>) -> pure::Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(pure::Error::Io(error))
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn interface(endpoint: &UdpEndpoint) -> NetworkInterface {
    endpoint
        .interface
        .as_deref()
        .map_or(NetworkInterface::Default, NetworkInterface::from_miface)
}

fn wildcard(address: SocketAddr) -> IpAddr {
    match address {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_id_parity_follows_which_inputs_open_rist_contexts() {
        let endpoint = |stream_id, mode| {
            UdpEndpoint::parse(&format!(
                "udp://127.0.0.1:5000?stream-id={stream_id}&multiplex-mode={mode}"
            ))
            .unwrap()
        };
        let caller = ["rist://127.0.0.1:7000"];
        let listener = ["rist://@127.0.0.1:0"];
        let shared = [endpoint(4500, 2), endpoint(4601, 1)];
        assert_eq!(
            SendSession::connect(Profile::Main, &shared, &listener)
                .unwrap()
                .len(),
            1
        );
        assert!(
            matches!(SendSession::connect(Profile::Main, &shared, &caller), Err(error) if error.to_string().contains("even stream-id"))
        );
        let reversed = [shared[1].clone(), shared[0].clone()];
        assert!(
            matches!(SendSession::connect(Profile::Main, &reversed, &listener), Err(error) if error.to_string().contains("even stream-id"))
        );

        let destination_modes = [endpoint(4500, 0), endpoint(4600, 0)];
        assert_eq!(
            SendSession::connect(Profile::Main, &destination_modes, &caller)
                .unwrap()
                .len(),
            2
        );
        assert!(
            matches!(SendSession::connect(Profile::Main, &destination_modes, &listener), Err(error) if error.to_string().contains("shared UDP inputs require multiplex-mode=1 or 2"))
        );
    }
}
