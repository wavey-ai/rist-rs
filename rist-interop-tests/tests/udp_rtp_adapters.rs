#![forbid(unsafe_code)]

use rist::pure::{OrderedReceiver, Profile as NativeProfile, Receiver as NativeReceiver};
use rist::{parse_udp_url, ConnectionStatus, Profile, Receiver, SendMetadata, Sender};
use rist_core::packet::gre::ReducedPacket;
use rist_core::packet::rtcp::decode_nacks_from_compound;
use rist_core::packet::rtp::{encode_packet, RtpHeader, RtpPacket};
use rist_core::VirtualPorts;
use rist_tools::udp_rtp::{decode_ingress, ingress_source_port, UdpBlockMetadata, UdpEgress};
use rist_tools::{UdpEndpoint, UdpMultiplexMode};
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(4);
const SOURCE_PORT: u16 = 4500;
const DESTINATION_PORT: u16 = 4600;
const FLOW: u32 = 42;
const WARMUP_A: u8 = 0;
const MISSING_A: u8 = 1;
const FOLLOWING_B: u8 = 2;

#[test]
fn pinned_udp_url_parser_exposes_adapter_options() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let default_url = "udp://127.0.0.1:5000";
    let defaults = parse_udp_url(default_url).unwrap();
    let native_defaults = UdpEndpoint::parse(default_url).unwrap();
    assert_eq!(defaults.rtp, 0);
    assert_eq!(defaults.stream_id, 0);
    assert_eq!(defaults.multiplex_mode, 0);
    assert_eq!(defaults.rtp_timestamp, 0);
    assert_eq!(defaults.rtp_sequence, 0);
    assert_eq!(defaults.rtp_ptype, 0);
    assert_eq!(defaults.cbr_output_set, 0);
    assert!(!native_defaults.rtp);
    assert!(!native_defaults.rtp_timestamp);
    assert!(!native_defaults.rtp_sequence);
    assert_eq!(native_defaults.stream_id, defaults.stream_id);
    assert_eq!(
        native_defaults.multiplex_mode,
        UdpMultiplexMode::VirtualDestinationPort
    );
    assert_eq!(native_defaults.rtp_ptype, None);
    assert_eq!(native_defaults.cbr_output, None);

    let configured = "rtp://239.192.1.1:5000?rtp-timestamp=7&rtp-sequence=2&rtp-ptype=98\
                     &stream-id=4500&multiplex-mode=1&miface=lo&source=127.0.0.1&ttl=42&cbr-output=0";
    let options = parse_udp_url(configured).unwrap();
    let native = UdpEndpoint::parse(configured).unwrap();
    assert_eq!(options.rtp, 1);
    assert_eq!(options.rtp_timestamp, 7);
    assert_eq!(options.rtp_sequence, 2);
    assert_eq!(options.rtp_ptype, 98);
    assert_eq!(options.stream_id, SOURCE_PORT);
    assert_eq!(options.multiplex_mode, 1);
    assert_eq!(options.multicast_ttl, 42);
    assert_eq!(options.cbr_output_set, 1);
    assert_eq!(options.cbr_output, 0);
    assert_eq!(native.rtp, options.rtp != 0);
    assert_eq!(native.rtp_timestamp, options.rtp_timestamp != 0);
    assert_eq!(native.rtp_sequence, options.rtp_sequence != 0);
    assert_eq!(native.rtp_ptype, Some(options.rtp_ptype));
    assert_eq!(native.stream_id, options.stream_id);
    assert_eq!(native.multiplex_mode, UdpMultiplexMode::VirtualSourcePort);
    assert_eq!(native.interface.as_deref(), Some("lo"));
    assert_eq!(native.source, Some("127.0.0.1".parse().unwrap()));
    assert_eq!(native.ttl.map(u32::from), Some(options.multicast_ttl));
    assert_eq!(native.cbr_output, Some(false));
    for invalid in [
        "udp://127.0.0.1:5000?multiplex-filter=x",
        "udp://127.0.0.1:5000?cbr-output=2",
    ] {
        assert!(parse_udp_url(invalid).is_err());
        assert!(UdpEndpoint::parse(invalid).is_err());
    }
}

#[test]
fn pinned_rtp_ingress_preserves_sequence_and_mux_and_converts_timestamp() {
    let Some(tools) = c_tools() else { return };
    for ticks in [90_001, 0] {
        let reserved_input = loopback_socket();
        let rist = unused_udp_addr();
        let input = reserved_input.local_addr().unwrap();
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        receiver
            .add_peer(&format!("rist://@{rist}?buffer=150"))
            .unwrap();
        let connection = receiver.subscribe_connections(4).unwrap();
        receiver.start().unwrap();

        let input_url = format!(
            "rtp://{input}?rtp-timestamp=7&rtp-sequence=2&multiplex-mode=1&stream-id={SOURCE_PORT}"
        );
        let endpoint = UdpEndpoint::parse(&input_url).unwrap();
        drop(reserved_input);
        let _tool = start_tool(&tools, "ristsender", &input_url, &format!("rist://{rist}"));
        assert_eq!(
            connection.recv_timeout(WAIT).unwrap().status,
            ConnectionStatus::ClientConnected
        );
        let socket = loopback_socket();
        let payload = [0x47; 188];
        let bytes = encode_packet(RtpHeader::new_mpegts(41, ticks, 0x8060), &payload);
        let mut scratch = Vec::new();
        let native = decode_ingress(&endpoint, &bytes, &mut scratch).unwrap();
        assert_eq!(
            native.timestamp_ntp,
            (ticks != 0).then_some((u64::from(ticks) << 32) / 90_000)
        );
        let deadline = Instant::now() + WAIT;
        let block = loop {
            socket.send_to(&bytes, input).unwrap();
            if let Some(block) = receiver.read(Duration::from_millis(20)).unwrap() {
                break block;
            }
            assert!(
                Instant::now() < deadline,
                "pinned RTP ingress did not deliver"
            );
        };
        assert_eq!(block.payload(), native.payload);
        assert_eq!(native.sequence, Some(41));
        assert_eq!(block.sequence(), u64::from(native.sequence.unwrap()));
        assert_eq!(
            Some(block.virtual_source_port()),
            ingress_source_port(&endpoint)
        );
        assert_eq!(block.virtual_destination_port(), endpoint.stream_id);
        eprintln!(
            "pinned RTP ingress ticks {ticks}, NTP {:#x}, sequence {}, ports {}:{}",
            block.timestamp(),
            block.sequence(),
            block.virtual_source_port(),
            block.virtual_destination_port()
        );
        if ticks == 0 {
            assert_ne!(block.timestamp(), 0);
        } else {
            assert_eq!(block.timestamp(), 1 << 32);
        }
    }
}

#[test]
fn pinned_rtp_egress_selects_ports_and_uses_rtp_options() {
    let Some(tools) = c_tools() else { return };
    let reserved_rist = loopback_socket();
    let rist = reserved_rist.local_addr().unwrap();
    let rejected = loopback_socket();
    let source = loopback_socket();
    let destination = loopback_socket();
    for socket in [&source, &destination] {
        socket.set_read_timeout(Some(WAIT)).unwrap();
    }
    rejected.set_nonblocking(true).unwrap();
    let outputs = [
        format!(
            "rtp://{}?stream-id=5550&multiplex-mode=1",
            rejected.local_addr().unwrap()
        ),
        format!(
            "rtp://{}?stream-id={SOURCE_PORT}&multiplex-mode=1&rtp-sequence=2",
            source.local_addr().unwrap()
        ),
        format!(
            "rtp://{}?stream-id={DESTINATION_PORT}&multiplex-mode=0&rtp-ptype=98",
            destination.local_addr().unwrap()
        ),
    ];
    let output_urls = outputs.join(",");
    let endpoints = outputs.map(|url| UdpEndpoint::parse(&url).unwrap());
    let mut native: [UdpEgress; 3] = Default::default();
    drop(reserved_rist);
    let _tool = start_tool(
        &tools,
        "ristreceiver",
        &format!("rist://@{rist}?buffer=150"),
        &output_urls,
    );
    let mut sender = Sender::with_flow_id(Profile::Main, FLOW).unwrap();
    sender
        .add_peer(&format!("rist://{rist}?virt-dst-port={DESTINATION_PORT}"))
        .unwrap();
    let connection = sender.subscribe_connections(4).unwrap();
    sender.start().unwrap();
    assert_eq!(
        connection.recv_timeout(WAIT).unwrap().status,
        ConnectionStatus::Established
    );

    let mut encoded = Vec::new();
    for (i, sequence) in [65_534, 65_535].into_iter().enumerate() {
        let mut payload = [0x47; 188];
        payload[1] = i as u8;
        let metadata = UdpBlockMetadata {
            simple: false,
            ports: Some(VirtualPorts {
                src: SOURCE_PORT,
                dst: DESTINATION_PORT,
            }),
            flow_id: FLOW,
            sequence: u64::from(sequence),
            timestamp_ntp: (1 << 32) + (1 << 30),
        };
        sender
            .send_with_metadata(
                &payload,
                SendMetadata {
                    timestamp: metadata.timestamp_ntp,
                    virtual_source_port: SOURCE_PORT,
                    virtual_destination_port: DESTINATION_PORT,
                    sequence: Some(sequence),
                },
            )
            .unwrap();
        let mut scratch = [0; 1500];
        assert!(native[0]
            .encode(&endpoints[0], &payload, metadata, &mut encoded)
            .unwrap()
            .is_none());
        for (index, socket, pt, expected_sequence) in
            [(1, &source, 33, sequence), (2, &destination, 98, i as u16)]
        {
            let (len, _) = socket.recv_from(&mut scratch).unwrap();
            assert_eq!(
                native[index]
                    .encode(&endpoints[index], &payload, metadata, &mut encoded)
                    .unwrap()
                    .unwrap(),
                &scratch[..len]
            );
            let packet = RtpPacket::decode(&scratch[..len]).unwrap();
            assert_eq!(packet.header.payload_type, pt);
            assert_eq!(packet.header.ssrc, FLOW);
            assert_eq!(packet.header.sequence_number, expected_sequence);
            assert_eq!(packet.header.timestamp, 112_500);
            assert_eq!(packet.payload, payload);
            eprintln!(
                "pinned RTP egress PT {pt}, seq {expected_sequence}, ticks {}",
                packet.header.timestamp
            );
        }
        assert_eq!(
            rejected.recv_from(&mut scratch).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn pinned_and_native_rtp_bridges_interoperate() {
    let (Some(tools), Some(native)) = (c_tools(), std::env::var_os("RIST_INTEROP_NATIVE_UDP"))
    else {
        return;
    };
    let native = PathBuf::from(native);
    for pinned_sender in [true, false] {
        let reserved_rist = loopback_socket();
        let rist = reserved_rist.local_addr().unwrap();
        let reserved_input = loopback_socket();
        let input = reserved_input.local_addr().unwrap();
        let sink = loopback_socket();
        sink.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let input_url = format!(
            "rtp://{input}?rtp-timestamp=1&rtp-sequence=1&multiplex-mode=1&stream-id={SOURCE_PORT}"
        );
        let caller_url = format!("rist://{rist}");
        let listener_url = format!("rist://@{rist}?buffer=150");
        let output_url = format!("rtp://{sink_addr}?rtp-sequence=1&rtp-ptype=98&multiplex-mode=1&stream-id={SOURCE_PORT}");

        drop(reserved_rist);
        let _receiver = if pinned_sender {
            start_process(&native, &["receive", "main", &listener_url, &output_url])
        } else {
            start_tool(&tools, "ristreceiver", &listener_url, &output_url)
        };
        drop(reserved_input);
        let _sender = if pinned_sender {
            start_tool(&tools, "ristsender", &input_url, &caller_url)
        } else {
            start_process(&native, &["send", "main", &input_url, &caller_url])
        };

        let socket = loopback_socket();
        let mut payload = [0x47; 188];
        payload[1] = u8::from(pinned_sender);
        let bytes = encode_packet(RtpHeader::new_mpegts(41, 90_000, 0x8060), &payload);
        let mut scratch = [0; 1500];
        let deadline = Instant::now() + WAIT;
        let len = loop {
            socket.send_to(&bytes, input).unwrap();
            match sink.recv_from(&mut scratch) {
                Ok((len, _)) => break len,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => panic!("could not read cross-bridge RTP: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "cross-bridge RTP not delivered, pinned sender {pinned_sender}"
            );
        };
        let packet = RtpPacket::decode(&scratch[..len]).unwrap();
        assert_eq!(packet.header.payload_type, 98);
        assert_eq!(packet.header.sequence_number, 41);
        assert_eq!(packet.header.timestamp, 90_000);
        assert_eq!(packet.payload, payload);
        eprintln!("bidirectional bridge cell, pinned sender {pinned_sender}, PT 98, sequence 41, ticks 90000");
    }
}

#[test]
fn pinned_main_listener_multiplexes_and_repairs_across_two_inputs() {
    let Some(tools) = c_tools() else { return };
    exercise_main_listener_mux(&tools, None);
}

#[test]
fn native_main_listener_multiplexes_and_repairs_across_two_inputs() {
    let (Some(tools), Some(native)) = (c_tools(), std::env::var_os("RIST_INTEROP_NATIVE_UDP"))
    else {
        return;
    };
    exercise_main_listener_mux(&tools, Some(&PathBuf::from(native)));
}

#[test]
fn pinned_and_native_tools_share_mode_one_and_two_inputs() {
    let (Some(tools), Some(native)) = (c_tools(), std::env::var_os("RIST_INTEROP_NATIVE_UDP"))
    else {
        return;
    };
    let native = PathBuf::from(native);
    let odd_source = DESTINATION_PORT + 1;
    for pinned_sender in [true, false] {
        let reservations = [(); 3].map(|()| loopback_socket());
        let listener = reservations[0].local_addr().unwrap();
        let rtp_input = reservations[1].local_addr().unwrap();
        let udp_input = reservations[2].local_addr().unwrap();
        let raw_sink = loopback_socket();
        let source_sink = loopback_socket();
        let mode_two = format!("rtp://{rtp_input}?multiplex-mode=2&stream-id={SOURCE_PORT}");
        let mode_one = format!("udp://{udp_input}?multiplex-mode=1&stream-id={odd_source}");
        let listen = format!("rist://@{listener}?buffer=125");
        let connect = format!("rist://{listener}?buffer=125");
        let raw_url = format!("udp://{}?multiplex-mode=2", raw_sink.local_addr().unwrap());
        let source_url = format!(
            "rtp://{}?multiplex-mode=1&stream-id={odd_source}",
            source_sink.local_addr().unwrap()
        );
        drop(reservations);

        let (_sender, _receiver) = if pinned_sender {
            (
                start_tool(
                    &tools,
                    "ristsender",
                    &format!("{mode_two},{mode_one}"),
                    &listen,
                ),
                start_process(
                    &native,
                    &["receive", "main", &connect, &raw_url, &source_url],
                ),
            )
        } else {
            (
                start_process(&native, &["send", "main", &mode_two, &mode_one, &listen]),
                start_tool(
                    &tools,
                    "ristreceiver",
                    &connect,
                    &format!("{raw_url},{source_url}"),
                ),
            )
        };
        let source = loopback_socket();
        let rtp = encode_packet(RtpHeader::new_mpegts(12, 90_000, FLOW), &mux_payload(3));
        raw_sink
            .set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        let deadline = Instant::now() + WAIT;
        let mut scratch = [0; 1500];
        loop {
            source.send_to(&rtp, rtp_input).unwrap();
            match raw_sink.recv(&mut scratch) {
                Ok(len) => {
                    assert_eq!(&scratch[..len], rtp);
                    break;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => panic!("could not read mode 2 output: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "mode 2 input did not start, pinned sender {pinned_sender}"
            );
        }

        let udp = mux_payload(4);
        source.send_to(&udp, udp_input).unwrap();
        source_sink.set_read_timeout(Some(WAIT)).unwrap();
        let len = source_sink.recv(&mut scratch).unwrap();
        let packet = RtpPacket::decode(&scratch[..len]).unwrap();
        assert_eq!(packet.header.payload_type, 33);
        assert_eq!(packet.payload, udp);
        eprintln!("shared mode 2 preserved the input RTP datagram and mode 1 selected odd source {odd_source}, pinned sender {pinned_sender}");
    }
}

#[test]
fn pinned_main_sender_duplicates_to_distinct_keyed_peers() {
    let Some(tools) = c_tools() else { return };
    exercise_main_peer_list(&tools, None);
}

#[test]
fn native_main_sender_duplicates_to_distinct_keyed_peers() {
    let (Some(tools), Some(native)) = (c_tools(), std::env::var_os("RIST_INTEROP_NATIVE_UDP"))
    else {
        return;
    };
    exercise_main_peer_list(&tools, Some(&PathBuf::from(native)));
}

#[test]
fn native_main_receiver_bonds_two_passive_urls_from_pinned_sender() {
    let (Some(tools), Some(native)) = (c_tools(), std::env::var_os("RIST_INTEROP_NATIVE_UDP"))
    else {
        return;
    };
    let sink = loopback_socket();
    let listeners = concat!(
        "rist://@127.0.0.1:0?recovery-priority=10&buffer=150,",
        "rist://@127.0.0.1:0?recovery-priority=1"
    );
    let (_receiver, [first, second]) = start_bonded_receiver(Path::new(&native), listeners, &sink);
    let reserved_input = loopback_socket();
    let input = reserved_input.local_addr().unwrap();
    let outbound = format!("rist://{first}?weight=0,rist://{second}?weight=0");
    let (_sender, connected) = start_observed_c_sender(&tools, reserved_input, &outbound);
    wait_for_tool_line(&connected, "both pinned sender peers connected", |line| {
        line.ends_with("peer connected count is 2").then_some(())
    });
    assert_bonded_rtp_output(input, &sink, [91, 92, 93]);
}

#[test]
fn native_main_receiver_bonds_active_and_mixed_keyed_urls_from_pinned_sender() {
    let (Some(tools), Some(native)) = (c_tools(), std::env::var_os("RIST_INTEROP_NATIVE_UDP"))
    else {
        return;
    };
    exercise_active_receive_bond(&tools, Some(Path::new(&native)));
}

#[test]
fn pinned_main_receiver_bonds_active_and_mixed_keyed_urls_from_pinned_sender() {
    let Some(tools) = c_tools() else { return };
    exercise_active_receive_bond(&tools, None);
}

fn exercise_active_receive_bond(tools: &Path, native: Option<&Path>) {
    for mixed in [false, true] {
        let sink = loopback_socket();
        let reserved_sender = [loopback_socket(), loopback_socket()];
        let [first_peer, second_peer] =
            std::array::from_fn(|index| reserved_sender[index].local_addr().unwrap());
        let reserved_active = [loopback_socket(), loopback_socket()];
        let [first_local, second_local] =
            std::array::from_fn(|index| reserved_active[index].local_addr().unwrap());
        let first_port = first_local.port();
        let second_port = second_local.port();
        let first = format!(
            "rist://{first_peer}?local-port={first_port}&miface=127.0.0.1&recovery-priority=10&buffer=150&aes-type=128&secret=adapter-lane-a"
        );
        let second = if mixed {
            format!(
                "rist://@{second_local}?recovery-priority=1&buffer=150&aes-type=128&secret=adapter-lane-b"
            )
        } else {
            format!(
                "rist://{second_peer}?local-port={second_port}&miface=127.0.0.1&recovery-priority=1&buffer=150&aes-type=128&secret=adapter-lane-b"
            )
        };
        let urls = format!("{first},{second}");
        drop(reserved_active);
        let _receiver = if let Some(binary) = native {
            let (receiver, bound) = start_bonded_receiver(binary, &urls, &sink);
            assert_eq!(bound, [first_local, second_local]);
            receiver
        } else {
            start_tool(tools, "ristreceiver", &urls, &bonded_output_url(&sink))
        };
        let first =
            format!("rist://@{first_peer}?weight=0&buffer=150&aes-type=128&secret=adapter-lane-a");
        let second = if mixed {
            format!("rist://{second_local}?weight=0&buffer=150&aes-type=128&secret=adapter-lane-b")
        } else {
            format!("rist://@{second_peer}?weight=0&buffer=150&aes-type=128&secret=adapter-lane-b")
        };
        let outbound = format!("{first},{second}");
        let reserved_input = loopback_socket();
        let input = reserved_input.local_addr().unwrap();
        drop(reserved_sender);
        let (_sender, lines) = start_observed_c_sender(tools, reserved_input, &outbound);
        let active_count = if mixed { 1 } else { 2 };
        let mut observed_sources = [None, None];
        let sender_listeners = &[first_peer, second_peer][..active_count];
        let mut both_connected = false;
        wait_for_tool_line(
            &lines,
            "both pinned sender peers connected and caller source addresses observed",
            |line| {
                if let Some((source, listener)) = line
                    .split_once("auth,")
                    .and_then(|(_, addresses)| addresses.split_once(','))
                {
                    let listener = listener.parse::<SocketAddr>().unwrap();
                    if let Some(index) = sender_listeners.iter().position(|addr| *addr == listener)
                    {
                        observed_sources[index] = Some(source.parse::<SocketAddr>().unwrap());
                    }
                }
                both_connected |= line.ends_with("peer connected count is 2");
                (both_connected && observed_sources[..active_count].iter().all(Option::is_some))
                    .then_some(())
            },
        );
        if native.is_some() {
            assert_eq!(observed_sources[0], Some(first_local));
            if !mixed {
                assert_eq!(observed_sources[1], Some(second_local));
            }
        }
        assert_ne!(
            observed_sources[0].unwrap(),
            observed_sources[1].unwrap_or(second_local)
        );
        eprintln!(
            "Main CLI receive bond native={}, mixed={mixed}, requested binds {first_local} and {second_local}, caller sources {observed_sources:?}",
            native.is_some()
        );
        assert_bonded_rtp_output(input, &sink, [101, 102, 103]);
    }
}

fn start_bonded_receiver(native: &Path, urls: &str, sink: &UdpSocket) -> (Tool, [SocketAddr; 2]) {
    let output = bonded_output_url(sink);
    let mut receiver = Tool(
        Command::new(native)
            .args(["receive", "main", urls, &output])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let ready = tool_lines(receiver.0.stdout.take().unwrap());
    let read_address = || {
        wait_for_tool_line(&ready, "native receiver bind address", |line| {
            line.strip_prefix("RIST receiver ")
                .map(|addr| addr.parse::<SocketAddr>().unwrap())
        })
    };
    let addresses = [read_address(), read_address()];
    assert_ne!(addresses[0], addresses[1]);
    (receiver, addresses)
}

fn start_observed_c_sender(
    tools: &Path,
    reserved_input: UdpSocket,
    outbound: &str,
) -> (Tool, mpsc::Receiver<String>) {
    let input = reserved_input.local_addr().unwrap();
    let input_url = format!("rtp://{input}?rtp-sequence=1&rtp-timestamp=1");
    drop(reserved_input);
    let mut sender = Tool(
        Command::new(tools.join("ristsender"))
            .args([
                "-p", "1", "-i", &input_url, "-o", outbound, "-S", "0", "-v", "6",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let connected = tool_lines(sender.0.stderr.take().unwrap());
    (sender, connected)
}

fn assert_bonded_rtp_output(input: SocketAddr, sink: &UdpSocket, sequences: [u16; 3]) {
    sink.set_read_timeout(Some(WAIT)).unwrap();
    let source = loopback_socket();
    let mut output_ssrc = None;
    let mut scratch = [0; 1500];
    for (marker, sequence) in sequences.into_iter().enumerate() {
        let payload = mux_payload(marker as u8);
        let ticks = 90_000 + 1_800 * marker as u32;
        let bytes = encode_packet(RtpHeader::new_mpegts(sequence, ticks, FLOW), &payload);
        source.send_to(&bytes, input).unwrap();
        let (len, _) = sink.recv_from(&mut scratch).expect("bonded RTP output");
        let packet = RtpPacket::decode(&scratch[..len]).unwrap();
        assert_eq!(packet.payload, payload);
        assert_eq!(packet.header.sequence_number, sequence);
        assert_eq!(packet.header.payload_type, 98);
        assert_eq!(
            *output_ssrc.get_or_insert(packet.header.ssrc),
            packet.header.ssrc
        );
        eprintln!(
            "Main receive bond delivered sequence {sequence} once on SSRC {}",
            packet.header.ssrc
        );
    }
    sink.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let error = sink
        .recv_from(&mut scratch)
        .expect_err("the bonded receiver repeated an RTP output packet");
    assert!(matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
}

fn bonded_output_url(sink: &UdpSocket) -> String {
    format!(
        "rtp://{}?rtp-sequence=1&rtp-ptype=98",
        sink.local_addr().unwrap()
    )
}

fn tool_lines(pipe: impl io::Read + Send + 'static) -> mpsc::Receiver<String> {
    let (send, lines) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(pipe).lines().map_while(Result::ok) {
            eprintln!("{line}");
            if send.send(line).is_err() {
                break;
            }
        }
    });
    lines
}

fn wait_for_tool_line<T>(
    lines: &mpsc::Receiver<String>,
    context: &str,
    mut parse: impl FnMut(&str) -> Option<T>,
) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        let line = lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|error| panic!("did not see {context}: {error}"));
        if let Some(value) = parse(&line) {
            return value;
        }
    }
}

fn exercise_main_peer_list(tools: &Path, native_sender: Option<&Path>) {
    let reserved_input = loopback_socket();
    let input = reserved_input.local_addr().unwrap();
    let input_url = format!("rtp://{input}?rtp-sequence=1&rtp-timestamp=1");
    let configured = [
        (
            VirtualPorts {
                src: 32_769,
                dst: SOURCE_PORT,
            },
            "adapter-lane-a",
        ),
        (
            VirtualPorts {
                src: 32_770,
                dst: DESTINATION_PORT,
            },
            "adapter-lane-b",
        ),
    ];
    let [mut first, mut second] = configured.map(|(_, secret)| {
        NativeReceiver::bind_url(
            NativeProfile::Main,
            &format!("rist://@127.0.0.1:0?aes-type=128&secret={secret}&buffer=150"),
        )
        .unwrap()
        .into_ordered(16, Duration::from_millis(25))
    });
    let outbound = [&first, &second]
        .into_iter()
        .zip(configured)
        .map(|(receiver, (ports, secret))| {
            let addr = receiver.receiver().local_addr().unwrap();
            let destination = ports.dst;
            format!(
                "rist://{addr}?weight=0&virt-dst-port={destination}&aes-type=128&secret={secret}"
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    drop(reserved_input);
    let _sender = match native_sender {
        Some(binary) => start_process(binary, &["send", "main", &input_url, &outbound]),
        None => start_tool(tools, "ristsender", &input_url, &outbound),
    };

    let source = loopback_socket();
    let implementation = if native_sender.is_some() {
        "native"
    } else {
        "pinned C"
    };
    let mut wire_ssrc = None;
    for sequence in [41, 42] {
        let payload = mux_payload(sequence as u8);
        let packet = encode_packet(RtpHeader::new_mpegts(sequence, 90_000, 0x8060), &payload);
        let deadline = Instant::now() + WAIT;
        let mut next_attempt = Instant::now();
        let mut seen = [None, None];
        let mut scratch = [0; 1500];
        while seen.iter().any(Option::is_none) {
            let now = Instant::now();
            if now >= next_attempt {
                source.send_to(&packet, input).unwrap();
                next_attempt = now + Duration::from_millis(20);
            }
            for (index, (receiver, peer_ssrc)) in [&mut first, &mut second]
                .into_iter()
                .zip(&mut seen)
                .enumerate()
            {
                if let Some(block) = read_keyed_peer(receiver, &mut scratch) {
                    assert_eq!(block.payload.payload, payload);
                    assert_eq!(block.metadata.wire_sequence, u32::from(sequence));
                    assert_eq!(block.metadata.sequence, u64::from(sequence));
                    let ports = block.metadata.virtual_ports.unwrap();
                    assert_eq!(ports, configured[index].0);
                    assert_eq!(block.metadata.timestamp.value, 1 << 32);
                    let ssrc = block.metadata.wire_ssrc;
                    *peer_ssrc = Some(ssrc);
                    eprintln!(
                        "{implementation} Main peer {index}, SSRC {ssrc}, sequence {sequence}, ports {}:{}",
                        ports.src, ports.dst
                    );
                }
                receiver.receiver_mut().poll_rtcp().unwrap();
            }
            assert!(
                Instant::now() < deadline,
                "encrypted RTP duplicate did not reach both Main peers"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let [first, second] = seen.map(Option::unwrap);
        assert_eq!(first, second);
        assert_eq!(*wire_ssrc.get_or_insert(first), first);
    }
}

fn read_keyed_peer(
    receiver: &mut OrderedReceiver,
    scratch: &mut [u8],
) -> Option<rist::pure::ReceivedBlock> {
    match receiver.recv_block(scratch) {
        Ok(block) => block,
        Err(rist::pure::Error::Io(error))
            if matches!(
                error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<rist_core::Error>()),
                Some(rist_core::Error::ClearPacketWithPsk)
            ) =>
        {
            None
        }
        Err(error) => panic!("could not receive encrypted Main duplicate: {error:?}"),
    }
}

fn exercise_main_listener_mux(tools: &Path, native_sender: Option<&Path>) {
    let odd_source_a = SOURCE_PORT + 1;
    let reserved_listener = loopback_socket();
    let reserved_a = loopback_socket();
    let reserved_b = loopback_socket();
    let listener = reserved_listener.local_addr().unwrap();
    let a = reserved_a.local_addr().unwrap();
    let b = reserved_b.local_addr().unwrap();
    let sink_a = loopback_socket();
    let sink_b = loopback_socket();
    sink_a.set_nonblocking(true).unwrap();
    sink_b.set_nonblocking(true).unwrap();
    let mut link = MuxLoopback::new(listener);
    let input_a = format!("rtp://{a}?rtp-sequence=0&multiplex-mode=1&stream-id={odd_source_a}");
    let input_b = format!("rtp://{b}?rtp-sequence=0&multiplex-mode=1&stream-id={DESTINATION_PORT}");
    let listener_url = format!("rist://@{listener}?buffer=350&rtt-min=5&rtt-max=50");
    let receiver_url = format!(
        "rist://{}?buffer=350&rtt-min=5&rtt-max=50",
        link.socket.local_addr().unwrap()
    );
    let outputs = format!(
        "rtp://{}?stream-id={odd_source_a}&multiplex-mode=1&rtp-sequence=1,\
         rtp://{}?stream-id={DESTINATION_PORT}&multiplex-mode=1&rtp-sequence=1",
        sink_a.local_addr().unwrap(),
        sink_b.local_addr().unwrap()
    );

    drop((reserved_listener, reserved_a, reserved_b));
    let _sender = match native_sender {
        Some(binary) => start_process(binary, &["send", "main", &input_b, &input_a, &listener_url]),
        None => start_tool(
            tools,
            "ristsender",
            &format!("{input_b},{input_a}"),
            &listener_url,
        ),
    };
    let _receiver = start_tool(tools, "ristreceiver", &receiver_url, &outputs);

    let source = loopback_socket();
    let deadline = Instant::now() + WAIT;
    let mut next_warmup = Instant::now();
    loop {
        let now = Instant::now();
        if now >= next_warmup {
            send_mux_marker(&source, a, WARMUP_A);
            next_warmup = now + Duration::from_millis(20);
        }
        link.poll();
        if let Some((marker, _sequence)) = mux_output(&sink_a) {
            assert_eq!(marker, WARMUP_A);
            break;
        }
        assert!(now < deadline, "multiplexed source A did not start");
        thread::sleep(Duration::from_millis(1));
    }

    send_mux_marker(&source, a, MISSING_A);
    let dropped = link.wait_until("loss of A", |link| link.dropped);
    assert_eq!(dropped.source_port, odd_source_a);
    assert_eq!(dropped.destination_port, DESTINATION_PORT);
    send_mux_marker(&source, b, FOLLOWING_B);
    let following = link.wait_until("new media B", |link| link.following);
    assert_eq!(following.source_port, DESTINATION_PORT);
    assert_eq!(following.destination_port, dropped.destination_port);
    assert_eq!(following.sequence, dropped.sequence.wrapping_add(1));
    assert_eq!(following.ssrc, dropped.ssrc);
    let repaired = link.wait_until("marked repair of A", |link| link.repaired);
    assert_eq!(repaired.source_port, odd_source_a);
    assert_eq!(repaired.destination_port, dropped.destination_port);
    assert_eq!(repaired.sequence, dropped.sequence);
    assert_eq!(repaired.ssrc, dropped.ssrc | 1);
    assert!(
        link.nack_seen,
        "receiver did not request the missing A sequence"
    );

    let mut emitted_a = None;
    let mut emitted_b = None;
    link.wait_until("both selected RTP outputs", |_| {
        while let Some((marker, sequence)) = mux_output(&sink_a) {
            match marker {
                WARMUP_A => {}
                MISSING_A => emitted_a = Some(sequence),
                _ => panic!("source B reached output A"),
            }
        }
        while let Some((marker, sequence)) = mux_output(&sink_b) {
            assert_eq!(marker, FOLLOWING_B, "source A reached output B");
            emitted_b = Some(sequence);
        }
        emitted_a.zip(emitted_b)
    });
    assert_eq!(emitted_a, Some(dropped.sequence));
    assert_eq!(emitted_b, Some(following.sequence));
    eprintln!(
        "Main listener native={}, loss {dropped:?}, following {following:?}, repair {repaired:?}",
        native_sender.is_some()
    );
}

fn send_mux_marker(source: &UdpSocket, destination: SocketAddr, marker: u8) {
    let bytes = encode_packet(
        RtpHeader::new_mpegts(100, 90_000, FLOW),
        &mux_payload(marker),
    );
    source.send_to(&bytes, destination).unwrap();
}

fn mux_payload(marker: u8) -> [u8; 188] {
    let mut payload = [0x47; 188];
    payload[1] = marker;
    payload
}

fn mux_output(socket: &UdpSocket) -> Option<(u8, u16)> {
    let mut scratch = [0; 1500];
    match socket.recv_from(&mut scratch) {
        Ok((len, _)) => {
            let packet = RtpPacket::decode(&scratch[..len]).unwrap();
            assert_eq!(packet.header.payload_type, 33);
            let marker = packet.payload[1];
            assert_eq!(packet.payload, mux_payload(marker));
            Some((marker, packet.header.sequence_number))
        }
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
        Err(error) => panic!("failed to read multiplexed RTP output: {error}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MuxMedia {
    sequence: u16,
    ssrc: u32,
    source_port: u16,
    destination_port: u16,
}

struct MuxLoopback {
    socket: UdpSocket,
    sender: SocketAddr,
    receiver: Option<SocketAddr>,
    dropped: Option<MuxMedia>,
    following: Option<MuxMedia>,
    repaired: Option<MuxMedia>,
    nack_seen: bool,
}

impl MuxLoopback {
    fn new(sender: SocketAddr) -> Self {
        let socket = loopback_socket();
        socket.set_nonblocking(true).unwrap();
        Self {
            socket,
            sender,
            receiver: None,
            dropped: None,
            following: None,
            repaired: None,
            nack_seen: false,
        }
    }

    fn wait_until<T>(&mut self, context: &str, mut ready: impl FnMut(&Self) -> Option<T>) -> T {
        let deadline = Instant::now() + WAIT;
        loop {
            self.poll();
            if let Some(result) = ready(self) {
                return result;
            }
            assert!(Instant::now() < deadline, "did not see {context}");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn poll(&mut self) {
        let mut scratch = [0; 1500];
        while let Some((len, from)) = self.receive(&mut scratch) {
            let bytes = &scratch[..len];
            if from == self.sender {
                if self.forward_media(bytes) {
                    if let Some(receiver) = self.receiver {
                        self.socket.send_to(bytes, receiver).unwrap();
                    }
                }
            } else {
                assert_eq!(*self.receiver.get_or_insert(from), from);
                if let (Some(dropped), Ok(control)) = (self.dropped, ReducedPacket::decode(bytes)) {
                    if let Ok(nacks) = decode_nacks_from_compound(control.payload) {
                        self.nack_seen |= nacks.contains(&u32::from(dropped.sequence));
                    }
                }
                self.socket.send_to(bytes, self.sender).unwrap();
            }
        }
    }

    fn receive(&self, scratch: &mut [u8]) -> Option<(usize, SocketAddr)> {
        match self.socket.recv_from(scratch) {
            Ok(read) => Some(read),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
            Err(error) => panic!("failed to read loopback RIST: {error}"),
        }
    }

    fn forward_media(&mut self, bytes: &[u8]) -> bool {
        let Ok(reduced) = ReducedPacket::decode(bytes) else {
            return true;
        };
        let Ok(rtp) = RtpPacket::decode(reduced.payload) else {
            return true;
        };
        if rtp.payload.len() != 188 || rtp.payload[0] != 0x47 {
            return true;
        }
        let media = MuxMedia {
            sequence: rtp.header.sequence_number,
            ssrc: rtp.header.ssrc,
            source_port: reduced.reduced.src_port,
            destination_port: reduced.reduced.dst_port,
        };
        match rtp.payload[1] {
            MISSING_A if media.ssrc & 1 == 0 => {
                assert_eq!(*self.dropped.get_or_insert(media), media);
                return false;
            }
            MISSING_A => {
                self.repaired.get_or_insert(media);
            }
            FOLLOWING_B => {
                self.following.get_or_insert(media);
            }
            _ => {}
        }
        true
    }
}

fn c_tools() -> Option<PathBuf> {
    std::env::var_os("RIST_INTEROP")?;
    std::env::var_os("RIST_INTEROP_C_TOOLS").map(PathBuf::from)
}

fn start_tool(directory: &Path, binary: &str, input: &str, output: &str) -> Tool {
    start_process(
        &directory.join(binary),
        &["-p", "1", "-i", input, "-o", output, "-S", "0", "-v", "4"],
    )
}

fn start_process(path: &Path, args: &[&str]) -> Tool {
    let child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap_or_else(|error| panic!("could not start {}: {error}", path.display()));
    Tool(child)
}

struct Tool(Child);

impl Drop for Tool {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn loopback_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

fn unused_udp_addr() -> SocketAddr {
    loopback_socket().local_addr().unwrap()
}
