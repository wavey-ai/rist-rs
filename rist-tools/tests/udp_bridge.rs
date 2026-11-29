#![cfg(feature = "native-bridge")]

use rist_core::advanced::{advanced_rtp_timestamp, AdvancedHeader};
use rist_core::packet::gre::{decode_main_packet, MainPacket};
use rist_core::packet::rtcp::decode_nacks_from_compound;
use rist_core::packet::rtp::{RtpHeader, RtpPacket};
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, PskKey, SimpleSenderCore};
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);
const RIST_FLOW: u32 = 0x1122_3344;
const RTP_SOURCE_PORT: u16 = 4200;
const RTP_DEST_PORT: u16 = 4600;
const UDP_DEST_PORT: u16 = 4800;

#[test]
fn main_bridge_transfers_rtp_metadata_and_filters_multiple_outputs() {
    let preserved = socket();
    let renumbered = socket();
    let stripped = socket();
    let raw = socket();
    let wrong_source = socket();
    let wrong_destination = socket();
    for denied in [&wrong_source, &wrong_destination] {
        denied.set_nonblocking(true).unwrap();
    }
    let mut receiver_args = vec![
        "receive".to_owned(),
        "main".to_owned(),
        "rist://@127.0.0.1:0?buffer=100".to_owned(),
    ];
    // Put the negative routes first, so receipt on a positive route also
    // proves its block has already passed both negative filters.
    receiver_args.extend([
        output("rtp", &wrong_source, RTP_SOURCE_PORT, "&multiplex-mode=1"),
        output("udp", &wrong_destination, RTP_SOURCE_PORT, ""),
        output(
            "rtp",
            &preserved,
            RTP_DEST_PORT,
            "&multiplex-mode=1&rtp-sequence=1&rtp-ptype=97",
        ),
        output("rtp", &renumbered, RTP_DEST_PORT, ""),
        output("udp", &stripped, RTP_DEST_PORT, ""),
        output("udp", &raw, UDP_DEST_PORT, ""),
    ]);
    let mut receiver = Bridge::spawn("receiver", &receiver_args);
    let target = receiver.ready_addr("RIST receiver ");
    let rtp_reservation = socket();
    let udp_reservation = socket();
    let args = [
        "send".into(),
        "main".into(),
        input(
            "rtp",
            &rtp_reservation,
            RTP_DEST_PORT,
            "&multiplex-mode=1&rtp-timestamp=1&rtp-sequence=1",
        ),
        input("udp", &udp_reservation, UDP_DEST_PORT, ""),
        format!("rist://{target}"),
    ];
    drop((rtp_reservation, udp_reservation));
    let mut sender = Bridge::spawn("caller", &args);
    let rtp_input = sender.ready_addr("UDP input ");
    let udp_input = sender.ready_addr("UDP input ");

    let input = socket();
    let frames = [
        (u16::MAX - 1, 90_001, 90_000),
        (u16::MAX, 93_601, 93_599),
        (0, 97_201, 97_199),
    ];
    for (index, (sequence, timestamp, _)) in frames.into_iter().enumerate() {
        let mut payload = [0x47; 188];
        payload[1] = index as u8;
        let mut header = RtpHeader::new_mpegts(sequence, timestamp, 0x4060_8020);
        header.payload_type = 110;
        header.csrc_count = 1;
        header.extension = true;
        header.padding = true;
        let mut packet = Vec::new();
        header.encode(&mut packet);
        packet.extend_from_slice(&[0, 0, 0, 126]);
        packet.extend_from_slice(&[0xbe, 0xde, 0, 1, 0, 0, 0, 0]);
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(&[0, 0, 3]);
        input.send_to(&packet, rtp_input).unwrap();
        input
            .send_to(&[b'U', b'D', b'P', index as u8], udp_input)
            .unwrap();
    }

    let mut scratch = [0; 1500];
    for (index, (sequence, _, expected_timestamp)) in frames.into_iter().enumerate() {
        let mut expected_payload = [0x47; 188];
        expected_payload[1] = index as u8;
        assert_eq!(
            read(&raw, &mut scratch, "plain UDP input"),
            [b'U', b'D', b'P', index as u8]
        );
        assert_eq!(
            read(&stripped, &mut scratch, "stripped RTP input"),
            expected_payload
        );
        // The pinned tool floors both timestamp conversions. The Main wire
        // conversion introduces a second floor unless its RTP phase is exact.
        for (sink, payload_type, expected_sequence) in
            [(&preserved, 97, sequence), (&renumbered, 33, index as u16)]
        {
            let datagram = read(sink, &mut scratch, "RTP output");
            let packet = RtpPacket::decode(datagram).unwrap();
            assert_eq!(packet.header.sequence_number, expected_sequence);
            assert_eq!(packet.header.ssrc, RIST_FLOW);
            assert_eq!(packet.header.payload_type, payload_type);
            assert_eq!(packet.header.timestamp, expected_timestamp);
            assert_eq!(packet.payload, expected_payload);
        }
    }
    for denied in [&wrong_source, &wrong_destination] {
        assert_eq!(
            denied.recv(&mut scratch).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    receiver.assert_running();
    sender.assert_running();
}

#[test]
fn main_bridge_mixes_listening_and_calling_peers_with_shared_inputs() {
    const FIRST: u16 = 4600;
    const SECOND: u16 = 4800;
    let called_sink = socket();
    let mut called_receiver = Bridge::spawn(
        "called receiver",
        &[
            "receive".into(),
            "main".into(),
            "rist://@127.0.0.1:0?buffer=100".into(),
            output("udp", &called_sink, FIRST, ""),
        ],
    );
    let target = called_receiver.ready_addr("RIST receiver ");
    let rtp_reservation = socket();
    let udp_reservation = socket();
    let args = [
        "send".into(),
        "main".into(),
        input("rtp", &rtp_reservation, FIRST, "&multiplex-mode=1"),
        input("udp", &udp_reservation, SECOND, "&multiplex-mode=1"),
        format!("rist://{target}?buffer=100&virt-dst-port=5002,rist://@127.0.0.1:0?buffer=100&virt-dst-port=5000"),
    ];
    drop((rtp_reservation, udp_reservation));
    let mut sender = Bridge::spawn("shared sender", &args);
    let rtp_input = sender.ready_addr("UDP input ");
    let udp_input = sender.ready_addr("UDP input ");
    let listen = sender.ready_addr("RIST sender ");
    let rtp_sink = socket();
    let udp_sink = socket();
    let destination_sink = socket();
    let mut receiver = Bridge::spawn(
        "receiver",
        &[
            "receive".into(),
            "main".into(),
            format!("rist://{listen}?buffer=100&keepalive-interval=25"),
            output("rtp", &rtp_sink, FIRST, "&multiplex-mode=1&rtp-sequence=1"),
            output("rtp", &udp_sink, SECOND, "&multiplex-mode=1&rtp-sequence=1"),
            output("udp", &destination_sink, FIRST, ""),
        ],
    );
    receiver.ready_addr("RIST receiver ");

    let source = socket();
    let mut buf = [0; 1500];
    udp_sink
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let deadline = Instant::now() + WAIT;
    let previous_sequence = loop {
        source.send_to(b"warmup", udp_input).unwrap();
        match udp_sink.recv(&mut buf) {
            Ok(len) => {
                let packet = RtpPacket::decode(&buf[..len]).unwrap();
                assert_eq!(packet.payload, b"warmup");
                break packet.header.sequence_number;
            }
            Err(error)
                if Instant::now() < deadline
                    && matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
            Err(error) => panic!("waiting for the shared listener handshake: {error}"),
        }
    };
    assert_eq!(
        read(&destination_sink, &mut buf, "warmup destination"),
        b"warmup"
    );
    udp_sink.set_read_timeout(Some(WAIT)).unwrap();

    let mut datagram = Vec::new();
    RtpHeader::new_mpegts(542, 90_001, 0x4060_8020).encode(&mut datagram);
    datagram.extend_from_slice(b"first input");
    source.send_to(&datagram, rtp_input).unwrap();
    let packet = RtpPacket::decode(read(&rtp_sink, &mut buf, "first input's RTP output")).unwrap();
    assert_eq!(packet.payload, b"first input");
    assert_eq!(packet.header.ssrc, RIST_FLOW);
    let first_sequence = packet.header.sequence_number;
    assert!(first_sequence.wrapping_sub(previous_sequence) < 32);
    source.send_to(b"second input", udp_input).unwrap();
    loop {
        let packet =
            RtpPacket::decode(read(&udp_sink, &mut buf, "second input's RTP output")).unwrap();
        if packet.payload != b"warmup" {
            assert_eq!(packet.payload, b"second input");
            assert_eq!(packet.header.ssrc, RIST_FLOW);
            assert_eq!(
                packet.header.sequence_number,
                first_sequence.wrapping_add(1)
            );
            break;
        }
    }
    for sink in [&destination_sink, &called_sink] {
        for expected in [b"first input".as_slice(), b"second input"] {
            loop {
                let actual = read(sink, &mut buf, "shared virtual destination");
                if actual != b"warmup" {
                    assert_eq!(actual, expected);
                    break;
                }
            }
        }
    }
    sender.assert_running();
    receiver.assert_running();
    called_receiver.assert_running();
}

#[test]
fn main_bridge_replicates_to_two_calling_peers_using_distinct_keys_and_bindings() {
    const DESTINATION: u16 = 5600;
    let settings = [("parer-to-amber", 5700), ("parer-to-blue", 5800)];
    let sinks = [socket(), socket()];
    let local_reservations = [socket(), socket()];
    let mut receivers = Vec::new();
    let mut peers = Vec::new();
    let mut local_ports = Vec::new();
    for ((secret, src), (sink, local)) in settings
        .into_iter()
        .zip(sinks.iter().zip(&local_reservations))
    {
        let key = format!("secret={secret}&aes-type=128&buffer=100");
        let mut receiver = Bridge::spawn(
            "PSK receiver",
            &[
                "receive".into(),
                "main".into(),
                format!("rist://@127.0.0.1:0?{key}"),
                output("rtp", sink, src, "&multiplex-mode=1&rtp-sequence=1"),
            ],
        );
        let remote = receiver.ready_addr("RIST receiver ");
        let local_port = local.local_addr().unwrap().port();
        local_ports.push(local_port);
        peers.push(format!(
            "rist://{remote}?{key}&weight=0&virt-src-port={src}&local-port={local_port}"
        ));
        receivers.push(receiver);
    }
    let ingress = socket();
    let args = [
        "send".into(),
        "main".into(),
        input("rtp", &ingress, DESTINATION, "&rtp-sequence=1"),
        peers.join(","),
    ];
    drop((ingress, local_reservations));
    let mut sender = Bridge::spawn("multi-peer caller", &args);
    let target = sender.ready_addr("UDP input ");
    for port in local_ports {
        assert_eq!(sender.ready_addr("RIST sender ").port(), port);
    }
    let mut bytes = Vec::new();
    RtpHeader::new_mpegts(42, 90_000, 0x4050_6070).encode(&mut bytes);
    bytes.extend_from_slice(b"same original on both paths");
    socket().send_to(&bytes, target).unwrap();
    let mut scratch = [0; 1500];
    for sink in &sinks {
        let packet = RtpPacket::decode(read(sink, &mut scratch, "replicated original")).unwrap();
        assert_eq!(packet.payload, b"same original on both paths");
        assert_eq!(packet.header.sequence_number, 42);
        assert_eq!(packet.header.ssrc, RIST_FLOW);
    }
    for receiver in &mut receivers {
        receiver.assert_running();
    }
    sender.assert_running();
}

#[test]
fn simple_bridge_shares_one_listener_flow_across_inputs() {
    let reservations = [socket(), socket()];
    let args = [
        "send".into(),
        "simple".into(),
        input("udp", &reservations[0], 5500, "&multiplex-mode=1"),
        input("udp", &reservations[1], 5600, "&multiplex-mode=1"),
        "rist://@127.0.0.1:0?buffer=40".into(),
    ];
    drop(reservations);
    let mut sender = Bridge::spawn("Simple shared sender", &args);
    let inputs = [
        sender.ready_addr("UDP input "),
        sender.ready_addr("UDP input "),
    ];
    let address = sender.ready_addr("RIST sender ");
    let sink = socket();
    let mut receiver = Bridge::spawn(
        "Simple caller",
        &[
            "receive".into(),
            "simple".into(),
            format!("rist://{address}?buffer=40&keepalive-interval=50"),
            output("rtp", &sink, 0, "&rtp-sequence=1"),
        ],
    );
    receiver.ready_addr("RIST receiver ");
    let source = socket();
    let mut scratch = [0; 1500];
    sink.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let deadline = Instant::now() + WAIT;
    let mut received = [None; 2];
    while received.iter().any(Option::is_none) {
        assert!(
            Instant::now() < deadline,
            "no media from one or both Simple inputs"
        );
        for (index, input) in inputs.iter().enumerate() {
            source.send_to(&[b'S', index as u8], input).unwrap();
        }
        match sink.recv(&mut scratch) {
            Ok(length) => {
                let packet = RtpPacket::decode(&scratch[..length]).unwrap();
                assert_eq!(packet.payload[0], b'S');
                assert_eq!(packet.header.ssrc, RIST_FLOW);
                received[usize::from(packet.payload[1])] = Some(packet.header.sequence_number);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("receiving Simple bridge media: {error}"),
        }
    }
    assert_ne!(received[0], received[1]);
    sender.assert_running();
    receiver.assert_running();
}

#[test]
fn main_bridge_serves_two_receivers_on_one_listener_url() {
    let reserved_input = socket();
    let args = [
        "send".into(),
        "main".into(),
        input("udp", &reserved_input, 4500, ""),
        "rist://@127.0.0.1:0?buffer=60&weight=0".into(),
    ];
    drop(reserved_input);
    let mut sender = Bridge::spawn("one listener", &args);
    let input_addr = sender.ready_addr("UDP input ");
    let listener = sender.ready_addr("RIST sender ");
    let sinks = [socket(), socket()];
    let mut receivers = [0, 1].map(|index| {
        let sink = &sinks[index];
        sink.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut process = Bridge::spawn(
            "receiver client",
            &[
                "receive".into(),
                "main".into(),
                format!("rist://{listener}?buffer=60&keepalive-interval=25"),
                output("rtp", sink, 4500, "&rtp-sequence=1"),
            ],
        );
        process.ready_addr("RIST receiver ");
        process
    });
    let source = socket();
    let mut buffer = [0; 1500];
    let mut warmed = [false; 2];
    let deadline = Instant::now() + WAIT;
    while warmed.contains(&false) {
        assert!(Instant::now() < deadline, "both callers must receive media");
        source.send_to(b"warmup", input_addr).unwrap();
        for (index, sink) in sinks.iter().enumerate() {
            match sink.recv(&mut buffer) {
                Ok(length) => {
                    assert_eq!(
                        RtpPacket::decode(&buffer[..length]).unwrap().payload,
                        b"warmup"
                    );
                    warmed[index] = true;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("waiting for a listener child: {error}"),
            }
        }
    }
    source
        .send_to(b"both receive the same packet", input_addr)
        .unwrap();
    let headers = [0, 1].map(|index| {
        let sink = &sinks[index];
        sink.set_read_timeout(Some(WAIT)).unwrap();
        loop {
            let packet =
                RtpPacket::decode(read(sink, &mut buffer, "shared listener media")).unwrap();
            if packet.payload != b"warmup" {
                assert_eq!(packet.payload, b"both receive the same packet");
                break packet.header;
            }
        }
    });
    assert_eq!(headers[0], headers[1]);
    for receiver in &mut receivers {
        receiver.assert_running();
    }
    sender.assert_running();
}

#[test]
fn main_receiver_deduplicates_and_routes_repairs_to_the_configured_listener() {
    const KEYS: [&[u8]; 2] = [b"first-listener", b"second-listener"];
    const MISSING: u32 = 21;
    let sink = socket();
    let (mut bridge, listeners) = start_bonded_receiver(
        "main",
        concat!(
            "rist://@127.0.0.1:0?timing-mode=1&buffer=240&secret=first-listener&recovery-priority=1,",
            "rist://@127.0.0.1:0?buffer=300&secret=second-listener&recovery-priority=10",
        ),
        &[output("udp", &sink, 0, "")],
    );
    let wire = socket();
    let mut senders = KEYS.map(|key| {
        let mut sender =
            MainSenderCore::new(RIST_FLOW, 16).with_tx_key(PskKey::new(128, key).unwrap());
        sender.set_next_rtp_sequence(MISSING - 1);
        sender
    });
    let now = Instant::now();
    let timestamp = ntp_now();
    let first = senders[0].send_payload(b"first", timestamp, now);
    senders[1].send_payload(b"first", timestamp, now);
    for sender in &mut senders {
        assert_eq!(
            sender.send_payload(b"missing", timestamp, now).rtp_sequence,
            MISSING
        );
    }
    wire.send_to(&first.bytes, listeners[0]).unwrap();
    assert_payload(&sink, b"first");
    for (listener, sender) in listeners.into_iter().zip(&mut senders) {
        let after = sender.send_payload(b"after gap", timestamp, now);
        wire.send_to(&after.bytes, listener).unwrap();
    }
    let deadline = Instant::now() + WAIT;
    let mut keys = KEYS.map(|key| PskKey::receiver(128, key).unwrap());
    let mut scratch = [0; 1500];
    loop {
        assert!(
            Instant::now() < deadline,
            "receiver never requested sequence 21"
        );
        let (length, from) = wire.recv_from(&mut scratch).unwrap();
        let peer = listeners
            .iter()
            .position(|listener| *listener == from)
            .unwrap();
        let MainPacket::Reduced(packet) =
            decode_main_packet(&scratch[..length], Some(&mut keys[peer])).unwrap()
        else {
            continue;
        };
        if decode_nacks_from_compound(&packet.payload)
            .unwrap()
            .contains(&MISSING)
        {
            assert_eq!(from, listeners[1], "higher recovery priority owns the NACK");
            let mut repairs = senders[peer].retransmit_advanced(&[MISSING], Instant::now());
            let repair = repairs.pop().unwrap();
            wire.send_to(&repair.bytes, from).unwrap();
            break;
        }
    }
    assert_payload(&sink, b"missing");
    assert_payload(&sink, b"after gap");
    let final_packet = senders[0].send_payload(b"final", ntp_now(), Instant::now());
    wire.send_to(&final_packet.bytes, listeners[0]).unwrap();
    assert_payload(&sink, b"final");
    bridge.assert_running();
}

#[test]
fn advanced_receiver_applies_each_listeners_implicit_destination() {
    let outputs = [socket(), socket()];
    let (mut bridge, listeners) = start_bonded_receiver(
        "advanced",
        concat!(
            "rist://@127.0.0.1:0?buffer=80&virt-dst-port=4600,",
            "rist://@127.0.0.1:0?buffer=80&virt-dst-port=4800",
        ),
        &[
            output("udp", &outputs[0], 4600, ""),
            output("udp", &outputs[1], 4800, ""),
        ],
    );
    let wire = socket();
    let mut main = MainSenderCore::new(RIST_FLOW, 16);
    let report = main.build_sender_report(ntp_now());
    let mut bytes = Vec::new();
    for (index, target) in listeners.into_iter().enumerate() {
        wire.send_to(&report.bytes, target).unwrap();
        AdvancedHeader::direct(index as u32, advanced_rtp_timestamp(ntp_now()), RIST_FLOW)
            .encode(&[0x47, index as u8], &mut bytes)
            .unwrap();
        wire.send_to(&bytes, target).unwrap();
        bytes.clear();
    }
    for (index, sink) in outputs.into_iter().enumerate() {
        assert_payload(&sink, &[0x47, index as u8]);
    }
    bridge.assert_running();
}

#[test]
fn simple_receiver_shares_one_sequence_queue_across_listener_pairs() {
    let sink = socket();
    let (mut bridge, listeners) = start_bonded_receiver(
        "simple",
        "rist://@127.0.0.1:0?buffer=80,rist://@127.0.0.1:0",
        &[output("udp", &sink, 0, "")],
    );
    let wire = socket();
    let mut sender = SimpleSenderCore::new(RIST_FLOW, 16);
    let first = sender.send_payload(b"duplicate", ntp_now(), Instant::now());
    let next = sender.send_payload(b"only on the second listener", ntp_now(), Instant::now());
    for listener in listeners {
        wire.send_to(&first.bytes, listener).unwrap();
    }
    wire.send_to(&next.bytes, listeners[1]).unwrap();
    assert_payload(&sink, b"duplicate");
    assert_payload(&sink, b"only on the second listener");
    bridge.assert_running();
}

#[test]
fn simple_receiver_caller_and_listener_share_one_flow() {
    let mut contributor =
        rist_mio::SimpleMioSender::listen("127.0.0.1:0".parse().unwrap(), RIST_FLOW, 16).unwrap();
    let remote = contributor.local_addr().unwrap();
    let sink = socket();
    let urls = format!(
        "rist://{remote}?miface=127.0.0.1&buffer=80&keepalive-interval=30&recovery-priority=5,\
         rist://@127.0.0.1:0?buffer=100&recovery-priority=1"
    );
    let (mut bridge, addresses) = start_bonded_receiver(
        "simple",
        &urls,
        &[output("rtp", &sink, 0, "&rtp-sequence=1")],
    );
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + WAIT;
    while contributor.peer_addr().is_none() {
        contributor
            .try_recv_feedback_and_retransmit(&mut scratch)
            .unwrap();
        assert!(
            Instant::now() < deadline,
            "active Simple path did not initiate RTCP"
        );
        thread::sleep(Duration::from_millis(4));
    }
    assert_eq!(contributor.peer_addr(), Some(addresses[0]));
    let wire = socket();
    let mut media = SimpleSenderCore::new(RIST_FLOW, 16);
    let now = Instant::now();
    let timestamp = ntp_now();
    let foreign = media.send_payload_with_sequence(41, b"foreign", timestamp, now);
    wire.send_to(&foreign.bytes, addresses[0]).unwrap();
    contributor
        .send_payload_block_with_rtp_sequence(b"active", timestamp, timestamp, now, Some(41))
        .unwrap();
    assert_rtp_output(&sink, &mut scratch, 41, b"active");
    for (sequence, payload) in [(41, b"active".as_slice()), (42, b"passive")] {
        let packet = media.send_payload_with_sequence(sequence, payload, timestamp, now);
        wire.send_to(&packet.bytes, addresses[1]).unwrap();
    }
    assert_rtp_output(&sink, &mut scratch, 42, b"passive");
    bridge.assert_running();
}

fn assert_rtp_output(socket: &UdpSocket, scratch: &mut [u8], sequence: u16, expected: &[u8]) {
    let packet = RtpPacket::decode(read(socket, scratch, "bonded RTP output")).unwrap();
    assert_eq!(packet.header.ssrc, RIST_FLOW);
    assert_eq!(packet.header.sequence_number, sequence);
    assert_eq!(packet.payload, expected);
}

#[test]
fn receiver_bond_rejects_conflicting_shared_and_unsupported_path_options() {
    let builder = rist::pure::Receiver::builder(rist::pure::Profile::Main);
    let listen = "rist://@127.0.0.1:0";
    let conflict = builder.clone().bonded_listener_urls(&[
        "rist://@127.0.0.1:0?buffer=80",
        "rist://@127.0.0.1:0?buffer-max=120",
    ]);
    assert!(
        matches!(conflict, Err(error) if error.to_string().contains("shared option buffer-max"))
    );
    assert!(matches!(
        builder
            .clone()
            .bonded_listener_urls(&[listen, "rist://127.0.0.1:8000"]),
        Err(rist::pure::Error::ExpectedListenUrl)
    ));
    assert!(matches!(
        builder
            .clone()
            .bonded_listener_urls(&[listen, "rist://@239.1.2.3:8000"]),
        Err(rist::pure::Error::InvalidMulticastConfig(_))
    ));
    let bound = "rist://@127.0.0.1:8000";
    assert!(
        matches!(builder.bonded_listener_urls(&[bound, bound]), Err(error) if error.to_string().contains("duplicate receiver listener"))
    );
}

#[test]
fn configured_receive_bond_keeps_source_and_arrival_timing_per_socket() {
    use rist::pure::{Receiver, TimingMode};

    let builder = rist::pure::Receiver::builder(rist::pure::Profile::Main);
    let caller = "rist://127.0.0.1:9000?buffer=200&secret=caller&timing-mode=1";
    let listener = "rist://@127.0.0.1:0?buffer=320&secret=listener&timing-mode=0";
    let Receiver::Main(receiver) = builder
        .clone()
        .bonded_receive_urls(&[caller, listener])
        .unwrap()
        .bind()
        .unwrap()
    else {
        panic!("expected Main receiver");
    };
    let addresses = receiver.listener_addrs().unwrap();
    assert_eq!(
        receiver.path_playout_mode(addresses[0]),
        Some(TimingMode::Arrival)
    );
    assert_eq!(
        receiver.path_playout_mode(addresses[1]),
        Some(TimingMode::Source)
    );
    let Receiver::Main(mixed_rtc) = builder
        .clone()
        .bonded_receive_urls(&[
            caller,
            "rist://@127.0.0.1:0?buffer=320&secret=listener&timing-mode=rtc",
        ])
        .unwrap()
        .bind()
        .unwrap()
    else {
        panic!("expected mixed Main receiver")
    };
    let addresses = mixed_rtc.listener_addrs().unwrap();
    assert_eq!(
        mixed_rtc.path_playout_mode(addresses[1]),
        Some(TimingMode::Rtc)
    );
    assert!(builder
        .bonded_receive_urls(&[caller, "rist://127.0.0.1:0"])
        .is_err());
}

fn start_bonded_receiver(
    profile: &str,
    urls: &str,
    outputs: &[String],
) -> (Bridge, [SocketAddr; 2]) {
    let mut args = vec!["receive".into(), profile.into(), urls.into()];
    args.extend_from_slice(outputs);
    let mut bridge = Bridge::spawn("bonded receiver", &args);
    let listeners = [(); 2].map(|_| bridge.ready_addr("RIST receiver "));
    assert_ne!(listeners[0], listeners[1]);
    assert!(listeners.iter().all(|address| address.port() != 0));
    (bridge, listeners)
}

fn assert_payload(socket: &UdpSocket, expected: &[u8]) {
    let mut scratch = [0; 1500];
    assert_eq!(
        read(socket, &mut scratch, "bonded receiver payload"),
        expected
    );
}

fn input(scheme: &str, socket: &UdpSocket, stream_id: u16, options: &str) -> String {
    format!(
        "{scheme}://@{}?stream-id={stream_id}{options}",
        socket.local_addr().unwrap()
    )
}

fn output(scheme: &str, socket: &UdpSocket, stream_id: u16, options: &str) -> String {
    format!(
        "{scheme}://{}?stream-id={stream_id}{options}",
        socket.local_addr().unwrap()
    )
}

fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

fn read<'a>(socket: &UdpSocket, scratch: &'a mut [u8], name: &str) -> &'a [u8] {
    let length = socket
        .recv(scratch)
        .unwrap_or_else(|error| panic!("waiting for {name}: {error}"));
    &scratch[..length]
}

struct Bridge {
    child: Child,
    label: String,
    lines: Receiver<io::Result<String>>,
    reader: Option<JoinHandle<()>>,
}

impl Bridge {
    fn spawn(label: &str, args: &[String]) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_rist-udp"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("starting {label} bridge: {error}"));
        let (send, lines) = mpsc::channel();
        let mut bridge = Self {
            child,
            label: label.to_owned(),
            lines,
            reader: None,
        };
        let stdout = bridge.child.stdout.take().expect("piped CLI stdout");
        bridge.reader = Some(thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if send.send(line).is_err() {
                    break;
                }
            }
        }));
        bridge
    }

    fn ready_addr(&mut self, prefix: &str) -> SocketAddr {
        let deadline = Instant::now() + WAIT;
        loop {
            match self
                .lines
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(Ok(line)) => {
                    if let Some(address) = line.strip_prefix(prefix) {
                        return address.parse().unwrap_or_else(|error| {
                            panic!(
                                "invalid {} readiness address {address:?}: {error}",
                                self.label
                            )
                        });
                    }
                }
                error => panic!(
                    "{} bridge never printed {prefix:?}, stdout {error:?}, child {:?}",
                    self.label,
                    self.child.try_wait()
                ),
            }
        }
    }

    fn assert_running(&mut self) {
        let status = self.child.try_wait().unwrap();
        assert!(
            status.is_none(),
            "{} bridge exited with {status:?}",
            self.label
        );
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None) | Err(_)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
