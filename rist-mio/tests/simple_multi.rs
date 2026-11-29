use mio::{Events, Interest, Poll, Token};
use rist_core::{
    packet::rtcp::{
        decode_compound, decode_nacks_from_compound, encode_echo, encode_empty_receiver_report,
        encode_sdes_cname, encode_sender_report, Echo, EchoKind, NackMode, RtcpPacket,
        SenderReport,
    },
    packet::rtp::{encode_packet, RtpHeader, RtpPacket},
    time::ntp_now,
    MergeMode, OutboundPacket, ReceivedPayload, RecoveryConfig, RecoveryTuning, SplitMode,
};
use rist_mio::{
    MainMioPeerNetwork, NetworkInterface, ReceiverPlayoutConfig, SimpleMioMultiSender,
    SimpleMioReceiver, SimpleReceiverBondPathConfig, WireOrderInput, WireReceivePath,
};
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn payload(receiver: &mut SimpleMioReceiver) -> (SocketAddr, ReceivedPayload) {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut buf = [0u8; 1500];
    loop {
        if let Some(packet) = receiver.try_recv_payload(&mut buf).unwrap() {
            return packet;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Simple media"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn feedback(sender: &mut SimpleMioMultiSender, poll: &mut Poll) -> Vec<OutboundPacket> {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut buf = [0u8; 1500];
    let mut events = Events::with_capacity(4);
    loop {
        poll.poll(&mut events, Some(Duration::from_millis(10)))
            .unwrap();
        assert!(events.iter().all(|event| event.token() == Token(7)));
        if let Some(repairs) = sender.try_recv_feedback_and_retransmit(&mut buf).unwrap() {
            if !repairs.is_empty() {
                return repairs;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for per-peer feedback"
        );
    }
}

fn paired_source() -> (UdpSocket, UdpSocket) {
    for _ in 0..64 {
        let rtp = UdpSocket::bind(loopback()).unwrap();
        let mut mate = rtp.local_addr().unwrap();
        if mate.port() % 2 == 0 {
            mate.set_port(mate.port() + 1);
            if let Ok(rtcp) = UdpSocket::bind(mate) {
                rtcp.set_nonblocking(true).unwrap();
                return (rtp, rtcp);
            }
        }
    }
    panic!("could not bind consecutive even/odd UDP sources");
}

fn send_rtp(source: &UdpSocket, target: SocketAddr, sequence: u16, ssrc: u32, bytes: &[u8]) {
    let rtp = encode_packet(RtpHeader::new_mpegts(sequence, 3600, ssrc), bytes);
    source.send_to(&rtp, target).unwrap();
}

#[test]
fn simple_listener_keeps_recovery_and_feedback_separate_by_source_and_ssrc() {
    let flow = 42;
    let other_flow = 84;
    let mut receiver =
        SimpleMioReceiver::bind(loopback(), flow, "independent", NackMode::Range).unwrap();
    receiver.set_recovery_config(
        RecoveryConfig {
            reorder_buffer: Duration::from_millis(2),
            ..RecoveryConfig::default()
        },
        Default::default(),
    );
    receiver.set_recovery_tuning(RecoveryTuning::librist_like());
    let local = receiver.local_addr().unwrap();
    let (a, a_control) = paired_source();
    let (b, b_control) = paired_source();
    for (source, ssrc, sequence) in [
        (&a, flow, 0),
        (&b, flow, 0),
        (&a, other_flow, 0),
        (&a, flow, 2),
        (&b, flow, 3),
        (&a, other_flow, 2),
    ] {
        send_rtp(source, local, sequence, ssrc, b"media");
        let (remote, packet) = payload(&mut receiver);
        assert_eq!(remote, source.local_addr().unwrap());
        assert_eq!(packet.sequence, u32::from(sequence));
        assert!(!packet.duplicate);
    }
    assert!(receiver.next_timeout().is_some());
    receiver
        .poll_rtcp_and_send(Instant::now() + Duration::from_millis(30), ntp_now())
        .unwrap();

    let requested = |control: &UdpSocket, expected_count: usize| {
        let mut result = Vec::new();
        let mut buf = [0; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let len = match control.recv_from(&mut buf) {
                Ok((len, _)) => len,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if result.len() >= expected_count || Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                    continue;
                }
                Err(error) => panic!("RTCP receive failed: {error}"),
            };
            let packets = decode_compound(&buf[..len]).unwrap();
            let ssrc = packets.iter().find_map(|packet| match packet {
                RtcpPacket::ReceiverReport(report) => Some(report.recv_ssrc),
                _ => None,
            });
            if let Some(ssrc) = ssrc {
                result.extend(
                    decode_nacks_from_compound(&buf[..len])
                        .unwrap()
                        .into_iter()
                        .map(|sequence| (ssrc, sequence)),
                );
            }
        }
        result.sort_unstable();
        result
    };
    assert_eq!(requested(&a_control, 2), vec![(flow, 1), (other_flow, 1)]);
    assert_eq!(requested(&b_control, 2), vec![(flow, 1), (flow, 2)]);

    send_rtp(&a, local, 1, flow | 1, b"A repair");
    assert!(payload(&mut receiver).1.recovered);
    let a_stats = receiver
        .path_flow_stats(local, a.local_addr().unwrap(), flow)
        .unwrap();
    let b_stats = receiver
        .path_flow_stats(local, b.local_addr().unwrap(), flow)
        .unwrap();
    assert_eq!(a_stats.recovered_packets, 1);
    assert_eq!(b_stats.recovered_packets, 0);
}

#[test]
fn simple_listener_rtc_reports_before_media_match_the_consecutive_source() {
    let flow = 42;
    let mut receiver = SimpleMioReceiver::bind(loopback(), flow, "rtc", NackMode::Range).unwrap();
    receiver.set_playout_config(Some(ReceiverPlayoutConfig {
        mode: rist_core::TimingMode::Rtc,
        buffer: Duration::from_millis(100),
    }));
    let local = receiver.local_addr().unwrap();
    let control = receiver.rtcp_local_addr().unwrap();
    let (a, a_control) = paired_source();
    let (b, b_control) = paired_source();
    let report_at = |rtp_timestamp| SenderReport {
        ssrc: flow,
        ntp_timestamp: ntp_now(),
        rtp_timestamp,
        sender_packets: 0,
        sender_bytes: 0,
    };
    let a_report = report_at(3_600);
    let b_report = report_at(9_000);
    let mut wire = Vec::new();
    for (sender, report) in [(&a_control, a_report), (&b_control, b_report)] {
        wire.clear();
        encode_sender_report(report, &mut wire);
        sender.send_to(&wire, control).unwrap();
    }
    let mut buf = [0; 1500];
    let until = Instant::now() + Duration::from_secs(1);
    for _ in 0..2 {
        while receiver
            .try_recv_rtcp_and_respond(&mut buf)
            .unwrap()
            .is_none()
        {
            assert!(Instant::now() < until, "sender report did not arrive");
            thread::yield_now();
        }
    }
    assert!(
        receiver.next_timeout().is_none(),
        "reports alone open no media state"
    );
    for (source, report) in [(&a, a_report), (&b, b_report)] {
        send_rtp(source, local, 0, flow, b"media");
        loop {
            if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buf).unwrap() {
                assert_eq!(input.path.remote, source.local_addr().unwrap());
                assert_eq!(input.sender_report, Some(report));
                assert!(!input.payload.duplicate);
                break;
            }
            assert!(Instant::now() < until, "ordered media did not arrive");
            thread::yield_now();
        }
    }
}

#[test]
fn simple_explicit_control_uses_only_the_named_tuple_for_rtc_and_nacks() {
    let flow = 42;
    for role in ["listener", "caller", "bond", "bonded-listener"] {
        let (unrelated, media) = paired_source();
        let rtp = media.local_addr().unwrap();
        assert_eq!(rtp.port() % 2, 1);
        let control = UdpSocket::bind(loopback()).unwrap();
        let rtcp = control.local_addr().unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        unrelated.set_nonblocking(true).unwrap();
        let mut receiver = if role == "caller" {
            SimpleMioReceiver::connect_with_rtcp(
                loopback(),
                rtp,
                rtcp,
                flow,
                "rtc",
                NackMode::Range,
            )
            .unwrap()
        } else {
            let mut receiver =
                SimpleMioReceiver::bind(loopback(), flow, "rtc", NackMode::Range).unwrap();
            receiver.configure_source_rtcp(rtp, rtcp).unwrap();
            if role == "bond" {
                receiver.add_bonded_peer(rtp, 3).unwrap();
                receiver.add_bonded_peer(rtp, 4).unwrap();
            } else if role == "bonded-listener" {
                receiver.add_bonded_listener(loopback(), 1).unwrap();
            } else {
                assert_eq!(
                    receiver
                        .configure_source_rtcp(unrelated.local_addr().unwrap(), rtcp)
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::InvalidInput
                );
            }
            receiver
        };
        receiver.set_playout_config(Some(ReceiverPlayoutConfig {
            mode: rist_core::TimingMode::Rtc,
            buffer: Duration::from_millis(100),
        }));
        let local = receiver.local_addr().unwrap();
        let local_rtcp = receiver.rtcp_local_addr().unwrap();
        let mut poll = Poll::new().unwrap();
        poll.registry()
            .register(&mut receiver, Token(6), Interest::READABLE)
            .unwrap();
        let mut events = Events::with_capacity(4);
        let report = SenderReport {
            ssrc: flow,
            ntp_timestamp: ntp_now(),
            rtp_timestamp: 3600,
            sender_packets: 0,
            sender_bytes: 0,
        };
        let mut wire = Vec::new();
        encode_sender_report(
            SenderReport {
                ntp_timestamp: report.ntp_timestamp - 1,
                ..report
            },
            &mut wire,
        );
        unrelated.send_to(&wire, local_rtcp).unwrap();
        let mut buf = [0; 1500];
        poll.poll(&mut events, Some(Duration::from_secs(1)))
            .unwrap();
        assert!(
            !events.is_empty(),
            "{role} did not receive the foreign report"
        );
        receiver.try_recv_rtcp_and_respond(&mut buf).unwrap();
        send_rtp(&media, local, 0, flow, b"unassociated");
        poll.poll(&mut events, Some(Duration::from_secs(1)))
            .unwrap();
        assert!(
            !events.is_empty(),
            "{role} did not receive the unassociated packet"
        );
        assert!(
            receiver
                .try_recv_payload_for_ordering(&mut buf)
                .unwrap()
                .is_none(),
            "{role} accepted a foreign report"
        );

        wire.clear();
        encode_sender_report(report, &mut wire);
        control.send_to(&wire, local_rtcp).unwrap();
        let until = Instant::now() + Duration::from_secs(1);
        while receiver
            .try_recv_rtcp_and_respond(&mut buf)
            .unwrap()
            .is_none()
        {
            assert!(Instant::now() < until, "{role} did not receive the report");
            thread::yield_now();
        }
        for seq in [0, 2] {
            send_rtp(&media, local, seq, flow, b"associated");
            loop {
                if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buf).unwrap() {
                    assert_eq!(input.sender_report, Some(report));
                    assert_eq!(input.payload.payload, b"associated", "{role}");
                    assert_eq!(input.payload.sequence, u32::from(seq));
                    break;
                }
                assert!(Instant::now() < until, "{role} did not receive RTC media");
                thread::yield_now();
            }
        }
        receiver.send_feedback_to(rtp).unwrap();
        let (len, from) = control.recv_from(&mut buf).unwrap();
        assert_eq!(from, local_rtcp);
        assert_eq!(decode_nacks_from_compound(&buf[..len]).unwrap(), [1]);
        assert_eq!(
            unrelated.recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn simple_listener_infers_nonadjacent_control_until_an_equal_ssrc_makes_it_ambiguous() {
    let flow = 42;
    let mut receiver =
        SimpleMioReceiver::bind(loopback(), flow, "nonadjacent", NackMode::Range).unwrap();
    let local = receiver.local_addr().unwrap();
    let control = receiver.rtcp_local_addr().unwrap();
    let (a, a_control) = paired_source();
    let independent = UdpSocket::bind(loopback()).unwrap();
    independent
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut report = Vec::new();
    encode_sender_report(
        SenderReport {
            ssrc: flow,
            ntp_timestamp: ntp_now(),
            rtp_timestamp: 3_600,
            sender_packets: 0,
            sender_bytes: 0,
        },
        &mut report,
    );
    independent.send_to(&report, control).unwrap();
    let mut buf = [0; 1500];
    let until = Instant::now() + Duration::from_secs(1);
    while receiver
        .try_recv_rtcp_and_respond(&mut buf)
        .unwrap()
        .is_none()
    {
        assert!(Instant::now() < until, "sender report did not arrive");
        thread::yield_now();
    }
    send_rtp(&a, local, 0, flow, b"A");
    assert_eq!(payload(&mut receiver).0, a.local_addr().unwrap());
    send_rtp(&a, local, 2, flow, b"A");
    assert_eq!(payload(&mut receiver).1.newly_missing, vec![1]);
    receiver.send_feedback_to(a.local_addr().unwrap()).unwrap();
    let (len, from) = independent.recv_from(&mut buf).unwrap();
    assert_eq!(from, control);
    assert_eq!(decode_nacks_from_compound(&buf[..len]).unwrap(), vec![1]);

    // A second sender can use the same SSRC and IP. Its media invalidates
    // the earlier inference, without resetting A's open gap.
    let (b, _b_control) = paired_source();
    send_rtp(&b, local, 0, flow, b"B");
    assert_eq!(payload(&mut receiver).0, b.local_addr().unwrap());
    receiver.send_feedback_to(a.local_addr().unwrap()).unwrap();
    loop {
        match a_control.recv_from(&mut buf) {
            Ok((len, from)) => {
                assert_eq!(from, control);
                assert_eq!(decode_nacks_from_compound(&buf[..len]).unwrap(), vec![1]);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < until,
                    "feedback never returned to the canonical port"
                );
                thread::yield_now();
            }
            Err(error) => panic!("cannot read feedback: {error}"),
        }
    }
}

fn receive_nacks(socket: &UdpSocket) -> Vec<u32> {
    let mut result = Vec::new();
    let mut buf = [0; 1500];
    while let Ok((len, _)) = socket.recv_from(&mut buf) {
        result.extend(decode_nacks_from_compound(&buf[..len]).unwrap());
    }
    result
}

fn wait_for_nack(socket: &UdpSocket, sequence: u32) -> Vec<u32> {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut nacks = Vec::new();
    loop {
        nacks.extend(receive_nacks(socket));
        if nacks.contains(&sequence) || Instant::now() >= deadline {
            return nacks;
        }
        thread::yield_now();
    }
}

fn control_addr(mut rtp: SocketAddr) -> SocketAddr {
    rtp.set_port(rtp.port() + 1);
    rtp
}

fn wait_for_control(socket: &UdpSocket, matches: impl Fn(&[u8]) -> bool) -> SocketAddr {
    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match socket.recv_from(&mut buf) {
            Ok((len, source)) if matches(&buf[..len]) => return source,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => thread::yield_now(),
            Err(error) => panic!("{error}"),
        }
        assert!(Instant::now() < deadline, "control datagram did not arrive");
    }
}

fn wait_for_nack_from(socket: &UdpSocket, sequence: u32) -> SocketAddr {
    wait_for_control(socket, |packet| {
        decode_nacks_from_compound(packet)
            .unwrap()
            .contains(&sequence)
    })
}

fn send_echo_response(socket: &UdpSocket, receiver: &mut SimpleMioReceiver, rtt_ms: u64) {
    let mut bytes = Vec::new();
    let ntp_timestamp = ntp_now() - ((rtt_ms << 32) / 1_000);
    encode_echo(
        Echo {
            ssrc: 2,
            ntp_timestamp,
            kind: EchoKind::Response { delay: 0 },
        },
        &mut bytes,
    );
    socket
        .send_to(&bytes, receiver.rtcp_local_addr().unwrap())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut buf = [0; 1500];
    while receiver
        .try_recv_rtcp_and_respond(&mut buf)
        .unwrap()
        .is_none()
    {
        assert!(
            Instant::now() < deadline,
            "RTCP did not reach the configured receiver"
        );
        thread::yield_now();
    }
}

#[test]
fn simple_receive_bond_deduplicates_and_routes_nacks_by_priority_then_rtt() {
    let flow = 2;
    let (rtp_a, rtcp_a) = paired_source();
    let (rtp_b, rtcp_b) = paired_source();
    let (unbonded, _) = paired_source();
    let a = rtp_a.local_addr().unwrap();
    let b = rtp_b.local_addr().unwrap();
    let mut rx = SimpleMioReceiver::bind(loopback(), flow, "receiver", NackMode::Range).unwrap();
    let target = rx.local_addr().unwrap();
    let recovery = RecoveryConfig {
        reorder_buffer: Duration::from_millis(2),
        ..RecoveryConfig::default()
    };
    rx.set_recovery_config(recovery, Default::default());
    rx.set_recovery_tuning(RecoveryTuning::librist_like());
    rx.add_bonded_peer(a, 0).unwrap();
    rx.add_bonded_peer(b, 5).unwrap();

    for (source, sequence) in [(&rtp_a, 100), (&rtp_b, 101)] {
        send_rtp(source, target, sequence, flow, b"media");
        assert_eq!(payload(&mut rx).1.sequence, u32::from(sequence));
    }
    send_rtp(&rtp_b, target, 100, flow, b"media");
    assert!(payload(&mut rx).1.duplicate);
    send_echo_response(&rtcp_a, &mut rx, 3);
    send_echo_response(&rtcp_b, &mut rx, 90);
    assert!(
        rx.bonded_peer_stats(a).unwrap().rtt_micros.unwrap()
            < rx.bonded_peer_stats(b).unwrap().rtt_micros.unwrap()
    );

    send_rtp(&rtp_a, target, 103, flow, b"gap follows");
    let missing = payload(&mut rx).1.newly_missing;
    assert!(missing.contains(&102));
    let first_poll = Instant::now() + Duration::from_millis(10);
    rx.poll_rtcp_and_send(first_poll, ntp_now()).unwrap();
    assert!(wait_for_nack(&rtcp_b, 102).contains(&102));
    assert!(!receive_nacks(&rtcp_a).contains(&102));

    send_rtp(&rtp_a, target, 102, flow | 1, b"repair from other leg");
    assert!(payload(&mut rx).1.recovered);
    assert!(!rx.missing_sequences().contains(&102));

    rx.add_bonded_peer(b, 0).unwrap();
    send_rtp(&rtp_b, target, 105, flow, b"another gap");
    assert!(payload(&mut rx).1.newly_missing.contains(&104));
    rx.poll_rtcp_and_send(first_poll + Duration::from_millis(20), ntp_now())
        .unwrap();
    let nacks_a = wait_for_nack(&rtcp_a, 104);
    let nacks_b = receive_nacks(&rtcp_b);
    assert!(
        nacks_a.contains(&104) && !nacks_b.contains(&104),
        "second NACK on low RTT leg: {nacks_a:?}, {nacks_b:?}, {:?}",
        rx.bonded_flow_stats(flow)
    );

    let shared_before = rx.bonded_flow_stats(flow).unwrap();
    send_rtp(&unbonded, target, 2000, flow, b"ordinary source");
    assert!(!payload(&mut rx).1.duplicate);
    assert_eq!(rx.bonded_flow_stats(flow).unwrap(), shared_before);
    send_rtp(&rtp_b, target, 106, flow, b"bond continues");
    assert!(payload(&mut rx).1.newly_missing.is_empty());
}

#[test]
fn simple_receive_bond_merges_halves_arriving_on_different_legs() {
    let flow = 2;
    let (rtp_a, _rtcp_a) = paired_source();
    let (rtp_b, _rtcp_b) = paired_source();
    let mut rx = SimpleMioReceiver::bind(loopback(), flow, "receiver", NackMode::Range).unwrap();
    let target = rx.local_addr().unwrap();
    rx.add_bonded_peer(rtp_a.local_addr().unwrap(), 0).unwrap();
    rx.add_bonded_peer(rtp_b.local_addr().unwrap(), 0).unwrap();
    rx.set_merge_mode(MergeMode::Pairs, Duration::from_secs(1));
    send_rtp(&rtp_a, target, 100, flow, b"left");
    send_rtp(&rtp_b, target, 101, flow, b"right");
    let merged = payload(&mut rx).1;
    assert_eq!(merged.sequence, 50);
    assert_eq!(merged.payload, b"leftright");
}

#[test]
fn simple_bonded_listeners_share_recovery_with_the_same_remote_on_each_pair() {
    let flow = 2;
    let mut receiver = SimpleMioReceiver::bind(loopback(), flow, "bond", NackMode::Range).unwrap();
    let first = receiver.local_addr().unwrap();
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut receiver, Token(9), Interest::READABLE)
        .unwrap();
    let second = receiver.add_bonded_listener(loopback(), 6).unwrap();
    assert_eq!(receiver.add_bonded_listener(first, 1).unwrap(), first);
    assert_eq!(receiver.listener_addrs().unwrap(), [first, second]);
    receiver.set_recovery_config(
        RecoveryConfig {
            reorder_buffer: Duration::from_millis(2),
            ..RecoveryConfig::default()
        },
        Default::default(),
    );
    receiver.set_recovery_tuning(RecoveryTuning::librist_like());

    let (remote_rtp, remote_rtcp) = paired_source();
    let remote = remote_rtp.local_addr().unwrap();
    send_rtp(&remote_rtp, first, 100, flow, b"first");
    assert_eq!(payload(&mut receiver).1.sequence, 100);
    send_rtp(&remote_rtp, second, 101, flow, b"second");
    let mut events = Events::with_capacity(8);
    poll.poll(&mut events, Some(Duration::from_secs(1)))
        .unwrap();
    assert!(events
        .iter()
        .any(|event| event.token() == Token(9) && event.is_readable()));
    assert_eq!(payload(&mut receiver).1.sequence, 101);
    send_rtp(&remote_rtp, second, 100, flow, b"first duplicate");
    assert!(payload(&mut receiver).1.duplicate);
    assert_eq!(
        receiver
            .bonded_listener_peer_stats(first, remote)
            .unwrap()
            .unwrap()
            .received_packets,
        1
    );
    assert_eq!(
        receiver
            .path_flow_stats(second, remote, flow)
            .unwrap()
            .received_packets,
        2
    );
    assert!(receiver.path_flow_stats(second, remote, flow + 2).is_none());

    send_rtp(&remote_rtp, first, 103, flow, b"gap");
    assert!(payload(&mut receiver).1.newly_missing.contains(&102));
    receiver
        .poll_rtcp_and_send(Instant::now() + Duration::from_millis(10), ntp_now())
        .unwrap();
    assert_eq!(wait_for_nack_from(&remote_rtcp, 102), control_addr(second));
    send_rtp(&remote_rtp, first, 102, flow | 1, b"repair");
    assert!(payload(&mut receiver).1.recovered);
    assert!(receiver.missing_sequences().is_empty());

    let request_timestamp = ntp_now();
    let mut request = Vec::new();
    encode_echo(
        Echo {
            ssrc: flow,
            ntp_timestamp: request_timestamp,
            kind: EchoKind::Request,
        },
        &mut request,
    );
    remote_rtcp.send_to(&request, control_addr(first)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut buf = [0; 1500];
    while receiver.try_recv_rtcp_and_respond(&mut buf).unwrap() != Some(1) {
        assert!(Instant::now() < deadline, "echo request did not arrive");
        thread::yield_now();
    }
    let from = wait_for_control(&remote_rtcp, |packet| {
        decode_compound(packet).unwrap().iter().any(|packet| {
            matches!(packet,
            RtcpPacket::Echo(Echo { ntp_timestamp, kind: EchoKind::Response { .. }, .. })
                if *ntp_timestamp == request_timestamp)
        })
    });
    assert_eq!(from, control_addr(first));
}

#[test]
fn simple_configured_bonds_start_callers_and_share_recovery_with_other_paths() {
    let flow = 42;
    for all_callers in [false, true] {
        let (first_rtp, wrong_rtcp) = paired_source();
        let first_control = UdpSocket::bind(loopback()).unwrap();
        first_control.set_nonblocking(true).unwrap();
        let (second_rtp, second_control) = paired_source();
        let mut receiver =
            SimpleMioReceiver::bind(loopback(), flow, "default", NackMode::Range).unwrap();
        receiver.set_recovery_tuning(RecoveryTuning::librist_like());
        let first = receiver.local_addr().unwrap();
        let recovery = |millis| {
            Some((
                RecoveryConfig {
                    length_min: Duration::from_millis(millis),
                    length_max: Duration::from_millis(millis),
                    reorder_buffer: Duration::from_millis(2),
                    ..RecoveryConfig::default()
                },
                Default::default(),
            ))
        };
        receiver
            .configure_primary_bond_path(SimpleReceiverBondPathConfig {
                remote: Some(first_rtp.local_addr().unwrap()),
                remote_rtcp: Some(first_control.local_addr().unwrap()),
                recovery_priority: 6,
                recovery: recovery(35),
                cname: Some("first path".into()),
                ..Default::default()
            })
            .unwrap();
        let second = receiver
            .add_bonded_path(
                loopback(),
                SimpleReceiverBondPathConfig {
                    remote: all_callers.then(|| second_rtp.local_addr().unwrap()),
                    recovery_priority: 1,
                    recovery: recovery(105),
                    cname: Some("second path".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(receiver.listener_addrs().unwrap(), [first, second]);
        let now = Instant::now();
        assert!(receiver.next_timeout().is_some_and(|due| due <= now));
        assert!(receiver
            .poll_rtcp_and_send(now, ntp_now())
            .unwrap()
            .is_some());
        let has_cname = |packet: &[u8], expected| {
            decode_compound(packet).unwrap().iter().any(|item| {
            matches!(item, RtcpPacket::SourceDescription { cname, .. } if cname == expected)
        })
        };
        assert_eq!(
            wait_for_control(&first_control, |packet| has_cname(packet, "first path")),
            control_addr(first)
        );
        if all_callers {
            assert_eq!(
                wait_for_control(&second_control, |packet| has_cname(packet, "second path")),
                control_addr(second)
            );
        } else {
            assert_eq!(
                second_control.recv_from(&mut [0; 512]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }

        // An adjacent control port does not override this caller's explicit remote.
        wrong_rtcp
            .send_to(b"foreign control", control_addr(first))
            .unwrap();
        assert_eq!(
            receiver.try_recv_rtcp_and_respond(&mut [0; 1500]).unwrap(),
            None
        );
        second_rtp.send_to(b"foreign media", first).unwrap();
        assert!(receiver.try_recv_payload(&mut [0; 1500]).unwrap().is_none());

        let send_input =
            |receiver: &mut SimpleMioReceiver, source, target, sequence, ssrc| -> WireOrderInput {
                send_rtp(source, target, sequence, ssrc, b"media");
                let deadline = Instant::now() + Duration::from_secs(1);
                loop {
                    if let Some(input) = receiver
                        .try_recv_payload_for_ordering(&mut [0; 1500])
                        .unwrap()
                    {
                        return input;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "receiver did not accept expected media"
                    );
                    thread::yield_now();
                }
            };
        let first_input = send_input(&mut receiver, &first_rtp, first, 100, flow);
        let second_input = send_input(&mut receiver, &second_rtp, second, 101, flow);
        assert!(first_input.path.bonded && second_input.path.bonded);
        assert_eq!(first_input.receive_epoch, second_input.receive_epoch);
        assert_eq!(
            receiver.bonded_playout_buffer(&first_input),
            Some(Duration::from_millis(35))
        );
        assert_eq!(
            receiver.bonded_playout_buffer(&second_input),
            Some(Duration::from_millis(35))
        );
        assert!(
            send_input(&mut receiver, &second_rtp, second, 100, flow)
                .payload
                .duplicate
        );
        let gap = send_input(&mut receiver, &second_rtp, second, 103, flow);
        assert_eq!(gap.payload.newly_missing, [102]);
        receiver
            .poll_rtcp_and_send(Instant::now() + Duration::from_millis(10), ntp_now())
            .unwrap();
        assert_eq!(
            wait_for_control(&first_control, |packet| {
                let requested = decode_nacks_from_compound(packet).unwrap();
                if requested.contains(&102) {
                    assert!(has_cname(packet, "first path"));
                    true
                } else {
                    false
                }
            }),
            control_addr(first)
        );
        assert!(
            send_input(&mut receiver, &first_rtp, first, 102, flow | 1)
                .payload
                .recovered
        );
        assert!(receiver.missing_sequences().is_empty());
    }
}

#[test]
fn simple_bond_path_rtc_matches_reports_without_global_playout() {
    let flow = 42;
    let mut receiver =
        SimpleMioReceiver::bind(loopback(), flow, "path RTC", NackMode::Range).unwrap();
    let local = receiver
        .add_bonded_path(loopback(), SimpleReceiverBondPathConfig::default())
        .unwrap();
    receiver
        .set_path_playout_mode(local, rist_core::TimingMode::Rtc)
        .unwrap();
    assert_eq!(receiver.playout_config(), None);

    let (_unused, media) = paired_source();
    let (_unused, control) = paired_source();
    let mut buffer = [0; 1500];
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut receiver, Token(1), Interest::READABLE)
        .unwrap();
    let mut events = Events::with_capacity(4);
    let wait = Duration::from_secs(2);
    send_rtp(&media, local, 100, flow, b"before report");
    poll.poll(&mut events, Some(wait)).unwrap();
    assert!(
        !events.is_empty(),
        "pre-report RTP did not reach the socket"
    );
    assert!(receiver
        .try_recv_payload_for_ordering(&mut buffer)
        .unwrap()
        .is_none());

    let report = SenderReport {
        ssrc: flow,
        ntp_timestamp: ntp_now(),
        rtp_timestamp: 3600,
        sender_packets: 0,
        sender_bytes: 0,
    };
    let mut packet = Vec::new();
    encode_sender_report(report, &mut packet);
    encode_sdes_cname(flow, "separate control", &mut packet);
    control.send_to(&packet, control_addr(local)).unwrap();
    let deadline = Instant::now() + wait;
    while receiver
        .try_recv_rtcp_and_respond(&mut buffer)
        .unwrap()
        .is_none()
    {
        assert!(Instant::now() < deadline, "sender report did not arrive");
        thread::yield_now();
    }
    send_rtp(&media, local, 101, flow, b"after report");
    let deadline = Instant::now() + wait;
    let input = loop {
        if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buffer).unwrap() {
            break input;
        }
        assert!(Instant::now() < deadline, "path RTC media did not arrive");
        thread::yield_now();
    };
    assert_eq!(input.payload.sequence, 101);
    assert_eq!(input.path.local, local);
    assert_eq!(input.sender_report, Some(report));
    let association = input.sender_report_association.unwrap();
    assert_eq!(association.local, control_addr(local));
    assert_eq!(association.remote, control.local_addr().unwrap());
}

#[test]
fn simple_bonded_listener_discovers_separate_rtcp_source_before_rtp() {
    let flow = 2;
    let (_unneeded_even_port, odd_rtp) = paired_source();
    let (_, independent_rtcp) = paired_source();
    let rtp_peer = odd_rtp.local_addr().unwrap();
    assert_eq!(rtp_peer.port() % 2, 1);
    let mut receiver = SimpleMioReceiver::bind(loopback(), flow, "bond", NackMode::Range).unwrap();
    let second = receiver.add_bonded_listener(loopback(), 1).unwrap();
    receiver.set_playout_config(Some(ReceiverPlayoutConfig {
        mode: rist_core::TimingMode::Rtc,
        buffer: Duration::from_millis(100),
    }));
    receiver.set_recovery_config(
        RecoveryConfig {
            reorder_buffer: Duration::from_millis(2),
            ..RecoveryConfig::default()
        },
        Default::default(),
    );
    receiver.set_recovery_tuning(RecoveryTuning::librist_like());
    let report = SenderReport {
        ssrc: flow,
        ntp_timestamp: ntp_now(),
        rtp_timestamp: 3600,
        sender_packets: 0,
        sender_bytes: 0,
    };
    let mut packet = Vec::new();
    encode_sender_report(report, &mut packet);
    encode_sdes_cname(flow, "separate control", &mut packet);
    independent_rtcp
        .send_to(&packet, control_addr(second))
        .unwrap();
    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(1);
    while receiver
        .try_recv_rtcp_and_respond(&mut buf)
        .unwrap()
        .is_none()
    {
        assert!(Instant::now() < deadline, "sender report did not arrive");
        thread::yield_now();
    }
    send_rtp(&odd_rtp, second, 100, flow, b"media");
    let input = loop {
        if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buf).unwrap() {
            break input;
        }
        assert!(
            Instant::now() < deadline,
            "ordered RTP with a sender report did not arrive"
        );
        thread::yield_now();
    };
    assert_eq!(input.from, rtp_peer);
    assert_eq!(
        input.path,
        WireReceivePath {
            local: second,
            remote: rtp_peer,
            bonded: true,
        }
    );
    assert_eq!(input.ssrc, flow);
    assert_eq!(input.virtual_ports, None);
    assert_eq!(input.advanced_flow_id, None);
    assert_eq!(input.sender_report, Some(report));
    let association = input.sender_report_association.unwrap();
    assert_eq!(association.local, control_addr(second));
    assert_eq!(association.remote, independent_rtcp.local_addr().unwrap());
    assert_ne!(association.revision, 0);
    send_rtp(&odd_rtp, second, 102, flow, b"gap");
    assert!(payload(&mut receiver).1.newly_missing.contains(&101));
    receiver
        .poll_rtcp_and_send(Instant::now() + Duration::from_millis(10), ntp_now())
        .unwrap();
    assert_eq!(
        wait_for_nack_from(&independent_rtcp, 101),
        control_addr(second)
    );
    send_rtp(&odd_rtp, second, 101, flow | 1, b"repair");
    let deadline = Instant::now() + Duration::from_secs(1);
    let repair = loop {
        if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buf).unwrap() {
            break input;
        }
        assert!(Instant::now() < deadline, "RTC repair did not arrive");
        thread::yield_now();
    };
    assert!(repair.payload.recovered);
    assert_eq!(repair.sender_report_association, Some(association));
    assert!(receiver.missing_sequences().is_empty());
}

#[test]
fn simple_rtc_caller_repairs_through_only_the_inferred_control_socket() {
    let flow = 42;
    let (rtp, canonical) = paired_source();
    let (_, control) = paired_source();
    let mut receiver = SimpleMioReceiver::connect(
        loopback(),
        rtp.local_addr().unwrap(),
        flow,
        "caller",
        NackMode::Range,
    )
    .unwrap();
    receiver.set_playout_config(Some(ReceiverPlayoutConfig {
        mode: rist_core::TimingMode::Rtc,
        buffer: Duration::from_millis(100),
    }));
    receiver.set_recovery_config(
        RecoveryConfig {
            reorder_buffer: Duration::from_millis(2),
            ..RecoveryConfig::default()
        },
        Default::default(),
    );
    receiver.set_recovery_tuning(RecoveryTuning::librist_like());
    let target = receiver.local_addr().unwrap();
    let feedback = receiver.rtcp_local_addr().unwrap();
    control
        .send_to(b"invalid from an unproven port", feedback)
        .unwrap();
    let report = SenderReport {
        ssrc: flow,
        ntp_timestamp: ntp_now(),
        rtp_timestamp: 3600,
        sender_packets: 0,
        sender_bytes: 0,
    };
    let mut packet = Vec::new();
    encode_sender_report(report, &mut packet);
    encode_sdes_cname(flow, "separate control", &mut packet);
    control.send_to(&packet, feedback).unwrap();

    let mut scratch = [0; 1500];
    let mut read = |receiver: &mut SimpleMioReceiver| {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(input) = receiver
                .try_recv_payload_for_ordering(&mut scratch)
                .unwrap()
            {
                return input;
            }
            assert!(Instant::now() < deadline, "caller RTC media did not arrive");
            thread::yield_now();
        }
    };
    send_rtp(&rtp, target, 100, flow, b"first");
    let first = read(&mut receiver);
    let association = first.sender_report_association.unwrap();
    assert_eq!(association.local, feedback);
    assert_eq!(association.remote, control.local_addr().unwrap());
    send_rtp(&rtp, target, 102, flow, b"gap");
    assert_eq!(read(&mut receiver).payload.newly_missing, [101]);
    receiver
        .poll_rtcp_and_send(Instant::now() + Duration::from_millis(10), ntp_now())
        .unwrap();
    assert_eq!(wait_for_nack_from(&control, 101), feedback);
    assert_eq!(
        canonical.recv(&mut [0; 1500]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    send_rtp(&rtp, target, 101, flow | 1, b"repair");
    let repair = read(&mut receiver);
    assert!(repair.payload.recovered);
    assert_eq!(repair.sender_report_association, Some(association));
    assert!(receiver.missing_sequences().is_empty());
}

#[test]
fn simple_multi_sender_stripes_split_payload_and_receiver_merges_it() {
    let flow = 2;
    let mut receiver =
        SimpleMioReceiver::bind(loopback(), flow, "receiver", NackMode::Range).unwrap();
    let target = receiver.local_addr().unwrap();
    let mut sender = SimpleMioMultiSender::bind(loopback(), flow, 32).unwrap();
    sender.set_split_mode(SplitMode::Half);
    sender.set_next_sequence(101);
    sender.add_peer(target, 1).unwrap();
    sender
        .add_peer_with_network(
            target,
            1,
            MainMioPeerNetwork {
                local: loopback(),
                interface: NetworkInterface::Default,
                multicast_hop_limit: None,
            },
        )
        .unwrap();
    for index in 0..2 {
        receiver
            .add_bonded_peer(sender.peer_local_addr(index).unwrap().unwrap(), 0)
            .unwrap();
    }
    receiver.set_merge_mode(MergeMode::Pairs, Duration::from_secs(1));

    let mut media = Vec::new();
    let accepted = sender
        .send_payload_with(
            b"leftrght",
            ntp_now(),
            Instant::now(),
            |peer, sequence, bytes| {
                let packet = RtpPacket::decode(bytes).unwrap();
                media.push((
                    peer,
                    sequence,
                    packet.header.timestamp,
                    packet.payload.to_vec(),
                ));
            },
        )
        .unwrap();
    assert_eq!(accepted, 2);
    assert_eq!(media.len(), 2);
    let timestamp = media[0].2;
    assert_eq!(
        media,
        [
            (0, 102, timestamp, b"left".to_vec()),
            (1, 103, timestamp, b"rght".to_vec())
        ]
    );
    let merged = payload(&mut receiver).1;
    assert_eq!(
        (merged.sequence, merged.payload.as_slice()),
        (51, b"leftrght".as_slice())
    );
}

#[test]
fn simple_multi_sender_listeners_weight_each_group_and_fan_out_to_callers() {
    let flow = 2;
    let mut sender = SimpleMioMultiSender::bind(loopback(), flow, 32).unwrap();
    let first = sender.add_listener(loopback(), 2).unwrap();
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut sender, Token(7), Interest::READABLE)
        .unwrap();
    let second = sender.add_listener(loopback(), 1).unwrap();
    assert_eq!(sender.local_addr().unwrap(), first);
    assert_ne!(first, second);
    let mut rtcp = [0; 1500];

    let (even_source, odd_source) = paired_source();
    let mut report = Vec::new();
    encode_empty_receiver_report(flow, &mut report);
    let mut control = first;
    control.set_port(first.port() + 1);
    even_source.send_to(&report, control).unwrap();
    odd_source.send_to(b"malformed-rtcp", control).unwrap();
    let mut stray = Events::with_capacity(4);
    poll.poll(&mut stray, Some(Duration::from_secs(1))).unwrap();
    assert!(stray.iter().any(|event| event.token() == Token(7)));
    sender
        .service(Instant::now(), ntp_now(), &mut rtcp)
        .unwrap();
    let refused = sender
        .send_payload_with(b"early", ntp_now(), Instant::now(), |_, _, _| {})
        .unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::NotConnected);

    let mut callers = [first, first, second].map(|destination| {
        SimpleMioReceiver::connect(loopback(), destination, flow, "reverse", NackMode::Range)
            .unwrap()
    });
    for (index, caller) in callers.iter_mut().enumerate() {
        caller.send_feedback().unwrap().unwrap();
        let mut events = Events::with_capacity(4);
        let deadline = Instant::now() + Duration::from_secs(1);
        while sender.peer_local_addr(index).unwrap().is_none() {
            poll.poll(&mut events, Some(Duration::from_millis(10)))
                .unwrap();
            assert!(events.iter().all(|event| event.token() == Token(7)));
            sender
                .service(Instant::now(), ntp_now(), &mut rtcp)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "listener did not discover receiver {index}"
            );
        }
        let expected = [first, first, second][index];
        assert_eq!(sender.peer_local_addr(index).unwrap(), Some(expected));
        assert_eq!(
            sender.peer_rtcp_local_addr(index).unwrap().unwrap().port(),
            expected.port() + 1
        );
    }

    for (sequence, destinations) in [&[0, 1][..], &[0, 1], &[2]].into_iter().enumerate() {
        let content = [sequence as u8];
        let mut used = Vec::new();
        let sent = sender
            .send_payload_with(&content, ntp_now(), Instant::now(), |index, sequence, _| {
                used.push((index, sequence));
            })
            .unwrap();
        assert_eq!(sent, destinations.len());
        for ((index, observed), &destination) in used.into_iter().zip(destinations) {
            assert_eq!((index, observed), (destination, sequence as u32));
            assert_eq!(payload(&mut callers[index]).1.payload, content);
        }
    }
    assert_eq!(sender.stats().sent_packets, 3);
    assert_eq!(sender.peer_stats(0).unwrap().sent_packets, 2);
    assert_eq!(sender.peer_stats(1).unwrap().sent_packets, 2);
    assert_eq!(sender.peer_stats(2).unwrap().sent_packets, 1);
}

#[test]
fn simple_multi_sender_schedules_and_recovers_on_independent_pairs() {
    let flow = 2;
    let [mut duplicate, mut first, mut second] = [(); 3]
        .map(|_| SimpleMioReceiver::bind(loopback(), flow, "receiver", NackMode::Range).unwrap());
    let mut sender = SimpleMioMultiSender::bind(loopback(), flow, 32).unwrap();
    sender.set_recovery_tuning(RecoveryTuning {
        librist_retry_pacing: false,
        ..RecoveryTuning::librist_like()
    });
    sender.set_next_sequence(100);
    sender.add_peer(duplicate.local_addr().unwrap(), 0).unwrap();
    sender.add_peer(first.local_addr().unwrap(), 2).unwrap();

    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut sender, Token(7), Interest::READABLE)
        .unwrap();
    let dedicated = MainMioPeerNetwork {
        local: loopback(),
        interface: NetworkInterface::Default,
        multicast_hop_limit: None,
    };
    sender
        .add_peer_with_network(second.local_addr().unwrap(), 1, dedicated)
        .unwrap();
    let first_source = sender.peer_local_addr(1).unwrap().unwrap();
    let second_source = sender.peer_local_addr(2).unwrap().unwrap();
    assert_ne!(first_source, second_source);
    for (peer, source) in [(1, first_source), (2, second_source)] {
        assert_eq!(source.port() % 2, 0);
        assert_eq!(
            sender.peer_rtcp_local_addr(peer).unwrap().unwrap().port(),
            source.port() + 1
        );
    }

    let now = Instant::now();
    for (index, weighted) in [1, 1, 2, 1, 1, 2].into_iter().enumerate() {
        let mut selected = Vec::new();
        sender
            .send_payload_with(&[index as u8], ntp_now(), now, |peer, sequence, _| {
                assert_eq!(sequence, 100 + index as u32);
                selected.push(peer);
            })
            .unwrap();
        assert_eq!(selected, [0, weighted]);
    }
    for sequence in 100..106 {
        assert_eq!(payload(&mut duplicate).1.sequence, sequence);
    }
    for sequence in [100, 101, 103, 104] {
        let (from, packet) = payload(&mut first);
        assert_eq!((from, packet.sequence), (first_source, sequence));
    }
    for sequence in [102, 105] {
        let (from, packet) = payload(&mut second);
        assert_eq!((from, packet.sequence), (second_source, sequence));
    }

    first.send_feedback_to(first_source).unwrap();
    assert_eq!(
        feedback(&mut sender, &mut poll)
            .iter()
            .map(|packet| packet.sequence)
            .collect::<Vec<_>>(),
        [102]
    );
    let (from, recovered) = payload(&mut first);
    assert_eq!(
        (from, recovered.sequence, recovered.recovered),
        (first_source, 102, true)
    );
    assert_eq!(sender.peer_stats(1).unwrap().retransmitted_packets, 1);
    assert_eq!(sender.peer_stats(2).unwrap().retransmitted_packets, 0);

    second.send_feedback_to(second_source).unwrap();
    assert_eq!(
        feedback(&mut sender, &mut poll)
            .iter()
            .map(|packet| packet.sequence)
            .collect::<Vec<_>>(),
        [103, 104]
    );
    assert_eq!(sender.peer_stats(2).unwrap().retransmitted_packets, 2);
    assert_eq!(sender.stats().sent_packets, 6);
    assert_eq!(sender.stats().retransmitted_packets, 3);
    poll.registry().deregister(&mut sender).unwrap();
}
