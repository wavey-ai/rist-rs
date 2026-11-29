use rist_core::packet::gre::{
    encode_keepalive_payload, encode_reduced_payload, GreKeepalive, OwnedBufferNegotiationPacket,
    ReducedHeader,
};
use rist_core::packet::rtcp::{encode_nack_compound, NackMode};
use rist_core::packet::rtp::RtpPacket;
use rist_core::time::ntp_now;
use rist_core::{
    MainPacket, MainReceiverCore, PskKey, RecoveryConfig, RecoveryMode, RecoveryTuning,
};
use rist_mio::{MainMioMultiSender, MainMioSender, MainSenderEvent};
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const LOCAL: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::LOCALHOST,
    0,
));
const FLOW: u32 = 42;
const ECHO_INTERVAL: Duration = Duration::from_millis(100);

fn receive(socket: &UdpSocket, decoder: &mut MainReceiverCore) -> MainPacket {
    let mut scratch = [0; 2048];
    let size = socket.recv(&mut scratch).unwrap();
    decoder.decode_datagram(&scratch[..size]).unwrap()
}

fn sink() -> UdpSocket {
    let socket = UdpSocket::bind(LOCAL).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    socket
}

fn expect_empty(socket: &UdpSocket) {
    socket.set_nonblocking(true).unwrap();
    assert_eq!(
        socket.recv(&mut [0; 2048]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

fn assert_offer(offer: &OwnedBufferNegotiationPacket, max_ms: u16) {
    assert_eq!(offer.gre.version, 2);
    assert_eq!(offer.negotiation.sender_max_buffer_ms, max_ms);
    assert_eq!(offer.negotiation.receiver_current_buffer_ms, 0);
    assert_eq!(offer.negotiation.protocol_type, 0);
}

#[test]
fn send_payload_emits_three_startup_offers_and_keeps_legacy_media() {
    let socket = sink();
    let mut sender = MainMioSender::connect(LOCAL, socket.local_addr().unwrap(), FLOW, 16).unwrap();
    sender.set_recovery_tuning(RecoveryTuning::librist_like());
    let mut decoder = MainReceiverCore::new(FLOW, "sink", NackMode::Range);
    let start = Instant::now();
    let ntp = ntp_now();

    sender.send_payload(b"first", ntp, start).unwrap();
    let due = start + ECHO_INTERVAL;
    sender.send_payload(b"second", ntp, due).unwrap();
    for expected in [b"first".as_slice(), b"second".as_slice()] {
        let MainPacket::Reduced(packet) = receive(&socket, &mut decoder) else {
            panic!("expected media");
        };
        assert_eq!(packet.gre.version, 1);
        assert_eq!(
            RtpPacket::decode(&packet.payload).unwrap().payload,
            expected
        );
    }
    let MainPacket::Reduced(report) = receive(&socket, &mut decoder) else {
        panic!("expected scheduled sender control");
    };
    let first_sequence = report.gre.sequence.unwrap() + 1;
    for sequence in first_sequence..first_sequence + 3 {
        let MainPacket::BufferNegotiation(offer) = receive(&socket, &mut decoder) else {
            panic!("expected startup buffer offer");
        };
        // librist's effective RTT floor is 1000 ms / 20 retries.
        assert_offer(&offer, 1100);
        assert_eq!(offer.gre.sequence, Some(sequence));
        assert_eq!(offer.gre.key, None);
    }

    sender.poll_rtcp_and_send(due + ECHO_INTERVAL, ntp).unwrap();
    let MainPacket::Reduced(next_report) = receive(&socket, &mut decoder) else {
        panic!("expected scheduled sender control");
    };
    assert_eq!(next_report.gre.version, 1);
    expect_empty(&socket);
}

#[test]
fn advanced_fallback_offers_each_leg_its_recovery_window_and_psk() {
    let mut sender = MainMioMultiSender::bind(LOCAL, FLOW, 16).unwrap();
    sender.set_recovery_tuning(RecoveryTuning {
        librist_session_buffer_offers: false,
        ..RecoveryTuning::librist_like()
    });
    sender.enable_advanced();
    let mut sinks = Vec::new();
    for (secret, buffer_ms, offered_ms) in [(b"first key", 200, 220), (b"other key", 300, 330)] {
        let socket = sink();
        let peer = sender.add_peer(socket.local_addr().unwrap(), 0).unwrap();
        assert!(sender.set_peer_psk(
            peer,
            PskKey::new(128, secret).unwrap(),
            PskKey::receiver(128, secret).unwrap(),
        ));
        assert!(sender.set_peer_recovery_config(
            peer,
            RecoveryConfig {
                length_min: Duration::from_millis(buffer_ms),
                length_max: Duration::from_millis(buffer_ms),
                ..RecoveryConfig::default()
            },
            rist_core::CongestionControlMode::default(),
        ));
        let mut decoder = MainReceiverCore::new(FLOW, "sink", NackMode::Range);
        decoder.set_rx_key(PskKey::receiver(128, secret).unwrap());
        sinks.push((socket, decoder, offered_ms));
    }

    let start = Instant::now();
    let ntp = ntp_now();
    sender.send_payload(b"first", ntp, start).unwrap();
    sender
        .poll_rtcp_and_send(start + ECHO_INTERVAL, ntp)
        .unwrap();

    for (socket, mut decoder, offered_ms) in sinks {
        let MainPacket::Reduced(media) = receive(&socket, &mut decoder) else {
            panic!("expected Main-compatible media");
        };
        assert_eq!(RtpPacket::decode(&media.payload).unwrap().payload, b"first");
        let nonce = media.gre.key.expect("media must be encrypted");
        let mut offers = 0;
        while offers < 3 {
            if let MainPacket::BufferNegotiation(offer) = receive(&socket, &mut decoder) {
                assert_offer(&offer, offered_ms);
                assert_eq!(offer.gre.key, Some(nonce));
                assert!(decoder.buffer_offer_proven(Some(nonce)));
                offers += 1;
            }
        }
        expect_empty(&socket);
    }
}

#[test]
fn librist_scope_offers_one_context_target_to_main_and_advanced_paths() {
    for advanced in [false, true] {
        for (windows, expected) in [([200, 300], 330), ([300, 200], 220)] {
            let mut sender = MainMioMultiSender::bind(LOCAL, FLOW, 16).unwrap();
            sender.set_recovery_tuning(RecoveryTuning::librist_like());
            if advanced {
                sender.enable_advanced();
            }
            let sockets = windows.map(|buffer_ms| {
                let socket = sink();
                let peer = sender.add_peer(socket.local_addr().unwrap(), 0).unwrap();
                let window = Duration::from_millis(buffer_ms);
                assert!(sender.set_peer_recovery_config(
                    peer,
                    RecoveryConfig {
                        length_min: window,
                        length_max: window,
                        ..RecoveryConfig::default()
                    },
                    Default::default(),
                ));
                socket
            });
            let local = sender.peer_local_addr(0).unwrap().unwrap();
            let start = Instant::now();
            let ntp = ntp_now();
            sender.poll_rtcp_and_send(start, ntp).unwrap();
            sender
                .poll_rtcp_and_send(start + ECHO_INTERVAL, ntp)
                .unwrap();
            for socket in sockets {
                let mut decoder = MainReceiverCore::new(FLOW, "sink", NackMode::Range);
                expect_three_offers(&socket, &mut decoder, expected);
                let upgrade = encode_keepalive_payload(2, 1, GreKeepalive::librist_default([0; 6]));
                socket.send_to(&upgrade, local).unwrap();
                let deadline = Instant::now() + Duration::from_secs(1);
                let mut scratch = [0; 2048];
                loop {
                    if sender.try_recv_event(&mut scratch).unwrap().is_some() {
                        break;
                    }
                    assert!(Instant::now() < deadline, "GRE v2 control did not arrive");
                    std::thread::yield_now();
                }
                expect_three_offers(&socket, &mut decoder, expected);
            }
        }
    }
}

#[test]
fn negotiated_session_target_controls_the_shared_repair_history() {
    for (windows, session_offers, expect_repair) in [
        ([300, 200], true, false),
        ([200, 300], true, true),
        ([300, 200], false, true),
    ] {
        let mut sender = MainMioMultiSender::bind(LOCAL, FLOW, 128).unwrap();
        sender.set_recovery_tuning(RecoveryTuning {
            librist_session_buffer_offers: session_offers,
            librist_retry_pacing: false,
            ..RecoveryTuning::librist_like()
        });
        let sockets = windows.map(|window_ms| {
            let socket = sink();
            let peer = sender.add_peer(socket.local_addr().unwrap(), 0).unwrap();
            let window = Duration::from_millis(window_ms);
            assert!(sender.set_peer_recovery_config(
                peer,
                RecoveryConfig {
                    length_min: window,
                    length_max: window,
                    ..RecoveryConfig::default()
                },
                Default::default(),
            ));
            socket
        });
        let start = Instant::now() - Duration::from_millis(500);
        let ntp = ntp_now();
        for index in 0..=50 {
            let at = start + Duration::from_millis(index * 10);
            assert_eq!(
                sender
                    .send_payload_with(b"media", ntp, at, |_, _, _, _| {})
                    .unwrap(),
                2
            );
        }
        // Packet 20 is 300 ms behind the latest media. The two possible
        // session targets are 220 ms and 330 ms.
        let nack = encode_nack_compound(NackMode::Range, FLOW, "sink", &[20]);
        let feedback = encode_reduced_payload(
            1,
            0,
            ReducedHeader {
                src_port: 0,
                dst_port: 0,
            },
            &nack,
        );
        sockets[0]
            .send_to(&feedback, sender.peer_local_addr(0).unwrap().unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut scratch = [0; 2048];
        let retries = loop {
            if let Some(MainSenderEvent::Feedback { retries, .. }) =
                sender.try_recv_event(&mut scratch).unwrap()
            {
                break retries;
            }
            assert!(Instant::now() < deadline, "sender did not receive the NACK");
            std::thread::yield_now();
        };
        assert_eq!(retries.len(), usize::from(expect_repair), "{windows:?}");
        if expect_repair {
            assert!(retries[0].retry);
            assert_eq!(retries[0].rtp_sequence, 20);
        }
        assert_eq!(
            sender
                .peer_stats(0)
                .unwrap()
                .retransmit_refused_not_in_history,
            u64::from(!expect_repair)
        );
    }
}

fn expect_three_offers(socket: &UdpSocket, decoder: &mut MainReceiverCore, expected: u16) {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut seen = 0;
    loop {
        if let MainPacket::BufferNegotiation(offer) = receive(socket, decoder) {
            assert_offer(&offer, expected);
            seen += 1;
            if seen == 3 {
                return;
            }
        }
        assert!(Instant::now() < deadline, "expected three buffer offers");
    }
}

#[test]
fn sender_without_recovery_does_not_announce_itself_as_a_subscriber() {
    for (history, mode) in [(0, RecoveryMode::Time), (16, RecoveryMode::Disabled)] {
        let socket = sink();
        let mut sender =
            MainMioSender::connect(LOCAL, socket.local_addr().unwrap(), FLOW, history).unwrap();
        sender.set_recovery_config(
            RecoveryConfig {
                mode,
                ..RecoveryConfig::default()
            },
            rist_core::CongestionControlMode::default(),
        );
        let start = Instant::now();
        let ntp = ntp_now();
        let mut decoder = MainReceiverCore::new(FLOW, "sink", NackMode::Range);
        sender.poll_rtcp_and_send(start, ntp).unwrap();
        sender
            .poll_rtcp_and_send(start + ECHO_INTERVAL, ntp)
            .unwrap();
        assert!(matches!(
            receive(&socket, &mut decoder),
            MainPacket::Reduced(_)
        ));
        expect_empty(&socket);
    }
}
