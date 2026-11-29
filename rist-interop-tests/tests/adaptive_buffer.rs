use rist_core::packet::gre::{decode_main_packet, encode_keepalive_payload, GreKeepalive};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{CongestionControlMode, MainPacket, MainReceiverCore, PskKey, RecoveryConfig};
use rist_mio::{MainMioReceiver, MainReceiverEvent};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[test]
fn pinned_sender_advertises_one_context_target_in_peer_registration_order() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for profile in [rist::Profile::Main, rist::Profile::Advanced] {
        for (buffers, expected) in [([200, 300], 330), ([300, 200], 220)] {
            let mut sender = rist::Sender::with_flow_id(profile, 42).unwrap();
            let sinks = buffers.map(|buffer_ms| {
                let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                sender
                    .add_peer(&format!(
                        "rist://{}?buffer={buffer_ms}&rtt-min=5&max-retries=20",
                        socket.local_addr().unwrap()
                    ))
                    .unwrap();
                let source = expect_pinned_offer(&socket, buffer_ms + 2 * (buffer_ms / 20));
                (socket, source)
            });
            sender.start().unwrap();
            for (socket, source) in sinks {
                let keepalive =
                    encode_keepalive_payload(2, 1, GreKeepalive::librist_default([0; 6]));
                socket.send_to(&keepalive, source).unwrap();
                assert_eq!(expect_pinned_offer(&socket, expected), source);
                eprintln!(
                    "pinned {profile:?} permits {expected} ms to {} after {buffers:?}",
                    socket.local_addr().unwrap()
                );
            }
        }
    }
}

fn expect_pinned_offer(socket: &UdpSocket, expected: u16) -> SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut offers = 0;
    let mut scratch = [0; 2048];
    loop {
        let (size, from) = socket.recv_from(&mut scratch).unwrap();
        if let Ok(MainPacket::BufferNegotiation(offer)) = decode_main_packet(&scratch[..size], None)
        {
            assert_eq!(offer.gre.version, 2);
            assert_eq!(offer.negotiation.sender_max_buffer_ms, expected);
            assert_eq!(offer.negotiation.receiver_current_buffer_ms, 0);
            assert_eq!(offer.negotiation.protocol_type, 0);
            offers += 1;
            if offers == 3 {
                return from;
            }
        }
        assert!(
            Instant::now() < deadline,
            "pinned sender did not advertise three offers"
        );
    }
}

#[test]
fn pinned_listener_child_changes_the_context_offer_of_an_existing_caller() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let reserved = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listener = reserved.local_addr().unwrap();
    drop(reserved);
    let caller_sink = buffer_sink();
    let child = buffer_sink();
    let mut sender = rist::Sender::with_flow_id(rist::Profile::Main, 42).unwrap();
    sender
        .add_peer(&format!(
            "rist://@{listener}?buffer=200&rtt-min=5&max-retries=20"
        ))
        .unwrap();
    sender
        .add_peer(&format!(
            "rist://{}?buffer=300&rtt-min=5&max-retries=20",
            caller_sink.local_addr().unwrap()
        ))
        .unwrap();
    let caller = expect_pinned_offer(&caller_sink, 330);
    sender.start().unwrap();
    let upgrade = encode_keepalive_payload(2, 1, GreKeepalive::librist_default([0; 6]));
    child.send_to(&upgrade, listener).unwrap();
    assert_eq!(expect_pinned_offer(&child, 220), listener);
    caller_sink.send_to(&upgrade, caller).unwrap();
    assert_eq!(expect_pinned_offer(&caller_sink, 220), caller);
    eprintln!("pinned listener child changed existing caller context offer from 330 to 220 ms");
}

#[test]
fn native_mixed_sender_registers_builder_paths_in_order_with_pinned_scope() {
    use rist::pure::{MultiSender, MultiSenderBuilder, Profile, RecoveryTuning};

    let caller_sink = buffer_sink();
    let child = buffer_sink();
    let MultiSender::Main(mut sender) = MultiSenderBuilder::new(Profile::Main)
        .flow_id(42)
        .recovery_tuning(RecoveryTuning::librist_like())
        .listener_url("rist://@127.0.0.1:0?buffer=200&rtt-min=5&max-retries=20")
        .unwrap()
        .peer_url(&format!(
            "rist://{}?buffer=300&rtt-min=5&max-retries=20",
            caller_sink.local_addr().unwrap()
        ))
        .unwrap()
        .connect()
        .unwrap()
    else {
        panic!("expected Main sender");
    };
    let listener = sender.listener_addrs().unwrap()[0];
    let caller = sender.peer_local_addr(0).unwrap().unwrap();
    assert_eq!(expect_pinned_offer(&caller_sink, 330), caller);
    let upgrade = MainReceiverCore::new(42, "sink", NackMode::Range)
        .with_gre_version(2)
        .build_feedback();
    for (socket, endpoint) in [(&child, listener), (&caller_sink, caller)] {
        socket.send_to(&upgrade.bytes, endpoint).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if sender.try_recv_event(&mut [0; 2048]).unwrap().is_some() {
                break;
            }
            assert!(Instant::now() < deadline, "GRE v2 feedback did not arrive");
            std::thread::yield_now();
        }
        assert_eq!(expect_pinned_offer(socket, 220), endpoint);
    }
}

#[test]
fn native_callers_offer_at_registration_then_repeat_the_negotiated_context() {
    use rist::pure::{MultiSender, MultiSenderBuilder, Profile, RecoveryTuning, Sender};

    let caller = buffer_sink();
    let Sender::Main(mut single) = Sender::builder(Profile::Main)
        .flow_id(42)
        .recovery_tuning(RecoveryTuning::librist_like())
        .peer_url(&format!(
            "rist://{}?buffer=300",
            caller.local_addr().unwrap()
        ))
        .unwrap()
        .connect()
        .unwrap()
    else {
        panic!("expected Main sender");
    };
    let local = single.local_addr().unwrap();
    assert_eq!(expect_pinned_offer(&caller, 330), local);
    let feedback = MainReceiverCore::new(42, "sink", NackMode::Range)
        .with_gre_version(2)
        .build_feedback();
    caller.send_to(&feedback.bytes, local).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while single.try_recv_event(&mut [0; 2048]).unwrap().is_none() {
        assert!(Instant::now() < deadline, "GRE v2 feedback did not arrive");
        std::thread::yield_now();
    }
    assert_eq!(expect_pinned_offer(&caller, 330), local);

    for profile in [Profile::Main, Profile::Advanced] {
        for (windows, expected) in [([200, 300], [220, 330]), ([300, 200], [330, 220])] {
            let sockets = [buffer_sink(), buffer_sink()];
            let mut builder = MultiSenderBuilder::new(profile)
                .flow_id(42)
                .recovery_tuning(RecoveryTuning::librist_like());
            for (socket, window) in sockets.iter().zip(windows) {
                builder = builder
                    .peer_url(&format!(
                        "rist://{}?buffer={window}",
                        socket.local_addr().unwrap()
                    ))
                    .unwrap();
            }
            let MultiSender::Main(mut sender) = builder.connect().unwrap() else {
                panic!("expected Main-framed sender");
            };
            for (index, socket) in sockets.iter().enumerate() {
                assert_eq!(
                    expect_pinned_offer(socket, expected[index]),
                    sender.peer_local_addr(index).unwrap().unwrap()
                );
            }
            for (index, socket) in sockets.iter().enumerate() {
                let endpoint = sender.peer_local_addr(index).unwrap().unwrap();
                socket.send_to(&feedback.bytes, endpoint).unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                while sender.try_recv_event(&mut [0; 2048]).unwrap().is_none() {
                    assert!(Instant::now() < deadline, "GRE v2 feedback did not arrive");
                    std::thread::yield_now();
                }
                assert_eq!(expect_pinned_offer(socket, expected[1]), endpoint);
            }
        }
    }
}

fn buffer_sink() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
}

#[test]
fn pinned_main_sender_negotiates_an_adaptive_buffer_with_an_encrypted_rust_listener() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    const FLOW: u32 = 42;
    const SECRET: &str = "adaptive-buffer-test";
    let mut receiver = MainMioReceiver::bind(
        "127.0.0.1:0".parse().unwrap(),
        FLOW,
        "adaptive",
        NackMode::Range,
    )
    .unwrap();
    receiver.set_rx_key(PskKey::receiver(128, SECRET).unwrap());
    receiver.set_recovery_config(
        RecoveryConfig {
            length_min: Duration::from_millis(80),
            length_max: Duration::from_millis(350),
            ..RecoveryConfig::default()
        },
        CongestionControlMode::default(),
    );
    let destination = receiver.local_addr().unwrap();
    let mut sender = rist::Sender::with_flow_id(rist::Profile::Main, FLOW).unwrap();
    sender
        .add_peer(&format!(
            "rist://{destination}?buffer=130&aes-type=128&secret={SECRET}"
        ))
        .unwrap();
    sender.start().unwrap();

    let mut buffer = [0; 1500];
    let mut last_window = None;
    let mut last_offer = None;
    let until = Instant::now() + Duration::from_secs(5);
    let negotiated = 'adjustment: loop {
        sender.send(&[0x47; 188]).unwrap();
        while let Some(event) = receiver.try_recv_event(&mut buffer).unwrap() {
            match event {
                MainReceiverEvent::BufferNegotiation { packet, .. } => {
                    last_offer = Some(packet.negotiation.sender_max_buffer_ms);
                }
                MainReceiverEvent::Payload { from, payload } => {
                    assert_eq!(payload.payload, [0x47; 188]);
                    if let Some(window) = receiver.negotiated_peer_flow_buffer(from, FLOW) {
                        last_window = Some(window);
                        let offer = last_offer.map(|value| Duration::from_millis(u64::from(value)));
                        if window < Duration::from_millis(215)
                            && offer.is_some_and(|limit| window <= limit)
                        {
                            assert!(window >= Duration::from_millis(80));
                            break 'adjustment window;
                        }
                    }
                }
                _ => {}
            }
        }
        receiver
            .poll_all_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        assert!(
            Instant::now() < until,
            "last offer {last_offer:?}, last window {last_window:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    };

    let until = Instant::now() + Duration::from_secs(2);
    loop {
        sender.send(&[0x47; 188]).unwrap();
        if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buffer).unwrap() {
            assert_eq!(receiver.negotiated_playout_buffer(&input), Some(negotiated));
            return;
        }
        assert!(Instant::now() < until, "ordered path did not receive media");
        std::thread::sleep(Duration::from_millis(2));
    }
}
