use rist_core::packet::gre::{
    encode_buffer_negotiation_payload, encode_reduced_payload, BufferNegotiation, GreKeepalive,
    ReducedHeader,
};
use rist_core::packet::rtcp::{encode_nack_compound, NackMode};
use rist_core::time::ntp_now;
use rist_core::{MainReceiverCore, MainSenderCore, MainSessionConfig, PskKey, SrpCredentialStore};
use rist_mio::{MainMioReceiver, MainMioSender, MainReceiverEvent};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

fn next_event(reflector: &mut MainMioReceiver, input: &mut [u8]) -> MainReceiverEvent {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(event) = reflector.try_recv_event(input).unwrap() {
            return event;
        }
        assert!(
            Instant::now() < deadline,
            "reflector did not read its datagram"
        );
        std::thread::yield_now();
    }
}

#[test]
fn main_reflector_forwards_payload_and_reverse_feedback_unchanged() {
    let mut reflector = MainMioReceiver::bind(
        "127.0.0.1:0".parse().unwrap(),
        0x100,
        "relay",
        NackMode::Range,
    )
    .unwrap();
    reflector.set_reflector(true).unwrap();
    let relay = reflector.local_addr().unwrap();
    let publisher = UdpSocket::bind("127.0.0.1:0").unwrap();
    let subscribers = [
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    ];

    let mut input = [0; 10_000];
    let mut rx = [0; 10_000];
    for subscriber in &subscribers {
        let negotiation = encode_buffer_negotiation_payload(1, BufferNegotiation::session(0, 100));
        subscriber.send_to(&negotiation, relay).unwrap();
        let event = next_event(&mut reflector, &mut input);
        assert!(
            matches!(event, MainReceiverEvent::BufferNegotiation { .. }),
            "{event:?}"
        );
        subscriber
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        subscriber.recv(&mut rx).unwrap();
    }
    publisher
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let negotiation = encode_buffer_negotiation_payload(1, BufferNegotiation::session(500, 0));
    publisher.send_to(&negotiation, relay).unwrap();
    let event = next_event(&mut reflector, &mut input);
    assert!(
        matches!(event, MainReceiverEvent::BufferNegotiation { .. }),
        "{event:?}"
    );
    publisher.recv(&mut rx).unwrap();
    for subscriber in &subscribers {
        subscriber.recv(&mut rx).unwrap();
    }

    let mut sender = MainSenderCore::new(0x888, 16);
    let datagram = sender.send_payload(b"payload", 0, Instant::now()).bytes;
    publisher.send_to(&datagram, relay).unwrap();
    let event = next_event(&mut reflector, &mut input);
    assert!(
        matches!(event, MainReceiverEvent::Payload { .. }),
        "{event:?}"
    );
    for subscriber in &subscribers {
        assert_eq!(subscriber.recv(&mut rx).unwrap(), datagram.len());
        assert_eq!(&rx[..datagram.len()], datagram);
    }

    let feedback = encode_nack_compound(NackMode::Range, 0x888, "subscriber", &[0]);
    let datagram = encode_reduced_payload(
        2,
        24,
        ReducedHeader {
            src_port: 7000,
            dst_port: 8000,
        },
        &feedback,
    );
    subscribers[0].send_to(&datagram, relay).unwrap();
    let event = next_event(&mut reflector, &mut input);
    assert!(matches!(event, MainReceiverEvent::Rtcp { .. }), "{event:?}");
    assert_eq!(publisher.recv(&mut rx).unwrap(), datagram.len());
    assert_eq!(&rx[..datagram.len()], datagram);
}

#[test]
fn keyed_reflector_requires_proof_from_the_subscriber() {
    let mut reflector = MainMioReceiver::bind(
        "127.0.0.1:0".parse().unwrap(),
        0x100,
        "relay",
        NackMode::Range,
    )
    .unwrap();
    let key = || PskKey::new(128, b"reflector").unwrap();
    reflector.set_tx_key(key());
    reflector.set_reflector(true).unwrap();
    let relay = reflector.local_addr().unwrap();
    let publisher = UdpSocket::bind("127.0.0.1:0").unwrap();
    let subscriber = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut sender = MainSenderCore::new(0x888, 16).with_tx_key(key());
    let mut receiver =
        MainReceiverCore::new(0x888, "subscriber", NackMode::Range).with_tx_key(key());
    let mut input = [0; 10_000];
    let mut rx = [0; 10_000];

    let negotiation = receiver.build_buffer_negotiation(BufferNegotiation::session(0, 100));
    subscriber.send_to(&negotiation.bytes, relay).unwrap();
    let event = next_event(&mut reflector, &mut input);
    assert!(matches!(event, MainReceiverEvent::BufferNegotiation { .. }));

    let first = sender.send_payload(b"first", 0, Instant::now()).bytes;
    publisher.send_to(&first, relay).unwrap();
    let event = next_event(&mut reflector, &mut input);
    assert!(matches!(event, MainReceiverEvent::Payload { .. }));
    subscriber.set_nonblocking(true).unwrap();
    let error = subscriber.recv(&mut rx).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    subscriber.set_nonblocking(false).unwrap();
    subscriber
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();

    let feedback = receiver.build_feedback();
    subscriber.send_to(&feedback.bytes, relay).unwrap();
    let event = next_event(&mut reflector, &mut input);
    assert!(matches!(event, MainReceiverEvent::Rtcp { .. }));
    subscriber.recv(&mut rx).unwrap(); // The reflector's initial keepalive.

    let second = sender.send_payload(b"second", 0, Instant::now()).bytes;
    publisher.send_to(&second, relay).unwrap();
    let event = next_event(&mut reflector, &mut input);
    assert!(matches!(event, MainReceiverEvent::Payload { .. }));
    assert_eq!(subscriber.recv(&mut rx).unwrap(), second.len());
    assert_eq!(&rx[..second.len()], second);
}

fn authenticate(
    reflector: &mut MainMioReceiver,
    addr: SocketAddr,
    mut poll_caller: impl FnMut(&mut [u8]) -> bool,
) {
    let mut buf = [0; 2048];
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        while reflector.try_recv_event(&mut buf).unwrap().is_some() {}
        let caller_authenticated = poll_caller(&mut buf);
        if caller_authenticated && reflector.peer_authenticated(addr) == Some(true) {
            return;
        }
        assert!(Instant::now() < deadline, "SRP did not authenticate {addr}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn await_payload(receiver: &mut MainMioReceiver, content: &[u8]) {
    let mut buf = [0; 2048];
    loop {
        if let MainReceiverEvent::Payload { payload, .. } = next_event(receiver, &mut buf) {
            if !payload.duplicate {
                assert_eq!(payload.payload, content);
                return;
            }
        }
    }
}

#[test]
fn srp_reflector_requires_independent_logins_and_psk_proof_after_reconnect() {
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let flow_id = 0x888;
    let key = || PskKey::new(128, b"shared reflector media key").unwrap();
    let mut reflector = MainMioReceiver::bind(local, flow_id, "relay", NackMode::Range).unwrap();
    reflector.set_tx_key(key());
    reflector.set_session_config(MainSessionConfig {
        keepalive_interval: Duration::from_millis(25),
        session_timeout: Duration::from_millis(100),
    });
    let mut users = SrpCredentialStore::new();
    users
        .stage_password("publisher", b"publisher password")
        .unwrap();
    users
        .stage_password("subscriber", b"subscriber password")
        .unwrap();
    reflector.enable_srp_authenticator(users);
    reflector.set_reflector(true).unwrap();
    let relay = reflector.local_addr().unwrap();
    let mut pub_sender = MainMioSender::connect(local, relay, flow_id, 64).unwrap();
    pub_sender.set_tx_key(key());
    pub_sender.enable_srp_client("publisher", b"publisher password");
    pub_sender.start_srp_authentication().unwrap();
    authenticate(&mut reflector, pub_sender.local_addr().unwrap(), |buf| {
        while pub_sender.try_recv_event(buf).unwrap().is_some() {}
        pub_sender.srp_authenticated()
    });

    let connect_subscriber = |reflector: &mut MainMioReceiver| {
        let mut subscriber =
            MainMioReceiver::connect(local, relay, flow_id, "subscriber", NackMode::Range).unwrap();
        subscriber.set_tx_key(key());
        subscriber.enable_srp_client("subscriber", b"subscriber password");
        subscriber.start_srp_authentication().unwrap();
        authenticate(reflector, subscriber.local_addr().unwrap(), |buf| {
            while subscriber.try_recv_event(buf).unwrap().is_some() {}
            subscriber.srp_authenticated()
        });
        subscriber
    };
    let mut subscriber = connect_subscriber(&mut reflector);
    let old_addr = subscriber.local_addr().unwrap();
    let mut buf = [0; 2048];

    let outsider = UdpSocket::bind(local).unwrap();
    outsider.set_nonblocking(true).unwrap();
    let proof = MainReceiverCore::new(flow_id, "unauthenticated", NackMode::Range)
        .with_tx_key(key())
        .build_feedback();
    outsider.send_to(&proof.bytes, relay).unwrap();
    let refused = next_event(&mut reflector, &mut buf);
    assert!(
        matches!(refused, MainReceiverEvent::Unhandled { from, .. } if from == outsider.local_addr().unwrap())
    );

    subscriber.send_feedback_to(relay).unwrap();
    let registration = next_event(&mut reflector, &mut buf);
    assert!(matches!(registration, MainReceiverEvent::Rtcp { from, .. } if from == old_addr));
    pub_sender
        .send_payload(b"authenticated", ntp_now(), Instant::now())
        .unwrap();
    await_payload(&mut reflector, b"authenticated");
    await_payload(&mut subscriber, b"authenticated");
    assert_eq!(
        outsider.recv(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    // Keep the old socket bound so the reconnect must have a different tuple.
    std::thread::sleep(Duration::from_millis(120));
    let mut reconnected = connect_subscriber(&mut reflector);
    let new_addr = reconnected.local_addr().unwrap();
    assert_ne!(new_addr, old_addr);
    assert_eq!(reflector.peer_authenticated(old_addr), None);
    assert_eq!(reflector.peer_authenticated(new_addr), Some(true));
    reconnected
        .send_keepalive_to(relay, GreKeepalive::librist_default([0; 6]))
        .unwrap();
    let event = next_event(&mut reflector, &mut buf);
    assert!(matches!(event, MainReceiverEvent::Keepalive { from, .. } if from == new_addr));
    pub_sender
        .send_payload(b"awaiting fresh proof", ntp_now(), Instant::now())
        .unwrap();
    await_payload(&mut reflector, b"awaiting fresh proof");
    let unproven = Instant::now() + Duration::from_millis(20);
    while Instant::now() < unproven {
        assert!(!matches!(
            reconnected.try_recv_event(&mut buf).unwrap(),
            Some(MainReceiverEvent::Payload { .. })
        ));
        std::thread::yield_now();
    }

    reconnected.send_feedback_to(relay).unwrap();
    loop {
        if matches!(next_event(&mut reflector, &mut buf), MainReceiverEvent::Rtcp { from, .. } if from == new_addr)
        {
            break;
        }
    }
    pub_sender
        .send_payload(b"after reconnect", ntp_now(), Instant::now())
        .unwrap();
    await_payload(&mut reflector, b"after reconnect");
    await_payload(&mut reconnected, b"after reconnect");
}
