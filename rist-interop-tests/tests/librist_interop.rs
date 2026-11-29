#![forbid(unsafe_code)]
//! End-to-end packet and authentication interoperability with librist.

use rist_core::packet::gre::{BufferNegotiation, GreKeepalive};
use rist_core::packet::rtcp::{
    decode_nacks_from_compound, encode_echo, encode_empty_receiver_report, encode_sdes_cname, Echo,
    EchoKind, NackMode,
};
use rist_core::packet::rtp::RtpPacket;
use rist_core::time::ntp_now;
use rist_core::{PskKey, SrpCredentialStore};
use rist_mio::{
    MainMioReceiver, MainMioSender, MainSenderEvent, SimpleMioReceiver, SimpleMioSender,
};
use rist_tools::{LossProxy, LossProxyConfig};
use std::collections::HashSet;
use std::net::{
    Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs, UdpSocket,
};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

static INTEROP_MUTEX: Mutex<()> = Mutex::new(());

fn lock_interop() -> std::sync::MutexGuard<'static, ()> {
    INTEROP_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn loopback_any() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
}

fn ipv6_loopback_any() -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
}

fn next_even_test_port_pair() -> u16 {
    next_even_test_port_pair_for(loopback_any())
}

fn next_even_ipv6_test_port_pair() -> u16 {
    next_even_test_port_pair_for(ipv6_loopback_any())
}

fn next_even_test_port_pair_for(local: SocketAddr) -> u16 {
    for _ in 0..128 {
        let socket = UdpSocket::bind(local).expect("failed to allocate UDP port");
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

        let mut rtp_addr = local;
        rtp_addr.set_port(base);
        let mut rtcp_addr = local;
        rtcp_addr.set_port(base + 1);
        if let (Ok(_rtp), Ok(_rtcp)) = (UdpSocket::bind(rtp_addr), UdpSocket::bind(rtcp_addr)) {
            return base;
        }
    }

    panic!("failed to allocate even UDP port pair");
}

fn interop_enabled() -> bool {
    std::env::var_os("RIST_INTEROP").is_some()
}

#[test]
fn pure_rust_simple_sender_to_librist_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

    let mut receiver = rist::Receiver::new(rist::Profile::Simple).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    let sender_port = next_even_test_port_pair();
    let sender_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port));
    let mut sender = SimpleMioSender::connect(sender_addr, receiver_addr, 0x1122_3344, 64).unwrap();
    let payload = mpegts_payload_7("PURE RUST TO LIBRIST");
    sender.send_rtcp(&simple_rtcp_probe(0x1122_3344)).unwrap();
    thread::sleep(Duration::from_millis(20));
    for sequence in 1..=20 {
        let packet =
            sender.build_payload_with_sequence(sequence, &payload, ntp_now(), Instant::now());
        sender.send_outbound(&packet).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert!(block.payload().starts_with(&[0x47]));
            assert!(block
                .payload()
                .windows(b"PURE RUST TO LIBRIST".len())
                .any(|window| window == b"PURE RUST TO LIBRIST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for librist receiver"
        );
    }
}

fn simple_rtcp_probe(ssrc: u32) -> Vec<u8> {
    let mut packet = Vec::new();
    encode_empty_receiver_report(ssrc, &mut packet);
    encode_sdes_cname(ssrc, "rust", &mut packet);
    encode_echo(
        Echo {
            ssrc,
            ntp_timestamp: ntp_now(),
            kind: EchoKind::Request,
        },
        &mut packet,
    );
    packet
}

#[test]
fn librist_simple_sender_to_pure_rust_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let flow_id = 0x1122_3344;
    let receiver_port = next_even_test_port_pair();
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
    let mut receiver =
        SimpleMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
    let receiver_addr = receiver.local_addr().unwrap();
    let sender_url = format!("rist://127.0.0.1:{}", receiver_addr.port());

    let mut sender = rist::Sender::new(rist::Profile::Simple).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let payload = mpegts_payload("LIBRIST TO PURE RUST");
    for _ in 0..5 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some((_from, received)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert!(received.payload.starts_with(&[0x47]));
            assert!(received
                .payload
                .windows(b"LIBRIST TO PURE RUST".len())
                .any(|window| window == b"LIBRIST TO PURE RUST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pure Rust receiver"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn librist_multicast_sender_reaches_rust_asm_and_ssm_receivers() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    for (c_profile, rust_profile, encryption) in multicast_interop_profiles() {
        for source_specific in [false, true] {
            let port = next_even_test_port_pair();
            let group = Ipv4Addr::new(
                if source_specific { 232 } else { 239 },
                252,
                (port >> 8) as u8,
                port as u8,
            );
            // An unbound librist caller uses the multicast route's source.
            let route_probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
            route_probe.connect((group, port)).unwrap();
            let source = route_probe.local_addr().unwrap().ip();
            let source_filter = if source_specific {
                format!("&source={source}")
            } else {
                String::new()
            };
            let mut receiver = rist::pure::Receiver::builder(rust_profile)
                .listen_url(&format!(
                    "rist://@{group}:{port}?ttl=1{source_filter}{encryption}"
                ))
                .unwrap()
                .bind()
                .unwrap();
            let mut sender = rist::Sender::new(c_profile).unwrap();
            sender
                .add_peer(&format!("rist://{group}:{port}?ttl=1{encryption}"))
                .unwrap();
            sender.start().unwrap();

            let payload = mpegts_payload_7("LIBRIST MULTICAST TO RUST");
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut buf = [0u8; 1500];
            'stream: loop {
                sender.send(&payload).unwrap();
                let slice_deadline = Instant::now() + Duration::from_millis(20);
                while Instant::now() < slice_deadline {
                    if let Some(received) = receiver.recv(&mut buf).unwrap() {
                        assert_eq!(received.payload, payload);
                        break 'stream;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                assert!(
                    Instant::now() < deadline,
                    "receiving {rust_profile:?} on {group}"
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn rust_multicast_sender_reaches_librist_asm_and_ssm_receivers() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    for (c_profile, rust_profile, encryption) in multicast_interop_profiles() {
        for source_specific in [false, true] {
            let port = next_even_test_port_pair();
            let group = Ipv4Addr::new(
                if source_specific { 232 } else { 239 },
                251,
                (port >> 8) as u8,
                port as u8,
            );
            let source_filter = if source_specific {
                "&source=127.0.0.1"
            } else {
                ""
            };
            let mut receiver = rist::Receiver::new(c_profile).unwrap();
            receiver
                .add_peer(&format!(
                    "rist://@{group}:{port}?miface=127.0.0.1{source_filter}{encryption}"
                ))
                .unwrap();
            receiver.start().unwrap();
            let mut sender = rist::pure::Sender::builder(rust_profile)
                .peer_url(&format!(
                    "rist://{group}:{port}?miface=lo&ttl=1{encryption}"
                ))
                .unwrap()
                .connect()
                .unwrap();

            let payload = mpegts_payload_7("RUST MULTICAST TO LIBRIST");
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                sender.send(&payload).unwrap();
                if let Some(received) = receiver.read(Duration::from_millis(20)).unwrap() {
                    assert_eq!(received.payload(), payload);
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "receiving {c_profile:?} on {group}"
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn multicast_interop_profiles() -> [(rist::Profile, rist::pure::Profile, &'static str); 4] {
    use rist::pure::Profile as Rust;
    use rist::Profile as C;

    [
        (C::Simple, Rust::Simple, ""),
        (C::Main, Rust::Main, ""),
        (C::Advanced, Rust::Advanced, ""),
        (
            C::Advanced,
            Rust::Advanced,
            "&secret=group-key&aes-type=128",
        ),
    ]
}

#[test]
fn rust_and_librist_interoperate_with_split_mpegts_and_pair_merge() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    for (c_profile, rust_profile) in [
        (rist::Profile::Simple, rist::pure::Profile::Simple),
        (rist::Profile::Main, rist::pure::Profile::Main),
    ] {
        let payload = mpegts_payload_7("LIBRIST PAIR SPLIT");
        let port = next_even_test_port_pair();
        let listen_url = format!("rist://@127.0.0.1:{port}?merge=pairs&buffer=100");
        let sender_url = format!("rist://127.0.0.1:{port}?split=auto&buffer=100");
        {
            let mut receiver = rist::pure::Receiver::bind_url(rust_profile, &listen_url)
                .unwrap()
                .into_ordered(64, Duration::from_millis(100));
            let mut sender = rist::Sender::new(c_profile).unwrap();
            sender.add_peer(&sender_url).unwrap();
            sender.start().unwrap();
            let mut buf = [0u8; 1500];
            let deadline = Instant::now() + Duration::from_secs(2);
            'stream: loop {
                sender.send(&payload).unwrap();
                let tick = Instant::now() + Duration::from_millis(20);
                while Instant::now() < tick {
                    if let Some(received) = receiver.recv(&mut buf).unwrap() {
                        assert_eq!(received.payload, payload);
                        break 'stream;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                assert!(Instant::now() < deadline, "librist {c_profile:?} sender");
            }
        }
        {
            let mut receiver = rist::Receiver::new(c_profile).unwrap();
            receiver.add_peer(&listen_url).unwrap();
            receiver.start().unwrap();
            let mut sender = rist::pure::Sender::connect_url(rust_profile, &sender_url).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                sender.send(&payload).unwrap();
                if let Some(received) = receiver.read(Duration::from_millis(20)).unwrap() {
                    assert_eq!(received.payload(), payload);
                    break;
                }
                assert!(Instant::now() < deadline, "librist {c_profile:?} receiver");
            }
        }
    }
}

#[test]
fn clear_rust_reflector_delivers_librist_publisher_to_librist_subscriber() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let reflector = rist::pure::Receiver::bind_url(
        rist::pure::Profile::Main,
        "rist://@127.0.0.1:0?reflector=1",
    )
    .unwrap();
    let rist::pure::Receiver::Main(mut reflector) = reflector else {
        unreachable!("selected the Main profile");
    };
    let relay = reflector.local_addr().unwrap();
    let caller_url = format!("rist://{relay}?buffer=100");
    let mut subscriber = rist::Receiver::new(rist::Profile::Main).unwrap();
    subscriber.add_peer(&caller_url).unwrap();
    subscriber.start().unwrap();
    let mut publisher = rist::Sender::new(rist::Profile::Main).unwrap();
    publisher.add_peer(&caller_url).unwrap();
    publisher.start().unwrap();

    let payload = mpegts_payload_7("LIBRIST THROUGH RUST REFLECTOR");
    let mut buf = [0u8; 10_000];
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        publisher.send(&payload).unwrap();
        while reflector.try_recv_event(&mut buf).unwrap().is_some() {}
        if let Some(received) = subscriber.read(Duration::from_millis(10)).unwrap() {
            assert_eq!(received.payload(), payload);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "librist subscriber through the Rust reflector"
        );
    }
}

#[test]
fn srp_psk_rust_reflector_delivers_between_distinct_librist_callers() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let secret = "shared-reflector-media-key";
    let mut credentials = SrpCredentialStore::new();
    credentials
        .stage_password("publisher", b"publishing-password")
        .unwrap();
    credentials
        .stage_password("subscriber", b"receiving-password")
        .unwrap();
    let reflector = rist::pure::Receiver::builder(rist::pure::Profile::Main)
        .local_addr(loopback_any())
        .reflector(true)
        .psk(128, secret)
        .srp_store(credentials)
        .bind()
        .unwrap();
    let rist::pure::Receiver::Main(mut reflector) = reflector else {
        unreachable!("selected the Main profile");
    };
    let relay = reflector.local_addr().unwrap();
    let caller_url = |username, password| {
        format!("rist://{relay}?buffer=100&aes-type=128&secret={secret}&username={username}&password={password}")
    };
    let mut subscriber = rist::Receiver::new(rist::Profile::Main).unwrap();
    subscriber
        .add_peer(&caller_url("subscriber", "receiving-password"))
        .unwrap();
    subscriber.start().unwrap();
    let mut publisher = rist::Sender::new(rist::Profile::Main).unwrap();
    publisher
        .add_peer(&caller_url("publisher", "publishing-password"))
        .unwrap();
    publisher.start().unwrap();

    let payload = mpegts_payload_7("LIBRIST SRP THROUGH RUST REFLECTOR");
    let mut buf = [0u8; 10_000];
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        publisher.send(&payload).unwrap();
        for _ in 0..64 {
            match reflector.try_recv_event(&mut buf) {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {}
                Err(error) => panic!("{error:?}"),
            }
        }
        if let Some(received) = subscriber.read(Duration::from_millis(10)).unwrap() {
            assert_eq!(received.payload(), payload);
            assert_eq!(reflector.peer_count(), 2);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "SRP-authenticated librist reflector delivery"
        );
    }
}

/// Binds an even/odd UDP pair on loopback (Simple profile RTP + RTCP).
fn bind_udp_pair() -> (UdpSocket, UdpSocket) {
    for _ in 0..16 {
        let port = next_even_test_port_pair();
        if let (Ok(rtp), Ok(rtcp)) = (
            UdpSocket::bind((Ipv4Addr::LOCALHOST, port)),
            UdpSocket::bind((Ipv4Addr::LOCALHOST, port + 1)),
        ) {
            rtp.set_nonblocking(true).unwrap();
            rtcp.set_nonblocking(true).unwrap();
            return (rtp, rtcp);
        }
    }
    panic!("no even UDP port pair");
}

#[test]
fn librist_simple_weighted_paths_recover_on_rust_receive_bond() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    const FLOW: u32 = 0x1122_3344;
    const PACKETS: u8 = 24;
    const DROP: u8 = 8;
    let mut receiver =
        SimpleMioReceiver::bind(loopback_any(), FLOW, "bond", NackMode::Range).unwrap();
    let receiver_rtp = receiver.local_addr().unwrap();
    let receiver_rtcp = receiver.rtcp_local_addr().unwrap();
    let mut sender = rist::Sender::with_flow_id(rist::Profile::Simple, FLOW).unwrap();
    let paths = [10, 1].map(|priority| {
        let (c_rtp, c_rtcp) = bind_udp_pair();
        let (rust_rtp, rust_rtcp) = bind_udp_pair();
        let port = c_rtp.local_addr().unwrap().port();
        sender
            .add_peer(&format!("rist://127.0.0.1:{port}?weight=1&buffer=350"))
            .unwrap();
        receiver
            .add_bonded_peer(rust_rtp.local_addr().unwrap(), priority)
            .unwrap();
        (c_rtp, c_rtcp, rust_rtp, rust_rtcp)
    });
    sender.start().unwrap();

    let mut c_control_address = [None; 2];
    let mut seen_media = [false; 2];
    let mut requested_loss = [false; 2];
    let mut dropped = None;
    let mut received = HashSet::new();
    let mut repaired = false;
    let mut drive = || {
        let mut buf = [0; 1500];
        for (index, (c_rtp, c_rtcp, rust_rtp, rust_rtcp)) in paths.iter().enumerate() {
            while let Ok((len, _from)) = c_rtp.recv_from(&mut buf) {
                let packet = RtpPacket::decode(&buf[..len]).unwrap();
                seen_media[index] = true;
                if packet.payload[0] == DROP && dropped.is_none() {
                    dropped = Some(u32::from(packet.header.sequence_number));
                    continue;
                }
                rust_rtp.send_to(&buf[..len], receiver_rtp).unwrap();
            }
            while let Ok((len, from)) = c_rtcp.recv_from(&mut buf) {
                c_control_address[index] = Some(from);
                rust_rtcp.send_to(&buf[..len], receiver_rtcp).unwrap();
            }
            while let Ok((len, _from)) = rust_rtcp.recv_from(&mut buf) {
                if let Some(sequence) = dropped {
                    requested_loss[index] |= decode_nacks_from_compound(&buf[..len])
                        .unwrap()
                        .contains(&sequence);
                }
                if let Some(target) = c_control_address[index] {
                    c_rtcp.send_to(&buf[..len], target).unwrap();
                }
            }
        }
        while let Some((_from, payload)) = receiver.try_recv_payload(&mut buf).unwrap() {
            repaired |= payload.payload[0] == DROP && payload.recovered;
            if payload.payload[0] < PACKETS {
                received.insert(payload.payload[0]);
            }
        }
        while receiver
            .try_recv_rtcp_and_respond(&mut buf)
            .unwrap()
            .is_some()
        {}
        receiver
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        (
            received.len(),
            requested_loss,
            c_control_address,
            dropped,
            receiver.bonded_flow_stats(FLOW),
            receiver.missing_sequences(),
            seen_media,
            (0..PACKETS)
                .filter(|packet| !received.contains(packet))
                .collect::<Vec<_>>(),
        )
    };

    let warmup = Instant::now() + Duration::from_secs(2);
    loop {
        sender.send(&[255; 1316]).unwrap();
        thread::sleep(Duration::from_millis(5));
        if drive().6 == [true, true] {
            break;
        }
        assert!(
            Instant::now() < warmup,
            "weighted librist paths did not warm up"
        );
    }
    for index in 0..PACKETS {
        sender.send(&[index; 1316]).unwrap();
        thread::sleep(Duration::from_millis(4));
        drive();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (count, requests, senders, dropped, stats, missing, _, undelivered) = drive();
        if count == usize::from(PACKETS) {
            break;
        }
        assert!(Instant::now() < deadline,
            "Simple bond delivered {count}/{PACKETS}; requested {requests:?}, control senders {senders:?}, dropped {dropped:?}, missing {missing:?}, undelivered {undelivered:?}, {stats:?}");
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(seen_media, [true, true]);
    assert_eq!(requested_loss, [true, false]);
    assert!(repaired, "C sender did not repair the dropped media");
    let stats = receiver.bonded_flow_stats(FLOW).unwrap();
    assert!(stats.received_packets - stats.duplicate_packets >= u64::from(PACKETS) + 2);
}

#[test]
fn librist_simple_weighted_sender_discovers_rust_bonded_listener_pairs() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let flow = 0x1122_3344;
    let mut receiver =
        SimpleMioReceiver::bind(loopback_any(), flow, "rust", NackMode::Range).unwrap();
    let first = receiver.local_addr().unwrap();
    let second = receiver.add_bonded_listener(loopback_any(), 1).unwrap();
    let mut sender = rist::Sender::with_flow_id(rist::Profile::Simple, flow).unwrap();
    for target in [first, second] {
        sender
            .add_peer(&format!("rist://{target}?weight=1&buffer=100"))
            .unwrap();
    }
    sender.start().unwrap();

    let payload = mpegts_payload_7("LIBRIST SIMPLE DISCOVERY");
    let mut remotes = HashSet::new();
    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        sender.send(&payload).unwrap();
        while let Some(event) = receiver.try_recv_event(&mut buf).unwrap() {
            if let rist_mio::SimpleReceiverEvent::Payload {
                from,
                payload: received,
            } = event
            {
                assert_eq!(received.payload, payload);
                remotes.insert(from);
            }
        }
        receiver
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        if [first, second].into_iter().all(|local| {
            remotes.iter().any(|&remote| {
                receiver
                    .bonded_listener_peer_stats(local, remote)
                    .unwrap()
                    .is_some_and(|stats| stats.received_packets > 1 && stats.rtt_micros.is_some())
            })
        }) {
            let shared = receiver.bonded_flow_stats(flow).unwrap();
            assert!(shared.received_packets >= 4);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "librist did not exchange media and RTT feedback on both listener pairs: {remotes:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

/// P9 as the product runs it: a bound `SimpleMioReceiver` that only calls
/// `try_recv_payload` and `poll_rtcp_and_send`, behind a Simple-profile
/// relay that drops every 10th first transmission from a librist Simple
/// sender. The receiver learns the RTCP port from the RTP source, NACKs,
/// and librist repairs every drop.
#[test]
fn librist_simple_sender_with_loss_to_bound_pure_rust_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    // Ends past the last drop: a lost last packet has no successor to
    // reveal it (that is the sender's tail probe, which librist lacks).
    const PACKETS: usize = 65;
    const DROP_EVERY: u16 = 10;
    let flow_id = 0x1122_3344;
    let mut receiver =
        SimpleMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
    let receiver_rtp = receiver.local_addr().unwrap();
    let receiver_rtcp = receiver.rtcp_local_addr().unwrap();
    // Faces librist.
    let (in_rtp, in_rtcp) = bind_udp_pair();
    // Faces the receiver: the RTCP socket is the RTP port + 1, which is
    // where the receiver must send its NACKs.
    let (out_rtp, out_rtcp) = bind_udp_pair();

    let sender_url = format!("rist://127.0.0.1:{}", in_rtp.local_addr().unwrap().port());
    let mut sender = rist::Sender::new(rist::Profile::Simple).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let mut librist_rtcp: Option<SocketAddr> = None;
    let mut highest: Option<u16> = None;
    let mut dropped = HashSet::new();
    let mut repaired = 0usize;
    let mut relay = |dropped: &mut HashSet<u16>, repaired: &mut usize| {
        let mut buf = [0u8; 2048];
        while let Ok((len, _)) = in_rtp.recv_from(&mut buf) {
            let sequence = u16::from_be_bytes([buf[2], buf[3]]);
            let first = highest.map_or(true, |h| sequence.wrapping_sub(h) as i16 > 0);
            if first {
                highest = Some(sequence);
                if sequence % DROP_EVERY == DROP_EVERY - 1 {
                    dropped.insert(sequence);
                    continue;
                }
            } else if dropped.contains(&sequence) {
                *repaired += 1;
            }
            out_rtp.send_to(&buf[..len], receiver_rtp).unwrap();
        }
        while let Ok((len, from)) = in_rtcp.recv_from(&mut buf) {
            librist_rtcp = Some(from);
            out_rtcp.send_to(&buf[..len], receiver_rtcp).unwrap();
        }
        while let Ok((len, _)) = out_rtcp.recv_from(&mut buf) {
            if let Some(to) = librist_rtcp {
                in_rtcp.send_to(&buf[..len], to).unwrap();
            }
        }
    };

    let mut received = HashSet::new();
    let mut buf = [0u8; 1500];
    for index in 0..PACKETS {
        sender.send(&[index as u8; 1316]).unwrap();
        thread::sleep(Duration::from_millis(2));
        relay(&mut dropped, &mut repaired);
        while let Some((_from, payload)) = receiver.try_recv_payload(&mut buf).unwrap() {
            received.insert(payload.payload[0]);
        }
        receiver
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while received.len() < PACKETS {
        relay(&mut dropped, &mut repaired);
        while let Some((_from, payload)) = receiver.try_recv_payload(&mut buf).unwrap() {
            received.insert(payload.payload[0]);
        }
        receiver
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        assert!(
            Instant::now() < deadline,
            "received {} of {PACKETS}; dropped {dropped:?}, repaired {repaired}; receiver {:?}",
            received.len(),
            receiver.stats()
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert!(
        dropped.len() >= PACKETS / usize::from(DROP_EVERY) - 1,
        "{dropped:?}"
    );
    assert!(
        repaired >= dropped.len(),
        "repaired {repaired} of {dropped:?}"
    );
    let stats = receiver.stats();
    assert!(stats.nack_packets > 0, "{stats:?}");
    assert_eq!(receiver.peer_addr(), Some(out_rtp.local_addr().unwrap()));
}

#[test]
fn librist_simple_sender_answers_pure_rust_receiver_echo_requests() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let flow_id = 0x1122_3344;
    let receiver_port = next_even_test_port_pair();
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
    let mut receiver =
        SimpleMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
    let sender_url = format!("rist://127.0.0.1:{}", receiver.local_addr().unwrap().port());
    let mut sender = rist::Sender::new(rist::Profile::Simple).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    // The rist-rs receiver sends an echo request with its reports; the
    // librist sender answers on the RTCP port and the receiver takes an
    // RTT sample from the answer (not from repairs: nothing is lost).
    let payload = mpegts_payload("LIBRIST SIMPLE ECHO");
    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    while receiver.stats().rtt_samples_echo == 0 {
        sender.send(&payload).unwrap();
        while receiver.try_recv_payload(&mut buf).unwrap().is_some() {}
        while receiver
            .try_recv_rtcp_and_respond(&mut buf)
            .unwrap()
            .is_some()
        {}
        receiver
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        assert!(
            Instant::now() < deadline,
            "no echo RTT sample from the librist Simple sender: {:?}",
            receiver.stats()
        );
        thread::sleep(Duration::from_millis(5));
    }
    let stats = receiver.stats();
    assert_eq!(stats.rtt_samples_karn, 0, "{stats:?}");
    assert!(stats.rtt_micros.is_some(), "{stats:?}");
}

#[test]
fn librist_simple_sender_to_pure_rust_ipv6_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let port = next_even_ipv6_test_port_pair();
    let receiver_addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0));
    let mut receiver =
        SimpleMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
    let sender_url = format!("rist://[::1]:{port}");
    let mut sender = rist::Sender::new(rist::Profile::Simple).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let payload = mpegts_payload("LIBRIST SIMPLE IPV6 TO PURE RUST");
    for _ in 0..5 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0u8; 1500];
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some((from, received)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert!(from.is_ipv6());
            assert!(received
                .payload
                .windows(b"LIBRIST SIMPLE IPV6 TO PURE RUST".len())
                .any(|window| window == b"LIBRIST SIMPLE IPV6 TO PURE RUST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the pure Rust Simple IPv6 receiver"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn librist_simple_ipv6_hostname_listener() -> Option<(rist::Receiver, SocketAddr)> {
    // Pinned librist reparses the URL to create the adjacent RTCP listener.
    // A hostname survives that path and the numeric sender address below
    // requires the listener to actually bind IPv6.
    let hostname = ["localhost", "ip6-localhost", "ip6-loopback"]
        .into_iter()
        .find(|hostname| {
            (*hostname, 0)
                .to_socket_addrs()
                .ok()
                .and_then(|mut addresses| addresses.next())
                .is_some_and(|address| address.ip() == Ipv6Addr::LOCALHOST)
        });
    let Some(hostname) = hostname else {
        eprintln!("no loopback hostname resolves to IPv6 first on this host");
        return None;
    };
    let mut address = ipv6_loopback_any();
    address.set_port(next_even_ipv6_test_port_pair());
    let mut receiver = rist::Receiver::new(rist::Profile::Simple).unwrap();
    receiver
        .add_peer(&format!("rist://@{hostname}:{}?buffer=120", address.port()))
        .unwrap();
    receiver.start().unwrap();
    eprintln!("Simple receiver listening at {hostname} for IPv6 sender on {address}");
    Some((receiver, address))
}

fn verify_simple_ipv6_delivery(
    receiver: &mut rist::Receiver,
    marker: &str,
    mut send: impl FnMut(&[u8]),
) {
    let payload = mpegts_payload_7(marker);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        send(&payload);
        if let Some(block) = receiver.read(Duration::from_millis(20)).unwrap() {
            assert_eq!(block.payload(), payload);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "no Simple IPv6 payload through hostname listener"
        );
    }
}

#[test]
fn librist_simple_ipv6_sender_to_librist_hostname_listener() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let Some((mut receiver, address)) = librist_simple_ipv6_hostname_listener() else {
        return;
    };
    let mut sender = rist::Sender::new(rist::Profile::Simple).unwrap();
    sender
        .add_peer(&format!("rist://{address}?buffer=120"))
        .unwrap();
    sender.start().unwrap();
    verify_simple_ipv6_delivery(&mut receiver, "LIBRIST SIMPLE IPV6 TO LIBRIST", |payload| {
        sender.send(payload).unwrap();
    });
}

#[test]
fn pure_rust_simple_ipv6_sender_to_librist_hostname_listener() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let Some((mut receiver, address)) = librist_simple_ipv6_hostname_listener() else {
        return;
    };
    let flow_id = 0x1122_3344;
    let mut sender = SimpleMioSender::connect(ipv6_loopback_any(), address, flow_id, 64).unwrap();
    let report = simple_rtcp_probe(flow_id);
    verify_simple_ipv6_delivery(&mut receiver, "RUST SIMPLE IPV6 TO LIBRIST", |payload| {
        sender.send_rtcp(&report).unwrap();
        sender
            .send_payload(payload, ntp_now(), Instant::now())
            .unwrap();
    });
}

#[test]
fn pure_rust_main_sender_to_librist_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    let mut sender =
        MainMioSender::connect(loopback_any(), receiver_addr, 0x1122_3344, 64).unwrap();
    send_main_session_probe(&mut sender);

    let payload = mpegts_payload_7("PURE RUST MAIN TO LIBRIST");
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert!(block.payload().starts_with(&[0x47]));
            assert!(block
                .payload()
                .windows(b"PURE RUST MAIN TO LIBRIST".len())
                .any(|window| window == b"PURE RUST MAIN TO LIBRIST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for librist Main receiver"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)] // The whole interop suite is intentionally serialized.
async fn pure_rust_main_sender_to_async_librist_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

    let receiver = rist::tokio::AsyncReceiver::bind(rist::Profile::Main, &receiver_url).unwrap();

    let mut sender =
        MainMioSender::connect(loopback_any(), receiver_addr, 0x1122_3344, 64).unwrap();
    send_main_session_probe(&mut sender);

    let payload = mpegts_payload_7("PURE RUST MAIN TO ASYNC LIBRIST");
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver
            .recv_timeout(Duration::from_millis(50))
            .await
            .unwrap()
        {
            assert!(block.payload().starts_with(&[0x47]));
            assert!(block
                .payload()
                .windows(b"PURE RUST MAIN TO ASYNC LIBRIST".len())
                .any(|window| window == b"PURE RUST MAIN TO ASYNC LIBRIST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for async librist Main receiver"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)] // The whole interop suite is intentionally serialized.
async fn av_contrib_style_main_sender_to_async_librist_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

    let receiver = rist::tokio::AsyncReceiver::bind(rist::Profile::Main, &receiver_url).unwrap();

    let mut sender = MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 8192).unwrap();
    send_main_session_probe(&mut sender);

    let payload = mpegts_payload_7("AV CONTRIB STYLE RUST TO ASYNC LIBRIST");
    let mut feedback_buf = [0u8; 65_536];
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        sender
            .try_recv_feedback_and_retransmit(&mut feedback_buf)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver
            .recv_timeout(Duration::from_millis(50))
            .await
            .unwrap()
        {
            assert!(block.payload().starts_with(&[0x47]));
            assert!(block
                .payload()
                .windows(b"AV CONTRIB STYLE RUST TO ASYNC LIBRIST".len())
                .any(|window| window == b"AV CONTRIB STYLE RUST TO ASYNC LIBRIST"));
            return;
        }

        assert!(
            Instant::now() < deadline,
            "timed out waiting for av-contrib-style async librist Main receiver"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[test]
fn librist_main_sender_to_pure_rust_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let receiver_port = next_even_test_port_pair();
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
    let mut receiver =
        MainMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
    let receiver_addr = receiver.local_addr().unwrap();
    let sender_url = format!("rist://127.0.0.1:{}", receiver_addr.port());

    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let payload = mpegts_payload_7("LIBRIST MAIN TO PURE RUST");
    for _ in 0..20 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some((_from, received)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert!(received.payload.starts_with(&[0x47]));
            assert!(received
                .payload
                .windows(b"LIBRIST MAIN TO PURE RUST".len())
                .any(|window| window == b"LIBRIST MAIN TO PURE RUST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pure Rust Main receiver"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn librist_main_sender_drives_native_realtime_playout() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let mut receiver = rist::pure::Receiver::bind_url(
        rist::pure::Profile::Main,
        "rist://@127.0.0.1:0?timing-mode=rtc&buffer=400",
    )
    .unwrap()
    .into_ordered(128, Duration::ZERO);
    let address = receiver.receiver().local_addr().unwrap();
    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&format!("rist://{address}")).unwrap();
    sender.start().unwrap();

    let payload = mpegts_payload_7("LIBRIST RTC CLOCK");
    let mut buffer = [0; 1500];
    let timeout = Instant::now() + Duration::from_secs(4);
    let mut next_send = Instant::now();
    let mut first_due = None;
    loop {
        let now = Instant::now();
        if now >= next_send {
            sender.send(&payload).unwrap();
            next_send = now + Duration::from_millis(10);
        }
        if let Some(received) = receiver.recv(&mut buffer).unwrap() {
            assert_eq!(received.payload, payload);
            assert!(Instant::now() >= first_due.expect("output had an RTC deadline"));
            return;
        }
        if let Some(due) = receiver
            .next_output_deadline()
            .filter(|_| first_due.is_none())
        {
            let hold = due.saturating_duration_since(now);
            assert!(
                (Duration::from_millis(200)..Duration::from_millis(550)).contains(&hold),
                "unexpected realtime hold {hold:?}"
            );
            first_due = Some(due);
        }
        assert!(
            now < timeout,
            "no media scheduled from the librist sender report"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn librist_main_sender_sustains_4k_rate_through_16_bit_wrap_without_nacks() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    const TARGET_BITRATE_BPS: u64 = 25_000_000;
    const PAYLOAD_BYTES: usize = 1_316;
    const PACKETS: u32 = u16::MAX as u32 + 1 + 1_024;
    const PACE_BATCH_PACKETS: u32 = 32;

    let flow_id = 0x1122_3344;
    let receiver_port = next_even_test_port_pair();
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
    let mut receiver = MainMioReceiver::bind(
        receiver_addr,
        flow_id,
        "rust-4k-sequence-wrap",
        NackMode::Range,
    )
    .unwrap();
    let sender_url = format!("rist://127.0.0.1:{}", receiver.local_addr().unwrap().port());
    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let mut payload = mpegts_payload_7("LIBRIST 4K RATE SEQUENCE WRAP");
    let mut receiver_buf = vec![0u8; 65_536];
    let mut received_packets = 0u32;
    let started = Instant::now();
    let packet_bits = (PAYLOAD_BYTES * 8) as u64;

    for sent_packets in 0..PACKETS {
        payload[4..8].copy_from_slice(&sent_packets.to_be_bytes());
        sender.send(&payload).unwrap();

        while let Some((_from, received)) = receiver.try_recv_payload(&mut receiver_buf).unwrap() {
            assert_eq!(received.payload.len(), PAYLOAD_BYTES);
            assert!(received.newly_missing.is_empty());
            assert!(!received.recovered);
            assert!(!received.duplicate);
            let application_sequence = u32::from_be_bytes(
                received.payload[4..8]
                    .try_into()
                    .expect("missing 4K probe sequence"),
            );
            assert_eq!(application_sequence, received_packets);
            received_packets += 1;
        }

        if (sent_packets + 1) % PACE_BATCH_PACKETS == 0 {
            let now = Instant::now();
            receiver.poll_rtcp_and_send(now, ntp_now()).unwrap();
            let target_elapsed = Duration::from_nanos(
                u64::from(sent_packets + 1) * packet_bits * 1_000_000_000 / TARGET_BITRATE_BPS,
            );
            if let Some(delay) = target_elapsed.checked_sub(started.elapsed()) {
                thread::sleep(delay);
            }
        }
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while received_packets < PACKETS {
        while let Some((_from, received)) = receiver.try_recv_payload(&mut receiver_buf).unwrap() {
            assert_eq!(received.payload.len(), PAYLOAD_BYTES);
            assert!(received.newly_missing.is_empty());
            assert!(!received.recovered);
            assert!(!received.duplicate);
            let application_sequence = u32::from_be_bytes(
                received.payload[4..8]
                    .try_into()
                    .expect("missing 4K probe sequence"),
            );
            assert_eq!(application_sequence, received_packets);
            received_packets += 1;
        }
        receiver
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        assert!(
            Instant::now() < deadline,
            "timed out after receiving {received_packets} of {PACKETS} sustained packets"
        );
        thread::sleep(Duration::from_millis(1));
    }

    let peer = receiver
        .peer_addr()
        .expect("pure receiver lost the librist peer");
    let flow_stats = receiver
        .peer_flow_ids(peer)
        .expect("pure receiver lost the librist peer flows")
        .into_iter()
        .filter_map(|flow_id| receiver.peer_flow_stats(peer, flow_id))
        .collect::<Vec<_>>();
    assert!(
        !flow_stats.is_empty(),
        "librist peer exposed no media flows"
    );
    let stats_received_packets = flow_stats
        .iter()
        .map(|stats| stats.received_packets)
        .sum::<u64>();
    let stats_duplicate_packets = flow_stats
        .iter()
        .map(|stats| stats.duplicate_packets)
        .sum::<u64>();
    let stats_total_missing_packets = flow_stats
        .iter()
        .map(|stats| stats.total_missing_packets)
        .sum::<u64>();
    let stats_currently_missing_packets = flow_stats
        .iter()
        .map(|stats| stats.currently_missing_packets)
        .sum::<u64>();
    let stats_recovered_packets = flow_stats
        .iter()
        .map(|stats| stats.recovered_packets)
        .sum::<u64>();
    let stats_feedback_packets = flow_stats
        .iter()
        .map(|stats| stats.feedback_packets)
        .sum::<u64>();
    let stats_nack_packets = flow_stats
        .iter()
        .map(|stats| stats.nack_packets)
        .sum::<u64>();
    let elapsed = started.elapsed();
    let payload_mbps =
        f64::from(PACKETS) * PAYLOAD_BYTES as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
    // One receiver report per second plus one echo request (RTT
    // measurement) per 100 ms, as librist's receiver sends them.
    let maximum_feedback_packets = elapsed
        .as_secs()
        .saturating_add(2)
        .saturating_mul(11)
        .saturating_mul(flow_stats.len() as u64);
    assert_eq!(received_packets, PACKETS);
    assert_eq!(stats_received_packets, u64::from(PACKETS));
    assert_eq!(stats_duplicate_packets, 0);
    assert_eq!(
        stats_total_missing_packets, 0,
        "zero-loss run generated missing state"
    );
    assert_eq!(
        stats_currently_missing_packets, 0,
        "zero-loss run retained missing state"
    );
    assert_eq!(
        stats_recovered_packets, 0,
        "zero-loss run unexpectedly entered recovery"
    );
    assert_eq!(stats_nack_packets, 0, "zero-loss run sent NACKs");
    assert!(
        stats_feedback_packets <= maximum_feedback_packets,
        "zero-loss run generated {} feedback packets in {:.3}s; expected at most {maximum_feedback_packets} periodic reports and echo requests",
        stats_feedback_packets,
        elapsed.as_secs_f64()
    );
    eprintln!(
        "librist-to-Rust wrap: packets={PACKETS} bytes={} elapsed={:.3}s payload_rate={payload_mbps:.3}Mbps flows={} duplicates={} missing_total={} missing_current={} recovered={} feedback={}",
        u64::from(PACKETS) * PAYLOAD_BYTES as u64,
        elapsed.as_secs_f64(),
        flow_stats.len(),
        stats_duplicate_packets,
        stats_total_missing_packets,
        stats_currently_missing_packets,
        stats_recovered_packets,
        stats_feedback_packets
    );
}

#[test]
fn librist_main_sender_recovers_every_injected_loss_for_pure_rust_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    const PACKETS: u8 = 21;
    const DROP_EVERY: u64 = 5;

    let flow_id = 0x1122_3344;
    let receiver_port = next_even_test_port_pair();
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
    let mut receiver =
        MainMioReceiver::bind(receiver_addr, flow_id, "rust-loss", NackMode::Range).unwrap();
    let mut proxy = LossProxy::bind(LossProxyConfig {
        listen: loopback_any(),
        upstream_bind: loopback_any(),
        target: receiver.local_addr().unwrap(),
        drop_every: DROP_EVERY,
    })
    .unwrap();
    let sender_url = format!("rist://{}", proxy.listen_addr().unwrap());
    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    for sequence in 0..PACKETS {
        sender.send(&[sequence; 1_316]).unwrap();
        proxy.poll().unwrap();
        thread::sleep(Duration::from_millis(2));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut received = HashSet::new();
    let mut receiver_buf = vec![0; 65_536];
    while received.len() < usize::from(PACKETS) {
        proxy.poll().unwrap();
        while let Some((_from, payload)) = receiver.try_recv_payload(&mut receiver_buf).unwrap() {
            assert_eq!(payload.payload.len(), 1_316);
            received.insert(payload.payload[0]);
        }
        receiver
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        proxy.poll().unwrap();

        assert!(
            Instant::now() < deadline,
            "timed out after receiving {} of {PACKETS} payloads; proxy={:?}, receiver={:?}",
            received.len(),
            proxy.stats(),
            receiver.stats()
        );
        thread::sleep(Duration::from_millis(1));
    }

    assert_eq!(proxy.stats().injected_drops, 4);
    assert_eq!(proxy.stats().recovered_forwards, 4);
    assert!(proxy.stats().all_injected_drops_recovered());
    let peer = receiver
        .peer_addr()
        .expect("pure receiver lost the proxy peer");
    let flow_stats = receiver
        .peer_flow_ids(peer)
        .unwrap()
        .into_iter()
        .filter_map(|flow_id| {
            receiver
                .peer_flow_stats(peer, flow_id)
                .map(|stats| (flow_id, stats))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        flow_stats
            .iter()
            .map(|(_, stats)| stats.received_packets)
            .sum::<u64>(),
        u64::from(PACKETS),
        "unexpected C media flow statistics: {flow_stats:?}"
    );
    assert_eq!(
        flow_stats
            .iter()
            .map(|(_, stats)| stats.recovered_packets)
            .sum::<u64>(),
        4,
        "unexpected C media recovery statistics: {flow_stats:?}"
    );
    assert_eq!(
        flow_stats
            .iter()
            .map(|(_, stats)| stats.currently_missing_packets)
            .sum::<u64>(),
        0,
        "C media flows retained missing packets: {flow_stats:?}"
    );
    // librist marks its repairs (SSRC | 1); they recover holes instead of
    // looking like a new flow, and give the receiver Karn RTT samples.
    let sum = |field: fn(&rist_core::ReceiverStats) -> u64| {
        flow_stats
            .iter()
            .map(|(_, stats)| field(stats))
            .sum::<u64>()
    };
    assert!(
        sum(|stats| stats.retry_packets_received) >= 4,
        "librist repairs not seen as retries: {flow_stats:?}"
    );
    // The echo round trip on its own: Karn samples from the repairs above
    // would hide a librist sender that ignores or mis-parses the rist-rs
    // receiver's echo requests.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        proxy.poll().unwrap();
        while receiver
            .try_recv_payload(&mut receiver_buf)
            .unwrap()
            .is_some()
        {}
        receiver
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        proxy.poll().unwrap();
        let echo_samples = receiver
            .peer_flow_ids(peer)
            .unwrap()
            .into_iter()
            .filter_map(|flow_id| receiver.peer_flow_stats(peer, flow_id))
            .map(|stats| stats.rtt_samples_echo)
            .sum::<u64>();
        if echo_samples >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "librist sender never answered an echo request: {flow_stats:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

/// librist numbers its RTP packets from 0 (`ctx->common.seq_rtp` starts at
/// 0) and never copies its first packet. With the first packets of the
/// stream dropped, the pure Rust receiver (`RecoveryTuning::default()`)
/// takes the stream as numbered from 0 and NACKs them, librist repairs them
/// from its history, and the default ordered buffer delivers the whole
/// stream in order, the first payloads included.
#[test]
fn librist_main_sender_first_packets_lost_are_repaired_for_pure_rust_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    const PACKETS: u8 = 20;
    for drop_first in [1_u64, 3] {
        let flow_id = 0x1122_3344;
        let receiver_port = next_even_test_port_pair();
        let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
        let mut receiver =
            MainMioReceiver::bind(receiver_addr, flow_id, "rust-start", NackMode::Range).unwrap();
        let mut ordered =
            rist_core::OrderedPayloadBuffer::with_deadline(1_024, Duration::from_millis(1_000));
        let mut proxy = LossProxy::bind(LossProxyConfig {
            listen: loopback_any(),
            upstream_bind: loopback_any(),
            target: receiver.local_addr().unwrap(),
            drop_every: 0,
        })
        .unwrap()
        .with_drop_first(drop_first);
        let sender_url = format!("rist://{}", proxy.listen_addr().unwrap());
        let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
        sender.add_peer(&sender_url).unwrap();
        sender.start().unwrap();

        for value in 0..PACKETS {
            sender.send(&[value; 1_316]).unwrap();
            proxy.poll().unwrap();
            thread::sleep(Duration::from_millis(2));
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut delivered = Vec::new();
        let mut released = Vec::new();
        let mut receiver_buf = vec![0; 65_536];
        while delivered.len() < usize::from(PACKETS) {
            proxy.poll().unwrap();
            while let Some((_from, payload)) = receiver.try_recv_payload(&mut receiver_buf).unwrap()
            {
                ordered
                    .push_into(payload, Instant::now(), &mut released)
                    .unwrap();
            }
            ordered.release_expired_into(Instant::now(), &mut released);
            delivered.extend(released.drain(..).map(|payload| payload.payload[0]));
            receiver
                .poll_rtcp_and_send(Instant::now(), ntp_now())
                .unwrap();
            proxy.poll().unwrap();
            assert!(
                Instant::now() < deadline,
                "drop_first {drop_first}: delivered {delivered:?}; proxy={:?}, ordered={:?}, receiver={:?}",
                proxy.stats(),
                ordered.stats(),
                receiver.stats()
            );
            thread::sleep(Duration::from_millis(1));
        }

        assert_eq!(
            delivered,
            (0..PACKETS).collect::<Vec<_>>(),
            "drop_first {drop_first}"
        );
        let stats = proxy.stats();
        assert_eq!(stats.injected_drops, drop_first, "{stats:?}");
        assert!(stats.all_injected_drops_recovered(), "{stats:?}");
        assert_eq!(ordered.stats().zero_starts, 1);
        assert_eq!(ordered.stats().gaps_skipped, 0);
        let peer = receiver
            .peer_addr()
            .expect("pure receiver lost the proxy peer");
        let startup_holes = receiver
            .peer_flow_ids(peer)
            .unwrap()
            .into_iter()
            .filter_map(|flow_id| receiver.peer_flow_stats(peer, flow_id))
            .map(|stats| stats.startup_holes)
            .sum::<u64>();
        assert_eq!(startup_holes, drop_first);
    }
}

#[test]
fn pure_rust_main_sender_recovers_every_injected_loss_for_librist_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    const PACKETS: u8 = 21;
    const DROP_EVERY: u64 = 5;

    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();
    let mut proxy = LossProxy::bind(LossProxyConfig {
        listen: loopback_any(),
        upstream_bind: loopback_any(),
        target: receiver_addr,
        drop_every: DROP_EVERY,
    })
    .unwrap();
    let mut sender = MainMioSender::connect(
        loopback_any(),
        proxy.listen_addr().unwrap(),
        0x1122_3344,
        64,
    )
    .unwrap();
    send_main_session_probe(&mut sender);
    proxy.poll().unwrap();

    let mut sender_buf = vec![0; 65_536];
    let mut serve = |sender: &mut MainMioSender, proxy: &mut LossProxy| {
        proxy.poll().unwrap();
        while sender.try_recv_event(&mut sender_buf).unwrap().is_some() {}
        sender
            .poll_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        proxy.poll().unwrap();
    };
    for index in 0..PACKETS {
        let payload = mpegts_payload_7(&format!("PURE RUST LOSS {index:02}"));
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        serve(&mut sender, &mut proxy);
        thread::sleep(Duration::from_millis(2));
    }

    // The librist receiver NACKs the dropped packets through the proxy and
    // the rist-rs sender repairs them (marked SSRC | 1).
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut received = HashSet::new();
    while received.len() < usize::from(PACKETS) {
        serve(&mut sender, &mut proxy);
        if let Some(block) = receiver.read(Duration::from_millis(2)).unwrap() {
            let label = block
                .payload()
                .windows(17)
                .find(|window| window.starts_with(b"PURE RUST LOSS "))
                .map(|window| window[15..17].to_vec())
                .expect("payload label");
            received.insert(label);
        }
        assert!(
            Instant::now() < deadline,
            "timed out after receiving {} of {PACKETS} payloads; proxy={:?}, sender={:?}",
            received.len(),
            proxy.stats(),
            sender.stats()
        );
    }
    let stats = proxy.stats();
    assert_eq!(stats.injected_drops, 4);
    assert!(stats.all_injected_drops_recovered(), "{stats:?}");
    assert!(sender.stats().retransmitted_packets >= 4);
}

#[test]
fn librist_receiver_gets_echo_answers_from_pure_rust_sender() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    // librist starts a peer's RTT at its effective rtt_min (about 125 ms
    // with the default buffer) and moves it by one eighth per echo
    // response it accepts (only responses that carry the SSRC of its
    // request). Once echo is on it ignores receiver reports, and a receiver
    // has no other RTT source, so a flow RTT that falls to a few ms on
    // loopback proves that librist took the rist-rs sender's answers.
    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let receiver = rist::tokio::AsyncReceiver::bind(rist::Profile::Main, &receiver_url).unwrap();
    let mut sender =
        MainMioSender::connect(loopback_any(), receiver_addr, 0x1122_3344, 64).unwrap();
    send_main_session_probe(&mut sender);
    librist_rtt_follows_echo_answers(&receiver, || {
        sender
            .send_payload(
                &mpegts_payload_7("PURE RUST ECHO"),
                ntp_now(),
                Instant::now(),
            )
            .unwrap();
        let mut buf = vec![0; 65_536];
        while sender.try_recv_event(&mut buf).unwrap().is_some() {}
        sender.stats()
    });
}

#[test]
fn librist_simple_receiver_gets_echo_answers_from_pure_rust_sender() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let receiver = rist::tokio::AsyncReceiver::bind(rist::Profile::Simple, &receiver_url).unwrap();
    let sender_port = next_even_test_port_pair();
    let sender_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port));
    let mut sender = SimpleMioSender::connect(sender_addr, receiver_addr, 0x1122_3344, 64).unwrap();
    sender.send_rtcp(&simple_rtcp_probe(0x1122_3344)).unwrap();
    let mut buf = vec![0; 65_536];
    librist_rtt_follows_echo_answers(&receiver, || {
        sender
            .send_payload(
                &mpegts_payload_7("PURE RUST SIMPLE ECHO"),
                ntp_now(),
                Instant::now(),
            )
            .unwrap();
        while sender
            .try_recv_feedback_and_retransmit_at(&mut buf, ntp_now())
            .unwrap()
            .is_some()
        {}
        sender.stats()
    });
}

/// Drives `step` (send a packet, serve feedback, return the sender's stats)
/// every 5 ms until the librist receiver's flow RTT (reported once a
/// second) has fallen from its starting value of at least 20 ms to under a
/// quarter of it, and checks that the rist-rs sender answered echo
/// requests. An unanswered or rejected echo leaves the RTT where it started.
fn librist_rtt_follows_echo_answers(
    receiver: &rist::tokio::AsyncReceiver,
    mut step: impl FnMut() -> rist_core::SenderStats,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut reported = Vec::new();
    loop {
        let sender_stats = step();
        while receiver.try_recv().unwrap().is_some() {}
        if let Some(stats) = receiver.raw_stats().filter(|stats| stats.peer_count >= 1) {
            if reported.last() != Some(&stats.rtt) {
                reported.push(stats.rtt);
            }
            let start = reported.iter().copied().max().unwrap_or(0);
            if start >= 20 && stats.rtt * 4 < start {
                assert!(
                    sender_stats.echo_responses >= 2,
                    "librist RTT fell without echo answers: {sender_stats:?}"
                );
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "librist receiver RTT did not follow the echo answers \
             (RTT ms per stats report: {reported:?}); sender: {sender_stats:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn pure_rust_main_sender_to_librist_ipv6_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let port = next_even_ipv6_test_port_pair();
    let receiver_url = format!("rist://@[::1]:{port}");
    let receiver_addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0));
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    let mut sender =
        MainMioSender::connect(ipv6_loopback_any(), receiver_addr, flow_id, 64).unwrap();
    send_main_session_probe(&mut sender);
    let payload = mpegts_payload_7("PURE RUST MAIN IPV6 TO LIBRIST");
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert!(block
                .payload()
                .windows(b"PURE RUST MAIN IPV6 TO LIBRIST".len())
                .any(|window| window == b"PURE RUST MAIN IPV6 TO LIBRIST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the librist Main IPv6 receiver"
        );
    }
}

#[test]
fn librist_main_sender_to_pure_rust_ipv6_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let port = next_even_ipv6_test_port_pair();
    let receiver_addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0));
    let mut receiver =
        MainMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
    let sender_url = format!("rist://[::1]:{port}");
    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let payload = mpegts_payload_7("LIBRIST MAIN IPV6 TO PURE RUST");
    for _ in 0..20 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0u8; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some((from, received)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert!(from.is_ipv6());
            assert!(received
                .payload
                .windows(b"LIBRIST MAIN IPV6 TO PURE RUST".len())
                .any(|window| window == b"LIBRIST MAIN IPV6 TO PURE RUST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the pure Rust Main IPv6 receiver"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn librist_main_callers_receive_from_native_weighted_listeners() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let local = loopback_any();
    let mut sender = rist_mio::MainMioMultiSender::bind(local, 0x1122_3344, 64).unwrap();
    let endpoints = [
        sender.add_listener(local, 1).unwrap(),
        sender.add_listener(local, 1).unwrap(),
    ];
    let receivers = [0, 0, 1].map(|listener| {
        let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
        receiver
            .add_peer(&format!("rist://{}?buffer=100", endpoints[listener]))
            .unwrap();
        receiver.start().unwrap();
        receiver
    });
    let mut feedback = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    while sender.peers().len() < receivers.len() {
        sender
            .service(Instant::now(), ntp_now(), &mut feedback)
            .unwrap();
        assert!(
            Instant::now() < deadline,
            "librist callers were not discovered"
        );
        thread::sleep(Duration::from_millis(1));
    }
    let payload = mpegts_payload_7("C CALLER NATIVE WEIGHTED LISTENER");
    for _ in 0..30 {
        sender
            .send_payload_with(&payload, ntp_now(), Instant::now(), |_, _, _, _| {})
            .unwrap();
        sender
            .service(Instant::now(), ntp_now(), &mut feedback)
            .unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    for receiver in receivers {
        let data = receiver
            .read(Duration::from_secs(2))
            .unwrap()
            .expect("each C caller receives its listener's data");
        assert_eq!(data.payload(), payload);
    }
}

#[test]
fn librist_main_srp_callers_receive_from_weighted_listeners_with_distinct_keys() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let first = next_even_test_port_pair();
    let second = loop {
        let port = next_even_test_port_pair();
        if port != first {
            break port;
        }
    };
    let endpoints = [first, second].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    let credentials = [
        ("first-viewer", "first-password", "first-psk", 128),
        ("second-viewer", "second-password", "second-psk", 256),
    ];
    let mut builder = rist::pure::MultiSender::builder(rist::pure::Profile::Main);
    for (index, (user, password, secret, aes)) in credentials.into_iter().enumerate() {
        builder = builder.listener_url(&format!(
            "rist://@{}?weight={}&secret={secret}&aes-type={aes}&username={user}&password={password}",
            endpoints[index], index + 1,
        )).unwrap();
    }
    let rist::pure::MultiSender::Main(mut sender) = builder.connect().unwrap() else {
        panic!("expected a Main sender");
    };

    let mut candidate = MainMioReceiver::connect(
        loopback_any(),
        endpoints[0],
        0x1122_3344,
        "candidate",
        NackMode::Range,
    )
    .unwrap();
    candidate.set_tx_key(PskKey::new(128, b"first-psk").unwrap());
    candidate.send_feedback().unwrap();
    candidate.enable_srp_client("first-viewer", b"first-password");
    candidate.start_srp_authentication().unwrap();
    let mut feedback = [0; 1500];
    sender
        .service(Instant::now(), ntp_now(), &mut feedback)
        .unwrap();
    assert!(
        sender.peers().is_empty(),
        "only an SRP proof admits a listener child"
    );

    let receivers = std::array::from_fn::<_, 2, _>(|index| {
        let (user, password, secret, aes) = credentials[index];
        let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
        receiver.add_peer(&format!(
            "rist://{}?secret={secret}&aes-type={aes}&username={user}&password={password}&buffer=100",
            endpoints[index],
        )).unwrap();
        receiver.start().unwrap();
        receiver
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while sender.peers().len() < receivers.len() {
        sender
            .service(Instant::now(), ntp_now(), &mut feedback)
            .unwrap();
        assert!(
            Instant::now() < deadline,
            "librist callers did not authenticate"
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(sender.peers().len(), receivers.len());
    assert!(sender.srp_authenticated());

    let mut selected = [0; 2];
    let payload = mpegts_payload_7("C SRP CALLER NATIVE WEIGHTED LISTENER");
    for _ in 0..30 {
        let sent = sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        assert_eq!(sent.peers.len(), 1);
        let endpoint = sender.peer_local_addr(sent.peers[0]).unwrap().unwrap();
        let index = endpoints
            .iter()
            .position(|address| *address == endpoint)
            .unwrap();
        selected[index] += 1;
        sender
            .service(Instant::now(), ntp_now(), &mut feedback)
            .unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(selected, [10, 20]);
    for receiver in receivers {
        let data = receiver
            .read(Duration::from_secs(2))
            .unwrap()
            .expect("SRP caller receives its listener's AES media");
        assert_eq!(data.payload(), payload);
    }
}

#[test]
fn librist_main_receiver_caller_from_pure_rust_sender_listener() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let sender_port = next_even_test_port_pair();
    let sender_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port));
    let mut sender = MainMioSender::listen(sender_addr, flow_id, 64).unwrap();
    let receiver_url = format!("rist://127.0.0.1:{sender_port}");
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    let mut control_buf = [0u8; 1500];
    let discovery_deadline = Instant::now() + Duration::from_secs(5);
    while sender.peer_addr().is_none() {
        sender.try_recv_event(&mut control_buf).unwrap();
        assert!(
            Instant::now() < discovery_deadline,
            "timed out waiting for the librist Main receiver caller"
        );
        thread::sleep(Duration::from_millis(1));
    }
    send_main_session_probe(&mut sender);

    let payload = mpegts_payload_7("LIBRIST MAIN CALLER FROM RUST LISTENER");
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert!(block
                .payload()
                .windows(b"LIBRIST MAIN CALLER FROM RUST LISTENER".len())
                .any(|window| window == b"LIBRIST MAIN CALLER FROM RUST LISTENER"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the librist Main receiver caller"
        );
    }
}

/// A keyed listening Rust sender chooses its peer only from RTCP that
/// passed the PSK checks: librist's encrypted RTCP does, so a librist
/// receiver caller with the right secret is chosen and gets the media.
#[test]
fn librist_main_aes_receiver_caller_from_pure_rust_sender_listener() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let sender_port = next_even_test_port_pair();
    let sender_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port));
    let mut sender = MainMioSender::listen(sender_addr, flow_id, 64).unwrap();
    sender.set_tx_key(PskKey::new(128, b"12345678").unwrap());
    sender.set_rx_key(PskKey::receiver(128, b"12345678").unwrap());
    let receiver_url = format!("rist://127.0.0.1:{sender_port}?secret=12345678&aes-type=128");
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    let mut control_buf = [0u8; 1500];
    let mut saw_feedback = false;
    let discovery_deadline = Instant::now() + Duration::from_secs(10);
    while sender.peer_addr().is_none() {
        match sender.try_recv_event(&mut control_buf) {
            Ok(Some(MainSenderEvent::Feedback { .. })) => saw_feedback = true,
            Ok(_) => thread::sleep(Duration::from_millis(1)),
            Err(error) => panic!("Rust sender refused librist's packet: {error}"),
        }
        assert!(
            Instant::now() < discovery_deadline,
            "timed out waiting for the encrypted librist Main receiver caller"
        );
    }
    assert!(saw_feedback, "the peer was chosen without RTCP");
    send_main_session_probe(&mut sender);

    let label = b"LIBRIST AES CALLER FROM RUST LISTENER";
    let payload = mpegts_payload_7("LIBRIST AES CALLER FROM RUST LISTENER");
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert!(block.payload().starts_with(&[0x47]));
            assert!(block
                .payload()
                .windows(label.len())
                .any(|window| window == label));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the encrypted librist Main receiver caller"
        );
    }
    let deadline = Instant::now() + Duration::from_millis(300);
    while Instant::now() < deadline {
        match sender.try_recv_event(&mut control_buf) {
            Ok(Some(_)) => {}
            Ok(None) => thread::sleep(Duration::from_millis(1)),
            Err(error) => panic!("Rust sender refused librist's packet: {error}"),
        }
    }
    let stats = sender.stats();
    assert_eq!(stats.clear_packets_dropped, 0);
    assert_eq!(stats.decrypt_rejected, 0);
    assert_eq!(stats.decrypt_latched, 0);
}

#[test]
fn pure_rust_main_receiver_caller_from_librist_sender_listener() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let sender_port = next_even_test_port_pair();
    let sender_url = format!("rist://@127.0.0.1:{sender_port}");
    let sender_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port));
    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let mut receiver = MainMioReceiver::connect(
        loopback_any(),
        sender_addr,
        flow_id,
        "rust",
        NackMode::Range,
    )
    .unwrap();
    receiver
        .send_keepalive_to(
            sender_addr,
            GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]),
        )
        .unwrap();
    let now = Instant::now();
    receiver.poll_rtcp_and_send(now, ntp_now()).unwrap();
    receiver
        .poll_rtcp_and_send(now + Duration::from_secs(1), ntp_now())
        .unwrap();
    thread::sleep(Duration::from_millis(20));

    let payload = mpegts_payload_7("RUST MAIN CALLER FROM LIBRIST LISTENER");
    for _ in 0..20 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0u8; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some((_from, received)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert!(received
                .payload
                .windows(b"RUST MAIN CALLER FROM LIBRIST LISTENER".len())
                .any(|window| window == b"RUST MAIN CALLER FROM LIBRIST LISTENER"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the pure Rust Main receiver caller"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn librist_main_receiver_caller_srp_to_pure_rust_sender_listener() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let sender_port = next_even_test_port_pair();
    let sender_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port));
    let mut sender = MainMioSender::listen(sender_addr, flow_id, 64).unwrap();
    sender.set_tx_key(PskKey::new(128, b"12345678").unwrap());
    sender.set_rx_key(PskKey::receiver(128, b"12345678").unwrap());
    let mut store = SrpCredentialStore::new();
    store.stage_password("testuser", b"testpassword").unwrap();
    sender.enable_srp_authenticator(store);

    let receiver_url = format!(
        "rist://127.0.0.1:{sender_port}?secret=12345678&aes-type=128&username=testuser&password=testpassword"
    );
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    drive_main_sender_srp_authenticator(&mut sender);
    assert!(sender.srp_authenticated());
    send_main_session_probe(&mut sender);

    let payload = mpegts_payload_7("LIBRIST SRP CALLER FROM RUST LISTENER");
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert!(block
                .payload()
                .windows(b"LIBRIST SRP CALLER FROM RUST LISTENER".len())
                .any(|window| window == b"LIBRIST SRP CALLER FROM RUST LISTENER"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the SRP-authenticated librist receiver caller"
        );
    }
}

#[test]
fn pure_rust_main_receiver_caller_srp_to_librist_sender_listener() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let sender_port = next_even_test_port_pair();
    let sender_url = format!(
        "rist://@127.0.0.1:{sender_port}?secret=12345678&aes-type=128&username=testuser&password=testpassword"
    );
    let sender_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, sender_port));
    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let mut receiver = MainMioReceiver::connect(
        loopback_any(),
        sender_addr,
        flow_id,
        "rust",
        NackMode::Range,
    )
    .unwrap();
    receiver.set_tx_key(PskKey::new(128, b"12345678").unwrap());
    receiver.set_rx_key(PskKey::receiver(128, b"12345678").unwrap());
    receiver.enable_srp_client("testuser", b"testpassword");
    receiver
        .send_keepalive_to(
            sender_addr,
            GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]),
        )
        .unwrap();
    receiver.start_srp_authentication().unwrap();
    drive_main_receiver_srp_client(&mut receiver);
    assert!(receiver.srp_authenticated());
    send_main_receiver_session_probe(&mut receiver, sender_addr);

    let payload = mpegts_payload_7("RUST SRP CALLER FROM LIBRIST LISTENER");
    for _ in 0..20 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0u8; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some((_from, received)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert!(received
                .payload
                .windows(b"RUST SRP CALLER FROM LIBRIST LISTENER".len())
                .any(|window| window == b"RUST SRP CALLER FROM LIBRIST LISTENER"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the SRP-authenticated pure Rust receiver caller"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn pure_rust_main_aes_sender_to_librist_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}?secret=12345678&aes-type=128");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    let mut sender =
        MainMioSender::connect(loopback_any(), receiver_addr, 0x1122_3344, 64).unwrap();
    sender.set_tx_key(PskKey::new(128, b"12345678").unwrap());
    sender.set_rx_key(PskKey::receiver(128, b"12345678").unwrap());
    send_main_session_probe(&mut sender);

    let payload = mpegts_payload_7("PURE RUST AES TO LIBRIST");
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert!(block.payload().starts_with(&[0x47]));
            assert!(block
                .payload()
                .windows(b"PURE RUST AES TO LIBRIST".len())
                .any(|window| window == b"PURE RUST AES TO LIBRIST"));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for encrypted librist Main receiver"
        );
    }
    // librist's encrypted RTCP and keepalives back to the Rust sender pass
    // the PSK checks, and none come clear.
    let mut buf = [0; 1500];
    let mut events = 0;
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        match sender.try_recv_event(&mut buf) {
            Ok(Some(_)) => events += 1,
            Ok(None) => thread::sleep(Duration::from_millis(1)),
            Err(error) => panic!("Rust sender refused librist's packet: {error}"),
        }
    }
    let stats = sender.stats();
    assert!(
        events > 0 || stats.feedback_packets > 0,
        "no packet from the librist receiver"
    );
    assert_eq!(stats.clear_packets_dropped, 0);
    assert_eq!(stats.decrypt_rejected, 0);
    assert_eq!(stats.decrypt_latched, 0);
}

#[test]
fn librist_main_aes_sender_to_pure_rust_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let receiver_port = next_even_test_port_pair();
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
    let mut receiver =
        MainMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
    receiver.set_tx_key(PskKey::new(128, b"12345678").unwrap());
    receiver.set_rx_key(PskKey::receiver(128, b"12345678").unwrap());
    let receiver_addr = receiver.local_addr().unwrap();
    let sender_url = format!(
        "rist://127.0.0.1:{}?secret=12345678&aes-type=128",
        receiver_addr.port()
    );

    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let payload = mpegts_payload_7("LIBRIST AES TO PURE RUST");
    for _ in 0..20 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some((_from, received)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert!(received.payload.starts_with(&[0x47]));
            assert!(received
                .payload
                .windows(b"LIBRIST AES TO PURE RUST".len())
                .any(|window| window == b"LIBRIST AES TO PURE RUST"));
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for encrypted pure Rust Main receiver"
        );
        thread::sleep(Duration::from_millis(1));
    }
    // Every encrypted packet librist sent (data, RTCP, keepalives) passed
    // the PSK checks, and none came clear.
    let mut payloads = 1;
    let deadline = Instant::now() + Duration::from_millis(300);
    while Instant::now() < deadline {
        match receiver.try_recv_event(&mut buf).unwrap() {
            Some(rist_mio::MainReceiverEvent::Payload { .. }) => payloads += 1,
            Some(_) => {}
            None => thread::sleep(Duration::from_millis(1)),
        }
    }
    assert!(payloads >= 10, "{payloads} payloads");
    assert_eq!(receiver.psk_receive_counters(), Default::default());
}

#[test]
fn pure_rust_main_aes_sender_wrong_secret_does_not_reach_librist_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let port = next_even_test_port_pair();
    let receiver_url = format!("rist://@127.0.0.1:{port}?secret=12345678&aes-type=128");
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    let mut sender =
        MainMioSender::connect(loopback_any(), receiver_addr, 0x1122_3344, 64).unwrap();
    sender.set_tx_key(PskKey::new(128, b"wrongpass").unwrap());
    send_main_session_probe(&mut sender);

    let payload = mpegts_payload_7("WRONG SECRET TO LIBRIST");
    for _ in 0..5 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        assert!(
            receiver.read(Duration::from_millis(50)).unwrap().is_none(),
            "librist receiver delivered payload encrypted with the wrong secret"
        );
        if Instant::now() >= deadline {
            return;
        }
    }
}

#[test]
fn librist_main_aes_sender_wrong_secret_does_not_reach_pure_rust_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let receiver_port = next_even_test_port_pair();
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
    let mut receiver =
        MainMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
    receiver.set_rx_key(PskKey::receiver(128, b"wrongpass").unwrap());
    let receiver_addr = receiver.local_addr().unwrap();
    let sender_url = format!(
        "rist://127.0.0.1:{}?secret=12345678&aes-type=128",
        receiver_addr.port()
    );

    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    let payload = mpegts_payload_7("LIBRIST WRONG SECRET");
    for _ in 0..5 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match receiver.try_recv_payload(&mut buf) {
            Ok(Some((_from, received))) => {
                panic!(
                    "pure Rust receiver delivered wrong-secret payload: {:02x?}",
                    &received.payload[..received.payload.len().min(16)]
                );
            }
            Ok(None) => {}
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {}
            Err(err) => panic!("unexpected receive error: {err}"),
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let counters = receiver.psk_receive_counters();
    assert!(counters.decrypt_rejected >= 1, "{counters:?}");
    assert_eq!(counters.clear_packets_dropped, 0, "{counters:?}");
}

/// The wrong-secret case above, many times (librist senders with fresh
/// nonces, each its own session at the Rust receiver): no payload gets
/// through. Run with RIST_INTEROP=1 RIST_INTEROP_STRESS=1 (iterations:
/// RIST_INTEROP_STRESS_ITERATIONS, default 500).
#[test]
fn librist_main_aes_sender_wrong_secret_stress_delivers_nothing() {
    if !interop_enabled() || std::env::var_os("RIST_INTEROP_STRESS").is_none() {
        return;
    }
    let _guard = lock_interop();
    let iterations: usize = std::env::var("RIST_INTEROP_STRESS_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(500);
    let flow_id = 0x1122_3344;
    let payload = mpegts_payload_7("LIBRIST WRONG SECRET");
    let mut buf = [0; 1500];
    let mut delivered = Vec::new();
    let mut other_events = 0u64;
    let mut quiet_iterations = 0usize;
    let mut total = rist_core::PskReceiveCounters::default();
    let started = Instant::now();
    for iteration in 0..iterations {
        let receiver_port = next_even_test_port_pair();
        let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
        let mut receiver =
            MainMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_rx_key(PskKey::receiver(128, b"wrongpass").unwrap());
        let sender_url = format!("rist://127.0.0.1:{receiver_port}?secret=12345678&aes-type=128");
        let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
        sender.add_peer(&sender_url).unwrap();
        sender.start().unwrap();
        for _ in 0..5 {
            sender.send(&payload).unwrap();
            thread::sleep(Duration::from_millis(10));
        }
        let deadline = Instant::now() + Duration::from_millis(150);
        while Instant::now() < deadline {
            match receiver.try_recv_event(&mut buf) {
                Ok(Some(rist_mio::MainReceiverEvent::Payload { payload, .. })) => {
                    delivered.push((
                        iteration,
                        payload.payload[..payload.payload.len().min(16)].to_vec(),
                    ));
                }
                Ok(Some(_)) => other_events += 1,
                Ok(None) => thread::sleep(Duration::from_millis(1)),
                Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {}
                Err(err) => panic!("unexpected receive error: {err}"),
            }
        }
        let counters = receiver.psk_receive_counters();
        if counters.decrypt_rejected + counters.decrypt_latched == 0 {
            quiet_iterations += 1;
        }
        total.add(counters);
        drop(sender);
    }
    eprintln!(
        "wrong-secret stress: {iterations} librist sessions in {:.1} s, {} payloads delivered, \
         {other_events} other events (keepalives), {} packets rejected after decryption, {} \
         dropped by the nonce latch, {} nonces latched, {} clear packets, {quiet_iterations} \
         sessions with no encrypted packet seen",
        started.elapsed().as_secs_f64(),
        delivered.len(),
        total.decrypt_rejected,
        total.decrypt_latched,
        total.nonce_latches,
        total.clear_packets_dropped,
    );
    assert!(
        delivered.is_empty(),
        "wrong-secret payloads delivered: {delivered:02x?}"
    );
    assert_eq!(total.clear_packets_dropped, 0);
    assert_eq!(quiet_iterations, 0, "sessions that sent nothing encrypted");
    assert!(total.nonce_latches >= iterations as u64);
}

#[test]
fn pure_rust_main_srp_client_sends_payload_to_librist_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let port = next_even_test_port_pair();
    let receiver_url = format!(
        "rist://@127.0.0.1:{port}?secret=12345678&aes-type=128&username=testuser&password=testpassword"
    );
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));

    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.add_peer(&receiver_url).unwrap();
    receiver.start().unwrap();

    let mut sender =
        MainMioSender::connect(loopback_any(), receiver_addr, 0x1122_3344, 64).unwrap();
    sender.set_tx_key(PskKey::new(128, b"12345678").unwrap());
    sender.set_rx_key(PskKey::receiver(128, b"12345678").unwrap());
    sender.enable_srp_client("testuser", b"testpassword");
    sender
        .send_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]))
        .unwrap();
    thread::sleep(Duration::from_millis(20));
    sender.start_srp_authentication().unwrap();
    drive_main_srp_client(&mut sender);
    assert!(sender.srp_authenticated());

    send_main_session_probe(&mut sender);
    let payload = mpegts_payload_7("PURE RUST SRP TO LIBRIST");
    for _ in 0..20 {
        sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert!(block.payload().starts_with(&[0x47]));
            assert!(block
                .payload()
                .windows(b"PURE RUST SRP TO LIBRIST".len())
                .any(|window| window == b"PURE RUST SRP TO LIBRIST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SRP-authenticated librist Main receiver"
        );
    }
}

#[test]
fn librist_main_srp_client_sends_payload_to_pure_rust_receiver() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();

    let flow_id = 0x1122_3344;
    let receiver_port = next_even_test_port_pair();
    let receiver_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, receiver_port));
    let mut receiver =
        MainMioReceiver::bind(receiver_addr, flow_id, "rust", NackMode::Range).unwrap();
    receiver.set_rx_key(PskKey::receiver(128, b"12345678").unwrap());
    let mut store = SrpCredentialStore::new();
    store.stage_password("testuser", b"testpassword").unwrap();
    receiver.enable_srp_authenticator(store);
    let receiver_addr = receiver.local_addr().unwrap();

    let sender_url = format!(
        "rist://127.0.0.1:{}?secret=12345678&aes-type=128&username=testuser&password=testpassword",
        receiver_addr.port()
    );
    let mut sender = rist::Sender::new(rist::Profile::Main).unwrap();
    sender.add_peer(&sender_url).unwrap();
    sender.start().unwrap();

    drive_main_srp_authenticator(&mut receiver);
    assert!(receiver.srp_authenticated());

    let payload = mpegts_payload_7("LIBRIST SRP TO PURE RUST");
    for _ in 0..20 {
        sender.send(&payload).unwrap();
        thread::sleep(Duration::from_millis(10));
    }

    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some((_from, received)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert!(received.payload.starts_with(&[0x47]));
            assert!(received
                .payload
                .windows(b"LIBRIST SRP TO PURE RUST".len())
                .any(|window| window == b"LIBRIST SRP TO PURE RUST"));
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for SRP-authenticated pure Rust Main receiver"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn send_main_session_probe(sender: &mut MainMioSender) {
    sender
        .send_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]))
        .unwrap();
    sender
        .send_buffer_negotiation(BufferNegotiation::session(1000, 250))
        .unwrap();
    let now = Instant::now();
    sender.poll_rtcp_and_send(now, ntp_now()).unwrap();
    sender
        .poll_rtcp_and_send(now + Duration::from_secs(1), ntp_now())
        .unwrap();
    thread::sleep(Duration::from_millis(20));
}

fn send_main_receiver_session_probe(receiver: &mut MainMioReceiver, peer: SocketAddr) {
    receiver
        .send_keepalive_to(peer, GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]))
        .unwrap();
    receiver
        .send_buffer_negotiation_to(peer, BufferNegotiation::session(1000, 250))
        .unwrap();
    let now = Instant::now();
    receiver.poll_rtcp_and_send(now, ntp_now()).unwrap();
    receiver
        .poll_rtcp_and_send(now + Duration::from_secs(1), ntp_now())
        .unwrap();
    thread::sleep(Duration::from_millis(20));
}

fn drive_main_srp_client(sender: &mut MainMioSender) {
    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sender.srp_authenticated() {
        read_c_srp_startup(sender.try_recv_eapol_and_respond(&mut buf));
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pure Rust SRP client"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn drive_main_sender_srp_authenticator(sender: &mut MainMioSender) {
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sender.srp_authenticated() {
        read_c_srp_startup(sender.try_recv_event(&mut buf));
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the pure Rust sender SRP authenticator"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn drive_main_receiver_srp_client(receiver: &mut MainMioReceiver) {
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while !receiver.srp_authenticated() {
        read_c_srp_startup(receiver.try_recv_event(&mut buf));
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the pure Rust receiver SRP client"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn drive_main_srp_authenticator(receiver: &mut MainMioReceiver) {
    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(5);
    while !receiver.srp_authenticated() {
        read_c_srp_startup(receiver.try_recv_eapol_and_respond(&mut buf));
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pure Rust SRP authenticator"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn read_c_srp_startup<T>(result: std::io::Result<Option<T>>) {
    if let Err(error) = result {
        // A librist startup datagram can be clear before its key is active.
        // The Rust peer rejects it and continues processing the EAP exchange.
        assert!(
            matches!(
                error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<rist_core::Error>()),
                Some(rist_core::Error::ClearPacketWithPsk)
            ),
            "unexpected librist SRP startup error: {error:?}"
        );
    }
}

fn mpegts_payload(label: &str) -> [u8; 188] {
    let mut payload = [0xff; 188];
    payload[0] = 0x47;
    payload[1] = 0x11;
    payload[2] = 0x11;
    payload[3] = 0x10;
    let bytes = label.as_bytes();
    payload[4..4 + bytes.len()].copy_from_slice(bytes);
    payload
}

fn mpegts_payload_7(label: &str) -> [u8; 1316] {
    let packet = mpegts_payload(label);
    let mut payload = [0xff; 1316];
    for chunk in payload.chunks_exact_mut(188) {
        chunk.copy_from_slice(&packet);
    }
    payload
}

#[test]
fn native_advanced_multi_sender_negotiates_c_caller_and_listener_paths() {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let c_port = next_even_test_port_pair();
    let mut c_listener = rist::Receiver::new(rist::Profile::Advanced).unwrap();
    c_listener.add_peer(&format!("rist://@127.0.0.1:{c_port}?secret=native-primary&aes-type=128&buffer=100&keepalive-interval=100")).unwrap();
    c_listener.start().unwrap();

    let r_port = next_even_test_port_pair();
    let rist::pure::MultiSender::Main(mut sender) = rist::pure::MultiSender::builder(rist::pure::Profile::Advanced)
        .peer_url(&format!("rist://127.0.0.1:{c_port}?secret=native-primary&aes-type=128&weight=0&compression=1&keepalive-interval=100"))
        .unwrap()
        .listener_url(&format!("rist://@127.0.0.1:{r_port}?secret=native-secondary&aes-type=256&weight=0&keepalive-interval=100"))
        .unwrap()
        .connect()
        .unwrap() else { panic!("an Advanced multipath sender uses the Main-compatible transport"); };
    let mut c_caller = rist::Receiver::new(rist::Profile::Advanced).unwrap();
    c_caller.add_peer(&format!("rist://127.0.0.1:{r_port}?secret=native-secondary&aes-type=256&buffer=100&keepalive-interval=100")).unwrap();
    c_caller.start().unwrap();

    let mut events = [0; 1500];
    let probe = mpegts_payload_7("ADVANCED MULTIPATH NEGOTIATION");
    let deadline = Instant::now() + Duration::from_secs(5);
    while sender.peers().len() != 2
        || sender.peer_uses_advanced(0) != Some(true)
        || sender.peer_uses_advanced(1) != Some(true)
    {
        sender
            .service(Instant::now(), ntp_now(), &mut events)
            .unwrap();
        sender
            .send_payload_with(&probe, ntp_now(), Instant::now(), |_, _, _, _| {})
            .unwrap();
        assert!(
            Instant::now() < deadline,
            "both C peers did not negotiate Direct, peers={:?}",
            sender.peers()
        );
        thread::sleep(Duration::from_millis(10));
    }
    let payload = mpegts_payload_7("ADVANCED MULTIPATH BOTH LEGS");
    for _ in 0..20 {
        let sent = sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        assert_eq!(sent.peers.len(), 2);
        assert_eq!(
            sent.peer_packets[0].packet.rtp_sequence,
            sent.peer_packets[1].packet.rtp_sequence
        );
        for peer in sent.peer_packets {
            let packet = rist_core::advanced::AdvancedPacket::decode(&peer.packet.bytes).unwrap();
            assert!(matches!(
                packet.header.psk,
                rist_core::advanced::AdvancedPsk::AesCtr { .. }
            ));
        }
        sender
            .service(Instant::now(), ntp_now(), &mut events)
            .unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(sender.set_peer_weight(0, 1));
    assert!(sender.set_peer_weight(1, 2));
    let mut selections = [0; 2];
    for _ in 0..30 {
        let sent = sender
            .send_payload(&payload, ntp_now(), Instant::now())
            .unwrap();
        assert_eq!(sent.peers.len(), 1);
        selections[sent.peers[0]] += 1;
    }
    assert_eq!(selections, [10, 20]);
    for receiver in [c_listener, c_caller] {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            if receiver
                .read(Duration::from_millis(50))
                .unwrap()
                .is_some_and(|block| block.payload() == payload)
            {
                break;
            }
            assert!(
                Instant::now() < end,
                "C receiver failed to decrypt native Direct media"
            );
        }
    }
}

#[test]
fn pure_rust_advanced_sender_switches_and_delivers_native_lz4_to_librist() {
    rust_advanced_sender_to_librist(None);
}

#[test]
fn pure_rust_advanced_sender_uses_native_aes_ctr_to_librist() {
    rust_advanced_sender_to_librist(Some("advanced-interop-key"));
}

fn rust_advanced_sender_to_librist(secret: Option<&str>) {
    use rist_core::advanced::{AdvancedCompression, AdvancedPacket, AdvancedPsk};

    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let port = next_even_test_port_pair();
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let mut receiver = rist::Receiver::new(rist::Profile::Advanced).unwrap();
    let encryption = secret.map_or(String::new(), |secret| {
        format!("&secret={secret}&aes-type=128")
    });
    receiver
        .add_peer(&format!("rist://@{addr}?buffer=40{encryption}"))
        .unwrap();
    receiver.start().unwrap();

    let mut sender =
        MainMioSender::connect(loopback_any(), addr.into(), 0x3141_5926, 1024).unwrap();
    sender.enable_advanced(rist_core::VirtualPorts {
        src: 1234,
        dst: 4567,
    });
    sender.set_ports(1234, 4567);
    sender.set_advanced_compression(true);
    if let Some(secret) = secret {
        sender.set_tx_key(PskKey::new(128, secret).unwrap());
    }
    send_main_session_probe(&mut sender);

    let deadline = Instant::now() + Duration::from_secs(7);
    let mut buf = [0; 1500];
    let fallback = mpegts_payload_7("MAIN BEFORE CAPABILITY");
    let native = mpegts_payload_7("ADVANCED COMPRESSED");
    let mut negotiated = false;
    while Instant::now() < deadline {
        sender.service(Instant::now(), ntp_now(), &mut buf).unwrap();
        let wire = sender
            .send_payload(
                if negotiated { &native } else { &fallback },
                ntp_now(),
                Instant::now(),
            )
            .unwrap();
        if let Ok(packet) = AdvancedPacket::decode(&wire.bytes) {
            assert_eq!(packet.header.compression, AdvancedCompression::Lz4);
            assert_eq!(
                matches!(packet.header.psk, AdvancedPsk::AesCtr { .. }),
                secret.is_some()
            );
            negotiated = true;
        }
        if let Some(data) = receiver.read(Duration::from_millis(15)).unwrap() {
            if data.payload() == native {
                assert!(negotiated);
                assert_eq!(data.virtual_source_port(), 1234);
                assert_eq!(data.virtual_destination_port(), 4567);
                return;
            }
        }
    }
    panic!("no native compressed delivery from Rust Advanced sender, negotiated={negotiated}");
}

#[test]
fn librist_advanced_sender_delivers_native_lz4_and_flow_attributes_to_rust() {
    librist_advanced_sender_to_rust(None);
}

#[test]
fn librist_advanced_sender_uses_native_aes_ctr_to_rust() {
    librist_advanced_sender_to_rust(Some("advanced-interop-key"));
}

#[test]
fn librist_advanced_sender_installs_authenticated_v4_passphrase_on_rust_receiver() {
    use rist_core::advanced::AdvancedPsk;

    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let secret = "librist-advanced-v4";
    let mut store = SrpCredentialStore::new();
    store.stage_password("testuser", b"testpassword").unwrap();
    let mut receiver =
        MainMioReceiver::bind(loopback_any(), 0x3141_5926, "rust", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_tx_key(PskKey::new(128, secret).unwrap());
    // Only the authenticated v4 exchange can correct this receive passphrase.
    receiver.set_rx_key(PskKey::receiver(128, b"deliberately-wrong").unwrap());
    receiver.enable_srp_authenticator(store);
    let address = receiver.local_addr().unwrap();
    let mut sender = rist::Sender::new(rist::Profile::Advanced).unwrap();
    sender
        .add_peer(&format!("rist://{address}?compression=1&buffer=40&secret={secret}&aes-type=128&username=testuser&password=testpassword"))
        .unwrap();
    sender.start().unwrap();

    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(8);
    let payload = mpegts_payload_7("ADVANCED V4 PASSPHRASE");
    let mut delivered = false;
    while Instant::now() < deadline {
        sender.send(&payload).unwrap();
        match receiver.try_recv_event(&mut buf) {
            Ok(Some(rist_mio::MainReceiverEvent::Payload {
                from,
                payload: data,
            })) => {
                if let Some(metadata) = receiver.advanced_media_metadata(from) {
                    assert!(matches!(metadata.header.psk, AdvancedPsk::AesCtr { .. }));
                    assert_eq!(data.payload, payload);
                    delivered = true;
                    break;
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                // Traffic encrypted before the passphrase was installed.
            }
            Err(error) => panic!("{error:?}"),
        }
        receiver
            .poll_all_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        receiver
            .poll_keepalive_all(Instant::now(), GreKeepalive::librist_default([0; 6]))
            .unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    assert!(receiver.srp_authenticated());
    assert!(
        delivered,
        "the v4 passphrase did not decrypt native Advanced media"
    );
}

#[test]
fn rust_advanced_sender_delivers_v4_passphrase_to_librist_receiver() {
    use rist_core::advanced::{AdvancedPacket, AdvancedPsk};
    use rist_core::EapSrpAuthenticatorSession;

    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let initial_secret = "bootstrap-advanced-v4";
    let mut sender = MainMioSender::listen(loopback_any(), 0x3141_5926, 1024).unwrap();
    sender.enable_advanced(rist_core::VirtualPorts::default());
    sender.set_advanced_compression(true);
    sender.set_tx_key(PskKey::new(128, initial_secret).unwrap());
    let mut users = SrpCredentialStore::new();
    users.stage_password("testuser", b"testpassword").unwrap();
    sender.set_srp_authenticator_session(
        EapSrpAuthenticatorSession::new(users).with_tx_passphrase(b"native-advanced-v4"),
    );

    let address = sender.local_addr().unwrap();
    let mut receiver = rist::Receiver::new(rist::Profile::Advanced).unwrap();
    receiver
        .add_peer(&format!("rist://{address}?buffer=40&secret={initial_secret}&aes-type=128&username=testuser&password=testpassword"))
        .unwrap();
    receiver.start().unwrap();
    drive_main_sender_srp_authenticator(&mut sender);
    assert!(sender.srp_authenticated());

    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(8);
    let fallback = mpegts_payload_7("MAIN BEFORE CAPABILITY");
    let native = mpegts_payload_7("NATIVE V4 PASSPHRASE");
    let mut upgraded = false;
    while Instant::now() < deadline {
        sender.service(Instant::now(), ntp_now(), &mut buf).unwrap();
        let wire = sender
            .send_payload(
                if upgraded { &native } else { &fallback },
                ntp_now(),
                Instant::now(),
            )
            .unwrap();
        if let Ok(packet) = AdvancedPacket::decode(&wire.bytes) {
            assert!(matches!(packet.header.psk, AdvancedPsk::AesCtr { .. }));
            upgraded = true;
        }
        if let Some(data) = receiver.read(Duration::from_millis(15)).unwrap() {
            if data.payload() == native {
                assert!(upgraded);
                return;
            }
        }
    }
    panic!("librist did not receive native Advanced media under the new passphrase, upgraded={upgraded}");
}

fn librist_advanced_sender_to_rust(secret: Option<&str>) {
    if !interop_enabled() {
        return;
    }
    let _guard = lock_interop();
    let mut receiver =
        MainMioReceiver::bind(loopback_any(), 0x3141_5926, "rust", NackMode::Range).unwrap();
    receiver.enable_advanced();
    if let Some(secret) = secret {
        receiver.set_rx_key(PskKey::receiver(128, secret).unwrap());
    }
    let addr = receiver.local_addr().unwrap();
    let mut sender = rist::Sender::new(rist::Profile::Advanced).unwrap();
    let encryption = secret.map_or(String::new(), |secret| {
        format!("&secret={secret}&aes-type=128")
    });
    sender
        .add_peer(&format!(
            "rist://{addr}?compression=1&buffer=40{encryption}"
        ))
        .unwrap();
    sender.start().unwrap();

    let deadline = Instant::now() + Duration::from_secs(7);
    let payload = mpegts_payload_7("LIBRIST ADVANCED COMPRESSED");
    let mut buf = [0; 1500];
    while Instant::now() < deadline {
        sender.send(&payload).unwrap();
        if let Some(rist_mio::MainReceiverEvent::Payload {
            from,
            payload: data,
        }) = receiver.try_recv_event(&mut buf).unwrap()
        {
            assert_eq!(data.payload, payload);
            if let Some(attrs) = receiver.advanced_flow_attributes(from) {
                assert!(std::str::from_utf8(attrs)
                    .unwrap()
                    .contains("\"profile\":\"advanced\""));
                return;
            }
        }
        receiver
            .poll_all_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        receiver
            .poll_keepalive_all(Instant::now(), GreKeepalive::librist_default([0; 6]))
            .unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    panic!("did not receive native Advanced flow attributes from librist");
}
