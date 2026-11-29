#![forbid(unsafe_code)]

use rist::pure;
use rist_core::advanced::{AdvancedHeader, AdvancedPacket};
use rist_core::time::ntp_now;
use rist_core::MainSenderCore;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn fixture() -> [u8; 7 * 188] {
    let mut ts = [0u8; 7 * 188];
    for (index, packet) in ts.chunks_exact_mut(188).enumerate() {
        packet[0] = 0x47;
        packet[1] = index as u8;
        packet[2..19].copy_from_slice(b"RIST Direct pair!");
    }
    ts
}

#[test]
fn rust_direct_split_advertises_auto_merge_to_librist_after_negotiation() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let endpoint = UdpSocket::bind(loopback()).unwrap().local_addr().unwrap();
    let mut c_receiver = rist::Receiver::new(rist::Profile::Advanced).unwrap();
    c_receiver
        .add_peer(&format!(
            "rist://@{endpoint}?merge=auto&buffer=150&secret=advanced-split-psk&aes-type=128"
        ))
        .unwrap();
    c_receiver.start().unwrap();

    let pure::Sender::Main(mut sender) = pure::Sender::builder(pure::Profile::Advanced)
        .peer_url(&format!(
            "rist://{endpoint}?split=auto&compression=1&secret=advanced-split-psk&aes-type=128"
        ))
        .unwrap()
        .connect()
        .unwrap()
    else {
        panic!("Advanced Main-compatible sender");
    };
    let mut scratch = [0; 1500];
    let until = Instant::now() + Duration::from_secs(6);
    loop {
        sender
            .service(Instant::now(), ntp_now(), &mut scratch)
            .unwrap();
        let wire = sender
            .send_payload(b"probe", ntp_now(), Instant::now())
            .unwrap();
        if AdvancedPacket::looks_like(&wire.bytes) {
            break;
        }
        assert!(
            Instant::now() < until,
            "librist did not negotiate Advanced Direct"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let packet = fixture();
    for _ in 0..20 {
        sender
            .send_payload_block(&packet, ntp_now(), Instant::now())
            .unwrap();
        sender
            .service(Instant::now(), ntp_now(), &mut scratch)
            .unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    let until = Instant::now() + Duration::from_secs(4);
    loop {
        if c_receiver
            .read(Duration::from_millis(50))
            .unwrap()
            .is_some_and(|received| received.payload() == packet)
        {
            return;
        }
        assert!(
            Instant::now() < until,
            "librist did not auto-merge an encrypted Direct pair"
        );
    }
}

#[test]
fn rust_auto_merges_librist_direct_splits() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let pure::Receiver::Main(mut receiver) = pure::Receiver::bind_url(
        pure::Profile::Advanced,
        "rist://@127.0.0.1:0?merge=auto&buffer=250&secret=advanced-split-psk&aes-type=128",
    )
    .unwrap() else {
        panic!("Advanced Main-compatible receiver");
    };
    let endpoint = receiver.local_addr().unwrap();
    let mut c_sender = rist::Sender::new(rist::Profile::Advanced).unwrap();
    c_sender
        .add_peer(&format!(
            "rist://{endpoint}?split=auto&compression=1&secret=advanced-split-psk&aes-type=128"
        ))
        .unwrap();
    c_sender.start().unwrap();

    let packet = fixture();
    let mut scratch = [0; 1500];
    let until = Instant::now() + Duration::from_secs(6);
    loop {
        c_sender.send(&packet).unwrap();
        while let Some(event) = receiver.try_recv_event(&mut scratch).unwrap() {
            if let rist_mio::MainReceiverEvent::Payload { from, payload } = event {
                if payload.payload == packet
                    && receiver
                        .advanced_media_metadata(from)
                        .is_some_and(|media| media.header.sequence / 2 == payload.sequence)
                {
                    return;
                }
            }
        }
        assert!(
            Instant::now() < until,
            "Rust did not merge librist Direct data"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn advanced_split_half_survives_switch_to_source_ordered_playout() {
    let flow = 42;
    let mut receiver = pure::Receiver::builder(pure::Profile::Advanced)
        .flow_id(flow)
        .listen_url("rist://@127.0.0.1:0?merge=pairs&timing-mode=source&buffer=500")
        .unwrap()
        .bind()
        .unwrap();
    let endpoint = receiver.local_addr().unwrap();
    let socket = UdpSocket::bind(loopback()).unwrap();
    let mut sender = MainSenderCore::new(flow, 32);
    socket
        .send_to(&sender.build_sender_report(ntp_now()).bytes, endpoint)
        .unwrap();
    let mut wire = Vec::new();
    AdvancedHeader::direct(32, 100, flow)
        .encode(b"first", &mut wire)
        .unwrap();
    socket.send_to(&wire, endpoint).unwrap();

    let mut scratch = [0; 1500];
    let until = Instant::now() + Duration::from_secs(3);
    while receiver.stats().received_packets == 0 {
        assert!(receiver.recv(&mut scratch).unwrap().is_none());
        assert!(Instant::now() < until, "Direct half was not accepted");
        thread::yield_now();
    }
    let mut ordered = receiver.into_ordered(16, Duration::from_millis(100));
    wire.clear();
    AdvancedHeader::direct(33, 100, flow)
        .encode(b"second", &mut wire)
        .unwrap();
    socket.send_to(&wire, endpoint).unwrap();
    loop {
        if let Some(received) = ordered.recv(&mut scratch).unwrap() {
            assert_eq!(received.sequence, 16);
            assert_eq!(received.payload, b"firstsecond");
            break;
        }
        assert!(Instant::now() < until, "Direct split pair was not merged");
        thread::sleep(Duration::from_millis(1));
    }
}
