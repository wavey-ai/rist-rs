use rist_core::advanced::{
    AdvancedControl, AdvancedNack, AdvancedNackLoss, AdvancedPacket, AdvancedPsk,
    MAIN_ADVANCED_CAPABILITIES,
};
use rist_core::packet::gre::{decode_main_packet, GreKeepalive, MainPacket, ReducedHeader};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{MainReceiverCore, PskKey};
use rist_mio::{MainMioMultiSender, MainSenderEvent};
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

#[test]
fn advanced_legs_share_sequence_and_repair_across_wrap_after_separate_negotiation() {
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let flow = 0x1122_3344;
    let first = UdpSocket::bind(local).unwrap();
    let second = UdpSocket::bind(local).unwrap();
    let mut sender = MainMioMultiSender::bind(local, flow, 32).unwrap();
    sender.enable_advanced();
    sender.set_next_rtp_sequence(0x1_fffe);
    let address = sender.local_addr().unwrap();
    sender.add_peer(first.local_addr().unwrap(), 0).unwrap();
    let keyed = sender.add_peer(second.local_addr().unwrap(), 0).unwrap();
    assert!(sender.set_peer_ports(0, 1060, 6000));
    assert!(sender.set_peer_ports(keyed, 1070, 7000));
    let secret = b"advanced second path";
    sender.set_peer_psk(
        keyed,
        PskKey::new(128, secret).unwrap(),
        PskKey::receiver(128, secret).unwrap(),
    );
    let mut one = MainReceiverCore::new(flow, "first", NackMode::Range);
    let mut two = MainReceiverCore::new(flow, "second", NackMode::Range);
    two.set_tx_key(PskKey::new(128, secret).unwrap());
    let mut advertisement = GreKeepalive::librist_default([0; 6]);
    advertisement.json = &MAIN_ADVANCED_CAPABILITIES;
    let mut scratch = [0; 1500];

    let fallback = sender
        .send_payload(b"pre", ntp_now(), Instant::now())
        .unwrap();
    assert_eq!(fallback.peers, [0, 1]);
    assert!(fallback
        .peer_packets
        .iter()
        .all(|packet| packet.packet.rtp_sequence == 0x1_fffe
            && !AdvancedPacket::looks_like(&packet.packet.bytes)));

    first
        .send_to(&one.build_keepalive(advertisement).bytes, address)
        .unwrap();
    second
        .send_to(&two.build_keepalive(advertisement).bytes, address)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while sender.peer_uses_advanced(0) != Some(true) {
        sender
            .service(Instant::now(), ntp_now(), &mut scratch)
            .unwrap();
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert_eq!(
        sender.peer_uses_advanced(1),
        Some(false),
        "keepalive alone does not prove a PSK"
    );
    let mixed = send_with_source(&mut sender, b"one", 0xf315);
    assert_eq!(mixed[0].0, 0x1_ffff);
    assert_eq!(mixed[1].0, 0x1_ffff);
    let direct = AdvancedPacket::decode(&mixed[0].1).unwrap();
    assert_eq!(
        direct.header.flow_id.map(|id| (id.inner(), id.outer())),
        Some((0x315, 6000))
    );
    let mut receive_key = PskKey::receiver(128, secret).unwrap();
    let MainPacket::Reduced(reduced) =
        decode_main_packet(&mixed[1].1, Some(&mut receive_key)).unwrap()
    else {
        panic!("keyed path should use Main fallback until its proof arrives");
    };
    assert_eq!(
        reduced.reduced,
        ReducedHeader {
            src_port: 0xf315,
            dst_port: 7000
        }
    );

    second
        .send_to(&two.build_feedback().bytes, address)
        .unwrap();
    second
        .send_to(&two.build_keepalive(advertisement).bytes, address)
        .unwrap();
    while sender.peer_uses_advanced(1) != Some(true) {
        sender
            .service(Instant::now(), ntp_now(), &mut scratch)
            .unwrap();
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    let native = send_with_source(&mut sender, b"two", 0x316);
    let first_direct = AdvancedPacket::decode(&native[0].1).unwrap();
    let second_direct = AdvancedPacket::decode(&native[1].1).unwrap();
    assert_eq!(first_direct.header.sequence, 0x2_0000);
    assert_eq!(second_direct.header.sequence, first_direct.header.sequence);
    assert_eq!(
        second_direct.header.timestamp,
        first_direct.header.timestamp
    );
    assert_eq!(
        first_direct
            .header
            .flow_id
            .map(|id| (id.inner(), id.outer())),
        Some((0x316, 6000))
    );
    assert_eq!(
        second_direct
            .header
            .flow_id
            .map(|id| (id.inner(), id.outer())),
        Some((0x316, 7000))
    );
    let AdvancedPsk::AesCtr { nonce, iv } = second_direct.header.psk else {
        panic!("negotiated keyed leg should use Advanced AES-CTR");
    };
    let mut receive_key = PskKey::receiver(128, secret).unwrap();
    assert_eq!(
        receive_key
            .decrypt(nonce, 1, iv, second_direct.payload)
            .unwrap(),
        b"two"
    );

    // The pinned receiver's alternate body target must match the protected
    // form of its unprotected control SSRC on this established path.
    let mut feedback = Vec::new();
    for (media_ssrc, control_ssrc) in [(0x5566_7788, 0x7788_9901), (0x5566_7788, 0x5566_7788)] {
        feedback.clear();
        AdvancedControl::Nack(AdvancedNack {
            media_ssrc,
            first: 0x1_ffff,
            loss: AdvancedNackLoss::Range { additional: 0 },
        })
        .encode_packet(3, ntp_now(), control_ssrc, &mut feedback)
        .unwrap();
        let packet = AdvancedPacket::decode(&feedback).unwrap();
        let mut header = packet.header;
        header.ssrc = control_ssrc;
        let mut wire = Vec::new();
        header.encode(packet.payload, &mut wire).unwrap();
        first.send_to(&wire, address).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(MainSenderEvent::Feedback { from, retries }) =
                sender.try_recv_event(&mut scratch).unwrap()
            {
                assert_eq!(from, first.local_addr().unwrap());
                assert!(retries.is_empty());
                break;
            }
            assert!(Instant::now() < deadline, "waiting for Advanced feedback");
            std::thread::yield_now();
        }
    }
    feedback.clear();
    AdvancedControl::Nack(AdvancedNack {
        media_ssrc: flow,
        first: 0x1_ffff,
        loss: AdvancedNackLoss::Range { additional: 1 },
    })
    .encode_packet(3, ntp_now(), flow, &mut feedback)
    .unwrap();
    first.send_to(&feedback, address).unwrap();
    let repairs = loop {
        if let Some(MainSenderEvent::Feedback { retries, .. }) =
            sender.try_recv_event(&mut scratch).unwrap()
        {
            if !retries.is_empty() {
                break retries;
            }
        }
        assert!(Instant::now() < deadline, "Advanced repair was not sent");
        std::thread::yield_now();
    };
    assert_eq!(repairs.len(), 2);
    for (repair, (sequence, payload, source)) in repairs
        .iter()
        .zip([(0x1_ffff, b"one", 0x315), (0x2_0000, b"two", 0x316)])
    {
        let direct = AdvancedPacket::decode(&repair.bytes).unwrap();
        assert_eq!(direct.header.sequence, sequence);
        assert!(direct.header.retransmit);
        assert_eq!(direct.payload, payload);
        assert_eq!(
            direct.header.flow_id.map(|id| (id.inner(), id.outer())),
            Some((source, 6000))
        );
    }
}

fn send_with_source(
    sender: &mut MainMioMultiSender,
    payload: &[u8],
    source: u16,
) -> [(u32, Vec<u8>); 2] {
    let now_ntp = ntp_now();
    let mut packets = [(0, Vec::new()), (0, Vec::new())];
    assert_eq!(
        sender
            .send_payload_with_rtp_sequence_and_virtual_source_port(
                payload,
                now_ntp,
                now_ntp,
                Instant::now(),
                None,
                NonZeroU16::new(source),
                |peer, meta, head, body| {
                    packets[peer].0 = meta.rtp_sequence;
                    packets[peer].1.extend_from_slice(head);
                    packets[peer].1.extend_from_slice(body);
                },
            )
            .unwrap(),
        2
    );
    packets
}
