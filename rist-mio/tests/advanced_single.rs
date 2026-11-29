use rist_core::advanced::{
    advanced_rtp_timestamp, AdvancedControl, AdvancedEncapsulation, AdvancedNack, AdvancedNackLoss,
    AdvancedPacket, AdvancedPsk, MAIN_ADVANCED_CAPABILITIES,
};
use rist_core::packet::gre::{
    decode_main_packet, encode_encrypted_reduced_payload, GreKeepalive, MainPacket, ReducedHeader,
};
use rist_core::packet::rtcp::{encode_nack_compound, NackMode};
use rist_core::packet::rtp::RtpPacket;
use rist_core::time::ntp_now;
use rist_core::{MainOutboundPacket, MainReceiverCore, PskKey, RecoveryTuning, VirtualPorts};
use rist_mio::{MainMioSender, MainSenderEvent};
use std::net::UdpSocket;
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

const FLOW: u32 = 0x1122_3344;
const SECRET: &[u8] = b"single Direct wire regression";

fn next_direct(socket: &UdpSocket, scratch: &mut [u8]) -> Vec<u8> {
    loop {
        let size = socket.recv(scratch).unwrap();
        let bytes = &scratch[..size];
        if AdvancedPacket::decode(bytes)
            .is_ok_and(|packet| packet.header.encapsulation == AdvancedEncapsulation::Direct)
        {
            return bytes.to_vec();
        }
    }
}

fn read_repairs(sender: &mut MainMioSender, scratch: &mut [u8]) -> Vec<MainOutboundPacket> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(MainSenderEvent::Feedback { retries, .. }) =
            sender.try_recv_event(scratch).unwrap()
        {
            assert!(!retries.is_empty());
            return retries;
        }
        assert!(Instant::now() < deadline, "missing Direct repair event");
        std::thread::yield_now();
    }
}

fn assert_direct(
    bytes: &[u8],
    sequence: u32,
    source: u16,
    ntp: u64,
    payload: &[u8],
    retry: bool,
) -> [u8; 4] {
    let packet = AdvancedPacket::decode(bytes).unwrap();
    assert_eq!(packet.header.sequence, sequence);
    assert_eq!(packet.header.timestamp, advanced_rtp_timestamp(ntp));
    assert_eq!(packet.header.retransmit, retry);
    assert_eq!(packet.header.flow_id.unwrap().inner(), source & 0x0fff);
    let AdvancedPsk::AesCtr { nonce, iv } = packet.header.psk else {
        panic!("Direct packet must carry AES-CTR");
    };
    let mut key = PskKey::receiver(128, SECRET).unwrap();
    assert_eq!(key.decrypt(nonce, 1, iv, packet.payload).unwrap(), payload);
    nonce
}

#[test]
fn keyed_single_sender_preserves_direct_repairs_and_main_fallback() {
    let local = "127.0.0.1:0".parse().unwrap();
    let sink = UdpSocket::bind(local).unwrap();
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut sender = MainMioSender::connect(local, sink.local_addr().unwrap(), FLOW, 32).unwrap();
    sender.enable_advanced(VirtualPorts::default());
    sender.set_tx_key(PskKey::with_key_rotation(128, 2, SECRET).unwrap());
    sender.set_rx_key(PskKey::receiver(128, SECRET).unwrap());
    sender.set_recovery_tuning(RecoveryTuning {
        history_by_time: false,
        first_packet_late_copy: Duration::ZERO,
        ..RecoveryTuning::default()
    });
    let address = sender.local_addr().unwrap();
    let mut peer = MainReceiverCore::new(FLOW, "sink", NackMode::Range);
    let mut peer_key = PskKey::new(128, SECRET).unwrap();
    peer.set_tx_key(peer_key.clone());
    let mut advertisement = GreKeepalive::librist_default([0; 6]);
    advertisement.json = &MAIN_ADVANCED_CAPABILITIES;
    sink.send_to(&peer.build_feedback().bytes, address).unwrap();
    sink.send_to(&peer.build_keepalive(advertisement).bytes, address)
        .unwrap();
    let mut scratch = [0; 2048];
    let deadline = Instant::now() + Duration::from_secs(2);
    while !matches!(
        sender.try_recv_event(&mut scratch).unwrap(),
        Some(MainSenderEvent::Keepalive { .. })
    ) {
        assert!(Instant::now() < deadline, "peer did not advertise Direct");
        std::thread::yield_now();
    }

    let now = Instant::now();
    let mut source_ntp = ntp_now();
    let mut originals = Vec::new();
    sender.set_next_rtp_sequence(u32::MAX - 1);
    for (index, sequence) in [u32::MAX - 1, u32::MAX, 0, 1].into_iter().enumerate() {
        source_ntp += 1 << 26;
        let payload = [index as u8; 188];
        let source = 0xf300 + index as u16;
        sender
            .send_payload_block_with_rtp_sequence_and_virtual_source_port(
                &payload,
                source_ntp,
                source_ntp,
                now,
                None,
                NonZeroU16::new(source),
            )
            .unwrap();
        let bytes = next_direct(&sink, &mut scratch);
        let nonce = assert_direct(&bytes, sequence, source, source_ntp, &payload, false);
        originals.push((sequence, source, source_ntp, payload, nonce));
    }
    assert_eq!(originals[0].4, originals[1].4);
    assert_ne!(originals[1].4, originals[2].4);

    assert_eq!(
        sender
            .poll_repairs_and_send(now + Duration::from_millis(1))
            .unwrap(),
        1
    );
    let (sequence, source, timestamp, payload, _) = originals[0];
    let scheduled = next_direct(&sink, &mut scratch);
    assert_direct(&scheduled, sequence, source, timestamp, &payload, true);

    let mut nack = Vec::new();
    AdvancedControl::Nack(AdvancedNack {
        media_ssrc: FLOW,
        first: u32::MAX,
        loss: AdvancedNackLoss::Range { additional: 1 },
    })
    .encode_packet(3, ntp_now(), FLOW, &mut nack)
    .unwrap();
    sink.send_to(&nack, address).unwrap();
    let repairs = read_repairs(&mut sender, &mut scratch);
    assert_eq!(repairs.len(), 2);
    for (repair, &(sequence, source, timestamp, payload, _)) in repairs.iter().zip(&originals[1..])
    {
        assert_eq!(repair.rtp_sequence, sequence);
        assert_eq!(repair.bytes, next_direct(&sink, &mut scratch));
        assert_direct(&repair.bytes, sequence, source, timestamp, &payload, true);
    }

    let rtcp = encode_nack_compound(NackMode::Range, FLOW, "sink", &[1]);
    let main = encode_encrypted_reduced_payload(
        2,
        10,
        ReducedHeader {
            src_port: 0,
            dst_port: 0,
        },
        &rtcp,
        &mut peer_key,
    );
    sink.send_to(&main, address).unwrap();
    let repairs = read_repairs(&mut sender, &mut scratch);
    assert_eq!(repairs.len(), 1);
    assert_eq!(repairs[0].bytes, next_direct(&sink, &mut scratch));
    let (sequence, source, timestamp, payload, _) = originals[3];
    assert_direct(
        &repairs[0].bytes,
        sequence,
        source,
        timestamp,
        &payload,
        true,
    );

    let later = Instant::now() + Duration::from_secs(3);
    let session = sender
        .poll_session_and_send_keepalive(later, GreKeepalive::librist_default([0; 6]))
        .unwrap();
    assert!(session.poll.timed_out);
    let fallback = sender.send_payload(b"fallback", ntp_now(), later).unwrap();
    let mut key = PskKey::receiver(128, SECRET).unwrap();
    let MainPacket::Reduced(packet) = decode_main_packet(&fallback.bytes, Some(&mut key)).unwrap()
    else {
        panic!("timed-out Direct path must use encrypted Main fallback");
    };
    let packet = RtpPacket::decode(&packet.payload).unwrap();
    assert_eq!(packet.header.sequence_number, 2);
    assert_eq!(packet.payload, b"fallback");
}
