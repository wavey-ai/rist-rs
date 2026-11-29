use rist_core::advanced::{AdvancedCompression, AdvancedPacket};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{MergeMode, SplitMode};
use rist_mio::{MainMioMultiSender, MainMioPeerNetwork, MainMioReceiver, NetworkInterface};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[test]
fn advanced_split_pairs_merge_across_weighted_legs_at_the_32_bit_wrap() {
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let flow = 42;
    let mut receiver = MainMioReceiver::bind(local, flow, "receiver", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver
        .set_merge_mode(MergeMode::Auto, Duration::from_millis(200))
        .unwrap();
    let destination = receiver.local_addr().unwrap();
    let reserved = [(); 2].map(|_| UdpSocket::bind(local).unwrap());
    let sources = std::array::from_fn::<_, 2, _>(|index| reserved[index].local_addr().unwrap());
    drop(reserved);
    let mut sender = MainMioMultiSender::bind(local, flow, 32).unwrap();
    sender.enable_advanced();
    sender.set_advanced_compression(true);
    for source in sources {
        sender
            .add_peer_with_network(
                destination,
                1,
                MainMioPeerNetwork {
                    local: source,
                    interface: NetworkInterface::Default,
                    multicast_hop_limit: None,
                },
            )
            .unwrap();
        receiver.add_bonded_peer(source, 0).unwrap();
    }

    let mut scratch = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(3);
    while (0..2).any(|peer| sender.peer_uses_advanced(peer) != Some(true)) {
        sender
            .service(Instant::now(), ntp_now(), &mut scratch)
            .unwrap();
        while receiver.try_recv_event(&mut scratch).unwrap().is_some() {}
        assert!(Instant::now() < deadline, "both legs must negotiate Direct");
        std::thread::sleep(Duration::from_millis(1));
    }

    sender.set_split_mode(SplitMode::Auto);
    sender.set_next_rtp_sequence(u32::MAX - 2);
    let mut content = [0u8; 7 * 188];
    for (index, packet) in content.chunks_exact_mut(188).enumerate() {
        packet[0] = 0x47;
        packet[1] = index as u8;
    }
    for first_sequence in [u32::MAX - 1, 0] {
        let mut emitted = Vec::new();
        sender
            .send_payload_with(
                &content,
                ntp_now(),
                Instant::now(),
                |leg, meta, bytes, _| {
                    let packet = AdvancedPacket::decode(bytes).unwrap();
                    assert_eq!(packet.header.compression, AdvancedCompression::Lz4);
                    assert_eq!(packet.header.sequence, meta.rtp_sequence);
                    emitted.push((leg, packet.header));
                },
            )
            .unwrap();
        assert_eq!(emitted.len(), 2);
        assert_ne!(emitted[0].0, emitted[1].0);
        assert_eq!(emitted[0].1.sequence, first_sequence);
        assert_eq!(emitted[1].1.sequence, first_sequence + 1);
        assert_eq!(emitted[0].1.timestamp, emitted[1].1.timestamp);
        loop {
            if let Some((source, payload)) = receiver.try_recv_payload(&mut scratch).unwrap() {
                assert_eq!(source, sources[emitted[0].0]);
                assert_eq!(payload.sequence, first_sequence / 2);
                assert_eq!(payload.payload, content);
                break;
            }
            assert!(Instant::now() < deadline, "split halves were not merged");
            std::thread::yield_now();
        }
    }
}
