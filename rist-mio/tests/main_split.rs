use rist_core::packet::rtcp::NackMode;
use rist_core::{MergeMode, PskKey, SplitMode};
use rist_mio::{MainMioMultiSender, MainMioPeerNetwork, MainMioReceiver, NetworkInterface};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

#[test]
fn main_bond_splits_across_weighted_paths_and_merges_both_halves() {
    for keyed in [false, true] {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let mut receiver = MainMioReceiver::bind(local, 42, "receiver", NackMode::Range).unwrap();
        receiver
            .set_merge_mode(MergeMode::Auto, Duration::from_millis(750))
            .unwrap();
        let mut sender = MainMioMultiSender::bind(local, 42, 16).unwrap();
        sender.set_next_rtp_sequence(5);
        sender.set_split_mode(SplitMode::Half);
        if keyed {
            let key = PskKey::new(128, b"main split test").unwrap();
            receiver.set_tx_key(key.fresh_sender_copy());
            sender.set_tx_key(key);
        }
        let reservations = [
            UdpSocket::bind(local).unwrap(),
            UdpSocket::bind(local).unwrap(),
        ];
        let origins =
            std::array::from_fn::<_, 2, _>(|index| reservations[index].local_addr().unwrap());
        drop(reservations);
        for (index, origin) in origins.into_iter().enumerate() {
            let peer = sender
                .add_peer_with_network(
                    receiver.local_addr().unwrap(),
                    1,
                    MainMioPeerNetwork {
                        local: origin,
                        interface: NetworkInterface::Default,
                        multicast_hop_limit: None,
                    },
                )
                .unwrap();
            assert_eq!(peer, index);
            receiver.add_bonded_peer(origin, 0).unwrap();
        }
        let mut slices = Vec::new();
        let count = sender
            .send_payload_with(
                b"same timestamp, two links",
                rist_core::time::ntp_now(),
                Instant::now(),
                |peer, meta, _, _| slices.push((peer, meta.rtp_sequence)),
            )
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            slices.iter().map(|slice| slice.1).collect::<Vec<_>>(),
            [6, 7]
        );
        assert_ne!(slices[0].0, slices[1].0);

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buffer = [0; 1500];
        loop {
            if let Some((origin, payload)) = receiver.try_recv_payload(&mut buffer).unwrap() {
                assert_eq!(origin, origins[slices[0].0]);
                assert_eq!(payload.sequence, 3, "keyed={keyed}");
                assert_eq!(payload.payload, b"same timestamp, two links");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "pair did not merge (keyed={keyed})"
            );
            std::thread::yield_now();
        }
    }
}
