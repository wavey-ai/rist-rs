use rist_core::packet::rtcp::NackMode;
use rist_core::{PskKey, ReceivedPayload};
use rist_mio::{MainMioMultiSender, MainMioReceiver};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[test]
fn multi_listener_weights_each_group_once_and_sends_to_all_its_receivers() {
    for keyed in [false, true] {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut sender = MainMioMultiSender::bind(local, 42, 16).unwrap();
        let listeners = [
            sender.add_listener(local, 1).unwrap(),
            sender.add_listener(local, 1).unwrap(),
        ];
        let mut receivers = [0, 0, 1].map(|listener| {
            MainMioReceiver::connect(local, listeners[listener], 42, "viewer", NackMode::Range)
                .unwrap()
        });
        if keyed {
            let key = PskKey::new(128, b"main listener test").unwrap();
            sender.set_tx_key(key.fresh_sender_copy());
            for receiver in &mut receivers {
                receiver.set_tx_key(key.fresh_sender_copy());
            }
        }
        for receiver in &mut receivers {
            receiver.send_feedback().unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buffer = [0; 1500];
        while sender.peers().len() != receivers.len() {
            sender
                .service(Instant::now(), rist_core::time::ntp_now(), &mut buffer)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "listeners did not learn their receivers"
            );
        }
        let mut groups = Vec::new();
        for input in [b"first", b"after"] {
            let result = sender
                .send_payload(input, rist_core::time::ntp_now(), Instant::now())
                .unwrap();
            assert!(!result.peers.is_empty());
            let first = sender.peer_local_addr(result.peers[0]).unwrap().unwrap();
            for peer in result.peers {
                assert_eq!(sender.peer_local_addr(peer).unwrap(), Some(first));
            }
            groups.push((first, input));
        }
        assert_ne!(groups[0].0, groups[1].0);
        for (receiver, listener) in
            receivers
                .iter_mut()
                .zip([listeners[0], listeners[0], listeners[1]])
        {
            let expected = groups.iter().find(|group| group.0 == listener).unwrap().1;
            let ReceivedPayload { payload, .. } = loop {
                if let Some((_, payload)) = receiver.try_recv_payload(&mut buffer).unwrap() {
                    break payload;
                }
                assert!(
                    Instant::now() < deadline,
                    "listener did not deliver its packet"
                );
                std::thread::yield_now();
            };
            assert_eq!(&payload, expected);
        }
    }
}
