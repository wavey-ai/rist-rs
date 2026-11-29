//! Integration tests for single-peer `send_payload_batch` and multi-core
//! `ShardedMainMultiSender` fan-out (clear, AES-128, and RTCP/NACK service).

use rist_core::packet::rtcp::NackMode;
use rist_core::{PskKey, RecoveryTuning};
use rist_mio::{
    MainMioMultiSender, MainMioReceiver, MainMioSender, RtpUdpSocket, ShardedMainMultiSender,
    SimpleMioReceiver, SimpleMioSender,
};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

#[test]
fn mio_transports_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<RtpUdpSocket>();
    assert_send::<SimpleMioSender>();
    assert_send::<SimpleMioReceiver>();
    assert_send::<MainMioSender>();
    assert_send::<MainMioMultiSender>();
    assert_send::<MainMioReceiver>();
    assert_send::<ShardedMainMultiSender>();
}

#[test]
fn main_sender_batch_delivers_all_encrypted_packets_to_batched_receiver() {
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let secret = b"batch-send-and-recv-aes128";
    let mut receiver =
        MainMioReceiver::bind(local, 0x2233_4454, "batch-rx", NackMode::Range).unwrap();
    receiver.set_rx_key(PskKey::receiver(128, secret).unwrap());
    receiver.set_recv_batching(true);

    let mut sender =
        MainMioSender::connect(local, receiver.local_addr().unwrap(), 0x2233_4454, 1_024).unwrap();
    sender.set_tx_key(PskKey::new(128, secret).unwrap());

    let mut payloads_owned = Vec::with_capacity(96);
    for i in 0..96u8 {
        let mut pkt = [0x47u8; 1316];
        pkt[1] = i;
        pkt[1315] = i.wrapping_mul(3);
        payloads_owned.push(pkt);
    }
    let refs: Vec<&[u8]> = payloads_owned.iter().map(|p| p.as_slice()).collect();

    let now = Instant::now();
    let accepted = sender.send_payload_batch(&refs, 0, now).unwrap();
    assert_eq!(accepted, 96);
    assert_eq!(sender.stats().sent_packets, 96);

    let mut buf = vec![0u8; 10_001];
    let mut got = Vec::with_capacity(96);
    let deadline = Instant::now() + Duration::from_secs(2);
    while got.len() < 96 {
        if let Some((_, payload)) = receiver.try_recv_payload(&mut buf).unwrap() {
            got.push(payload.payload);
        } else {
            assert!(Instant::now() < deadline, "only got {} of 96", got.len());
            std::thread::yield_now();
        }
    }
    for (idx, received) in got.iter().enumerate() {
        assert_eq!(received.as_slice(), payloads_owned[idx].as_slice());
    }
}

#[test]
fn sharded_multi_sender_fans_out_encrypted_streams_and_aggregates_stats() {
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let secret = b"sharded-fanout-aes128-secret";
    let mut receivers: Vec<MainMioReceiver> = (0..12)
        .map(|idx| {
            let mut rx =
                MainMioReceiver::bind(local, 0x4455_6676, format!("rx-{idx}"), NackMode::Range)
                    .unwrap();
            rx.set_rx_key(PskKey::receiver(128, secret).unwrap());
            rx.set_recv_batching(true);
            rx
        })
        .collect();

    let mut sender = ShardedMainMultiSender::bind(local, 0x4455_6676, 512, 4).unwrap();
    assert_eq!(sender.shard_count(), 4);
    assert_eq!(sender.shard_addrs().len(), 4);
    sender.set_tx_key(PskKey::new(128, secret).unwrap());
    sender.set_rx_key(PskKey::receiver(128, secret).unwrap());
    sender.set_recovery_tuning(RecoveryTuning {
        history_by_time: false,
        ..RecoveryTuning::librist_like()
    });

    for (idx, rx) in receivers.iter().enumerate() {
        let peer_id = sender.add_peer(rx.local_addr().unwrap(), 0).unwrap();
        assert_eq!(peer_id, idx);
        assert!(sender.peer_shard_addr(peer_id).is_some());
    }
    assert_eq!(sender.peer_count(), 12);

    let now = Instant::now();
    for seq in 0..16u8 {
        let mut payload = [0x47u8; 1316];
        payload[2] = seq;
        let accepted = sender
            .send_payload(&payload, u64::from(seq) << 20, now)
            .unwrap();
        assert_eq!(accepted, 12);
    }

    let stats = sender.stats();
    assert_eq!(stats.sent_packets, 16);

    let mut buf = vec![0u8; 10_001];
    let deadline = Instant::now() + Duration::from_secs(2);
    for (rx_idx, rx) in receivers.iter_mut().enumerate() {
        let mut count = 0usize;
        while count < 16 {
            if let Some((_, payload)) = rx.try_recv_payload(&mut buf).unwrap() {
                assert_eq!(payload.payload.len(), 1316);
                assert_eq!(payload.payload[2], count as u8);
                count += 1;
            } else {
                assert!(
                    Instant::now() < deadline,
                    "receiver {rx_idx} only received {count} of 16 packets"
                );
                std::thread::yield_now();
            }
        }
    }

    // Servicing all shards in parallel succeeds cleanly.
    let _ = sender.service_all(Instant::now(), 0).unwrap();
}
