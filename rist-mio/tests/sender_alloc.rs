//! Allocations on the mio Main sender's data path, counted by a global
//! allocator (this test binary only).

use rist_core::{CongestionControlMode, RecoveryConfig};
use rist_mio::{
    MainMioMultiSender, MainMioPeerNetwork, MainMioSender, NetworkInterface, SimpleMioMultiSender,
    SimpleMioReceiver,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.with(|count| count.set(count.get() + 1));
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations() -> u64 {
    ALLOCATIONS.with(Cell::get)
}

#[test]
fn send_payload_meta_allocates_nothing_once_warm() {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut sender = MainMioSender::connect(local, sink.local_addr().unwrap(), 2, 8_192).unwrap();
    sender.set_recovery_config(RecoveryConfig::default(), CongestionControlMode::Normal);
    let payload = [0x47u8; 1316];
    let start = Instant::now();
    let gap = Duration::from_nanos(31_250);
    let mut now = start;
    // Past the history's growth (it keeps about 2 s of packets).
    for _ in 0..100_000 {
        now += gap;
        sender.send_payload_meta(&payload, 0, now).unwrap();
        // The sink is never read: its queue overflows, as a slow path would.
    }
    // Hold the clock so no timer comes due while counting.
    assert!(sender.next_timeout().unwrap() > now);
    let before = allocations();
    for _ in 0..20_000 {
        let meta = sender.send_payload_meta(&payload, 0, now).unwrap();
        assert_eq!(meta.len, 12 + 12 + 1316);
    }
    assert_eq!(allocations() - before, 0);
    assert_eq!(sender.pending_send_len(), 0);
}

#[test]
fn multi_sender_reuses_buffers_with_weighted_and_duplicate_paths() {
    for key_size in [None, Some(128)] {
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let sinks = [(); 3].map(|_| UdpSocket::bind(local).unwrap());
        let mut sender = MainMioMultiSender::bind(local, 2, 32).unwrap();
        for (sink, weight) in sinks.iter().zip([0, 2, 1]) {
            let peer = sink.local_addr().unwrap();
            if weight == 1 && key_size.is_some() {
                sender
                    .add_peer_with_network(
                        peer,
                        weight,
                        MainMioPeerNetwork {
                            local,
                            interface: NetworkInterface::Default,
                            multicast_hop_limit: None,
                        },
                    )
                    .unwrap();
            } else {
                sender.add_peer(peer, weight).unwrap();
            }
        }
        assert!(sender.set_peer_arrival_clock(1, Some(|| 456 << 32)));
        if let Some(bits) = key_size {
            sender.set_tx_key(rist_core::PskKey::new(bits, b"shared-key").unwrap());
        }
        sender.set_recovery_tuning(rist_core::RecoveryTuning {
            history_by_time: false,
            ..rist_core::RecoveryTuning::librist_like()
        });
        let now = Instant::now();
        let payload = [0x47u8; 1316];
        for _ in 0..64 {
            sender
                .send_payload_with(&payload, 0, now, |_, _, _, _| {})
                .unwrap();
        }
        let before = allocations();
        let mut received = [0; 3];
        for _ in 0..300 {
            let count = sender
                .send_payload_with(&payload, 0, now, |peer, _, _, _| received[peer] += 1)
                .unwrap();
            assert_eq!(count, 2);
        }
        assert_eq!(allocations() - before, 0, "AES size {key_size:?}");
        assert_eq!(received, [300, 200, 100]);
        assert_eq!(sender.pending_send_len(), 0);
    }
}

#[test]
fn advanced_multi_sender_reuses_buffers_for_compressed_keyed_paths() {
    use rist_core::advanced::{AdvancedPacket, MAIN_ADVANCED_CAPABILITIES};
    use rist_core::packet::gre::GreKeepalive;
    use rist_core::packet::rtcp::NackMode;
    use rist_core::{MainReceiverCore, PskKey};
    use std::num::NonZeroU16;

    let flow = 2;
    let secret = b"advanced allocation regression";
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let sinks = [(); 3].map(|_| UdpSocket::bind(local).unwrap());
    let mut sender = MainMioMultiSender::bind(local, flow, 32).unwrap();
    sender.enable_advanced();
    sender.set_advanced_compression(true);
    sender.set_tx_key(PskKey::new(128, secret).unwrap());
    sender.set_recovery_tuning(rist_core::RecoveryTuning {
        history_by_time: false,
        ..rist_core::RecoveryTuning::librist_like()
    });
    let address = sender.local_addr().unwrap();
    let mut keepalive = GreKeepalive::librist_default([0; 6]);
    keepalive.json = &MAIN_ADVANCED_CAPABILITIES;
    for (sink, weight) in sinks.iter().zip([0, 2, 1]) {
        sender.add_peer(sink.local_addr().unwrap(), weight).unwrap();
        let mut leg = MainReceiverCore::new(flow, "receive", NackMode::Range);
        leg.set_tx_key(PskKey::new(128, secret).unwrap());
        sink.send_to(&leg.build_feedback().bytes, address).unwrap();
        sink.send_to(&leg.build_keepalive(keepalive).bytes, address)
            .unwrap();
    }
    assert!(sender.set_peer_arrival_clock(1, Some(|| 456 << 32)));
    let until = Instant::now() + Duration::from_secs(2);
    let mut scratch = [0; 1500];
    while (0..sinks.len()).any(|peer| sender.peer_uses_advanced(peer) != Some(true)) {
        sender.service(Instant::now(), 0, &mut scratch).unwrap();
        assert!(Instant::now() < until, "paths did not negotiate Direct");
        std::thread::yield_now();
    }

    let payload = [0x47_u8; 1316];
    let now = Instant::now();
    for _ in 0..64 {
        sender
            .send_payload_with(&payload, 0, now, |_, _, wire, _| {
                assert!(AdvancedPacket::looks_like(wire));
            })
            .unwrap();
    }
    let before = allocations();
    let mut counts = [0; 3];
    for index in 0..300 {
        assert_eq!(
            sender
                .send_payload_with_rtp_sequence_and_virtual_source_port(
                    &payload,
                    0,
                    0,
                    now,
                    None,
                    NonZeroU16::new(1400 + index % 2),
                    |peer, _, _, _| counts[peer] += 1,
                )
                .unwrap(),
            2
        );
    }
    assert_eq!(allocations() - before, 0);
    assert_eq!(counts, [300, 200, 100]);
}

#[test]
fn advanced_single_sender_reuses_warm_encrypted_buffers_with_and_without_split() {
    use rist_core::advanced::MAIN_ADVANCED_CAPABILITIES;
    use rist_core::packet::gre::GreKeepalive;
    use rist_core::packet::rtcp::NackMode;
    use rist_core::{MainReceiverCore, PskKey, RecoveryTuning, SplitMode, VirtualPorts};

    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let sink = UdpSocket::bind(local).unwrap();
    let secret = b"single Direct allocation regression";
    let mut sender = MainMioSender::connect(local, sink.local_addr().unwrap(), 42, 32).unwrap();
    sender.enable_advanced(VirtualPorts::default());
    sender.set_tx_key(PskKey::new(128, secret).unwrap());
    sender.set_rx_key(PskKey::receiver(128, secret).unwrap());
    sender.set_recovery_tuning(RecoveryTuning {
        history_by_time: false,
        duplicate_late_repairs: true,
        first_packet_late_copy: Duration::ZERO,
        ..RecoveryTuning::librist_like()
    });
    let mut peer = MainReceiverCore::new(42, "sink", NackMode::Range);
    peer.set_tx_key(PskKey::new(128, secret).unwrap());
    let address = sender.local_addr().unwrap();
    let mut advertisement = GreKeepalive::librist_default([0; 6]);
    advertisement.json = &MAIN_ADVANCED_CAPABILITIES;
    sink.send_to(&peer.build_feedback().bytes, address).unwrap();
    sink.send_to(&peer.build_keepalive(advertisement).bytes, address)
        .unwrap();
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(2);
    while !matches!(
        sender.try_recv_event(&mut scratch).unwrap(),
        Some(rist_mio::MainSenderEvent::Keepalive { .. })
    ) {
        assert!(Instant::now() < deadline, "peer did not advertise Direct");
        std::thread::yield_now();
    }

    let now = Instant::now();
    let payload = [0x47; 1316];
    sender.send_payload_meta(&payload, 0, now).unwrap();
    let before = allocations();
    let repaired = sender
        .poll_repairs_and_send(now + Duration::from_millis(1))
        .unwrap();
    let repair_allocations = allocations() - before;
    assert_eq!(repaired, 1);
    assert_eq!(
        repair_allocations, 1,
        "only the due metadata batch allocates"
    );

    for _ in 0..64 {
        let meta = sender.send_payload_meta(&payload, 0, now).unwrap();
        assert_eq!(meta.len, 28 + payload.len());
    }
    let before = allocations();
    for _ in 0..300 {
        let meta = sender.send_payload_meta(&payload, 0, now).unwrap();
        assert_eq!(meta.len, 28 + payload.len());
    }
    assert_eq!(allocations() - before, 0);

    sender.set_split_mode(SplitMode::Auto);
    for _ in 0..64 {
        sender.send_payload_block(&payload, 0, now).unwrap();
    }
    let before = allocations();
    let sent = sender.stats().sent_packets;
    for _ in 0..300 {
        sender.send_payload_block(&payload, 0, now).unwrap();
    }
    assert_eq!(allocations() - before, 0);
    assert_eq!(sender.stats().sent_packets - sent, 600);
}

#[test]
fn simple_multi_sender_warm_media_path_allocates_nothing() {
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let sinks = [(); 3].map(|_| {
        SimpleMioReceiver::bind(local, 2, "sink", rist_core::packet::rtcp::NackMode::Range).unwrap()
    });
    let mut sender = SimpleMioMultiSender::bind(local, 2, 32).unwrap();
    for (sink, weight) in sinks.iter().zip([0, 2, 1]) {
        sender.add_peer(sink.local_addr().unwrap(), weight).unwrap();
    }
    assert!(sender.set_peer_arrival_clock(1, Some(|| 456 << 32)));
    sender.set_recovery_tuning(rist_core::RecoveryTuning {
        history_by_time: false,
        ..rist_core::RecoveryTuning::librist_like()
    });
    let now = Instant::now();
    let payload = [0x47u8; 1316];
    for _ in 0..64 {
        sender
            .send_payload_with(&payload, 0, now, |_, _, _| {})
            .unwrap();
    }
    let before = allocations();
    let mut count = [0; 3];
    for _ in 0..300 {
        assert_eq!(
            sender
                .send_payload_with(&payload, 0, now, |peer, _, _| count[peer] += 1)
                .unwrap(),
            2
        );
    }
    assert_eq!(allocations() - before, 0);
    assert_eq!(count, [300, 200, 100]);
}
