//! Sender micro-benchmark (ignored by default; run it in release mode):
//!
//! ```text
//! nice -n 15 cargo test -p rist-mio --release --test sender_bench -j8 -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Main profile, product defaults (`RecoveryConfig::default()`), 1316-byte
//! payloads (7 TS packets), send times 31.25 us apart (32k packets/s,
//! about 337 Mbit/s) on a virtual clock. Each case reports the best of 5
//! rounds in ns per packet and the heap allocations per packet (a counting
//! global allocator), after a warm-up past the send history's growth.
//!
//! - `core send_payload`: `MainSenderCore::send_payload` (build only).
//! - `mio send_payload`: `MainMioSender::connect` + `send_payload` to a
//!   loopback UDP sink that is never read (the kernel drops the overflow),
//!   so it includes the syscall.
//!
//! The cases above use only API that existed at rist-rs 904e3e8, so the same
//! file (minus the block marked `new-api`) measures an old checkout. The
//! `new-api` cases measure `send_payload_with` / `send_payload_meta`.
//!
//! Environment: `RIST_SENDER_BENCH_PACKETS` (default 200000 per round).

use rist_core::{CongestionControlMode, MainSenderCore, RecoveryConfig};
use rist_mio::{MainMioMultiSender, MainMioSender, ShardedMainMultiSender};
use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

struct Counting;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const PAYLOAD: [u8; 1316] = [0x47; 1316];
const GAP: Duration = Duration::from_nanos(31_250);
const WARM_PACKETS: u64 = 150_000;

fn packets() -> u64 {
    std::env::var("RIST_SENDER_BENCH_PACKETS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(200_000)
}

/// Runs `send` for the warm-up and then for 5 timed rounds; prints the
/// best ns/packet and the allocations per packet over all rounds.
fn measure(name: &str, mut send: impl FnMut(Instant)) {
    let start = Instant::now();
    let mut now = start;
    for _ in 0..WARM_PACKETS {
        now += GAP;
        send(now);
    }
    let packets = packets();
    let mut best = f64::MAX;
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..5 {
        let started = Instant::now();
        for _ in 0..packets {
            now += GAP;
            send(now);
        }
        best = best.min(started.elapsed().as_nanos() as f64 / packets as f64);
    }
    let allocations = ALLOCATIONS.load(Ordering::Relaxed) - before;
    // 1 Gbit/s of 1316-byte payloads is about 95k packets/s.
    let cores_per_gbit = best * 1e9 / (1316.0 * 8.0) / 1e9;
    println!(
        "SENDER case={name:<28} ns_per_packet={best:>8.1} allocs_per_packet={:.3} cores_per_gbit={cores_per_gbit:.3}",
        allocations as f64 / (5 * packets) as f64
    );
}

fn core_sender() -> MainSenderCore {
    let mut sender = MainSenderCore::new(0x1122_3344, 8_192);
    sender.set_recovery_config(RecoveryConfig::default(), CongestionControlMode::Normal);
    sender
}

fn mio_sender() -> (UdpSocket, MainMioSender) {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut sender =
        MainMioSender::connect(local, sink.local_addr().unwrap(), 0x1122_3344, 8_192).unwrap();
    sender.set_recovery_config(RecoveryConfig::default(), CongestionControlMode::Normal);
    (sink, sender)
}

#[test]
#[ignore]
fn sender_path() {
    let mut sender = core_sender();
    measure("core send_payload", |now| {
        std::hint::black_box(sender.send_payload(&PAYLOAD, 0, now));
    });

    let (_sink, mut sender) = mio_sender();
    measure("mio send_payload", |now| {
        std::hint::black_box(sender.send_payload(&PAYLOAD, 0, now).unwrap());
    });

    // BEGIN new-api
    let mut sender = core_sender();
    measure("core send_payload_with", |now| {
        std::hint::black_box(
            sender.send_payload_with(&PAYLOAD, 0, now, |meta, head, body| {
                std::hint::black_box((head, body));
                meta
            }),
        );
    });

    let mut sender = core_sender();
    let mut out = Vec::with_capacity(1_500);
    measure("core send_payload_into", |now| {
        std::hint::black_box(sender.send_payload_into(&PAYLOAD, 0, now, &mut out));
    });

    let (_sink, mut sender) = mio_sender();
    measure("mio send_payload_meta", |now| {
        std::hint::black_box(sender.send_payload_meta(&PAYLOAD, 0, now).unwrap());
    });

    let (_sink, mut sender) = mio_sender();
    let batch = [&PAYLOAD[..]; 64];
    {
        let start = Instant::now();
        let mut now = start;
        for _ in 0..(WARM_PACKETS / 64) {
            now += GAP * 64;
            assert_eq!(sender.send_payload_batch(&batch, 0, now).unwrap(), 64);
        }
        let batches = (packets() / 64).max(1);
        let total_packets = batches * 64;
        let mut best = f64::MAX;
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        for _ in 0..5 {
            let started = Instant::now();
            for _ in 0..batches {
                now += GAP * 64;
                std::hint::black_box(sender.send_payload_batch(&batch, 0, now).unwrap());
            }
            best = best.min(started.elapsed().as_nanos() as f64 / total_packets as f64);
        }
        let allocations = ALLOCATIONS.load(Ordering::Relaxed) - before;
        let cores_per_gbit = best * 1e9 / (1316.0 * 8.0) / 1e9;
        println!(
            "SENDER case={:<28} ns_per_packet={best:>8.1} allocs_per_packet={:.3} cores_per_gbit={cores_per_gbit:.3}",
            "mio send_payload_batch(64)",
            allocations as f64 / (5 * total_packets) as f64
        );
    }
    // END new-api
}

fn measure_fanout(name: &str, peers: usize, mut send: impl FnMut(Instant) -> usize) {
    let start = Instant::now();
    let mut now = start;
    for _ in 0..200 {
        now += GAP;
        assert_eq!(send(now), peers);
    }
    let fanout_packets: u64 = std::env::var("RIST_FANOUT_PACKETS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(2_000);
    let total_datagrams = fanout_packets * peers as u64;
    let mut best = f64::MAX;
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..5 {
        let started = Instant::now();
        for _ in 0..fanout_packets {
            now += GAP;
            std::hint::black_box(send(now));
        }
        best = best.min(started.elapsed().as_nanos() as f64 / total_datagrams as f64);
    }
    let allocations = ALLOCATIONS.load(Ordering::Relaxed) - before;
    let cores_per_gbit = best * 1e9 / (1316.0 * 8.0) / 1e9;
    let gbit_per_core = 1.0 / cores_per_gbit;
    println!(
        "FANOUT case={name:<28} peers={peers:<3} ns_per_dgram={best:>7.1} allocs_per_pkt={:.3} cores_per_gbit={cores_per_gbit:.3} gbit_per_core={gbit_per_core:>5.2}",
        allocations as f64 / (5 * fanout_packets) as f64
    );
}

#[test]
#[ignore]
fn multi_sender_fanout_100() {
    use rist_core::advanced::MAIN_ADVANCED_CAPABILITIES;
    use rist_core::packet::gre::GreKeepalive;
    use rist_core::packet::rtcp::NackMode;
    use rist_core::{MainReceiverCore, PskKey, RecoveryTuning};

    const PEERS: usize = 100;
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let sinks: Vec<UdpSocket> = (0..PEERS)
        .map(|_| UdpSocket::bind(local).unwrap())
        .collect();

    // 1. Clear Main fan-out to 100 receivers
    let mut clear = MainMioMultiSender::bind(local, 0x1122_3344, 1_024).unwrap();
    clear.set_recovery_tuning(RecoveryTuning {
        history_by_time: false,
        ..RecoveryTuning::librist_like()
    });
    for sink in &sinks {
        clear.add_peer(sink.local_addr().unwrap(), 0).unwrap();
    }
    measure_fanout("multi100 clear Main", PEERS, |now| {
        clear
            .send_payload_with(&PAYLOAD, 0, now, |_, _, _, _| {})
            .unwrap()
    });

    // 2. AES-128 Main fan-out to 100 receivers
    let secret = b"fanout-benchmark-secret-key";
    let mut aes = MainMioMultiSender::bind(local, 0x1122_3346, 1_024).unwrap();
    aes.set_tx_key(PskKey::new(128, secret).unwrap());
    aes.set_recovery_tuning(RecoveryTuning {
        history_by_time: false,
        ..RecoveryTuning::librist_like()
    });
    for sink in &sinks {
        aes.add_peer(sink.local_addr().unwrap(), 0).unwrap();
    }
    measure_fanout("multi100 AES-128 Main", PEERS, |now| {
        aes.send_payload_with(&PAYLOAD, 0, now, |_, _, _, _| {})
            .unwrap()
    });

    // 3. Advanced Direct + LZ4 + AES-128 fan-out to 100 receivers
    let mut adv = MainMioMultiSender::bind(local, 0x1122_3348, 1_024).unwrap();
    adv.enable_advanced();
    adv.set_advanced_compression(true);
    adv.set_tx_key(PskKey::new(128, secret).unwrap());
    adv.set_recovery_tuning(RecoveryTuning {
        history_by_time: false,
        ..RecoveryTuning::librist_like()
    });
    let sender_addr = adv.local_addr().unwrap();
    let mut keepalive = GreKeepalive::librist_default([0; 6]);
    keepalive.json = &MAIN_ADVANCED_CAPABILITIES;
    let mut legs: Vec<MainReceiverCore> = Vec::with_capacity(PEERS);
    for sink in &sinks {
        adv.add_peer(sink.local_addr().unwrap(), 0).unwrap();
        let mut leg = MainReceiverCore::new(0x1122_3348, "bench", NackMode::Range);
        leg.set_tx_key(PskKey::new(128, secret).unwrap());
        sink.send_to(&leg.build_feedback().bytes, sender_addr)
            .unwrap();
        sink.send_to(&leg.build_keepalive(keepalive).bytes, sender_addr)
            .unwrap();
        legs.push(leg);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut next_resend = Instant::now() + Duration::from_millis(200);
    let mut scratch = [0u8; 2048];
    while (0..PEERS).any(|peer| adv.peer_uses_advanced(peer) != Some(true)) {
        adv.service(Instant::now(), 0, &mut scratch).unwrap();
        let now = Instant::now();
        assert!(now < deadline, "peers did not negotiate Direct");
        if now >= next_resend {
            for (peer, (sink, leg)) in sinks.iter().zip(&mut legs).enumerate() {
                if adv.peer_uses_advanced(peer) != Some(true) {
                    sink.send_to(&leg.build_feedback().bytes, sender_addr)
                        .unwrap();
                    sink.send_to(&leg.build_keepalive(keepalive).bytes, sender_addr)
                        .unwrap();
                }
            }
            next_resend = now + Duration::from_millis(200);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    measure_fanout("multi100 Adv+LZ4+AES128", PEERS, |now| {
        adv.send_payload_with(&PAYLOAD, 0, now, |_, _, _, _| {})
            .unwrap()
    });

    // 4. Sharded multi-core AES-128 Main fan-out (4 shards × 100 peers)
    let mut sharded4 = ShardedMainMultiSender::bind(local, 0x1122_334a, 1_024, 4).unwrap();
    sharded4.set_tx_key(PskKey::new(128, secret).unwrap());
    sharded4.set_recovery_tuning(RecoveryTuning {
        history_by_time: false,
        ..RecoveryTuning::librist_like()
    });
    for sink in &sinks {
        sharded4.add_peer(sink.local_addr().unwrap(), 0).unwrap();
    }
    measure_fanout("sharded4x100 AES-128 Main", PEERS, |now| {
        sharded4.send_payload(&PAYLOAD, 0, now).unwrap()
    });

    // 5. Sharded multi-core AES-128 Main fan-out (8 shards × 200 peers)
    const PEERS_200: usize = 200;
    let sinks_200: Vec<UdpSocket> = (0..PEERS_200)
        .map(|_| UdpSocket::bind(local).unwrap())
        .collect();
    let mut sharded8 = ShardedMainMultiSender::bind(local, 0x1122_334c, 1_024, 8).unwrap();
    sharded8.set_tx_key(PskKey::new(128, secret).unwrap());
    sharded8.set_recovery_tuning(RecoveryTuning {
        history_by_time: false,
        ..RecoveryTuning::librist_like()
    });
    for sink in &sinks_200 {
        sharded8.add_peer(sink.local_addr().unwrap(), 0).unwrap();
    }
    measure_fanout("sharded8x200 AES-128 Main", PEERS_200, |now| {
        sharded8.send_payload(&PAYLOAD, 0, now).unwrap()
    });
}
