use rist_core::advanced::{
    AdvancedControl, AdvancedNack, AdvancedNackLoss, MAIN_ADVANCED_CAPABILITIES,
};
use rist_core::packet::gre::{encode_reduced_payload, GreKeepalive, ReducedHeader};
use rist_core::packet::rtcp::{encode_nack_compound, NackMode};
use rist_core::time::ntp_now;
use rist_core::{
    CongestionControlMode, MainReceiverCore, RecoveryConfig, RecoveryTuning, VirtualPorts,
};
use rist_mio::{
    MainMioMultiSender, MainMioSender, MainSenderEvent, SimpleMioMultiSender, SimpleMioSender,
};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const FLOW: u32 = 64;
const CYCLE: Duration = Duration::from_millis(5);
const BEFORE_CYCLE: Duration = Duration::from_nanos(1);

fn simple_sink(local: SocketAddr) -> (UdpSocket, UdpSocket) {
    for _ in 0..128 {
        let rtp = UdpSocket::bind(local).unwrap();
        let media = rtp.local_addr().unwrap();
        if media.port() % 2 == 0 {
            if let Ok(rtcp) = UdpSocket::bind((media.ip(), media.port() + 1)) {
                return (rtp, rtcp);
            }
        }
    }
    panic!("could not bind an RTP/RTCP pair");
}

fn recovery() -> RecoveryConfig {
    RecoveryConfig {
        max_bitrate: 2_000,
        ..RecoveryConfig::default()
    }
}

fn main_nack(first: u32, count: u32) -> Vec<u8> {
    let requested: Vec<_> = (first..first + count).collect();
    let rtcp = encode_nack_compound(NackMode::Range, FLOW, "sink", &requested);
    encode_reduced_payload(
        1,
        1,
        ReducedHeader {
            src_port: 0,
            dst_port: 0,
        },
        &rtcp,
    )
}

fn read_event(mut poll: impl FnMut(&mut [u8]) -> Option<MainSenderEvent>) -> MainSenderEvent {
    let end = Instant::now() + Duration::from_secs(2);
    let mut scratch = [0; 4096];
    loop {
        if let Some(event) = poll(&mut scratch) {
            return event;
        }
        assert!(Instant::now() < end, "waiting for sender event");
        std::thread::yield_now();
    }
}

#[test]
fn simple_uses_the_same_cycle_and_leaves_the_native_default_eager() {
    for paced in [false, true] {
        let local = "127.0.0.1:0".parse().unwrap();
        let (rtp, rtcp) = simple_sink(local);
        let mut sender =
            SimpleMioSender::connect(local, rtp.local_addr().unwrap(), FLOW, 32).unwrap();
        sender.set_recovery_config(recovery(), CongestionControlMode::Off);
        if paced {
            sender.set_recovery_tuning(RecoveryTuning::librist_like());
        }
        let now = Instant::now() + Duration::from_millis(250);
        let ntp = ntp_now();
        for _ in 0..5 {
            sender.send_payload(b"media", ntp, now).unwrap();
        }
        let nack = encode_nack_compound(NackMode::Range, FLOW, "sink", &[0, 1, 2, 3, 4]);
        rtcp.send_to(&nack, sender.rtcp_local_addr().unwrap())
            .unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        let mut scratch = [0; 4096];
        let retries = loop {
            if let Some(retries) = sender
                .try_recv_feedback_and_retransmit(&mut scratch)
                .unwrap()
            {
                break retries;
            }
            assert!(Instant::now() < end, "waiting for the NACK");
            std::thread::yield_now();
        };
        assert_eq!(retries.len(), if paced { 0 } else { 5 });
        if paced {
            let deadline = now + CYCLE;
            assert_eq!(sender.next_timeout(), Some(deadline));
            assert_eq!(
                sender
                    .poll_repairs_and_send(deadline - BEFORE_CYCLE)
                    .unwrap(),
                0
            );
            assert_eq!(sender.poll_repairs_and_send(deadline).unwrap(), 2);
            assert_eq!(sender.poll_repairs_and_send(deadline + CYCLE).unwrap(), 2);
            assert_eq!(
                sender.poll_repairs_and_send(deadline + 2 * CYCLE).unwrap(),
                1
            );
        }
        assert_eq!(sender.stats().retransmitted_packets, 5);
    }
}

#[test]
fn simple_bond_services_queued_retries_at_the_context_deadline() {
    let local = "127.0.0.1:0".parse().unwrap();
    let (rtp, rtcp) = simple_sink(local);
    let mut sender = SimpleMioMultiSender::bind(local, FLOW, 32).unwrap();
    sender.set_recovery_config(recovery(), CongestionControlMode::Off);
    sender.set_recovery_tuning(RecoveryTuning::librist_like());
    let peer = sender.add_peer(rtp.local_addr().unwrap(), 0).unwrap();
    let address = sender.peer_rtcp_local_addr(peer).unwrap().unwrap();
    let now = Instant::now() + Duration::from_millis(250);
    let ntp = ntp_now();
    for _ in 0..5 {
        sender
            .send_payload_with(b"media", ntp, now, |_, _, _| {})
            .unwrap();
    }
    let nack = encode_nack_compound(NackMode::Range, FLOW, "sink", &[0, 1, 2, 3, 4]);
    rtcp.send_to(&nack, address).unwrap();
    let end = Instant::now() + Duration::from_secs(2);
    let mut scratch = [0; 4096];
    let retries = loop {
        if let Some(retries) = sender
            .try_recv_feedback_and_retransmit(&mut scratch)
            .unwrap()
        {
            break retries;
        }
        assert!(Instant::now() < end, "waiting for the NACK");
        std::thread::yield_now();
    };
    assert!(retries.is_empty());
    let deadline = now + CYCLE;
    assert_eq!(sender.next_timeout(), Some(deadline));
    assert_eq!(
        sender
            .service(deadline - BEFORE_CYCLE, ntp, &mut scratch)
            .unwrap(),
        Some(deadline)
    );
    assert_eq!(sender.peer_stats(peer).unwrap().retransmitted_packets, 0);
    assert_eq!(
        sender.service(deadline, ntp, &mut scratch).unwrap(),
        Some(deadline + CYCLE)
    );
    assert_eq!(sender.peer_stats(peer).unwrap().retransmitted_packets, 2);
    sender.service(deadline + CYCLE, ntp, &mut scratch).unwrap();
    assert_eq!(sender.peer_stats(peer).unwrap().retransmitted_packets, 4);
    sender
        .service(deadline + 2 * CYCLE, ntp, &mut scratch)
        .unwrap();
    assert_eq!(sender.peer_stats(peer).unwrap().retransmitted_packets, 5);
}

#[test]
fn main_and_direct_send_two_repairs_per_compatibility_cycle() {
    for direct in [false, true] {
        let local = "127.0.0.1:0".parse().unwrap();
        let sink = UdpSocket::bind(local).unwrap();
        let mut sender =
            MainMioSender::connect(local, sink.local_addr().unwrap(), FLOW, 32).unwrap();
        sender.set_recovery_config(recovery(), CongestionControlMode::Off);
        sender.set_recovery_tuning(RecoveryTuning::librist_like());
        let address = sender.local_addr().unwrap();
        let sequence = if direct {
            sender.enable_advanced(VirtualPorts::default());
            let mut peer = MainReceiverCore::new(FLOW, "sink", NackMode::Range);
            let mut advertisement = GreKeepalive::librist_default([0; 6]);
            advertisement.json = &MAIN_ADVANCED_CAPABILITIES;
            sink.send_to(&peer.build_keepalive(advertisement).bytes, address)
                .unwrap();
            assert!(matches!(
                read_event(|scratch| sender.try_recv_event(scratch).unwrap()),
                MainSenderEvent::Keepalive { .. }
            ));
            0x1_ffff
        } else {
            0
        };
        sender.set_next_rtp_sequence(sequence);
        let now = Instant::now() + Duration::from_millis(250);
        let ntp = ntp_now();
        for _ in 0..7 {
            sender.send_payload(b"media", ntp, now).unwrap();
        }
        let nack = if direct {
            let mut packet = Vec::new();
            AdvancedControl::Nack(AdvancedNack {
                media_ssrc: FLOW,
                first: sequence,
                loss: AdvancedNackLoss::Range { additional: 6 },
            })
            .encode_packet(1, ntp, FLOW, &mut packet)
            .unwrap();
            packet
        } else {
            main_nack(sequence, 7)
        };
        sink.send_to(&nack, address).unwrap();
        let MainSenderEvent::Feedback { retries, .. } =
            read_event(|scratch| sender.try_recv_event(scratch).unwrap())
        else {
            panic!("expected the NACK to be consumed");
        };
        assert!(retries.is_empty(), "direct={direct}");
        let mut deadline = now + CYCLE;
        for (count, total) in [(2, 2), (2, 4), (2, 6), (1, 7)] {
            assert_eq!(
                sender
                    .poll_repairs_and_send(deadline - BEFORE_CYCLE)
                    .unwrap(),
                0
            );
            assert_eq!(sender.poll_repairs_and_send(deadline).unwrap(), count);
            assert_eq!(sender.stats().retransmitted_packets, total);
            deadline += CYCLE;
        }
    }
}

#[test]
fn main_bond_preserves_oldest_requests_and_their_feedback_peer() {
    let local = "127.0.0.1:0".parse().unwrap();
    let first = UdpSocket::bind(local).unwrap();
    let second = UdpSocket::bind(local).unwrap();
    let mut sender = MainMioMultiSender::bind(local, FLOW, 32).unwrap();
    sender.set_recovery_config(recovery(), CongestionControlMode::Off);
    sender.set_recovery_tuning(RecoveryTuning::librist_like());
    sender.add_peer(first.local_addr().unwrap(), 0).unwrap();
    sender.add_peer(second.local_addr().unwrap(), 0).unwrap();
    let address = sender.local_addr().unwrap();
    let now = Instant::now() + Duration::from_millis(250);
    let ntp = ntp_now();
    for _ in 0..8 {
        sender.send_payload(b"media", ntp, now).unwrap();
    }
    first.send_to(&main_nack(0, 6), address).unwrap();
    let MainSenderEvent::Feedback { retries, .. } =
        read_event(|scratch| sender.try_recv_event(scratch).unwrap())
    else {
        panic!("expected first NACK");
    };
    assert!(retries.is_empty());
    second.send_to(&main_nack(6, 2), address).unwrap();
    let MainSenderEvent::Feedback { from, retries } =
        read_event(|scratch| sender.try_recv_event(scratch).unwrap())
    else {
        panic!("expected second NACK");
    };
    assert_eq!(from, second.local_addr().unwrap());
    assert!(retries.is_empty());
    for cycle in 1..=3 {
        let deadline = now + cycle * CYCLE;
        assert_eq!(sender.poll_repairs_and_send(deadline).unwrap(), 2);
        assert_eq!(
            sender.peer_stats(0).unwrap().retransmitted_packets,
            u64::from(2 * cycle)
        );
        assert_eq!(sender.peer_stats(1).unwrap().retransmitted_packets, 0);
    }
    let deadline = now + 4 * CYCLE;
    assert_eq!(sender.poll_repairs_and_send(deadline).unwrap(), 2);
    assert_eq!(sender.peer_stats(1).unwrap().retransmitted_packets, 2);
}
