use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, MergeMode, PskKey, RecoveryConfig, TimingMode};
use rist_mio::{MainMioReceiver, MainReceiverEvent, ReceiverPlayoutConfig, WireOrderInput};

const SSRC: u32 = 42;
const RECOVERY: Duration = Duration::from_millis(80);

fn local() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn read<T>(mut receive: impl FnMut(&mut [u8]) -> Option<T>) -> T {
    let mut scratch = [0; 1500];
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(event) = receive(&mut scratch) {
            return event;
        }
        assert!(Instant::now() < until, "no receiver output");
        std::thread::yield_now();
    }
}

fn media(
    receiver: &mut MainMioReceiver,
    socket: &UdpSocket,
    sender: &mut MainSenderCore,
    sequence: u32,
    source_ntp: u64,
) -> WireOrderInput {
    sender.set_next_rtp_sequence(sequence);
    let bytes = sender.send_payload(b"media", source_ntp, Instant::now());
    socket
        .send_to(&bytes.bytes, receiver.local_addr().unwrap())
        .unwrap();
    read(|scratch| receiver.try_recv_payload_for_ordering(scratch).unwrap())
}

fn retained_rollback(keyed_bond: bool) {
    let mut receiver = MainMioReceiver::bind(local(), SSRC, "rollback", NackMode::Range).unwrap();
    receiver.set_recovery_config(
        RecoveryConfig {
            length_min: RECOVERY,
            length_max: RECOVERY,
            ..RecoveryConfig::default()
        },
        Default::default(),
    );
    receiver.set_playout_config(Some(ReceiverPlayoutConfig {
        mode: TimingMode::Rtc,
        buffer: RECOVERY,
    }));
    let first = UdpSocket::bind(local()).unwrap();
    let second = UdpSocket::bind(local()).unwrap();
    let alternate = if keyed_bond { &second } else { &first };
    let mut sender = MainSenderCore::new(SSRC, 16);
    if keyed_bond {
        let key = PskKey::new(128, b"retained main rollback").unwrap();
        receiver.set_rx_key(key.receiver_for());
        sender.set_tx_key(key);
        receiver
            .add_bonded_peer(first.local_addr().unwrap(), 10)
            .unwrap();
        receiver
            .add_bonded_peer(second.local_addr().unwrap(), 20)
            .unwrap();
    }

    let source_time = ntp_now();
    for socket in [&first, alternate] {
        let report = sender.build_sender_report(source_time);
        socket
            .send_to(&report.bytes, receiver.local_addr().unwrap())
            .unwrap();
        assert!(matches!(
            read(|scratch| receiver.try_recv_event(scratch).unwrap()),
            MainReceiverEvent::Rtcp { .. }
        ));
    }
    let start = media(&mut receiver, &first, &mut sender, 5, source_time);
    let before = media(
        &mut receiver,
        alternate,
        &mut sender,
        1095,
        source_time + (1 << 26),
    );
    assert_eq!(start.receive_epoch, before.receive_epoch);
    assert!(!start.sequence_discontinuity);
    assert!(!before.sequence_discontinuity);
    assert!(receiver.missing_sequences().contains(&1094));

    let restart_time = source_time + (1 << 30);
    let restarted = media(&mut receiver, alternate, &mut sender, 5, restart_time);
    assert_eq!(restarted.receive_epoch, before.receive_epoch);
    assert_eq!(restarted.payload.sequence, (1 << 16) + 5);
    assert!(restarted.sequence_discontinuity);
    assert!(!restarted.payload.duplicate);
    assert!(restarted.payload.newly_missing.is_empty());
    assert_eq!(restarted.path.bonded, keyed_bond);
    assert!(before.sender_report.is_some());
    assert_eq!(restarted.sender_report, before.sender_report);
    assert!(receiver.missing_sequences().is_empty());

    let delayed = media(
        &mut receiver,
        &first,
        &mut sender,
        1096,
        source_time + (1 << 27),
    );
    assert!(delayed.payload.duplicate);
    assert!(!delayed.sequence_discontinuity);
    assert!(receiver.missing_sequences().is_empty());

    let next = media(
        &mut receiver,
        &first,
        &mut sender,
        7,
        restart_time + (1 << 26),
    );
    assert_eq!(next.receive_epoch, restarted.receive_epoch);
    assert_eq!(next.payload.sequence, (1 << 16) + 7);
    assert!(!next.sequence_discontinuity);
    assert!(!next.payload.duplicate);
    assert_eq!(receiver.missing_sequences(), vec![(1 << 16) + 6]);
}

#[test]
fn clear_main_retained_rollback_keeps_epoch_and_rtc_report() {
    retained_rollback(false);
}

#[test]
fn keyed_main_bond_rebases_shared_recovery_once_and_preserves_rtc_report() {
    retained_rollback(true);
}

#[test]
fn rollback_replaces_a_pending_raw_half_and_keeps_the_ordered_marker() {
    let mut receiver = MainMioReceiver::bind(local(), SSRC, "rollback", NackMode::Range).unwrap();
    receiver
        .set_merge_mode(MergeMode::Pairs, Duration::from_secs(1))
        .unwrap();
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(SSRC, 16);
    let source_time = ntp_now();
    let mut scratch = [0; 1500];
    for (sequence, stamp) in [(1094, source_time), (4, source_time + (1 << 30))] {
        sender.set_next_rtp_sequence(sequence);
        let packet = sender.send_payload(b"even half", stamp, Instant::now());
        let received_before = receiver.stats().received_packets;
        socket
            .send_to(&packet.bytes, receiver.local_addr().unwrap())
            .unwrap();
        read(|scratch| {
            assert!(receiver.try_recv_event(scratch).unwrap().is_none());
            (receiver.stats().received_packets > received_before).then_some(())
        });
    }
    let pending = read(|scratch| receiver.try_recv_payload_for_ordering(scratch).unwrap());
    assert_eq!(pending.payload.sequence, (1 << 16) + 4);
    assert!(pending.sequence_discontinuity);
    assert!(pending.pair_merge.is_some());
    assert!(receiver
        .try_recv_payload_for_ordering(&mut scratch)
        .unwrap()
        .is_none());
}
