use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rist_core::advanced::{advanced_rtp_timestamp, AdvancedHeader};
use rist_core::packet::gre::{BufferNegotiation, GreKeepalive};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, MainSessionConfig, RecoveryConfig};
use rist_mio::{MainMediaFlowTimedOut, MainMioReceiver, MainReceiverEvent, WireOrderInput};

const MAIN: u32 = 42;
const DIRECT: u32 = 84;
const RETENTION: Duration = Duration::from_secs(2);

fn local() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn receiver(primary: u32) -> MainMioReceiver {
    let mut receiver =
        MainMioReceiver::bind(local(), primary, "flow idle", NackMode::Range).unwrap();
    receiver.set_session_config(MainSessionConfig {
        keepalive_interval: Duration::from_millis(100),
        session_timeout: Duration::from_millis(650),
    });
    receiver.set_recovery_config(
        RecoveryConfig {
            length_min: Duration::from_millis(200),
            length_max: Duration::from_millis(200),
            ..RecoveryConfig::default()
        },
        Default::default(),
    );
    receiver.enable_media_flow_timeout_events();
    receiver
}

fn receive(receiver: &mut MainMioReceiver) -> MainReceiverEvent {
    let mut scratch = [0; 1500];
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(event) = receiver.try_recv_event(&mut scratch).unwrap() {
            return event;
        }
        assert!(Instant::now() < until, "no receiver event");
        std::thread::yield_now();
    }
}

fn wire(receiver: &mut MainMioReceiver) -> WireOrderInput {
    let mut scratch = [0; 1500];
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(input) = receiver
            .try_recv_payload_for_ordering(&mut scratch)
            .unwrap()
        {
            return input;
        }
        assert!(Instant::now() < until, "no ordered media");
        std::thread::yield_now();
    }
}

fn main_media(
    receiver: &mut MainMioReceiver,
    socket: &UdpSocket,
    sender: &mut MainSenderCore,
    sequence: u32,
) -> WireOrderInput {
    sender.set_next_rtp_sequence(sequence);
    let media = sender.send_payload(b"Main", ntp_now(), Instant::now());
    socket
        .send_to(&media.bytes, receiver.local_addr().unwrap())
        .unwrap();
    wire(receiver)
}

fn report(
    receiver: &mut MainMioReceiver,
    socket: &UdpSocket,
    sender: &mut MainSenderCore,
    outer: Option<u32>,
) {
    let now = ntp_now();
    let packet = sender.build_sender_report(now);
    let mut wrapped = Vec::new();
    let bytes = if let Some(ssrc) = outer {
        AdvancedHeader::main_gre(0, advanced_rtp_timestamp(now), ssrc)
            .encode(&packet.bytes, &mut wrapped)
            .unwrap();
        &wrapped
    } else {
        &packet.bytes
    };
    socket
        .send_to(bytes, receiver.local_addr().unwrap())
        .unwrap();
    assert!(matches!(receive(receiver), MainReceiverEvent::Rtcp { .. }));
}

#[test]
fn main_reports_retain_only_the_matching_established_flow_on_a_shared_tuple() {
    let mut receiver = receiver(MAIN);
    let socket = UdpSocket::bind(local()).unwrap();
    let mut first = MainSenderCore::new(MAIN, 16);
    let mut second = MainSenderCore::new(DIRECT, 16);
    let mut unrelated = MainSenderCore::new(126, 16);
    let origin = Instant::now();
    let first_epoch = main_media(&mut receiver, &socket, &mut first, 900).receive_epoch;
    let initial = receiver.next_receive_flow_expiry().unwrap();
    assert!(initial >= origin + RETENTION);
    assert!(initial <= Instant::now() + RETENTION);
    let second_epoch = main_media(&mut receiver, &socket, &mut second, 900).receive_epoch;
    assert_ne!(first_epoch, second_epoch);

    report(&mut receiver, &socket, &mut first, None);
    report(&mut receiver, &socket, &mut unrelated, None);
    let destination = receiver.local_addr().unwrap();
    let keepalive = first.build_keepalive(GreKeepalive::librist_default([0; 6]));
    socket.send_to(&keepalive.bytes, destination).unwrap();
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::Keepalive { .. }
    ));
    let offer = first.build_buffer_negotiation(BufferNegotiation::session(200, 0));
    socket.send_to(&offer.bytes, destination).unwrap();
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::BufferNegotiation { .. }
    ));

    assert_eq!(receiver.expire_receive_flows(initial), 0);
    let second_due = receiver.next_receive_flow_expiry().unwrap();
    receiver
        .poll_all_rtcp_and_send(second_due, ntp_now())
        .unwrap();
    assert!(receiver.receive_epoch_active(first_epoch, MAIN, false));
    assert!(!receiver.receive_epoch_active(second_epoch, DIRECT, false));
    assert_eq!(receiver.peer_count(), 1);
    assert_eq!(
        receiver.try_recv_media_flow_timeout(),
        Some(MainMediaFlowTimedOut {
            flow_id: DIRECT,
            receive_epoch: second_epoch,
            bonded: false
        })
    );
    assert!(receiver.try_recv_media_flow_timeout().is_none());

    let first_due = receiver.next_receive_flow_expiry().unwrap();
    assert_eq!(receiver.expire_receive_flows(first_due), 1);
    assert!(!receiver.receive_epoch_active(first_epoch, MAIN, false));
    assert_eq!(receiver.expire_receive_flows(first_due), 0);
    assert_eq!(
        receiver.try_recv_media_flow_timeout(),
        Some(MainMediaFlowTimedOut {
            flow_id: MAIN,
            receive_epoch: first_epoch,
            bonded: false
        })
    );
    assert!(receiver.try_recv_media_flow_timeout().is_none());
}

#[test]
fn late_advanced_report_promotes_the_shared_epoch_until_the_last_bond_leg_expires() {
    let mut receiver = receiver(DIRECT);
    receiver.enable_advanced();
    let first = UdpSocket::bind(local()).unwrap();
    let second = UdpSocket::bind(local()).unwrap();
    let dst = receiver.local_addr().unwrap();
    let mut sender = MainSenderCore::new(MAIN, 16);
    for socket in [&first, &second] {
        receiver
            .add_bonded_peer(socket.local_addr().unwrap(), 1)
            .unwrap();
        report(&mut receiver, socket, &mut sender, None);
    }
    let send =
        |socket: &UdpSocket, sequence: u32, timestamp: u32, receiver: &mut MainMioReceiver| {
            let mut bytes = Vec::new();
            AdvancedHeader::direct(sequence, timestamp, DIRECT)
                .encode(b"Direct", &mut bytes)
                .unwrap();
            socket.send_to(&bytes, dst).unwrap();
            wire(receiver)
        };
    let original = send(&first, 900, 100, &mut receiver);
    assert_eq!(original.logical_flow_id, DIRECT);
    let first_due = receiver.next_receive_flow_expiry().unwrap();
    let sibling = send(&second, 902, 2100, &mut receiver);
    assert_eq!(original.receive_epoch, sibling.receive_epoch);
    let sibling_old_due = Instant::now() + RETENTION;
    report(&mut receiver, &second, &mut sender, Some(DIRECT));
    assert_eq!(
        receiver.receive_flow_id_for_epoch(original.receive_epoch, true),
        Some(MAIN)
    );

    assert_eq!(receiver.expire_receive_flows(first_due), 0);
    assert!(receiver.receive_epoch_active(original.receive_epoch, MAIN, true));
    assert!(!receiver.receive_epoch_active(original.receive_epoch, DIRECT, true));
    assert_eq!(receiver.missing_sequences(), vec![901]);
    assert!(receiver.try_recv_media_flow_timeout().is_none());
    assert!(receiver
        .advanced_media_metadata(first.local_addr().unwrap())
        .is_none());
    assert_eq!(receiver.expire_receive_flows(sibling_old_due), 0);
    let sibling_due = receiver.next_receive_flow_expiry().unwrap();
    assert!(sibling_due > sibling_old_due);
    assert_eq!(receiver.expire_receive_flows(sibling_due), 1);
    assert_eq!(
        receiver.receive_flow_id_for_epoch(original.receive_epoch, true),
        None
    );
    assert!(receiver.missing_sequences().is_empty());
    assert_eq!(
        receiver.try_recv_media_flow_timeout(),
        Some(MainMediaFlowTimedOut {
            flow_id: MAIN,
            receive_epoch: original.receive_epoch,
            bonded: true
        })
    );
    assert!(receiver.try_recv_media_flow_timeout().is_none());

    let restarted = send(&second, 0, 9, &mut receiver);
    assert_ne!(original.receive_epoch, restarted.receive_epoch);
    let timing = restarted.advanced_media.unwrap();
    assert_eq!(timing.source_at, timing.arrived_at);
}

#[test]
fn main_read_retires_a_silent_flow_before_accepting_same_tuple_sequence_zero() {
    let mut receiver = receiver(MAIN);
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(MAIN, 16);
    let original = main_media(&mut receiver, &socket, &mut sender, 1095);
    let due = receiver.next_receive_flow_expiry().unwrap();
    while Instant::now() < due {
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
    }
    let restarted = main_media(&mut receiver, &socket, &mut sender, 0);
    assert_eq!(restarted.payload.sequence, 0);
    assert!(!restarted.payload.duplicate);
    assert_ne!(restarted.receive_epoch, original.receive_epoch);
    assert!(!receiver.receive_epoch_active(original.receive_epoch, MAIN, false));
    assert_eq!(receiver.peer_count(), 1);
}
