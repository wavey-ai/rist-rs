#![cfg(feature = "pure-rust")]

use rist::pure::mio::MainReceiverEvent;
use rist::pure::{
    Error, FifoReceiver, MainSenderCore, MergeMode, OrderedReceiver, Profile, ReceiveFraming,
    ReceiveTimestampClock, ReceivedBlock, Receiver, SimpleSenderCore, VirtualPorts,
};
use rist_core::advanced::{advanced_rtp_timestamp, AdvancedFlowId, AdvancedHeader};
use rist_core::packet::rtcp::{encode_sdes_cname, encode_sender_report, SenderReport};
use rist_core::packet::rtp::{encode_packet, RtpHeader};
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn next(receiver: &mut OrderedReceiver, scratch: &mut [u8]) -> ReceivedBlock {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(block) = receiver.recv_block(scratch).unwrap() {
            return block;
        }
        assert!(
            Instant::now() < until,
            "ordered receive did not release the block"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

fn send_rtp(
    sender: &mut MainSenderCore,
    socket: &UdpSocket,
    destination: SocketAddr,
    sequence: u32,
    timestamp: u64,
    payload: &[u8],
) {
    sender.set_next_rtp_sequence(sequence);
    let packet = sender.send_payload(payload, timestamp, Instant::now());
    socket.send_to(&packet.bytes, destination).unwrap();
}

fn send_advanced(socket: &UdpSocket, destination: SocketAddr, header: AdvancedHeader, data: &[u8]) {
    let mut wire = Vec::new();
    header.encode(data, &mut wire).unwrap();
    socket.send_to(&wire, destination).unwrap();
}

fn send_type8_report(
    sender: &mut MainSenderCore,
    socket: &UdpSocket,
    destination: SocketAddr,
    wire_ssrc: u32,
    capture: u64,
) {
    let report = sender.build_sender_report(capture);
    send_advanced(
        socket,
        destination,
        AdvancedHeader::main_gre(0, advanced_rtp_timestamp(capture), wire_ssrc),
        &report.bytes,
    );
}

fn process_report(receiver: &mut Receiver, scratch: &mut [u8]) {
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(event) = receiver.recv_main_event(scratch).unwrap() {
            assert!(matches!(event, MainReceiverEvent::Rtcp { .. }));
            return;
        }
        assert!(Instant::now() < until, "sender report was not processed");
        thread::yield_now();
    }
}

fn evict(receiver: &mut OrderedReceiver, now: Instant, idle: Duration) -> usize {
    let Receiver::Main(receiver) = receiver.receiver_mut() else {
        panic!("Main-compatible receiver");
    };
    receiver.evict_idle_peers(now, idle)
}

fn service_fifo(receiver: &mut FifoReceiver, scratch: &mut [u8], expected: usize) {
    let until = Instant::now() + Duration::from_secs(1);
    let mut released = 0;
    while released < expected {
        released += receiver.service(scratch, 16).unwrap();
        if released < expected {
            assert!(
                Instant::now() < until,
                "released {released} of {expected} blocks"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
    assert_eq!(released, expected);
}

#[test]
fn ordered_packets_keep_peer_identity_across_flows() {
    for profile in [Profile::Simple, Profile::Main] {
        let receiver = Receiver::bind(profile, local(), 42).unwrap();
        let destination = receiver.local_addr().unwrap();
        let mut receiver = receiver.into_ordered(8, Duration::ZERO);
        let first = UdpSocket::bind(local()).unwrap();
        let second = UdpSocket::bind(local()).unwrap();
        let mut scratch = [0; 1500];
        let mut receive = |source: &UdpSocket, flow| {
            match profile {
                Profile::Simple => {
                    source
                        .send_to(
                            &encode_packet(RtpHeader::new_mpegts(100, 0, flow), b"media"),
                            destination,
                        )
                        .unwrap();
                }
                Profile::Main => {
                    let mut sender = MainSenderCore::new(flow, 8);
                    send_rtp(&mut sender, source, destination, 100, 0, b"media");
                }
                Profile::Advanced => unreachable!(),
            };
            let block = next(&mut receiver, &mut scratch);
            assert_eq!(block.metadata.flow_id, flow);
            assert_eq!(block.metadata.path.remote, source.local_addr().unwrap());
            let peer = block.metadata.peer_id.expect("admitted media has a peer");
            assert_eq!(
                receiver.receiver().receive_peer_path(peer),
                Some(block.metadata.path)
            );
            peer
        };
        let original = receive(&first, 42);
        assert_ne!(original, receive(&second, 42));
        assert_eq!(original, receive(&first, 84));
    }
}

#[test]
fn direct_receive_drains_available_inputs_past_an_open_gap() {
    let receiver = Receiver::bind(Profile::Main, local(), 42).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(16, Duration::from_secs(3));
    let source = UdpSocket::bind(local()).unwrap();
    let mut first = MainSenderCore::new(42, 8);
    let mut second = MainSenderCore::new(84, 8);
    let mut scratch = [0; 1500];

    send_rtp(&mut first, &source, destination, 100, 0, b"first flow");
    assert_eq!(next(&mut receiver, &mut scratch).metadata.flow_id, 42);

    send_rtp(&mut first, &source, destination, 102, 0, b"held");
    send_rtp(&mut second, &source, destination, 100, 0, b"second flow");
    // Let both loopback datagrams reach the socket before the single read.
    thread::sleep(Duration::from_millis(10));
    let block = receiver.recv_block(&mut scratch).unwrap().unwrap();
    assert_eq!(block.metadata.flow_id, 84);
    assert_eq!(block.payload.payload, b"second flow");
    assert!(receiver.next_output_deadline().is_some());

    send_rtp(&mut first, &source, destination, 101, 0, b"missing");
    assert_eq!(
        next(&mut receiver, &mut scratch).payload.payload,
        b"missing"
    );
    assert_eq!(next(&mut receiver, &mut scratch).payload.payload, b"held");
}

#[test]
fn ordered_receiver_expires_a_flow_before_releasing_its_old_gap() {
    let mut receiver = Receiver::bind(Profile::Main, local(), 42).unwrap();
    receiver.enable_media_flow_timeout_events().unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_secs(3));
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    let mut scratch = [0; 1500];
    assert!(receiver.next_timeout().is_none());
    send_rtp(&mut sender, &socket, destination, 65_530, 0, b"first");
    assert!(next(&mut receiver, &mut scratch).flags.flow_buffer_start);
    assert!(receiver.next_output_deadline().is_none());

    send_rtp(&mut sender, &socket, destination, 65_532, 0, b"old-gap");
    let limit = Instant::now() + Duration::from_secs(1);
    let output = loop {
        assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
        if let Some(output) = receiver.next_output_deadline() {
            break output;
        }
        assert!(Instant::now() < limit, "old gap was not buffered");
    };
    let mut expiry = receiver.next_timeout().unwrap();
    assert!(expiry < output);
    while expiry < output {
        thread::sleep(expiry.saturating_duration_since(Instant::now()));
        assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
        let Some(next_expiry) = receiver.next_timeout() else {
            break;
        };
        expiry = next_expiry;
    }
    assert!(receiver.next_timeout().is_none());
    assert!(receiver.next_output_deadline().is_none());
    let expired = receiver
        .receiver_mut()
        .try_recv_media_flow_timeout()
        .unwrap();
    assert_eq!(expired.flow_id, 42);
    assert!(receiver
        .receiver_mut()
        .try_recv_media_flow_timeout()
        .is_none());
    send_rtp(&mut sender, &socket, destination, 0, 0, b"restarted");
    let block = next(&mut receiver, &mut scratch);
    assert_eq!(block.payload.payload, b"restarted");
    assert_eq!(block.metadata.sequence, 0);
    assert!(block.flags.flow_buffer_start);
    assert!(!block.flags.discontinuity);
}

#[test]
fn output_fifo_drops_newest_and_reports_overflow_only_for_that_flow() {
    let receiver = Receiver::bind(Profile::Main, local(), 42).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver
        .into_ordered(16, Duration::ZERO)
        .with_output_fifo(4)
        .unwrap();
    let first = UdpSocket::bind(local()).unwrap();
    let second = UdpSocket::bind(local()).unwrap();
    let mut first_flow = MainSenderCore::new(42, 32);
    let mut second_flow = MainSenderCore::new(84, 32);
    let mut scratch = [0; 1500];

    for sequence in 0..5 {
        send_rtp(&mut first_flow, &first, destination, sequence, 0, b"first");
    }
    send_rtp(&mut second_flow, &second, destination, 0, 0, b"second");
    service_fifo(&mut receiver, &mut scratch, 6);

    for sequence in 0..3 {
        let block = receiver.try_read().unwrap();
        assert_eq!(block.metadata.flow_id, 42);
        assert_eq!(block.metadata.sequence, sequence);
        assert_eq!(block.flags.flow_buffer_start, sequence == 0);
        assert!(!block.flags.discontinuity);
        assert!(block.flags.overflow);
    }
    let other = receiver.try_read().unwrap();
    assert_eq!(other.metadata.flow_id, 84);
    assert!(other.flags.flow_buffer_start);
    assert!(!other.flags.overflow);
    assert!(receiver.try_read().is_none());

    send_rtp(
        &mut first_flow,
        &first,
        destination,
        5,
        0,
        b"readable-again",
    );
    service_fifo(&mut receiver, &mut scratch, 1);
    let after = receiver.try_read().unwrap();
    assert_eq!(after.metadata.sequence, 5);
    assert!(!after.flags.overflow);
    assert!(!after.flags.discontinuity);

    send_rtp(&mut first_flow, &first, destination, 6, 0, b"retired-fifo");
    service_fifo(&mut receiver, &mut scratch, 1);
    let idle = Duration::from_secs(1);
    evict(receiver.ordered_mut(), Instant::now() + idle, idle);
    assert!(receiver.try_read().is_none());
}

#[test]
fn output_fifo_accepts_librist_ring_sizes_and_reserves_one_slot() {
    let ordered = || {
        Receiver::bind(Profile::Main, local(), 42)
            .unwrap()
            .into_ordered(8, Duration::ZERO)
    };
    for size in [0, 3, 65_537, 131_072] {
        assert!(matches!(
            ordered().with_output_fifo(size),
            Err(Error::InvalidOutputFifoSize(got)) if got == size
        ));
    }
    assert!(ordered().with_output_fifo(65_536).is_ok());
    let ordered = ordered();
    let destination = ordered.receiver().local_addr().unwrap();
    let mut receiver = ordered.with_output_fifo(1).unwrap();
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    send_rtp(&mut sender, &socket, destination, 0, 0, b"no-usable-slots");
    service_fifo(&mut receiver, &mut [0; 1500], 1);
    assert!(receiver.try_read().is_none());
}

#[test]
fn ordered_main_starts_again_at_zero_after_the_same_peer_is_evicted() {
    let receiver = Receiver::bind(Profile::Main, local(), 42).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_secs(3));
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    let mut scratch = [0; 1500];

    send_rtp(
        &mut sender,
        &socket,
        destination,
        65_530,
        0,
        b"original-session",
    );
    assert_eq!(next(&mut receiver, &mut scratch).payload.sequence, 65_530);
    send_rtp(
        &mut sender,
        &socket,
        destination,
        65_532,
        0,
        b"retired-pending",
    );
    let until = Instant::now() + Duration::from_secs(1);
    while receiver.next_output_deadline().is_none() {
        assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
        assert!(Instant::now() < until, "old gap was not buffered");
    }

    let idle = Duration::from_secs(1);
    assert_eq!(evict(&mut receiver, Instant::now() + idle, idle), 1);
    assert!(receiver.next_output_deadline().is_none());
    let mut restarted = MainSenderCore::new(42, 32);
    send_rtp(&mut restarted, &socket, destination, 0, 0, b"new-session");
    let block = next(&mut receiver, &mut scratch);
    assert_eq!(block.payload.sequence, 0);
    assert_eq!(block.payload.payload, b"new-session");
    assert!(block.flags.flow_buffer_start);
    assert!(!block.flags.discontinuity);
    assert!(receiver.next_output_deadline().is_none());
}

#[test]
fn a_pending_pair_half_cannot_join_media_from_a_recreated_session() {
    let receiver = Receiver::builder(Profile::Main)
        .local_addr(local())
        .merge_mode(MergeMode::Pairs)
        .bind()
        .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    let mut scratch = [0; 1500];
    send_rtp(&mut sender, &socket, destination, 0, 0, b"old-even");
    let until = Instant::now() + Duration::from_secs(1);
    while receiver.next_output_deadline().is_none() {
        assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
        assert!(Instant::now() < until, "old half was not buffered");
    }
    let idle = Duration::from_secs(1);
    assert_eq!(evict(&mut receiver, Instant::now() + idle, idle), 1);
    assert!(receiver.next_output_deadline().is_none());
    send_rtp(&mut sender, &socket, destination, 1, 0, b"new-odd");
    let fresh = next(&mut receiver, &mut scratch);
    assert_eq!(fresh.payload.payload, b"new-odd");
    assert_eq!(fresh.metadata.sequence, 1);
    assert!(fresh.flags.flow_buffer_start);
    assert!(receiver.next_output_deadline().is_none());
}

#[test]
fn peer_eviction_invalidates_blocks_already_queued_for_output() {
    let receiver = Receiver::bind(Profile::Main, local(), 42).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_secs(3));
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    let mut scratch = [0; 1500];
    send_rtp(&mut sender, &socket, destination, 100, 0, b"first");
    assert_eq!(next(&mut receiver, &mut scratch).payload.sequence, 100);
    for sequence in [102, 103, 101] {
        send_rtp(&mut sender, &socket, destination, sequence, 0, b"old-batch");
    }
    assert_eq!(next(&mut receiver, &mut scratch).payload.sequence, 101);
    assert!(receiver.next_output_deadline().is_some());

    let idle = Duration::from_secs(1);
    assert_eq!(evict(&mut receiver, Instant::now() + idle, idle), 1);
    assert!(receiver.next_output_deadline().is_none());
    assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
    send_rtp(&mut sender, &socket, destination, 0, 0, b"new-first");
    let restarted = next(&mut receiver, &mut scratch);
    assert_eq!(restarted.payload.payload, b"new-first");
    assert!(restarted.flags.flow_buffer_start);
}

#[test]
fn ordered_advanced_direct_reanchors_after_the_same_peer_is_evicted() {
    let receiver = Receiver::bind(Profile::Advanced, local(), 42).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    let mut scratch = [0; 1500];
    let mut wire = Vec::new();
    for (sequence, timestamp) in [(0x05_a010, 3_000_000), (0, 17)] {
        socket
            .send_to(&sender.build_sender_report(0).bytes, destination)
            .unwrap();
        wire.clear();
        AdvancedHeader::direct(sequence, timestamp, 42)
            .encode(b"direct-epoch", &mut wire)
            .unwrap();
        socket.send_to(&wire, destination).unwrap();
        let block = next(&mut receiver, &mut scratch);
        assert_eq!(block.metadata.framing, ReceiveFraming::AdvancedDirect);
        assert_eq!(block.payload.sequence, sequence);
        assert!(block.flags.flow_buffer_start);
        assert!(!block.flags.discontinuity);
        if sequence != 0 {
            let idle = Duration::from_secs(1);
            assert_eq!(evict(&mut receiver, Instant::now() + idle, idle), 1);
        }
    }
}

#[test]
fn ordered_bond_keeps_its_cursor_until_the_last_leg_retires() {
    let first = UdpSocket::bind(local()).unwrap();
    let second = UdpSocket::bind(local()).unwrap();
    let receiver = Receiver::builder(Profile::Main)
        .local_addr(local())
        .bonded_peer(first.local_addr().unwrap(), 1)
        .bonded_peer(second.local_addr().unwrap(), 1)
        .bind()
        .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_millis(25));
    let mut sender = MainSenderCore::new(42, 32);
    let mut scratch = [0; 1500];
    send_rtp(&mut sender, &first, destination, 65_530, 0, b"first-leg");
    let first_block = next(&mut receiver, &mut scratch);
    let first_peer = first_block.metadata.peer_id.unwrap();
    assert!(first_block.flags.flow_buffer_start);
    let cutoff = Instant::now();
    send_rtp(&mut sender, &second, destination, 65_531, 0, b"second-leg");
    let second_block = next(&mut receiver, &mut scratch);
    let second_peer = second_block.metadata.peer_id.unwrap();
    assert_ne!(first_peer, second_peer);
    assert!(!second_block.flags.flow_buffer_start);

    let idle = Duration::from_secs(1);
    assert_eq!(evict(&mut receiver, cutoff + idle, idle), 1);
    assert!(receiver.receiver().receive_peer_path(first_peer).is_none());
    send_rtp(
        &mut sender,
        &second,
        destination,
        65_532,
        0,
        b"surviving-leg",
    );
    let surviving = next(&mut receiver, &mut scratch);
    assert_eq!(surviving.metadata.peer_id, Some(second_peer));
    assert_eq!(surviving.payload.sequence, 65_532);
    assert!(!surviving.flags.flow_buffer_start);
    assert!(!surviving.flags.discontinuity);

    assert_eq!(evict(&mut receiver, Instant::now() + idle, idle), 1);
    send_rtp(&mut sender, &first, destination, 0, 0, b"new-bond-epoch");
    let restarted = next(&mut receiver, &mut scratch);
    let restarted_peer = restarted.metadata.peer_id.unwrap();
    assert_ne!(first_peer, restarted_peer);
    assert_eq!(
        receiver.receiver().receive_peer_path(restarted_peer),
        Some(restarted.metadata.path)
    );
    assert_eq!(restarted.payload.sequence, 0);
    assert!(restarted.flags.flow_buffer_start);
    assert!(!restarted.flags.discontinuity);
}

#[test]
fn simple_blocks_preserve_two_sources_with_the_same_ssrc_and_wire_sequence() {
    let receiver = Receiver::bind(Profile::Simple, local(), 42).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_millis(40));
    let mut scratch = [0; 1500];
    let one = UdpSocket::bind(local()).unwrap();
    let two = UdpSocket::bind(local()).unwrap();
    for (socket, bytes) in [(&one, b"one"), (&two, b"two")] {
        let mut sender = SimpleSenderCore::new(42, 32);
        let sent = sender.send_payload(bytes, 0, Instant::now());
        socket.send_to(&sent.bytes, destination).unwrap();
        let block = next(&mut receiver, &mut scratch);
        let source = socket.local_addr().unwrap();
        assert_eq!(block.payload.payload, bytes);
        assert_eq!(block.metadata.path.local, destination);
        assert_eq!(block.metadata.path.remote, source);
        assert_eq!(block.metadata.framing, ReceiveFraming::Simple);
        assert_eq!(block.metadata.flow_id, 42);
        assert_eq!(block.metadata.wire_sequence, 0);
        assert_eq!(
            block.metadata.virtual_ports,
            Some(VirtualPorts {
                src: source.port(),
                dst: destination.port(),
            })
        );
        assert!(block.flags.flow_buffer_start);
        assert!(!block.flags.discontinuity);
    }
}

#[test]
fn simple_realtime_uses_an_explicit_nonadjacent_control_source_in_both_roles() {
    for caller in [false, true] {
        let media = (0..128)
            .find_map(|_| {
                let socket = UdpSocket::bind(local()).unwrap();
                (socket.local_addr().unwrap().port() % 2 != 0).then_some(socket)
            })
            .expect("an odd RTP source port");
        let control = UdpSocket::bind(local()).unwrap();
        let other = UdpSocket::bind(local()).unwrap();
        let source = media.local_addr().unwrap();
        let mut builder = Receiver::builder(Profile::Simple)
            .listen_url("rist://@127.0.0.1:0?timing-mode=rtc&buffer=250")
            .unwrap()
            .simple_source_rtcp(source, control.local_addr().unwrap())
            .unwrap()
            .flow_id(42);
        if caller {
            builder = builder.peer_addr(source);
        }
        let receiver = builder.bind().unwrap();
        let destination = receiver.local_addr().unwrap();
        let Receiver::Simple(ref transport) = receiver else {
            panic!("Simple receiver");
        };
        let feedback = transport.rtcp_local_addr().unwrap();
        let mut receiver = receiver.into_ordered(8, Duration::ZERO);

        let capture = rist_core::time::ntp_now().wrapping_sub(1 << 29);
        let mut sender = SimpleSenderCore::new(42, 32);
        control
            .send_to(&sender.build_sender_report(capture), feedback)
            .unwrap();
        other
            .send_to(
                &sender.build_sender_report(capture.wrapping_add(1 << 32)),
                feedback,
            )
            .unwrap();
        let packet = sender.send_payload(b"mapped-clock", capture, Instant::now());
        media.send_to(&packet.bytes, destination).unwrap();

        let block = next(&mut receiver, &mut [0; 1500]);
        assert_eq!(block.metadata.path.remote, source);
        assert_eq!(block.metadata.capture_ntp, Some(capture));
        assert_eq!(block.payload.payload, b"mapped-clock");
    }
}

#[test]
fn simple_realtime_learns_nonadjacent_control_in_either_arrival_order() {
    let receiver = Receiver::bind_url(
        Profile::Simple,
        "rist://@127.0.0.1:0?timing-mode=rtc&buffer=250",
    )
    .unwrap();
    let destination = receiver.local_addr().unwrap();
    let Receiver::Simple(ref transport) = receiver else {
        panic!("Simple receiver");
    };
    let feedback = transport.rtcp_local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let mut scratch = [0; 1500];
    // Keep both source pairs bound so their addresses remain distinct.
    let mut sockets = Vec::new();
    for (flow, report_first) in [(42, true), (84, false)] {
        let media = UdpSocket::bind(local()).unwrap();
        let source = media.local_addr().unwrap();
        let control = (0..16)
            .find_map(|_| {
                let socket = UdpSocket::bind(local()).unwrap();
                (socket.local_addr().unwrap().port().abs_diff(source.port()) > 1).then_some(socket)
            })
            .expect("independently bound RTCP source port");
        let mut sender = SimpleSenderCore::new(flow, 32);
        let capture = rist_core::time::ntp_now().wrapping_sub(1 << 28);
        let report = sender.build_sender_report(capture);
        let packet = sender.send_payload(b"automatic-clock", capture, Instant::now());
        if !report_first {
            media.send_to(&packet.bytes, destination).unwrap();
            assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
            assert!(receiver.next_output_deadline().is_none());
        }
        control.send_to(&report, feedback).unwrap();
        let Receiver::Simple(transport) = receiver.receiver_mut() else {
            panic!("Simple receiver");
        };
        let until = Instant::now() + Duration::from_secs(1);
        while transport
            .try_recv_rtcp_and_respond(&mut scratch)
            .unwrap()
            .is_none()
        {
            assert!(Instant::now() < until, "sender report was not processed");
            thread::yield_now();
        }
        media.send_to(&packet.bytes, destination).unwrap();
        let block = next(&mut receiver, &mut scratch);
        assert_eq!(block.metadata.path.remote, source);
        assert_eq!(block.metadata.flow_id, flow);
        assert_eq!(block.metadata.capture_ntp, Some(capture));
        assert_eq!(block.metadata.sequence, 0);
        assert_eq!(block.payload.payload, b"automatic-clock");
        sockets.push((media, control));
    }
}

#[test]
fn simple_realtime_caller_learns_nonadjacent_control_for_its_configured_media() {
    let media = (0..128)
        .find_map(|_| {
            let socket = UdpSocket::bind(local()).ok()?;
            (socket.local_addr().ok()?.port() % 2 == 0).then_some(socket)
        })
        .expect("even RTP source port");
    let source = media.local_addr().unwrap();
    let control = (0..16)
        .find_map(|_| {
            let socket = UdpSocket::bind(local()).ok()?;
            (socket.local_addr().ok()?.port().abs_diff(source.port()) > 1).then_some(socket)
        })
        .expect("independently bound RTCP source port");
    let receiver = Receiver::connect_url(
        Profile::Simple,
        &format!("rist://{source}?timing-mode=rtc&buffer=100"),
    )
    .unwrap();
    let data = receiver.local_addr().unwrap();
    let Receiver::Simple(ref transport) = receiver else {
        panic!("Simple receiver");
    };
    let feedback = transport.rtcp_local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let mut sender = SimpleSenderCore::new(42, 32);
    let capture = rist_core::time::ntp_now().wrapping_sub(1 << 28);
    control
        .send_to(&sender.build_sender_report(capture), feedback)
        .unwrap();
    let packet = sender.send_payload(b"caller-clock", capture, Instant::now());
    media.send_to(&packet.bytes, data).unwrap();
    let block = next(&mut receiver, &mut [0; 1500]);
    assert_eq!(block.metadata.path.remote, source);
    assert_eq!(
        receiver
            .receiver()
            .receive_peer_path(block.metadata.peer_id.unwrap()),
        Some(block.metadata.path)
    );
    assert_eq!(block.metadata.capture_ntp, Some(capture));
    assert_eq!(block.payload.payload, b"caller-clock");
}

#[test]
fn simple_realtime_reanchors_when_canonical_control_replaces_an_inferred_port() {
    const FLOW: u32 = 42;
    let (media, canonical) = (0..128)
        .find_map(|_| {
            let media = UdpSocket::bind(local()).ok()?;
            let mut adjacent = media.local_addr().ok()?;
            if adjacent.port() % 2 != 0 {
                return None;
            }
            adjacent.set_port(adjacent.port() + 1);
            Some((media, UdpSocket::bind(adjacent).ok()?))
        })
        .expect("bound an adjacent RTP and RTCP pair");
    let inferred = UdpSocket::bind(local()).unwrap();
    let receiver = Receiver::bind_url(
        Profile::Simple,
        "rist://@127.0.0.1:0?timing-mode=rtc&buffer=125",
    )
    .unwrap();
    let destination = receiver.local_addr().unwrap();
    let Receiver::Simple(ref transport) = receiver else {
        panic!("Simple receiver");
    };
    let feedback = transport.rtcp_local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let mut scratch = [0; 1500];
    let mut sender = SimpleSenderCore::new(FLOW, 32);
    let stamp = rist_core::time::ntp_now().wrapping_sub(1 << 28);
    inferred
        .send_to(&sender.build_sender_report(stamp), feedback)
        .unwrap();
    let packet = sender.send_payload(b"inferred", stamp, Instant::now());
    media.send_to(&packet.bytes, destination).unwrap();
    let first = next(&mut receiver, &mut scratch);
    assert_eq!(first.metadata.capture_ntp, Some(stamp));
    assert!(first.flags.flow_buffer_start);

    let corrected_capture = rist_core::time::ntp_now().wrapping_sub(1 << 28);
    assert!(corrected_capture > stamp);
    let mut report = Vec::new();
    encode_sender_report(
        SenderReport {
            ssrc: FLOW,
            ntp_timestamp: corrected_capture,
            rtp_timestamp: rist_core::time::mpegts_rtp_timestamp(stamp),
            sender_packets: 1,
            sender_bytes: 8,
        },
        &mut report,
    );
    encode_sdes_cname(FLOW, "canonical", &mut report);
    canonical.send_to(&report, feedback).unwrap();
    let packet = sender.send_payload(b"canonical", stamp, Instant::now());
    media.send_to(&packet.bytes, destination).unwrap();
    let block = next(&mut receiver, &mut scratch);
    assert_eq!(block.metadata.capture_ntp, Some(corrected_capture));
    assert_eq!(block.metadata.sequence, 1);
    assert_eq!(block.flags, Default::default());
    assert_eq!(block.payload.payload, b"canonical");
}

#[test]
fn main_independent_ssrcs_deliver_past_another_streams_gap() {
    let receiver = Receiver::bind(Profile::Main, local(), 42).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_millis(250));
    let socket = UdpSocket::bind(local()).unwrap();
    let peer = socket.local_addr().unwrap();
    let mut left = MainSenderCore::new(42, 32);
    let mut right = MainSenderCore::new(84, 32);
    let ports = VirtualPorts { src: 246, dst: 310 };
    left.set_ports(ports.src, ports.dst);
    let stamp = (10 << 32) + (1 << 30);
    let mut scratch = [0; 1500];

    for (sender, flow) in [(&mut left, 42), (&mut right, 84)] {
        send_rtp(sender, &socket, destination, 65_534, stamp, b"first");
        let block = next(&mut receiver, &mut scratch);
        assert_eq!(block.metadata.flow_id, flow);
        assert_eq!(block.metadata.path.local, destination);
        assert_eq!(block.metadata.path.remote, peer);
        assert_eq!(block.metadata.framing, ReceiveFraming::Main);
        assert_eq!(block.metadata.timestamp.clock, ReceiveTimestampClock::Rtp);
        assert_eq!(block.metadata.timestamp.value, stamp);
        assert!(block.flags.flow_buffer_start);
        assert!(!block.flags.discontinuity);
    }

    let separate_peer = UdpSocket::bind(local()).unwrap();
    send_rtp(
        &mut left,
        &separate_peer,
        destination,
        65_534,
        stamp,
        b"same-ssrc",
    );
    let separate = next(&mut receiver, &mut scratch);
    assert_eq!(separate.payload.payload, b"same-ssrc");
    assert_eq!(separate.metadata.flow_id, 42);
    assert_eq!(
        separate.metadata.path.remote,
        separate_peer.local_addr().unwrap()
    );
    assert!(separate.flags.flow_buffer_start);

    send_rtp(
        &mut left,
        &socket,
        destination,
        65_536,
        stamp,
        b"left-after-gap",
    );
    send_rtp(
        &mut right,
        &socket,
        destination,
        65_535,
        stamp,
        b"right-contiguous",
    );
    let other = next(&mut receiver, &mut scratch);
    assert_eq!(other.payload.payload, b"right-contiguous");
    assert_eq!(other.metadata.flow_id, 84);
    assert_eq!(other.metadata.sequence, 65_535);
    assert!(!other.flags.flow_buffer_start);
    assert!(!other.flags.discontinuity);

    let skipped = next(&mut receiver, &mut scratch);
    assert_eq!(skipped.payload.payload, b"left-after-gap");
    assert_eq!(skipped.metadata.flow_id, 42);
    assert_eq!(skipped.metadata.virtual_ports, Some(ports));
    assert_eq!(skipped.metadata.wire_sequence, 0);
    assert_eq!(skipped.metadata.sequence, 0);
    assert_eq!(skipped.payload.sequence, 65_536);
    assert!(skipped.flags.discontinuity);
    assert!(!skipped.flags.flow_buffer_start);
}

#[test]
fn realtime_main_block_carries_both_rtp_base_and_capture_time() {
    let receiver = Receiver::bind_url(
        Profile::Main,
        "rist://@127.0.0.1:0?timing-mode=rtc&buffer=250",
    )
    .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    let capture = rist_core::time::ntp_now().wrapping_sub(1 << 29);
    socket
        .send_to(&sender.build_sender_report(capture).bytes, destination)
        .unwrap();
    send_rtp(&mut sender, &socket, destination, 100, capture, b"timed");

    let block = next(&mut receiver, &mut [0; 1500]);
    let base = (u64::from(rist_core::time::mpegts_rtp_timestamp(capture)) << 32)
        / rist_core::time::MPEGTS_CLOCK_HZ;
    assert_eq!(block.metadata.capture_ntp, Some(capture));
    assert_eq!(block.metadata.timestamp.value, base);
    assert_eq!(block.metadata.timestamp.clock, ReceiveTimestampClock::Rtp);
    assert!(block.flags.flow_buffer_start);
}

#[test]
fn main_sequence_rollback_keeps_the_sender_report_and_marks_a_discontinuity() {
    let receiver = Receiver::bind_url(
        Profile::Main,
        "rist://@127.0.0.1:0?timing-mode=rtc&buffer=40",
    )
    .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    let capture = rist_core::time::ntp_now();
    socket
        .send_to(&sender.build_sender_report(capture).bytes, destination)
        .unwrap();
    let mut scratch = [0; 1500];
    let initial_phase = rist_core::time::mpegts_rtp_timestamp(capture);
    for (index, sequence) in [1094, 1095, 5, 6].into_iter().enumerate() {
        let timestamp = capture.wrapping_add((index as u64) << 23);
        send_rtp(
            &mut sender,
            &socket,
            destination,
            sequence,
            timestamp,
            b"timed",
        );
        let block = next(&mut receiver, &mut scratch);
        let ticks = rist_core::time::mpegts_rtp_timestamp(timestamp).wrapping_sub(initial_phase);
        assert_eq!(block.metadata.flow_id, 42);
        assert_eq!(block.metadata.wire_sequence, sequence);
        assert_eq!(block.metadata.sequence, u64::from(sequence));
        assert_eq!(
            block.metadata.capture_ntp,
            Some(capture.wrapping_add((u64::from(ticks) << 32) / rist_core::time::MPEGTS_CLOCK_HZ))
        );
        assert_eq!(block.flags.flow_buffer_start, index == 0);
        assert_eq!(block.flags.discontinuity, index == 2);
    }
}

#[test]
fn main_sequence_rollback_allows_an_odd_split_half_to_arrive_first() {
    let first = UdpSocket::bind(local()).unwrap();
    let second = UdpSocket::bind(local()).unwrap();
    let receiver = Receiver::builder(Profile::Main)
        .local_addr(local())
        .bonded_peer(first.local_addr().unwrap(), 1)
        .bonded_peer(second.local_addr().unwrap(), 1)
        .merge_mode(MergeMode::Pairs)
        .bind()
        .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_millis(75));
    let mut sender = MainSenderCore::new(42, 32);
    let mut scratch = [0; 1500];

    send_rtp(&mut sender, &first, destination, 1094, 0, b"old-even");
    send_rtp(&mut sender, &second, destination, 1095, 0, b"old-odd");
    let previous = next(&mut receiver, &mut scratch);
    assert_eq!(previous.payload.payload, b"old-evenold-odd");
    assert!(previous.flags.flow_buffer_start);

    send_rtp(&mut sender, &second, destination, 5, 1 << 23, b"new-odd");
    let until = Instant::now() + Duration::from_secs(1);
    while receiver.next_output_deadline().is_none() {
        assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
        assert!(Instant::now() < until, "odd half was not buffered");
        thread::yield_now();
    }
    send_rtp(&mut sender, &first, destination, 4, 1 << 23, b"new-even");
    let restarted = next(&mut receiver, &mut scratch);
    assert_eq!(restarted.payload.payload, b"new-evennew-odd");
    assert_eq!(restarted.metadata.wire_sequence, 4);
    assert_eq!(restarted.metadata.sequence, 2);
    assert!(restarted.flags.discontinuity);
    assert!(!restarted.flags.flow_buffer_start);
}

#[test]
fn a_merged_bond_block_keeps_the_even_half_path_and_raw_sequence() {
    let receiver = Receiver::builder(Profile::Main)
        .local_addr(local())
        .bonded_listener_addr(local(), 1)
        .merge_mode(MergeMode::Pairs)
        .flow_id(42)
        .bind()
        .unwrap();
    let listeners = receiver.listener_addrs().unwrap();
    assert_eq!(listeners.len(), 2);
    let mut receiver = receiver.into_ordered(8, Duration::from_millis(30));
    let even = UdpSocket::bind(local()).unwrap();
    let odd = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    let mut scratch = [0; 1500];

    for (sequence, expected_wire, reported_sequence) in [(65_534, 65_534, 32_767), (65_536, 0, 0)] {
        send_rtp(&mut sender, &even, listeners[0], sequence, 0, b"even");
        send_rtp(&mut sender, &odd, listeners[1], sequence + 1, 0, b"odd");
        let block = next(&mut receiver, &mut scratch);
        assert_eq!(block.payload.payload, b"evenodd");
        assert_eq!(block.metadata.path.local, listeners[0]);
        assert_eq!(block.metadata.path.remote, even.local_addr().unwrap());
        assert_eq!(
            receiver
                .receiver()
                .receive_peer_path(block.metadata.peer_id.unwrap()),
            Some(block.metadata.path)
        );
        assert!(block.metadata.path.bonded);
        assert_eq!(block.metadata.wire_sequence, expected_wire);
        assert_eq!(block.metadata.sequence, reported_sequence);
        assert_eq!(block.payload.sequence, sequence / 2);
        assert_eq!(block.flags.flow_buffer_start, sequence == 65_534);
        assert!(!block.flags.discontinuity);
    }
}

#[test]
fn waiting_pair_halves_share_the_buffer_limit_across_streams() {
    let receiver = Receiver::builder(Profile::Main)
        .local_addr(local())
        .merge_mode(MergeMode::Pairs)
        .bind()
        .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(1, Duration::ZERO);
    let socket = UdpSocket::bind(local()).unwrap();
    let mut first = MainSenderCore::new(42, 32);
    let mut second = MainSenderCore::new(84, 32);
    let mut scratch = [0; 1500];
    send_rtp(&mut first, &socket, destination, 0, 0, b"first-even");
    let until = Instant::now() + Duration::from_secs(1);
    while receiver.next_output_deadline().is_none() {
        assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
        assert!(Instant::now() < until);
    }
    send_rtp(&mut second, &socket, destination, 0, 0, b"second-even");
    let orphan = next(&mut receiver, &mut scratch);
    assert_eq!(orphan.metadata.flow_id, 84);
    assert_eq!(orphan.payload.payload, b"second-even");
    send_rtp(&mut first, &socket, destination, 1, 0, b"odd");
    let paired = next(&mut receiver, &mut scratch);
    assert_eq!(paired.metadata.flow_id, 42);
    assert_eq!(paired.payload.payload, b"first-evenodd");
}

#[test]
fn advanced_subflows_keep_their_full_flow_id_on_one_wire_sequence() {
    let receiver = Receiver::bind(Profile::Advanced, local(), 42).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_millis(120));
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(42, 32);
    socket
        .send_to(&sender.build_sender_report(0).bytes, destination)
        .unwrap();
    let one = AdvancedFlowId::new(31, 53, 1);
    let two = AdvancedFlowId::new(31, 53, 2);
    let mut scratch = [0; 1500];
    for (index, flow) in [one, two, one].into_iter().enumerate() {
        let sequence = u32::MAX.wrapping_sub(1).wrapping_add(index as u32);
        let mut header = AdvancedHeader::direct(sequence, index as u32, 42);
        header.flow_id = Some(flow);
        let mut wire = Vec::new();
        header.encode(b"direct", &mut wire).unwrap();
        socket.send_to(&wire, destination).unwrap();
        let block = next(&mut receiver, &mut scratch);
        assert_eq!(block.metadata.framing, ReceiveFraming::AdvancedDirect);
        assert_eq!(block.metadata.flow_id, 42);
        assert_eq!(block.metadata.advanced_flow_id, Some(flow));
        assert_eq!(
            block.metadata.virtual_ports,
            Some(VirtualPorts { src: 53, dst: 31 })
        );
        assert_eq!(block.metadata.wire_sequence, sequence);
        assert_eq!(block.metadata.sequence, u64::from(sequence));
        assert_eq!(block.flags.flow_buffer_start, index == 0);
        assert!(!block.flags.discontinuity);
    }
}

#[test]
fn advanced_direct_restart_preserves_the_logical_flow_and_uses_the_new_wire_clock() {
    const FLOW: u32 = 42;
    const OLD_WIRE: u32 = 0x1020_3040;
    const NEW_WIRE: u32 = 0x2030_4050;
    const OTHER: u32 = 84;
    let receiver = Receiver::bind_url(
        Profile::Advanced,
        "rist://@127.0.0.1:0?timing-mode=rtc&buffer=75",
    )
    .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_millis(40));
    let socket = UdpSocket::bind(local()).unwrap();
    let mut control = MainSenderCore::new(FLOW, 32);
    let mut other = MainSenderCore::new(OTHER, 32);
    let mut scratch = [0; 1500];
    let ports = AdvancedFlowId::new(5000, 1234, 2);
    let report = |sender: &mut MainSenderCore, wire_ssrc, capture| {
        send_type8_report(sender, &socket, destination, wire_ssrc, capture);
    };
    let media = |wire_ssrc, sequence, capture, bytes: &[u8]| {
        let mut header =
            AdvancedHeader::direct(sequence, advanced_rtp_timestamp(capture), wire_ssrc);
        header.flow_id = Some(ports);
        send_advanced(&socket, destination, header, bytes);
    };
    let assert_capture = |actual: Option<u64>, expected: u64| {
        let delta = (actual.unwrap().wrapping_sub(expected) as i64).unsigned_abs();
        assert!(
            delta < (12_u64 << 32) / 1_000_000,
            "Direct capture timestamp differs"
        );
    };
    let first_capture = rist_core::time::ntp_now();
    report(&mut control, OLD_WIRE, first_capture);
    media(OLD_WIRE, 95, first_capture, b"old-wire");
    let first = next(&mut receiver, &mut scratch);
    assert_eq!(first.metadata.flow_id, FLOW);
    assert_eq!(first.metadata.wire_ssrc, OLD_WIRE);
    assert_capture(first.metadata.capture_ntp, first_capture);
    assert!(first.flags.flow_buffer_start);

    // The other stream advertises itself using bare Main RTCP on the same tuple.
    socket
        .send_to(&other.build_sender_report(first_capture).bytes, destination)
        .unwrap();
    media(OTHER, 12, first_capture, b"independent");
    let independent = next(&mut receiver, &mut scratch);
    assert_eq!(independent.metadata.flow_id, OTHER);
    assert_eq!(independent.metadata.wire_ssrc, OTHER);
    assert!(independent.flags.flow_buffer_start);

    let restart_capture = rist_core::time::ntp_now();
    report(&mut control, NEW_WIRE, restart_capture);
    media(NEW_WIRE, 0, restart_capture, b"new-wire");
    let restarted = next(&mut receiver, &mut scratch);
    assert_eq!(restarted.metadata.flow_id, FLOW);
    assert_eq!(restarted.metadata.wire_ssrc, NEW_WIRE);
    assert_eq!(restarted.metadata.advanced_flow_id, Some(ports));
    assert_eq!(restarted.metadata.wire_sequence, 0);
    assert_capture(restarted.metadata.capture_ntp, restart_capture);
    assert!(restarted.flags.discontinuity);
    assert!(!restarted.flags.flow_buffer_start);

    report(&mut control, OLD_WIRE, restart_capture);
    media(OLD_WIRE, 96, restart_capture, b"superseded");
    media(NEW_WIRE, 1, restart_capture, b"continued");
    let current = next(&mut receiver, &mut scratch);
    assert_eq!(current.payload.payload, b"continued");
    assert_eq!(current.metadata.flow_id, FLOW);
    assert_eq!(current.metadata.wire_ssrc, NEW_WIRE);
    assert_eq!(current.flags, Default::default());

    media(OTHER, 13, restart_capture, b"independent-continued");
    let independent = next(&mut receiver, &mut scratch);
    assert_eq!(independent.metadata.flow_id, OTHER);
    assert_eq!(independent.metadata.sequence, 13);
    assert_eq!(independent.flags, Default::default());
}

#[test]
fn late_type8_report_relabels_queued_output_and_preserves_an_ordered_gap() {
    const FLOW: u32 = 42;
    const WIRE: u32 = 0x1020_3040;
    let receiver = Receiver::bind(Profile::Advanced, local(), FLOW).unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver
        .into_ordered(8, Duration::from_secs(1))
        .with_output_fifo(4)
        .unwrap();
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(FLOW, 32);
    let peer = socket.local_addr().unwrap();
    let mut scratch = [0; 1500];
    let capture = rist_core::time::ntp_now();
    let timestamp = advanced_rtp_timestamp(capture);
    socket
        .send_to(&sender.build_sender_report(capture).bytes, destination)
        .unwrap();
    send_advanced(
        &socket,
        destination,
        AdvancedHeader::direct(94, timestamp, WIRE),
        b"before",
    );
    service_fifo(&mut receiver, &mut scratch, 1);

    send_advanced(
        &socket,
        destination,
        AdvancedHeader::direct(96, timestamp, WIRE),
        b"after-gap",
    );
    let until = Instant::now() + Duration::from_millis(500);
    while receiver.ordered().next_output_deadline().is_none() {
        assert_eq!(receiver.service(&mut scratch, 8).unwrap(), 0);
        assert!(
            Instant::now() < until,
            "later Direct packet was not held behind the gap"
        );
        thread::yield_now();
    }

    let before = receiver
        .ordered()
        .receiver()
        .peer_flow_stats(peer, WIRE)
        .unwrap();
    assert_eq!(before.received_packets, 2);
    assert_eq!(before.currently_missing_packets, 1);
    send_type8_report(&mut sender, &socket, destination, WIRE, capture);
    process_report(receiver.ordered_mut().receiver_mut(), &mut scratch);
    let confirmed = receiver
        .ordered()
        .receiver()
        .peer_flow_stats(peer, FLOW)
        .unwrap();
    assert_eq!(confirmed.flow_id, FLOW);
    assert_eq!(confirmed.received_packets, before.received_packets);
    assert_eq!(
        confirmed.currently_missing_packets,
        before.currently_missing_packets
    );
    let first = receiver.try_read().unwrap();
    let peer_id = first.metadata.peer_id.unwrap();
    assert_eq!(
        receiver.ordered().receiver().receive_peer_path(peer_id),
        Some(first.metadata.path)
    );
    assert_eq!(first.metadata.flow_id, FLOW);
    assert_eq!(first.metadata.wire_ssrc, WIRE);
    assert_eq!(first.metadata.sequence, 94);
    assert!(first.flags.flow_buffer_start);

    let mut repaired = AdvancedHeader::direct(95, timestamp, WIRE);
    repaired.retransmit = true;
    send_advanced(&socket, destination, repaired, b"repair");
    service_fifo(&mut receiver, &mut scratch, 2);
    for (sequence, recovered) in [(95, true), (96, false)] {
        let block = receiver.try_read().unwrap();
        assert_eq!(block.metadata.peer_id, Some(peer_id));
        assert_eq!(block.metadata.flow_id, FLOW);
        assert_eq!(block.metadata.wire_ssrc, WIRE);
        assert_eq!(block.metadata.sequence, sequence);
        assert_eq!(block.payload.recovered, recovered);
        assert_eq!(block.flags, Default::default());
    }
    assert!(receiver.try_read().is_none());
}

#[test]
fn late_type8_report_preserves_a_waiting_direct_split_half() {
    const FLOW: u32 = 42;
    const WIRE: u32 = 0x1020_3040;
    let receiver = Receiver::builder(Profile::Advanced)
        .local_addr(local())
        .merge_mode(MergeMode::Pairs)
        .bind()
        .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::from_millis(100));
    let socket = UdpSocket::bind(local()).unwrap();
    let mut sender = MainSenderCore::new(FLOW, 32);
    let mut scratch = [0; 1500];
    let capture = rist_core::time::ntp_now();
    let timestamp = advanced_rtp_timestamp(capture);
    socket
        .send_to(&sender.build_sender_report(capture).bytes, destination)
        .unwrap();
    send_advanced(
        &socket,
        destination,
        AdvancedHeader::direct(0, timestamp, WIRE),
        b"even",
    );
    let until = Instant::now() + Duration::from_millis(500);
    while receiver.next_output_deadline().is_none() {
        assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
        assert!(Instant::now() < until, "Direct half was not held");
        thread::yield_now();
    }

    send_type8_report(&mut sender, &socket, destination, WIRE, capture);
    process_report(receiver.receiver_mut(), &mut scratch);
    send_advanced(
        &socket,
        destination,
        AdvancedHeader::direct(1, timestamp, WIRE),
        b"odd",
    );
    let merged = next(&mut receiver, &mut scratch);
    assert_eq!(merged.payload.payload, b"evenodd");
    assert_eq!(merged.metadata.flow_id, FLOW);
    assert_eq!(merged.metadata.wire_ssrc, WIRE);
    assert!(merged.flags.flow_buffer_start);
    assert!(!merged.flags.discontinuity);
}

#[test]
fn advanced_listener_applies_url_destination_per_packet_and_source() {
    let configured = UdpSocket::bind(local()).unwrap();
    let unconfigured = UdpSocket::bind(local()).unwrap();
    let receiver = Receiver::builder(Profile::Advanced)
        .listen_url("rist://@127.0.0.1:0?virt-dst-port=4456")
        .unwrap()
        .source_peer_url(&format!(
            "rist://{}?virt-dst-port=5577",
            configured.local_addr().unwrap()
        ))
        .unwrap()
        .bind()
        .unwrap();
    let destination = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let mut scratch = [0; 1500];
    for (socket, ssrc, implicit_destination) in [(&unconfigured, 42, 4456), (&configured, 84, 5577)]
    {
        let mut sender = MainSenderCore::new(ssrc, 32);
        socket
            .send_to(&sender.build_sender_report(0).bytes, destination)
            .unwrap();
        let explicit = AdvancedFlowId::new(31, 53, 1);
        let zero = AdvancedFlowId::new(0, 0, 0);
        let mut wire = Vec::new();
        let mut implicit_source = None;
        for (sequence, flow) in [None, Some(explicit), Some(zero), None]
            .into_iter()
            .enumerate()
        {
            let sequence = sequence as u32;
            let mut header = AdvancedHeader::direct(sequence, sequence, ssrc);
            header.flow_id = flow;
            wire.clear();
            header.encode(b"direct", &mut wire).unwrap();
            socket.send_to(&wire, destination).unwrap();
            let block = next(&mut receiver, &mut scratch);
            assert_eq!(block.metadata.flow_id, ssrc);
            assert_eq!(block.metadata.advanced_flow_id, flow);
            let ports = block.metadata.virtual_ports.unwrap();
            if flow == Some(explicit) {
                assert_eq!(ports, VirtualPorts { src: 53, dst: 31 });
            } else if flow == Some(zero) {
                assert_eq!(ports, VirtualPorts { src: 0, dst: 0 });
            } else {
                assert_eq!(ports.dst, implicit_destination);
                assert_eq!(ports.src, *implicit_source.get_or_insert(ports.src));
            }
        }
    }
}

#[test]
fn advanced_caller_uses_configured_destination_and_url_zero_keeps_the_default() {
    for (option, expected) in [(4488, 4488), (0, VirtualPorts::default().dst)] {
        let socket = UdpSocket::bind(local()).unwrap();
        let receiver = Receiver::connect_url(
            Profile::Advanced,
            &format!(
                "rist://{}?virt-dst-port={option}",
                socket.local_addr().unwrap()
            ),
        )
        .unwrap();
        let destination = receiver.local_addr().unwrap();
        let mut receiver = receiver.into_ordered(8, Duration::ZERO);
        let mut sender = MainSenderCore::new(42, 32);
        socket
            .send_to(&sender.build_sender_report(0).bytes, destination)
            .unwrap();
        let mut wire = Vec::new();
        AdvancedHeader::direct(0, 0, 42)
            .encode(b"direct", &mut wire)
            .unwrap();
        socket.send_to(&wire, destination).unwrap();
        let block = next(&mut receiver, &mut [0; 1500]);
        assert_eq!(
            block.metadata.virtual_ports,
            Some(VirtualPorts {
                src: 32769,
                dst: expected
            })
        );
    }
}

#[test]
fn advanced_bonded_listener_urls_keep_individual_implicit_destinations() {
    let receiver = Receiver::builder(Profile::Advanced)
        .bonded_listener_url("rist://@127.0.0.1:0?virt-dst-port=4488")
        .unwrap()
        .bonded_listener_url("rist://@127.0.0.1:0?virt-dst-port=5599")
        .unwrap()
        .bind()
        .unwrap();
    let listeners = receiver.listener_addrs().unwrap();
    assert_eq!(listeners.len(), 2);
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);
    let mut sender = MainSenderCore::new(42, 32);
    let socket = UdpSocket::bind(local()).unwrap();
    let mut wire = Vec::new();
    let mut scratch = [0; 1500];
    for (index, (listener, port)) in listeners.into_iter().zip([4488, 5599]).enumerate() {
        socket
            .send_to(&sender.build_sender_report(0).bytes, listener)
            .unwrap();
        let sequence = index as u32;
        wire.clear();
        AdvancedHeader::direct(sequence, sequence, 42)
            .encode(b"direct", &mut wire)
            .unwrap();
        socket.send_to(&wire, listener).unwrap();
        let block = next(&mut receiver, &mut scratch);
        assert_eq!(block.metadata.path.local, listener);
        assert_eq!(block.metadata.sequence, u64::from(sequence));
        assert_eq!(block.flags.flow_buffer_start, index == 0);
        assert_eq!(
            block.metadata.virtual_ports,
            Some(VirtualPorts {
                src: 32771 + index as u16,
                dst: port,
            })
        );
    }
}
