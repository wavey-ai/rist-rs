use rist::pure::{
    OrderedReceiver, Profile, ReceiveFlags, ReceiveTimestampClock, ReceivedBlock, Receiver,
    VirtualPorts,
};
use std::net::UdpSocket;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn pinned_main_sender_preserves_receive_block_fields_across_rollover() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    const FLOW: u32 = 42;
    const TIMESTAMP: u64 = (10 << 32) + (1 << 30);
    let mut receiver = Receiver::bind_url(
        Profile::Main,
        "rist://@127.0.0.1:0?secret=receive-block-interop&aes-type=128",
    )
    .unwrap()
    .into_ordered(8, Duration::from_millis(35));
    let local = receiver.receiver().local_addr().unwrap();
    let mut sender = rist::Sender::with_flow_id(rist::Profile::Main, FLOW).unwrap();
    sender
        .add_peer(&format!(
            "rist://{local}?virt-dst-port=4456&secret=receive-block-interop&aes-type=128"
        ))
        .unwrap();
    sender.start().unwrap();

    let transmit = |sequence| {
        sender
            .send_with_metadata(
                &[0x47; 188],
                rist::SendMetadata {
                    timestamp: TIMESTAMP,
                    sequence: Some(sequence),
                    virtual_source_port: 3112,
                    ..rist::SendMetadata::default()
                },
            )
            .unwrap()
    };
    transmit(65_534);
    let first = next_block(&mut receiver);
    assert_eq!(first.metadata.path.local, local);
    assert_eq!(first.metadata.flow_id, FLOW);
    assert_eq!(first.metadata.sequence, 65_534);
    assert_eq!(first.metadata.timestamp.value, TIMESTAMP);
    assert_eq!(first.metadata.timestamp.clock, ReceiveTimestampClock::Rtp);
    assert_eq!(
        first.metadata.virtual_ports,
        Some(VirtualPorts {
            src: 3112,
            dst: 4456
        })
    );
    assert!(first.flags.flow_buffer_start);
    assert!(!first.flags.discontinuity);

    transmit(0);
    let next = next_block(&mut receiver);
    assert_eq!(next.metadata.path, first.metadata.path);
    assert_eq!(next.payload.sequence, 65_536);
    assert_eq!(next.metadata.wire_sequence, 0);
    assert_eq!(next.metadata.sequence, 0);
    assert_eq!(next.metadata.virtual_ports, first.metadata.virtual_ports);
    assert!(!next.flags.flow_buffer_start);
    assert!(next.flags.discontinuity);
}

#[test]
fn pinned_main_receiver_reports_application_fifo_overflow() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    const OVERFLOW: u32 = 1 << 2;
    const FIRST: u16 = 10;
    const AFTER_BURST: u16 = 16;
    let wait = Duration::from_secs(4);
    let local = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver.set_output_fifo_size(4).unwrap();
    assert!(matches!(
        receiver.set_output_fifo_size(131_072),
        Err(rist::Error::Configuration(_))
    ));
    receiver
        .add_peer(&format!("rist://@{local}?buffer=150"))
        .unwrap();
    let played = receiver.subscribe_packets(8).unwrap();
    receiver.start().unwrap();
    assert!(matches!(
        receiver.set_output_fifo_size(8),
        Err(rist::Error::AlreadyStarted)
    ));

    let mut sender = rist::Sender::with_flow_id(rist::Profile::Main, 42).unwrap();
    sender.add_peer(&format!("rist://{local}")).unwrap();
    let connection = sender.subscribe_connections(4).unwrap();
    sender.start().unwrap();
    assert_eq!(
        connection.recv_timeout(wait).unwrap().status,
        rist::ConnectionStatus::Established,
    );
    let transmit = |sequence| {
        sender
            .send_with_metadata(
                &[0x47; 188],
                rist::SendMetadata {
                    sequence: Some(sequence),
                    ..Default::default()
                },
            )
            .unwrap();
    };
    for sequence in FIRST..AFTER_BURST {
        transmit(sequence);
    }
    // The callback runs before FIFO insertion while librist holds the flow
    // mutex. A FIFO read takes the same mutex and observes the final drop.
    for sequence in FIRST..AFTER_BURST {
        let block = played.recv_timeout(wait).unwrap();
        assert_eq!(block.sequence(), u64::from(sequence));
    }
    for (sequence, expected_remaining) in (FIRST..FIRST + 3).zip([2, 1, 0]) {
        let (block, remaining) = receiver.read_with_backlog(Duration::ZERO).unwrap().unwrap();
        assert_eq!(block.sequence(), u64::from(sequence));
        assert_ne!(block.flags() & OVERFLOW, 0);
        assert_eq!(remaining, expected_remaining);
        eprintln!("pinned Main FIFO sequence {sequence}, remaining {remaining}");
    }
    assert!(receiver
        .read_with_backlog(Duration::ZERO)
        .unwrap()
        .is_none());
    assert!(receiver.read(Duration::ZERO).unwrap().is_none());

    transmit(AFTER_BURST);
    let block = receiver.read(wait).unwrap().unwrap();
    assert_eq!(block.sequence(), u64::from(AFTER_BURST));
    assert_eq!(block.flags() & OVERFLOW, 0);
}

#[test]
fn pinned_main_receiver_flags_sequence_rollback_on_a_retained_flow() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    const FLOW: u32 = 42;
    const DISCONTINUITY: u32 = 1;
    const FLOW_BUFFER_START: u32 = 1 << 1;
    let wait = Duration::from_secs(4);
    let local = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    receiver
        .add_peer(&format!("rist://@{local}?buffer=150"))
        .unwrap();
    receiver.start().unwrap();

    let mut sender = rist::Sender::with_flow_id(rist::Profile::Main, FLOW).unwrap();
    sender.add_peer(&format!("rist://{local}")).unwrap();
    let connection = sender.subscribe_connections(4).unwrap();
    sender.start().unwrap();
    assert_eq!(
        connection.recv_timeout(wait).unwrap().status,
        rist::ConnectionStatus::Established,
    );

    let read = |sequence, flags| {
        let block = receiver.read(wait).unwrap().expect("Main block released");
        assert_eq!(block.flow_id(), FLOW);
        assert_eq!(block.sequence(), sequence);
        assert_eq!(block.flags(), flags, "receive flags at sequence {sequence}");
        block.timestamp()
    };

    transmit_main_pair(&sender, 1094);
    read(1094, FLOW_BUFFER_START);
    let prior_timestamp = read(1095, 0);

    transmit_main_pair(&sender, 5);
    assert!(read(5, DISCONTINUITY) > prior_timestamp);
    read(6, 0);
}

#[test]
fn native_main_receiver_flags_sequence_rollback_from_pinned_sender() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    const FLOW: u32 = 42;
    let mut receiver = Receiver::bind_url(
        Profile::Main,
        "rist://@127.0.0.1:0?buffer=150&timing-mode=source",
    )
    .unwrap()
    .into_ordered(8, Duration::from_millis(35));
    let local = receiver.receiver().local_addr().unwrap();
    let mut sender = rist::Sender::with_flow_id(rist::Profile::Main, FLOW).unwrap();
    sender.add_peer(&format!("rist://{local}")).unwrap();
    sender.start().unwrap();

    transmit_main_pair(&sender, 1094);
    let initial = next_block(&mut receiver);
    let prior = next_block(&mut receiver);
    transmit_main_pair(&sender, 5);
    let rollback = next_block(&mut receiver);
    let following = next_block(&mut receiver);

    for (block, sequence, flow_buffer_start, discontinuity) in [
        (&initial, 1094, true, false),
        (&prior, 1095, false, false),
        (&rollback, 5, false, true),
        (&following, 6, false, false),
    ] {
        assert_eq!(block.metadata.flow_id, FLOW);
        assert_eq!(block.metadata.path, initial.metadata.path);
        assert_eq!(block.metadata.sequence, sequence);
        assert_eq!(
            block.flags,
            ReceiveFlags {
                flow_buffer_start,
                discontinuity,
                overflow: false,
            },
            "receive flags at sequence {sequence}"
        );
    }
    assert!(rollback.metadata.timestamp.value > prior.metadata.timestamp.value);
}

fn transmit_main_pair(sender: &rist::Sender, first_sequence: u16) {
    const NTP_UNITS_PER_MILLISECOND: u64 = (1 << 32) / 1_000;
    let timestamp = rist_core::time::ntp_now();
    for offset in 0..2u16 {
        sender
            .send_with_metadata(
                &[0x47; 188],
                rist::SendMetadata {
                    sequence: Some(first_sequence + offset),
                    timestamp: timestamp + u64::from(offset) * NTP_UNITS_PER_MILLISECOND,
                    ..Default::default()
                },
            )
            .unwrap();
    }
}

fn next_block(receiver: &mut OrderedReceiver) -> ReceivedBlock {
    let until = Instant::now() + Duration::from_secs(4);
    let mut scratch = [0; 1500];
    loop {
        if let Some(block) = receiver.recv_block(&mut scratch).unwrap() {
            return block;
        }
        receiver.receiver_mut().poll_rtcp().unwrap();
        assert!(
            Instant::now() < until,
            "librist block did not reach ordered output"
        );
        thread::sleep(Duration::from_millis(1));
    }
}
