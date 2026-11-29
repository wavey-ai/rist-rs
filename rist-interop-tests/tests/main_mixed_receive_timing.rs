use rist::pure::{OrderedReceiver, Profile, ReceiveTimestampClock, ReceivedBlock, Receiver};
use rist_core::packet::gre::{encode_reduced_payload, ReducedHeader};
use rist_core::packet::rtcp::{encode_sdes_cname, encode_sender_report, SenderReport};
use rist_core::packet::rtp::{encode_packet, RtpHeader};
use rist_core::time::{ntp_now, MPEGTS_CLOCK_HZ, NTP_UNIX_EPOCH_OFFSET_SECS};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const FLOW: u32 = 42;
const WAIT: Duration = Duration::from_secs(4);
const BUFFER: Duration = Duration::from_millis(250);
const SOURCE_TICKS: u32 = 900_000;
const ARRIVAL_TICKS: u32 = 1_800_000;

struct Source {
    socket: UdpSocket,
    gre_sequence: u32,
    destination: SocketAddr,
    name: &'static str,
    marker: u8,
}

impl Source {
    fn new(destination: SocketAddr, name: &'static str, marker: u8) -> Self {
        Self {
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            gre_sequence: 0,
            destination,
            name,
            marker,
        }
    }

    fn send_compound(&mut self, ticks: u32) -> u64 {
        let mut rtcp = Vec::new();
        let wall = ntp_now();
        encode_sender_report(
            SenderReport {
                ssrc: FLOW,
                ntp_timestamp: wall,
                rtp_timestamp: ticks,
                sender_packets: 0,
                sender_bytes: 0,
            },
            &mut rtcp,
        );
        encode_sdes_cname(FLOW, self.name, &mut rtcp);
        self.send_gre(&rtcp);
        wall
    }

    fn send_media(&mut self, sequence: u16, ticks: u32) {
        let packet = encode_packet(
            RtpHeader::new_mpegts(sequence, ticks, FLOW),
            &self.payload(),
        );
        self.send_gre(&packet);
    }

    fn payload(&self) -> [u8; 188] {
        let mut payload = [self.marker; 188];
        payload[0] = 0x47;
        payload
    }

    fn send_gre(&mut self, payload: &[u8]) {
        let packet = encode_reduced_payload(
            2,
            self.gre_sequence,
            ReducedHeader {
                src_port: 1970,
                dst_port: 1968,
            },
            payload,
        );
        self.gre_sequence += 1;
        assert_eq!(
            self.socket.send_to(&packet, self.destination).unwrap(),
            packet.len()
        );
    }
}

fn source_timestamp(ticks: u32) -> u64 {
    (u64::from(ticks) << 32) / MPEGTS_CLOCK_HZ
}

fn advancing_ticks(since: Instant) -> u32 {
    let elapsed = since.elapsed().as_micros() * u128::from(MPEGTS_CLOCK_HZ) / 1_000_000;
    SOURCE_TICKS + u32::try_from(elapsed).unwrap()
}

fn next_native(receiver: &mut OrderedReceiver) -> ReceivedBlock {
    let deadline = Instant::now() + WAIT;
    let mut scratch = [0; 1500];
    loop {
        if let Some(block) = receiver.recv_block(&mut scratch).unwrap() {
            return block;
        }
        receiver.receiver_mut().poll_rtcp().unwrap();
        assert!(
            Instant::now() < deadline,
            "timed out waiting for native mixed timing output"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn receive_native_control(receiver: &mut OrderedReceiver) {
    let deadline = Instant::now() + WAIT;
    let mut scratch = [0; 1500];
    loop {
        if matches!(
            receiver
                .receiver_mut()
                .recv_main_event(&mut scratch)
                .unwrap(),
            Some(rist_mio::MainReceiverEvent::Rtcp { .. })
        ) {
            return;
        }
        assert!(Instant::now() < deadline, "Main bond did not receive RTCP");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn main_bond_uses_the_first_admitted_flows_clock_across_source_and_rtc_paths() {
    for realtime_first in [false, true] {
        let receiver = Receiver::builder(Profile::Main)
            .bonded_receive_urls(&[
                "rist://@127.0.0.1:0?timing-mode=source&buffer=250",
                "rist://@127.0.0.1:0?timing-mode=rtc&buffer=250",
            ])
            .unwrap()
            .bind()
            .unwrap();
        let addresses = receiver.listener_addrs().unwrap();
        let mut receiver = receiver.into_ordered(8, BUFFER);
        let mut source = Source::new(addresses[0], "source", 1);
        let mut realtime = Source::new(addresses[1], "rtc", 2);
        if realtime_first {
            realtime.send_compound(SOURCE_TICKS);
            receive_native_control(&mut receiver);
            source.send_compound(SOURCE_TICKS);
            receive_native_control(&mut receiver);
            source.send_media(99, SOURCE_TICKS);
            let mut buf = [0; 1500];
            assert!(receiver.recv_block(&mut buf).unwrap().is_none());
            assert!(receiver.next_output_deadline().is_none());
            let anchor = realtime.send_compound(SOURCE_TICKS);
            receive_native_control(&mut receiver);
            source.send_media(100, SOURCE_TICKS);
            let block = next_native(&mut receiver);
            assert_eq!(block.metadata.sequence, 100);
            assert_eq!(block.metadata.path.local, addresses[0]);
            assert_eq!(block.metadata.capture_ntp, Some(anchor));
        } else {
            source.send_compound(SOURCE_TICKS);
            receive_native_control(&mut receiver);
            realtime.send_compound(SOURCE_TICKS);
            receive_native_control(&mut receiver);
            realtime.send_media(100, SOURCE_TICKS);
            let block = next_native(&mut receiver);
            assert_eq!(block.metadata.sequence, 100);
            assert_eq!(block.metadata.path.local, addresses[1]);
            assert_eq!(block.metadata.capture_ntp, None);
            assert_eq!(
                block.metadata.timestamp.value,
                source_timestamp(SOURCE_TICKS)
            );
        }
    }
}

#[test]
fn pinned_main_rtc_flow_waits_for_a_report_on_its_rtc_leg() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let reserved = [(); 2].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
    let addresses = [
        reserved[0].local_addr().unwrap(),
        reserved[1].local_addr().unwrap(),
    ];
    drop(reserved);
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    for (address, mode) in addresses.into_iter().zip([0, 2]) {
        receiver
            .add_peer(&format!("rist://@{address}?timing-mode={mode}&buffer=250"))
            .unwrap();
    }
    let connections = receiver.subscribe_connections(8).unwrap();
    receiver.start().unwrap();
    let mut source = Source::new(addresses[0], "source", 1);
    let mut realtime = Source::new(addresses[1], "rtc", 2);
    for leg in [&mut realtime, &mut source] {
        leg.send_compound(SOURCE_TICKS);
        assert_eq!(
            connections.recv_timeout(WAIT).unwrap().status,
            rist::ConnectionStatus::ClientConnected
        );
    }
    source.send_media(99, SOURCE_TICKS);
    assert!(receiver.read(BUFFER * 2).unwrap().is_none());
    realtime.send_compound(SOURCE_TICKS);
    std::thread::sleep(Duration::from_millis(20));
    source.send_media(100, SOURCE_TICKS);
    let packet = receiver
        .read(WAIT)
        .unwrap()
        .expect("the RTC flow did not release its Source leg");
    assert_eq!(packet.sequence(), 100);
    assert_eq!(packet.payload(), source.payload());
    assert_eq!(packet.flow_id(), FLOW);
}

#[test]
fn native_main_bond_selects_source_and_arrival_timestamps_per_bind() {
    let receiver = Receiver::builder(Profile::Main)
        .bonded_receive_urls(&[
            "rist://@127.0.0.1:0?timing-mode=source&buffer=250",
            "rist://@127.0.0.1:0?timing-mode=arrival&buffer=250",
        ])
        .unwrap()
        .bind()
        .unwrap();
    let addresses = receiver.listener_addrs().unwrap();
    let mut source = Source::new(addresses[0], "source", 1);
    let mut arrival = Source::new(addresses[1], "arrival", 2);
    let mut receiver = receiver.into_ordered(8, BUFFER);
    source.send_compound(SOURCE_TICKS);
    arrival.send_compound(ARRIVAL_TICKS);

    let first_sent = Instant::now();
    source.send_media(100, SOURCE_TICKS);
    let first = next_native(&mut receiver);
    assert_eq!(first.metadata.timestamp.clock, ReceiveTimestampClock::Rtp);
    assert_eq!(
        first.metadata.timestamp.value,
        source_timestamp(SOURCE_TICKS)
    );

    arrival.send_media(101, ARRIVAL_TICKS);
    let second = next_native(&mut receiver);
    assert_eq!(
        second.metadata.timestamp.clock,
        ReceiveTimestampClock::Arrival
    );
    assert_ne!(
        second.metadata.timestamp.value,
        source_timestamp(ARRIVAL_TICKS)
    );

    let ticks = advancing_ticks(first_sent);
    source.send_media(102, ticks);
    let third = next_native(&mut receiver);
    assert_eq!(third.metadata.timestamp.clock, ReceiveTimestampClock::Rtp);
    assert_eq!(third.metadata.timestamp.value, source_timestamp(ticks));

    for (block, sequence, contributor) in [
        (&first, 100, &source),
        (&second, 101, &arrival),
        (&third, 102, &source),
    ] {
        assert_eq!(block.payload.payload, contributor.payload());
        assert_eq!(block.metadata.flow_id, FLOW);
        assert_eq!(block.metadata.sequence, sequence);
        assert_eq!(block.metadata.path.local, contributor.destination);
        assert_eq!(
            block.metadata.path.remote,
            contributor.socket.local_addr().unwrap()
        );
        assert!(block.metadata.path.bonded);
        assert_eq!(block.flags.flow_buffer_start, sequence == 100);
    }
}

#[test]
fn pinned_main_bond_reports_source_and_monotonic_arrival_timestamp_domains() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let reserved = [(); 2].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
    let addresses = [
        reserved[0].local_addr().unwrap(),
        reserved[1].local_addr().unwrap(),
    ];
    drop(reserved);
    let mut receiver = rist::Receiver::new(rist::Profile::Main).unwrap();
    for (address, mode) in addresses.into_iter().zip([0, 1]) {
        receiver
            .add_peer(&format!("rist://@{address}?timing-mode={mode}&buffer=250"))
            .unwrap();
    }
    let connections = receiver.subscribe_connections(8).unwrap();
    receiver.start().unwrap();
    let mut source = Source::new(addresses[0], "source", 1);
    let mut arrival = Source::new(addresses[1], "arrival", 2);

    // Authenticate the Source leg first so it creates the shared C flow.
    for (contributor, ticks) in [(&mut source, SOURCE_TICKS), (&mut arrival, ARRIVAL_TICKS)] {
        contributor.send_compound(ticks);
        assert_eq!(
            connections.recv_timeout(WAIT).unwrap().status,
            rist::ConnectionStatus::ClientConnected
        );
    }
    let read = |sequence: u16, contributor: &Source| {
        let block = receiver
            .read(WAIT)
            .unwrap()
            .unwrap_or_else(|| panic!("pinned Main did not release sequence {sequence}"));
        assert_eq!(block.sequence(), u64::from(sequence));
        assert_eq!(block.flow_id(), FLOW);
        assert_eq!(block.payload(), contributor.payload());
        block.timestamp()
    };

    let first_sent = Instant::now();
    source.send_media(100, SOURCE_TICKS);
    let first = read(100, &source);
    assert_eq!(first, source_timestamp(SOURCE_TICKS));

    let native = Receiver::bind_url(
        Profile::Main,
        "rist://@127.0.0.1:0?timing-mode=arrival&buffer=250",
    )
    .unwrap();
    let mut native_arrival = Source::new(native.local_addr().unwrap(), "native-arrival", 2);
    let mut native = native.into_ordered(8, BUFFER);
    native_arrival.send_compound(ARRIVAL_TICKS);
    let second_sent = Instant::now();
    arrival.send_media(101, ARRIVAL_TICKS);
    native_arrival.send_media(101, ARRIVAL_TICKS);
    let native_block = next_native(&mut native);
    let second = read(101, &arrival);
    // Pinned C adds the NTP epoch offset to CLOCK_MONOTONIC for Arrival.
    assert!(second >= NTP_UNIX_EPOCH_OFFSET_SECS << 32);
    assert_ne!(second, source_timestamp(ARRIVAL_TICKS));
    assert_eq!(
        native_block.metadata.timestamp.clock,
        ReceiveTimestampClock::Arrival
    );
    assert_eq!(native_block.metadata.sequence, 101);
    let native_timestamp = native_block.metadata.timestamp.value;
    let delta = (native_timestamp.wrapping_sub(second) as i64).unsigned_abs();
    let elapsed = second_sent
        .elapsed()
        .saturating_add(Duration::from_millis(20));
    assert!(
        u128::from(delta) * 1_000_000_000 <= elapsed.as_nanos() << 32,
        "native {native_timestamp:#018x} and pinned {second:#018x} use different arrival epochs"
    );
    eprintln!(
        "mixed Main Source={first:#018x}, pinned Arrival={second:#018x}, native Arrival={native_timestamp:#018x}, compared after {:?}",
        second_sent.elapsed()
    );

    let ticks = advancing_ticks(first_sent);
    source.send_media(102, ticks);
    assert_eq!(read(102, &source), source_timestamp(ticks));
}
