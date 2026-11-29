use rist::pure::{OrderedReceiver, Profile, ReceiveTimestampClock, ReceivedBlock, Receiver};
use rist_core::packet::rtcp::{
    decode_compound, encode_echo, encode_empty_receiver_report, encode_sdes_cname,
    encode_sender_report, Echo, EchoKind, RtcpPacket, SenderReport,
};
use rist_core::packet::rtp::{encode_packet, RtpHeader};
use rist_core::time::{ntp_now, MPEGTS_CLOCK_HZ, NTP_UNIX_EPOCH_OFFSET_SECS};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const FLOW: u32 = 42;
const TICKS: u32 = 900_000;
const WAIT: Duration = Duration::from_secs(4);
const BUFFER: Duration = Duration::from_millis(250);

struct Contributor {
    rtp: UdpSocket,
    rtcp: UdpSocket,
    target: SocketAddr,
    name: &'static str,
}

impl Contributor {
    fn new(target: SocketAddr, name: &'static str) -> Self {
        let (rtp, rtcp) = reserve_pair();
        Self {
            rtp,
            rtcp,
            target,
            name,
        }
    }

    fn announce(&self) {
        let mut packet = Vec::new();
        encode_empty_receiver_report(FLOW, &mut packet);
        encode_sdes_cname(FLOW, self.name, &mut packet);
        self.rtcp.send_to(&packet, adjacent(self.target)).unwrap();
    }

    fn report(&self, capture: u64) -> u64 {
        let mut packet = Vec::new();
        encode_sender_report(
            SenderReport {
                ssrc: FLOW,
                ntp_timestamp: capture,
                rtp_timestamp: TICKS,
                sender_packets: 0,
                sender_bytes: 0,
            },
            &mut packet,
        );
        encode_sdes_cname(FLOW, self.name, &mut packet);
        let echo = ntp_now();
        encode_echo(
            Echo {
                ssrc: FLOW,
                ntp_timestamp: echo,
                kind: EchoKind::Request,
            },
            &mut packet,
        );
        self.rtcp.send_to(&packet, adjacent(self.target)).unwrap();
        echo
    }

    fn wait_for_echo(&self, requested: u64) {
        self.rtcp.set_read_timeout(Some(WAIT)).unwrap();
        let deadline = Instant::now() + WAIT;
        let mut buffer = [0; 1500];
        loop {
            let (len, _) = self.rtcp.recv_from(&mut buffer).unwrap();
            if decode_compound(&buffer[..len]).unwrap().iter().any(|packet| {
                matches!(packet, RtcpPacket::Echo(Echo { ntp_timestamp, kind: EchoKind::Response { .. }, .. }) if *ntp_timestamp == requested)
            }) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "C did not acknowledge the RTC report"
            );
        }
    }

    fn send(&self, sequence: u16, ticks: u32) {
        let payload = encode_packet(
            RtpHeader::new_mpegts(sequence, ticks, FLOW),
            self.name.as_bytes(),
        );
        self.rtp.send_to(&payload, self.target).unwrap();
    }
}

fn adjacent(mut media: SocketAddr) -> SocketAddr {
    media.set_port(media.port() + 1);
    media
}

fn reserve_pair() -> (UdpSocket, UdpSocket) {
    for _ in 0..64 {
        let rtp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = rtp.local_addr().unwrap();
        if local.port() % 2 == 0 {
            if let Ok(rtcp) = UdpSocket::bind(adjacent(local)) {
                return (rtp, rtcp);
            }
        }
    }
    panic!("could not reserve a Simple socket pair");
}

fn drain_native_control(receiver: &mut OrderedReceiver) {
    let Receiver::Simple(receiver) = receiver.receiver_mut() else {
        panic!("Simple receiver");
    };
    let deadline = Instant::now() + WAIT;
    let mut scratch = [0; 1500];
    loop {
        if receiver
            .try_recv_rtcp_and_respond(&mut scratch)
            .unwrap()
            .is_some()
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "RTCP did not reach native Simple receiver"
        );
        std::thread::yield_now();
    }
}

fn next_native(receiver: &mut OrderedReceiver) -> ReceivedBlock {
    let deadline = Instant::now() + WAIT;
    let mut scratch = [0; 1500];
    loop {
        if let Some(block) = receiver.recv_block(&mut scratch).unwrap() {
            return block;
        }
        assert!(
            Instant::now() < deadline,
            "native Simple did not release the expected block"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn native_simple_bond_uses_each_paths_clock_with_shared_recovery() {
    let receiver = Receiver::builder(Profile::Simple)
        .bonded_receive_urls(&[
            "rist://@127.0.0.1:0?timing-mode=rtc&buffer=250",
            "rist://@127.0.0.1:0?buffer=250",
            "rist://@127.0.0.1:0?timing-mode=arrival&buffer=250",
        ])
        .unwrap()
        .bind()
        .unwrap();
    let listeners = receiver.listener_addrs().unwrap();
    let rtc = Contributor::new(listeners[0], "rtc");
    let source = Contributor::new(listeners[1], "source");
    let arrival = Contributor::new(listeners[2], "arrival");
    let mut ordered = receiver.into_ordered(16, BUFFER);
    source.report(ntp_now());
    drain_native_control(&mut ordered);
    rtc.send(99, TICKS);
    let Receiver::Simple(transport) = ordered.receiver_mut() else {
        panic!("Simple receiver");
    };
    assert!(transport
        .try_recv_payload_for_ordering(&mut [0; 1500])
        .unwrap()
        .is_none());

    source.send(100, TICKS);
    let first = next_native(&mut ordered);
    assert_eq!(first.metadata.capture_ntp, None);
    assert!(first.flags.flow_buffer_start);

    let capture = ntp_now();
    rtc.report(capture);
    drain_native_control(&mut ordered);
    rtc.send(101, TICKS);
    let second = next_native(&mut ordered);
    assert_eq!(second.metadata.capture_ntp, Some(capture));
    assert!(!second.flags.flow_buffer_start);

    for (block, contributor, sequence) in [(&first, &source, 100), (&second, &rtc, 101)] {
        assert_eq!(block.payload.payload, contributor.name.as_bytes());
        assert_eq!(block.metadata.path.local, contributor.target);
        assert!(block.metadata.path.bonded);
        assert_eq!(block.metadata.flow_id, FLOW);
        assert_eq!(block.metadata.sequence, sequence);
        assert_eq!(block.metadata.timestamp.clock, ReceiveTimestampClock::Rtp);
    }

    arrival.send(102, TICKS);
    let block = next_native(&mut ordered);
    assert_eq!(block.payload.payload, b"arrival");
    assert_eq!(block.metadata.sequence, 102);
    assert_eq!(block.metadata.path.local, arrival.target);
    assert_eq!(
        block.metadata.timestamp.clock,
        ReceiveTimestampClock::Arrival
    );
    assert!(block.metadata.timestamp.value >= NTP_UNIX_EPOCH_OFFSET_SECS << 32);
    assert_eq!(block.metadata.capture_ntp, None);
}

#[test]
fn pinned_simple_keeps_each_listener_pairs_clock_and_queue() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let reserved = [(); 2].map(|()| reserve_pair());
    let listeners = [
        reserved[0].0.local_addr().unwrap(),
        reserved[1].0.local_addr().unwrap(),
    ];
    drop(reserved);
    let mut receiver = rist::Receiver::new(rist::Profile::Simple).unwrap();
    for (listener, mode) in listeners.into_iter().zip([2, 0]) {
        receiver
            .add_peer(&format!("rist://@{listener}?timing-mode={mode}&buffer=250"))
            .unwrap();
    }
    let connections = receiver.subscribe_connections(8).unwrap();
    receiver.start().unwrap();
    let rtc = Contributor::new(listeners[0], "rtc");
    let source = Contributor::new(listeners[1], "source");
    // Simple associates via the RTCP parent of each local pair. The RTC
    // parent can authenticate before Source without imposing its clock.
    rtc.announce();
    assert_eq!(
        connections.recv_timeout(WAIT).unwrap().status,
        rist::ConnectionStatus::ClientConnected
    );
    source.report(ntp_now());
    assert_eq!(
        connections.recv_timeout(WAIT).unwrap().status,
        rist::ConnectionStatus::ClientConnected
    );

    let check = |contributor: &Contributor, sequence: u16| {
        let block = receiver
            .read(WAIT)
            .unwrap()
            .expect("pinned Simple mixed output");
        assert_eq!(block.payload(), contributor.name.as_bytes());
        assert_eq!(block.sequence(), u64::from(sequence));
        assert_eq!(block.flow_id(), FLOW);
        assert_eq!(
            block.timestamp(),
            (u64::from(TICKS) << 32) / MPEGTS_CLOCK_HZ
        );
        assert_ne!(
            block.flags() & (1 << 1),
            0,
            "each C listener has its own queue start"
        );
        eprintln!(
            "pinned Simple sequence={} contributor={} timestamp={:#018x} flags={:#x}",
            block.sequence(),
            contributor.name,
            block.timestamp(),
            block.flags()
        );
    };
    rtc.send(99, TICKS);
    source.send(100, TICKS);
    check(&source, 100);
    assert!(receiver.read(Duration::from_millis(45)).unwrap().is_none());

    let probe = rtc.report(ntp_now());
    rtc.wait_for_echo(probe);
    rtc.send(101, TICKS);
    check(&rtc, 101);
}
