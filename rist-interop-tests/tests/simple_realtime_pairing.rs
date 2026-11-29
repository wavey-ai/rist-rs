#![forbid(unsafe_code)]

use rist::pure::{Profile, ReceiveFraming, Receiver};
use rist_core::packet::rtcp::{encode_sdes_cname, encode_sender_report, SenderReport};
use rist_core::packet::rtp::{encode_packet, RtpHeader};
use rist_core::time::ntp_now;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

const FLOW_A: u32 = 42;
const FLOW_B: u32 = 84;
const WAIT: Duration = Duration::from_secs(4);
const RTC_OPTIONS: &str = "timing-mode=2&buffer=150";

#[test]
fn pinned_simple_realtime_accepts_nonadjacent_ports_with_one_flow_id() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let port = receiver_port_pair();
    let media = SocketAddr::from(([127, 0, 0, 1], port));
    let control = SocketAddr::from(([127, 0, 0, 1], port + 1));
    let mut receiver = rist::Receiver::new(rist::Profile::Simple).unwrap();
    receiver
        .add_peer(&format!("rist://@{media}?{RTC_OPTIONS}"))
        .unwrap();
    let connections = receiver.subscribe_connections(8).unwrap();
    receiver.start().unwrap();

    let [first, second] = contributors();
    first.send_report(control);
    assert_eq!(
        connections.recv_timeout(WAIT).unwrap().status,
        rist::ConnectionStatus::ClientConnected
    );
    // The first compound report associates the flow via SDES, so send the
    // clock correlation again once the pinned C receiver has admitted it.
    first.send_report(control);
    second.send_report(control);
    assert_eq!(
        connections.recv_timeout(WAIT).unwrap().status,
        rist::ConnectionStatus::ClientConnected
    );

    let sent_at = Instant::now();
    first.send_media(media);
    second.send_media(media);
    for contributor in [&first, &second] {
        let block = receiver.read(WAIT).unwrap().expect("pinned Simple output");
        assert_eq!(block.sequence(), u64::from(contributor.sequence));
        assert_eq!(block.payload(), contributor.payload());
        assert_eq!(block.virtual_source_port(), contributor.media_port());
        assert_eq!(block.virtual_destination_port(), port);
        assert_eq!(block.flow_id(), FLOW_A);
        eprintln!(
            "pinned C SSRC {} uses RTP {}, RTCP {}, flow {}, read after {:?}",
            contributor.ssrc,
            contributor.media_port(),
            contributor.rtcp.local_addr().unwrap().port(),
            block.flow_id(),
            sent_at.elapsed()
        );
    }
}

#[test]
fn native_simple_realtime_correlates_independent_nonadjacent_sources() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let receiver = Receiver::bind_url(
        Profile::Simple,
        &format!("rist://@127.0.0.1:0?{RTC_OPTIONS}"),
    )
    .unwrap();
    let media = receiver.local_addr().unwrap();
    let Receiver::Simple(transport) = &receiver else {
        panic!("Simple receiver")
    };
    let control = transport.rtcp_local_addr().unwrap();
    let mut receiver = receiver.into_ordered(8, Duration::ZERO);

    let contributors = contributors();
    for contributor in &contributors {
        contributor.send_report(control);
        contributor.send_report(control);
    }
    let sent_at = Instant::now();
    for contributor in &contributors {
        contributor.send_media(media);
    }

    let mut observed = [false; 2];
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + WAIT;
    while !observed.iter().all(|&value| value) {
        let Some(block) = receiver.recv_block(&mut scratch).unwrap() else {
            assert!(Instant::now() < deadline, "missing Simple realtime output");
            thread::sleep(Duration::from_millis(1));
            continue;
        };
        let index = contributors
            .iter()
            .position(|source| source.ssrc == block.metadata.flow_id)
            .unwrap();
        let contributor = &contributors[index];
        assert!(!observed[index]);
        assert_eq!(block.metadata.path.local, media);
        assert_eq!(
            block.metadata.path.remote,
            contributor.rtp.local_addr().unwrap()
        );
        assert_eq!(block.metadata.framing, ReceiveFraming::Simple);
        assert_eq!(block.metadata.sequence, u64::from(contributor.sequence));
        assert_eq!(block.metadata.capture_ntp, Some(contributor.capture));
        assert_eq!(block.payload.payload, contributor.payload());
        observed[index] = true;
        eprintln!(
            "Rust SSRC {} uses RTP {}, RTCP {}, flow {}, read after {:?}",
            contributor.ssrc,
            contributor.media_port(),
            contributor.rtcp.local_addr().unwrap().port(),
            block.metadata.flow_id,
            sent_at.elapsed()
        );
    }
}

#[test]
fn pinned_simple_sender_drives_native_realtime_without_source_mapping() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let receiver = Receiver::bind_url(
        Profile::Simple,
        &format!("rist://@127.0.0.1:0?{RTC_OPTIONS}"),
    )
    .unwrap();
    let endpoint = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(32, Duration::ZERO);
    let mut sender = rist::Sender::with_flow_id(rist::Profile::Simple, FLOW_A).unwrap();
    sender.add_peer(&format!("rist://{endpoint}")).unwrap();
    sender.start().unwrap();

    let payload = [0x47; 188];
    let started = ntp_now();
    let deadline = Instant::now() + WAIT;
    let mut next_send = Instant::now();
    let mut scratch = [0; 1500];
    loop {
        let now = Instant::now();
        if now >= next_send {
            sender.send(&payload).unwrap();
            next_send = now + Duration::from_millis(20);
        }
        if let Some(block) = receiver.recv_block(&mut scratch).unwrap() {
            assert_eq!(block.metadata.framing, ReceiveFraming::Simple);
            assert_eq!(block.metadata.path.local, endpoint);
            assert_eq!(block.metadata.flow_id, FLOW_A);
            assert_eq!(block.payload.payload, payload);
            let capture = block
                .metadata
                .capture_ntp
                .expect("pinned C sender report clock");
            assert!(
                (started.saturating_sub(1 << 30)..=ntp_now().saturating_add(1 << 30))
                    .contains(&capture)
            );
            eprintln!(
                "stock Simple sender RTP {}, capture {capture:#x}",
                block.metadata.path.remote
            );
            return;
        }
        receiver.receiver_mut().poll_rtcp().unwrap();
        assert!(
            now < deadline,
            "pinned Simple sender did not drive realtime output"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

struct Contributor {
    rtp: UdpSocket,
    rtcp: UdpSocket,
    ssrc: u32,
    sequence: u16,
    capture: u64,
    rtp_timestamp: u32,
}

impl Contributor {
    fn media_port(&self) -> u16 {
        self.rtp.local_addr().unwrap().port()
    }

    fn payload(&self) -> [u8; 188] {
        let mut payload = [0x47; 188];
        payload[1] = self.sequence as u8;
        payload
    }

    fn send_media(&self, endpoint: SocketAddr) {
        let header = RtpHeader::new_mpegts(self.sequence, self.rtp_timestamp, self.ssrc);
        let packet = encode_packet(header, &self.payload());
        self.rtp.send_to(&packet, endpoint).unwrap();
    }

    fn send_report(&self, endpoint: SocketAddr) {
        let mut packet = Vec::new();
        encode_sender_report(
            SenderReport {
                ssrc: self.ssrc,
                ntp_timestamp: self.capture,
                rtp_timestamp: self.rtp_timestamp,
                sender_packets: 1,
                sender_bytes: 188,
            },
            &mut packet,
        );
        encode_sdes_cname(self.ssrc, &format!("simple-rtc-{}", self.ssrc), &mut packet);
        self.rtcp.send_to(&packet, endpoint).unwrap();
    }
}

fn contributors() -> [Contributor; 2] {
    let mut occupied = Vec::<u16>::new();
    let capture = ntp_now();
    [
        Contributor {
            rtp: source_socket(&mut occupied, true),
            rtcp: source_socket(&mut occupied, false),
            ssrc: FLOW_A,
            sequence: 100,
            capture,
            rtp_timestamp: 3_600,
        },
        Contributor {
            rtp: source_socket(&mut occupied, false),
            rtcp: source_socket(&mut occupied, false),
            ssrc: FLOW_B,
            sequence: 101,
            capture: capture + (1 << 25),
            rtp_timestamp: 12_600,
        },
    ]
}

fn source_socket(occupied: &mut Vec<u16>, even: bool) -> UdpSocket {
    for _ in 0..128 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        if (!even || port % 2 == 0) && occupied.iter().all(|&other| port.abs_diff(other) > 1) {
            occupied.push(port);
            return socket;
        }
    }
    panic!("no independent source port available");
}

fn receiver_port_pair() -> u16 {
    for _ in 0..128 {
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port() & !1;
        drop(probe);
        if let (Ok(_rtp), Ok(_rtcp)) = (
            UdpSocket::bind(("127.0.0.1", port)),
            UdpSocket::bind(("127.0.0.1", port + 1)),
        ) {
            return port;
        }
    }
    panic!("no Simple destination port pair available");
}
