#![forbid(unsafe_code)]

use rist::pure::{OrderedReceiver, Profile, ReceiveFlags, ReceiveFraming, ReceivedBlock, Receiver};
use rist_core::advanced::{
    AdvancedControl, AdvancedHeader, AdvancedNack, AdvancedPacket, ADVANCED_CAPABLE,
};
use rist_core::time::ntp_now;
use rist_core::MainSenderCore;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

const LOGICAL_FLOW: u32 = 42;
const FIRST_WIRE_SSRC: u32 = 0x1234_5678;
const NEXT_WIRE_SSRC: u32 = 0x2345_678a;
const SSRC_CHANGES: [(u32, bool); 2] = [(0, true), (96, false)];
const DISCONTINUITY: u32 = 1;
const FLOW_BUFFER_START: u32 = 1 << 1;
const LATE_REPORT_QUERY: &str = "buffer=350&timing-mode=0&reorder-buffer=5&rtt-min=5&rtt-max=35";
const WAIT: Duration = Duration::from_secs(4);
const FRAMING_QUERY: &str = "buffer=220&timing-mode=1&reorder-buffer=5&rtt-min=5&rtt-max=35";

#[test]
fn pinned_advanced_receiver_reanchors_on_same_flow_framing_changes() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let (receiver, endpoint) = pinned_receiver(FRAMING_QUERY);
    let mut sender = DirectSender::connect(endpoint);
    exercise_framing_changes(&mut sender, |sequence, _framing| {
        read_pinned_block(&receiver, sequence, FLOW_BUFFER_START);
    });
}

#[test]
fn native_advanced_receiver_reanchors_on_same_flow_framing_changes() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let (mut receiver, endpoint) = native_receiver(FRAMING_QUERY);
    let mut scratch = [0; 2048];
    let mut sender = DirectSender::connect(endpoint);
    exercise_framing_changes(&mut sender, |sequence, framing| {
        let block = next_native_block(&mut receiver, &mut scratch);
        assert_eq!(block.metadata.framing, framing, "sequence {sequence}");
        assert_eq!(block.metadata.flow_id, LOGICAL_FLOW);
        assert_eq!(block.metadata.sequence, u64::from(sequence));
        assert_eq!(
            block.flags,
            ReceiveFlags {
                flow_buffer_start: true,
                ..ReceiveFlags::default()
            }
        );
    });
}

fn exercise_framing_changes(
    sender: &mut DirectSender,
    mut initial_block: impl FnMut(u32, ReceiveFraming),
) {
    sender.send_bare_report_and_keepalive(FIRST_WIRE_SSRC);
    sender.send_main_media(100);
    initial_block(100, ReceiveFraming::Main);

    // Hold one old-width packet behind a hole before each change. The
    // first delivered packet after each cutover starts the new buffer.
    sender.send_main_media(102);
    let timestamp = sender.timestamp();
    sender.send_wrapped_report(FIRST_WIRE_SSRC, timestamp);
    sender.send_media(FIRST_WIRE_SSRC, 0x20000, timestamp, false);
    initial_block(0x20000, ReceiveFraming::AdvancedDirect);

    sender.send_media(FIRST_WIRE_SSRC, 0x20002, sender.timestamp(), false);
    sender.send_main_media(9);
    initial_block(9, ReceiveFraming::Main);
}

#[test]
fn pinned_advanced_receiver_retains_flow_when_direct_ssrc_changes() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for (next_sequence, discontinuity) in SSRC_CHANGES {
        exercise_pinned_receiver(next_sequence, discontinuity);
    }
}

fn exercise_pinned_receiver(next_sequence: u32, discontinuity: bool) {
    let (receiver, endpoint) = pinned_receiver("buffer=150");
    let mut sender = DirectSender::connect(endpoint);
    let read = |sequence, flags| read_pinned_block(&receiver, sequence, flags);

    sender.transmit_pair(FIRST_WIRE_SSRC, 94);
    read(94, FLOW_BUFFER_START);
    let prior_timestamp = read(95, 0);
    sender.transmit_pair(NEXT_WIRE_SSRC, next_sequence);
    let flags = if discontinuity { DISCONTINUITY } else { 0 };
    assert!(read(next_sequence, flags) > prior_timestamp);
    read(next_sequence + 1, 0);
}

#[test]
fn pinned_advanced_receiver_keeps_pre_report_media_and_repairs() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let (receiver, endpoint) = pinned_receiver(LATE_REPORT_QUERY);
    let mut sender = DirectSender::connect(endpoint);
    let read = |sequence, flags| read_pinned_block(&receiver, sequence, flags);

    sender.send_bare_report_and_keepalive(FIRST_WIRE_SSRC);
    sender.send_media_pair(FIRST_WIRE_SSRC, 94, sender.timestamp());
    read(94, FLOW_BUFFER_START);
    let prior = read(95, 0);

    let gap_time = sender.timestamp();
    sender.send_media(FIRST_WIRE_SSRC, 97, gap_time + 1_000, false);
    sender.wait_for_nack(96, || {});
    sender.send_wrapped_report(FIRST_WIRE_SSRC, sender.timestamp());
    sender.wait_for_nack(96, || {});
    sender.send_media(FIRST_WIRE_SSRC, 96, gap_time, true);
    assert!(read(96, 0) > prior);
    let after_repair = read(97, 0);

    // Pinned C keeps the tuple's authenticated logical flow when the wire
    // changes again, even before a wrapped report names this second wire SSRC.
    sender.send_media_pair(NEXT_WIRE_SSRC, 98, sender.timestamp());
    assert!(read(98, 0) > after_repair);
    read(99, 0);
}

fn pinned_receiver(query: &str) -> (rist::Receiver, SocketAddr) {
    let endpoint = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut receiver = rist::Receiver::new(rist::Profile::Advanced).unwrap();
    receiver
        .add_peer(&format!("rist://@{endpoint}?{query}"))
        .unwrap();
    receiver.start().unwrap();
    (receiver, endpoint)
}

fn read_pinned_block(receiver: &rist::Receiver, sequence: u32, flags: u32) -> u64 {
    let block = receiver.read(WAIT).unwrap().expect("Direct block released");
    assert_eq!(block.flow_id(), LOGICAL_FLOW);
    assert_eq!(block.sequence(), u64::from(sequence));
    assert_eq!(block.flags(), flags, "receive flags at sequence {sequence}");
    block.timestamp()
}

#[test]
fn native_advanced_receiver_retains_flow_when_direct_ssrc_changes() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for (next_sequence, discontinuity) in SSRC_CHANGES {
        exercise_native_receiver(next_sequence, discontinuity);
    }
}

fn exercise_native_receiver(next_sequence: u32, discontinuity: bool) {
    let (mut receiver, endpoint) = native_receiver("buffer=150&timing-mode=0");
    let mut sender = DirectSender::connect(endpoint);
    let source = sender.socket.local_addr().unwrap();
    let mut scratch = [0; 1500];
    let mut read = |wire_ssrc, sequence, flow_buffer_start, discontinuity| {
        let block = next_native_block(&mut receiver, &mut scratch);
        assert_eq!(block.metadata.path.local, endpoint);
        assert_eq!(block.metadata.path.remote, source);
        check_native_block(
            &block,
            LOGICAL_FLOW,
            wire_ssrc,
            sequence,
            ReceiveFlags {
                flow_buffer_start,
                discontinuity,
                overflow: false,
            },
        );
        block.metadata.timestamp.value
    };

    sender.transmit_pair(FIRST_WIRE_SSRC, 94);
    read(FIRST_WIRE_SSRC, 94, true, false);
    let prior_timestamp = read(FIRST_WIRE_SSRC, 95, false, false);
    sender.transmit_pair(NEXT_WIRE_SSRC, next_sequence);
    assert!(read(NEXT_WIRE_SSRC, next_sequence, false, discontinuity) > prior_timestamp);
    read(NEXT_WIRE_SSRC, next_sequence + 1, false, false);
}

#[test]
fn native_advanced_receiver_keeps_pre_report_media_and_repairs() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let (mut receiver, endpoint) = native_receiver(LATE_REPORT_QUERY);
    let mut sender = DirectSender::connect(endpoint);
    let mut scratch = [0; 1500];
    sender.send_bare_report_and_keepalive(FIRST_WIRE_SSRC);
    sender.send_media_pair(FIRST_WIRE_SSRC, 94, sender.timestamp());
    let initial = next_native_block(&mut receiver, &mut scratch);
    assert_eq!(initial.metadata.path.local, endpoint);
    assert_eq!(
        initial.metadata.path.remote,
        sender.socket.local_addr().unwrap()
    );
    check_native_block(
        &initial,
        LOGICAL_FLOW,
        FIRST_WIRE_SSRC,
        94,
        ReceiveFlags {
            flow_buffer_start: true,
            ..ReceiveFlags::default()
        },
    );
    let prior = next_native_block(&mut receiver, &mut scratch);
    check_native_block(
        &prior,
        LOGICAL_FLOW,
        FIRST_WIRE_SSRC,
        95,
        ReceiveFlags::default(),
    );

    let gap_time = sender.timestamp();
    sender.send_media(FIRST_WIRE_SSRC, 97, gap_time + 1_000, false);
    let mut drive = || {
        assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
        receiver.receiver_mut().poll_rtcp().unwrap();
    };
    assert_eq!(
        sender.wait_for_nack(96, &mut drive).media_ssrc,
        FIRST_WIRE_SSRC
    );
    sender.send_wrapped_report(FIRST_WIRE_SSRC, sender.timestamp());
    assert_eq!(
        sender.wait_for_nack(96, &mut drive).media_ssrc,
        FIRST_WIRE_SSRC
    );
    sender.send_media(FIRST_WIRE_SSRC, 96, gap_time, true);
    let repair = next_native_block(&mut receiver, &mut scratch);
    assert!(repair.metadata.timestamp.value > prior.metadata.timestamp.value);
    check_native_block(
        &repair,
        LOGICAL_FLOW,
        FIRST_WIRE_SSRC,
        96,
        ReceiveFlags::default(),
    );
    let held = next_native_block(&mut receiver, &mut scratch);
    check_native_block(
        &held,
        LOGICAL_FLOW,
        FIRST_WIRE_SSRC,
        97,
        ReceiveFlags::default(),
    );

    // The native receiver requires the wrapped report to confirm the new wire
    // SSRC before treating its media as part of the same logical flow.
    sender.transmit_pair(NEXT_WIRE_SSRC, 98);
    for sequence in [98, 99] {
        let block = next_native_block(&mut receiver, &mut scratch);
        assert_eq!(block.metadata.path, initial.metadata.path);
        check_native_block(
            &block,
            LOGICAL_FLOW,
            NEXT_WIRE_SSRC,
            sequence,
            ReceiveFlags::default(),
        );
    }
}

fn native_receiver(query: &str) -> (OrderedReceiver, SocketAddr) {
    let receiver =
        Receiver::bind_url(Profile::Advanced, &format!("rist://@127.0.0.1:0?{query}")).unwrap();
    let endpoint = receiver.local_addr().unwrap();
    (
        receiver.into_ordered(8, Duration::from_millis(35)),
        endpoint,
    )
}

fn next_native_block(receiver: &mut OrderedReceiver, scratch: &mut [u8]) -> ReceivedBlock {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(block) = receiver.recv_block(scratch).unwrap() {
            return block;
        }
        receiver.receiver_mut().poll_rtcp().unwrap();
        assert!(Instant::now() < deadline, "Direct block was not released");
        thread::sleep(Duration::from_millis(1));
    }
}

fn check_native_block(
    block: &ReceivedBlock,
    flow: u32,
    wire: u32,
    sequence: u32,
    flags: ReceiveFlags,
) {
    assert_eq!(block.metadata.framing, ReceiveFraming::AdvancedDirect);
    assert_eq!(block.metadata.flow_id, flow);
    assert_eq!(block.metadata.wire_ssrc, wire);
    assert_eq!(block.metadata.wire_sequence, sequence);
    assert_eq!(block.metadata.sequence, u64::from(sequence));
    assert_eq!(block.flags, flags, "receive flags at sequence {sequence}");
}

struct DirectSender {
    socket: UdpSocket,
    start: Instant,
    report: MainSenderCore,
    control_sequence: u32,
}

impl DirectSender {
    fn connect(endpoint: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(endpoint).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        Self {
            socket,
            start: Instant::now(),
            report: MainSenderCore::new(LOGICAL_FLOW, 32),
            control_sequence: 0,
        }
    }

    fn transmit_pair(&mut self, outer_ssrc: u32, first_sequence: u32) {
        let timestamp = self.timestamp();
        self.send_wrapped_report(outer_ssrc, timestamp);
        self.send_media_pair(outer_ssrc, first_sequence, timestamp);
    }

    fn timestamp(&self) -> u32 {
        10_000 + u32::try_from(self.start.elapsed().as_micros()).unwrap()
    }

    fn send_bare_report_and_keepalive(&mut self, wire_ssrc: u32) {
        let now = ntp_now();
        let report = self.report.build_sender_report(now);
        self.send_bytes(&report.bytes);
        let mut packet = Vec::new();
        AdvancedControl::Keepalive {
            mac: [0; 6],
            capabilities: ADVANCED_CAPABLE,
            json: &[],
        }
        .encode_packet(self.control_sequence, now, wire_ssrc, &mut packet)
        .unwrap();
        self.control_sequence += 1;
        self.send_bytes(&packet);
    }

    fn send_wrapped_report(&mut self, outer_ssrc: u32, timestamp: u32) {
        // The outer SSRC describes the Direct clock. The same inner SR/SDES
        // SSRC names the logical flow before and after the wire SSRC changes.
        let report = self.report.build_sender_report(ntp_now());
        self.send(
            AdvancedHeader::main_gre(self.control_sequence, timestamp, outer_ssrc),
            &report.bytes,
        );
        self.control_sequence += 1;
    }

    fn send_main_media(&mut self, sequence: u32) {
        self.report.set_next_rtp_sequence(sequence);
        let packet = self
            .report
            .send_payload(&[0x47; 188], ntp_now(), Instant::now());
        self.send_bytes(&packet.bytes);
    }

    fn send_media_pair(&self, outer_ssrc: u32, first_sequence: u32, timestamp: u32) {
        for offset in 0..2 {
            self.send_media(
                outer_ssrc,
                first_sequence + offset,
                timestamp + offset * 1000,
                false,
            );
        }
    }

    fn send_media(&self, outer_ssrc: u32, sequence: u32, timestamp: u32, retransmit: bool) {
        let mut header = AdvancedHeader::direct(sequence, timestamp, outer_ssrc);
        header.retransmit = retransmit;
        self.send(header, &[0x47; 188]);
    }

    fn wait_for_nack(&self, sequence: u32, mut drive: impl FnMut()) -> AdvancedNack {
        let deadline = Instant::now() + WAIT;
        let mut scratch = [0; 1500];
        while Instant::now() < deadline {
            drive();
            let len = match self.socket.recv(&mut scratch) {
                Ok(len) => len,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(error) => panic!("could not read Advanced feedback: {error}"),
            };
            if let Ok(AdvancedControl::Nack(nack)) =
                AdvancedPacket::decode(&scratch[..len]).and_then(|packet| packet.control())
            {
                if nack.sequences().any(|missing| missing == sequence) {
                    return nack;
                }
            }
        }
        panic!("receiver did not request missing Direct sequence {sequence}");
    }

    fn send(&self, header: AdvancedHeader, payload: &[u8]) {
        let mut packet = Vec::new();
        header.encode(payload, &mut packet).unwrap();
        self.send_bytes(&packet);
    }

    fn send_bytes(&self, packet: &[u8]) {
        assert_eq!(self.socket.send(packet).unwrap(), packet.len());
    }
}
