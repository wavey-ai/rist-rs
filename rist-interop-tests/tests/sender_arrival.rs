use rist::pure::{MultiSender, RtpSendMetadata, Sender, TimingMode};
use rist_core::advanced::{
    advanced_rtp_timestamp, AdvancedControl, AdvancedEncapsulation, AdvancedHeader, AdvancedNack,
    AdvancedNackLoss, AdvancedPacket, MAIN_ADVANCED_CAPABILITIES,
};
use rist_core::packet::gre::{encode_reduced_payload, GreKeepalive, ReducedHeader, ReducedPacket};
use rist_core::packet::rtcp::{
    decode_compound, encode_nack_compound, NackMode, RtcpPacket, SenderReport,
};
use rist_core::packet::rtp::{RtpHeader, RtpPacket, RTP_PAYLOAD_TYPE_MPEGTS};
use rist_core::time::{mpegts_rtp_timestamp, ntp_now};
use rist_core::{MainReceiverCore, Profile, RecoveryTuning, SplitMode};
use rist_mio::MainMioSender;
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

const FLOW: u32 = 0x1122_3344;
const SOURCE_NTP: u64 = 123 << 32;
const TEST_TIMEOUT: Duration = Duration::from_secs(3);

#[test]
fn bonded_simple_restamps_only_the_arrival_leg_and_repairs_both() {
    let (source, source_rtcp) = capture_simple_pair();
    let (arrival, arrival_rtcp) = capture_simple_pair();
    let mut sender = MultiSender::builder(Profile::Simple)
        .recovery_tuning(RecoveryTuning::librist_like())
        .peer_url(&format!(
            "rist://{}?timing-mode=source",
            source.local_addr().unwrap()
        ))
        .unwrap()
        .listener_url("rist://@127.0.0.1:0?timing-mode=arrival")
        .unwrap()
        .connect()
        .unwrap();
    let caller = sender.peer_local_addr(0).unwrap().unwrap();
    let listener = sender.listener_addrs().unwrap()[0];
    send_simple_nack(&arrival_rtcp, listener, &[]);
    wait_for_native_repair(|scratch| {
        sender.service(Instant::now(), ntp_now(), scratch).unwrap();
        usize::from(sender.peer_stats(1).is_some())
    });
    let payload = b"mixed Simple originals";
    let metadata = RtpSendMetadata {
        timestamp: SOURCE_NTP,
        sequence: Some(42),
    };
    assert_eq!(
        sender.send_with_rtp_metadata(payload, metadata).unwrap(),
        [0, 1]
    );

    let mut originals = Vec::new();
    for (rtp, rtcp, local) in [
        (&source, &source_rtcp, caller),
        (&arrival, &arrival_rtcp, listener),
    ] {
        let header = receive_simple_rtp(rtp, payload);
        assert_eq!(header.sequence_number, 42);
        assert_eq!(header.ssrc & 1, 0);
        send_simple_nack(rtcp, local, &[u32::from(header.sequence_number)]);
        originals.push(header);
    }
    assert_eq!(originals[0].timestamp, mpegts_rtp_timestamp(SOURCE_NTP));
    assert_ne!(originals[1].timestamp, originals[0].timestamp);
    wait_for_peer_repairs(&mut sender, 1);
    for (socket, original) in [&source, &arrival].into_iter().zip(originals) {
        assert_repair(original, receive_simple_rtp(socket, payload));
    }
}

fn capture_simple_pair() -> (UdpSocket, UdpSocket) {
    for _ in 0..128 {
        let rtp = capture_socket();
        let address = rtp.local_addr().unwrap();
        if address.port() % 2 == 0 {
            if let Ok(rtcp) = UdpSocket::bind((address.ip(), address.port() + 1)) {
                return (rtp, rtcp);
            }
        }
    }
    panic!("could not bind consecutive Simple ports");
}

fn send_simple_nack(socket: &UdpSocket, mut destination: SocketAddr, requests: &[u32]) {
    destination.set_port(destination.port() + 1);
    let rtcp = encode_nack_compound(NackMode::Range, FLOW, "capture", requests);
    socket.send_to(&rtcp, destination).unwrap();
}

fn receive_simple_rtp(socket: &UdpSocket, payload: &[u8]) -> RtpHeader {
    let mut bytes = [0; 1500];
    let size = socket.recv(&mut bytes).unwrap();
    let packet = RtpPacket::decode(&bytes[..size]).unwrap();
    assert_eq!(packet.payload, payload);
    packet.header
}

#[test]
fn bonded_main_and_advanced_keep_independent_original_clocks_and_shared_repair_time() {
    for profile in [Profile::Main, Profile::Advanced] {
        let source = capture_socket();
        let arrival = capture_socket();
        let mut sender = MultiSender::builder(profile)
            .recovery_tuning(RecoveryTuning::librist_like())
            .peer_url(&format!(
                "rist://{}?timing-mode=source&cname=source",
                source.local_addr().unwrap()
            ))
            .unwrap()
            .listener_url("rist://@127.0.0.1:0?timing-mode=arrival")
            .unwrap()
            .connect()
            .unwrap();
        let caller = sender.peer_local_addr(0).unwrap().unwrap();
        let listener = sender.listener_addrs().unwrap()[0];
        send_feedback(&arrival, listener);
        wait_for_native_repair(|scratch| {
            sender.service(Instant::now(), ntp_now(), scratch).unwrap();
            usize::from(sender.peer_stats(1).is_some())
        });
        let metadata = RtpSendMetadata {
            timestamp: SOURCE_NTP,
            sequence: None,
        };
        let payload = b"mixed bond timestamps";
        assert_eq!(
            sender.send_with_rtp_metadata(payload, metadata).unwrap(),
            [0, 1]
        );
        let (source_original, _) = receive_media(&source, payload, false);
        let (arrival_original, _) = receive_media(&arrival, payload, false);
        assert_eq!(source_original.timestamp, mpegts_rtp_timestamp(SOURCE_NTP));
        assert_ne!(arrival_original.timestamp, source_original.timestamp);
        assert_eq!(
            arrival_original.sequence_number,
            source_original.sequence_number
        );
        send_nack(&source, caller, source_original);
        send_nack(&arrival, listener, arrival_original);
        wait_for_peer_repairs(&mut sender, 1);
        assert_repair(source_original, receive_media(&source, payload, true).0);
        assert_repair(arrival_original, receive_media(&arrival, payload, true).0);

        if profile == Profile::Advanced {
            for (socket, destination) in [(&source, caller), (&arrival, listener)] {
                let mut receiver = MainReceiverCore::new(FLOW, "capture", NackMode::Range);
                let mut keepalive = GreKeepalive::librist_default([0; 6]);
                keepalive.json = &MAIN_ADVANCED_CAPABILITIES;
                send_feedback(socket, destination);
                socket
                    .send_to(&receiver.build_keepalive(keepalive).bytes, destination)
                    .unwrap();
            }
            wait_for_native_repair(|scratch| {
                sender.service(Instant::now(), ntp_now(), scratch).unwrap();
                let MultiSender::Main(transport) = &sender else {
                    unreachable!()
                };
                usize::from((0..2).all(|peer| transport.peer_uses_advanced(peer) == Some(true)))
            });
            sender.send_with_rtp_metadata(payload, metadata).unwrap();
            for (socket, address, arrived) in [(&source, caller, false), (&arrival, listener, true)]
            {
                let original = receive_direct(socket, payload, false);
                assert_eq!(
                    original.timestamp != advanced_rtp_timestamp(SOURCE_NTP),
                    arrived
                );
                let mut wire = Vec::new();
                AdvancedControl::Nack(AdvancedNack {
                    media_ssrc: original.ssrc,
                    first: original.sequence,
                    loss: AdvancedNackLoss::Range { additional: 0 },
                })
                .encode_packet(3, ntp_now(), FLOW, &mut wire)
                .unwrap();
                socket.send_to(&wire, address).unwrap();
            }
            wait_for_peer_repairs(&mut sender, 2);
            for socket in [&source, &arrival] {
                assert_eq!(
                    receive_direct(socket, payload, true).timestamp,
                    advanced_rtp_timestamp(SOURCE_NTP)
                );
            }

            let payload = b"implicit Direct sources";
            assert_eq!(
                sender
                    .send_with_virtual_source_port(
                        payload,
                        RtpSendMetadata::default(),
                        NonZeroU16::new(7000),
                        |_| {},
                    )
                    .unwrap(),
                2
            );
            let source_original = receive_direct(&source, payload, false);
            let arrival_original = receive_direct(&arrival, payload, false);
            assert_eq!(source_original.sequence, arrival_original.sequence);
            let phase_difference = (source_original
                .timestamp
                .wrapping_sub(arrival_original.timestamp)
                as i32)
                .unsigned_abs();
            assert!(phase_difference < 500_000);
            for (socket, address, original) in [
                (&source, caller, source_original),
                (&arrival, listener, arrival_original),
            ] {
                let mut wire = Vec::new();
                AdvancedControl::Nack(AdvancedNack {
                    media_ssrc: original.ssrc,
                    first: original.sequence,
                    loss: AdvancedNackLoss::Range { additional: 0 },
                })
                .encode_packet(4, ntp_now(), FLOW, &mut wire)
                .unwrap();
                socket.send_to(&wire, address).unwrap();
            }
            wait_for_peer_repairs(&mut sender, 3);
            for socket in [&source, &arrival] {
                assert_eq!(
                    receive_direct(socket, payload, true).timestamp,
                    source_original.timestamp
                );
            }
            let mut scratch = [0; 1500];
            let (report, outer) = receive_sender_report(
                &source,
                || {
                    sender
                        .service(Instant::now(), ntp_now(), &mut scratch)
                        .unwrap();
                },
                "native Type 8",
                true,
            );
            let outer = outer.unwrap();
            assert_type8_report_clock(source_original.timestamp, outer, report);
        }
    }
}

fn wait_for_peer_repairs(sender: &mut MultiSender, expected: u64) {
    wait_for_native_repair(|scratch| {
        sender.service(Instant::now(), ntp_now(), scratch).unwrap();
        usize::from(
            (0..2).all(|peer| sender.peer_stats(peer).unwrap().retransmitted_packets >= expected),
        )
    });
}

#[test]
fn native_main_caller_and_listener_use_arrival_for_originals_and_source_for_repairs() {
    for listener in [false, true] {
        let sink = capture_socket();
        let mut sender = if listener {
            Sender::listen_url(Profile::Main, "rist://@127.0.0.1:0?timing-mode=arrival")
        } else {
            Sender::connect_url(
                Profile::Main,
                &format!("rist://{}?timing-mode=1", sink.local_addr().unwrap()),
            )
        }
        .unwrap();
        let sender_address = sender.local_addr().unwrap();
        if listener {
            send_feedback(&sink, sender_address);
            let mut scratch = [0; 1500];
            let deadline = Instant::now() + TEST_TIMEOUT;
            while sender.recv_main_event(&mut scratch).unwrap().is_none() {
                assert!(Instant::now() < deadline, "listener did not read feedback");
                std::thread::yield_now();
            }
        }

        sender
            .send_at(b"automatic sequence", SOURCE_NTP, Instant::now())
            .unwrap();
        let (first, _) = receive_media(&sink, b"automatic sequence", false);
        sender
            .send_with_rtp_metadata(
                b"explicit sequence",
                RtpSendMetadata {
                    timestamp: SOURCE_NTP,
                    sequence: Some(12),
                },
            )
            .unwrap();
        let (original, _) = receive_media(&sink, b"explicit sequence", false);
        assert_eq!(original.sequence_number, 12);
        assert!((original.timestamp.wrapping_sub(first.timestamp) as i32).unsigned_abs() < 90_000);
        assert_ne!(original.timestamp, mpegts_rtp_timestamp(SOURCE_NTP));

        send_nack(&sink, sender_address, original);
        wait_for_native_repair(|scratch| {
            sender
                .try_recv_feedback_and_retransmit(scratch)
                .unwrap()
                .unwrap_or(0)
        });
        let (repair, _) = receive_media(&sink, b"explicit sequence", true);
        assert_repair(original, repair);
        eprintln!(
            "native listener={listener} original={} repair={}",
            original.timestamp, repair.timestamp
        );
    }
}

#[test]
fn main_mio_sender_stamps_owned_packets_and_split_halves() {
    const ARRIVAL_NTP: u64 = 456 << 32;
    let sink = capture_socket();
    let mut sender = MainMioSender::connect(
        "127.0.0.1:0".parse().unwrap(),
        sink.local_addr().unwrap(),
        FLOW,
        16,
    )
    .unwrap();
    let outbound = sender
        .send_payload(b"source clock", SOURCE_NTP, Instant::now())
        .unwrap();
    let (source, _) = receive_media(&sink, b"source clock", false);
    assert_eq!(source.timestamp, mpegts_rtp_timestamp(SOURCE_NTP));
    assert_eq!(source.sequence_number, outbound.rtp_sequence as u16);

    sender.set_arrival_clock(Some(|| ARRIVAL_NTP));
    let outbound = sender
        .send_payload(b"arrival clock", SOURCE_NTP, Instant::now())
        .unwrap();
    let (arrival, _) = receive_media(&sink, b"arrival clock", false);
    assert_eq!(arrival.timestamp, mpegts_rtp_timestamp(ARRIVAL_NTP));
    assert_eq!(
        arrival,
        RtpPacket::decode(ReducedPacket::decode(&outbound.bytes).unwrap().payload)
            .unwrap()
            .header
    );
    sender.set_split_mode(SplitMode::Half);
    sender
        .send_payload_block(b"leftright!", SOURCE_NTP, Instant::now())
        .unwrap();
    let (left, _) = receive_media(&sink, b"leftr", false);
    let (right, from) = receive_media(&sink, b"ight!", false);
    assert_eq!(left.timestamp, arrival.timestamp);
    assert_eq!(right.timestamp, arrival.timestamp);
    assert_eq!(right.sequence_number, left.sequence_number.wrapping_add(1));

    send_nack(&sink, from, right);
    wait_for_native_repair(|scratch| {
        sender
            .try_recv_feedback_and_retransmit(scratch)
            .unwrap()
            .map_or(0, |packets| packets.len())
    });
    let (repair, _) = receive_media(&sink, b"ight!", true);
    assert_repair(right, repair);
}

#[test]
fn native_advanced_caller_keeps_arrival_clock_across_main_fallback_and_direct() {
    check_native_advanced_clock("1", false);
}

#[test]
fn native_advanced_caller_preserves_rtc_clock_across_main_fallback_and_direct() {
    check_native_advanced_clock("rtc", true);
}

fn check_native_advanced_clock(mode: &str, uses_source: bool) {
    let sink = capture_socket();
    let mut sender = Sender::connect_url(
        Profile::Advanced,
        &format!("rist://{}?timing-mode={mode}", sink.local_addr().unwrap()),
    )
    .unwrap();
    let from = sender.local_addr().unwrap();
    sender
        .send_at(b"main start", SOURCE_NTP, Instant::now())
        .unwrap();
    receive_media(&sink, b"main start", false);
    sender
        .send_at(b"main fallback", SOURCE_NTP, Instant::now())
        .unwrap();
    let (fallback, _) = receive_media(&sink, b"main fallback", false);
    assert_eq!(
        fallback.timestamp == mpegts_rtp_timestamp(SOURCE_NTP),
        uses_source
    );
    send_nack(&sink, from, fallback);
    wait_for_native_repair(|scratch| {
        sender
            .try_recv_feedback_and_retransmit(scratch)
            .unwrap()
            .unwrap_or(0)
    });
    assert_repair(fallback, receive_media(&sink, b"main fallback", true).0);

    let mut receiver = MainReceiverCore::new(FLOW, "capture", NackMode::Range);
    let mut keepalive = GreKeepalive::librist_default([0; 6]);
    keepalive.json = &MAIN_ADVANCED_CAPABILITIES;
    sink.send_to(&receiver.build_keepalive(keepalive).bytes, from)
        .unwrap();
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + TEST_TIMEOUT;
    while !matches!(
        sender.recv_main_event(&mut scratch).unwrap(),
        Some(rist_mio::MainSenderEvent::Keepalive { .. })
    ) {
        assert!(
            Instant::now() < deadline,
            "Advanced advertisement was not read"
        );
        std::thread::yield_now();
    }

    sender
        .send_at(b"advanced direct", SOURCE_NTP, Instant::now())
        .unwrap();
    let direct = receive_direct(&sink, b"advanced direct", false);
    assert_eq!(
        direct.timestamp == advanced_rtp_timestamp(SOURCE_NTP),
        uses_source
    );
    let Sender::Main(transport) = &mut sender else {
        unreachable!()
    };
    transport.set_split_mode(SplitMode::Half);
    sender
        .send_at(b"left-right", SOURCE_NTP, Instant::now())
        .unwrap();
    let left = receive_direct(&sink, b"left-", false);
    let right = receive_direct(&sink, b"right", false);
    assert_eq!(
        left.timestamp == advanced_rtp_timestamp(SOURCE_NTP),
        uses_source
    );
    assert_eq!(
        right.timestamp == advanced_rtp_timestamp(SOURCE_NTP),
        uses_source
    );
    assert_eq!(right.sequence, left.sequence.wrapping_add(1));

    let mut wire = Vec::new();
    AdvancedControl::Nack(AdvancedNack {
        media_ssrc: right.ssrc,
        first: right.sequence,
        loss: AdvancedNackLoss::Range { additional: 0 },
    })
    .encode_packet(3, ntp_now(), FLOW, &mut wire)
    .unwrap();
    sink.send_to(&wire, from).unwrap();
    wait_for_native_repair(|scratch| {
        sender
            .try_recv_feedback_and_retransmit(scratch)
            .unwrap()
            .unwrap_or(0)
    });
    let repair = receive_direct(&sink, b"right", true);
    assert_eq!(repair.sequence, right.sequence);
    assert_eq!(repair.ssrc, right.ssrc);
    assert_eq!(repair.timestamp, advanced_rtp_timestamp(SOURCE_NTP));
    eprintln!(
        "native Advanced fallback={} direct={} repair={}",
        fallback.timestamp, right.timestamp, repair.timestamp
    );
}

#[test]
fn pinned_main_rtc_and_source_preserve_explicit_media_and_report_the_sender_clock() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for mode in [0, 2] {
        let sink = capture_socket();
        let address = sink.local_addr().unwrap();
        let mut sender = rist::Sender::with_flow_id(rist::Profile::Main, FLOW).unwrap();
        sender
            .add_peer(&format!("rist://{address}?timing-mode={mode}&buffer=500"))
            .unwrap();
        let mut control = [0; 1500];
        let (_, caller) = sink.recv_from(&mut control).unwrap();
        let connected = sender.subscribe_connections(4).unwrap();
        sender.start().unwrap();
        send_feedback(&sink, caller);
        assert_eq!(
            connected.recv_timeout(TEST_TIMEOUT).unwrap().status,
            rist::ConnectionStatus::Established
        );
        sender.send(b"pinned implicit source clock").unwrap();
        let (implicit, report) = receive_media_and_report(&sink, b"pinned implicit source clock");
        assert_report_clock(implicit, report);
        sender
            .send_with_metadata(
                b"pinned rtc explicit",
                rist::SendMetadata {
                    timestamp: SOURCE_NTP,
                    sequence: Some(12),
                    ..Default::default()
                },
            )
            .unwrap();
        let (original, _) = receive_media(&sink, b"pinned rtc explicit", false);
        assert_eq!(original.timestamp, mpegts_rtp_timestamp(SOURCE_NTP));
        assert_eq!(original.sequence_number, 12);
        send_nack(&sink, caller, original);
        let (repair, _) = receive_media(&sink, b"pinned rtc explicit", true);
        assert_repair(original, repair);
        eprintln!(
            "pinned timing={mode} original={} repair={} implicit={} report_rtp={} report_ntp={}",
            original.timestamp,
            repair.timestamp,
            implicit.timestamp,
            report.rtp_timestamp,
            report.ntp_timestamp
        );
    }
}

#[test]
fn native_main_typed_rtc_preserves_explicit_media_and_report_correlation() {
    let sink = capture_socket();
    let mut sender = Sender::builder(Profile::Main)
        .peer_addr(sink.local_addr().unwrap())
        .timing_mode(TimingMode::Rtc)
        .unwrap()
        .connect()
        .unwrap();
    sender.send(b"native implicit source clock").unwrap();
    let Sender::Main(transport) = &mut sender else {
        unreachable!("the Main builder returned a Simple transport");
    };
    transport
        .poll_rtcp_and_send(Instant::now() + Duration::from_secs(2), ntp_now())
        .unwrap();
    let (implicit, report) = receive_media_and_report(&sink, b"native implicit source clock");
    assert_report_clock(implicit, report);
    sender
        .send_with_rtp_metadata(
            b"native rtc explicit",
            RtpSendMetadata {
                timestamp: SOURCE_NTP,
                sequence: Some(12),
            },
        )
        .unwrap();
    let (original, from) = receive_media(&sink, b"native rtc explicit", false);
    assert_eq!(original.timestamp, mpegts_rtp_timestamp(SOURCE_NTP));
    assert_eq!(original.sequence_number, 12);
    send_nack(&sink, from, original);
    wait_for_native_repair(|scratch| {
        sender
            .try_recv_feedback_and_retransmit(scratch)
            .unwrap()
            .unwrap_or(0)
    });
    let (repair, _) = receive_media(&sink, b"native rtc explicit", true);
    assert_repair(original, repair);
    eprintln!(
        "native rtc original={} repair={} implicit={} report_rtp={} report_ntp={}",
        original.timestamp,
        repair.timestamp,
        implicit.timestamp,
        report.rtp_timestamp,
        report.ntp_timestamp
    );
}

fn receive_media_and_report(socket: &UdpSocket, payload: &[u8]) -> (RtpHeader, SenderReport) {
    let mut scratch = [0; 1500];
    let mut media = None;
    let mut report = None;
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        assert!(
            Instant::now() < deadline,
            "missing implicit-clock media or sender report"
        );
        let size = socket.recv(&mut scratch).unwrap();
        let Ok(reduced) = ReducedPacket::decode(&scratch[..size]) else {
            continue;
        };
        if let Ok(compound) = decode_compound(reduced.payload) {
            report = compound
                .into_iter()
                .find_map(|packet| match packet {
                    RtcpPacket::SenderReport(report) => Some(report),
                    _ => None,
                })
                .or(report);
        }
        if let Ok(packet) = RtpPacket::decode(reduced.payload) {
            if packet.header.payload_type == RTP_PAYLOAD_TYPE_MPEGTS
                && packet.header.ssrc & 1 == 0
                && packet.payload == payload
            {
                media = Some(packet.header);
            }
        }
        if let (Some(media), Some(report)) = (media, report) {
            return (media, report);
        }
    }
}

fn assert_report_clock(media: RtpHeader, report: SenderReport) {
    assert!((report.ntp_timestamp.wrapping_sub(ntp_now()) as i64).unsigned_abs() < 3 << 32);
    let ticks = (report.rtp_timestamp.wrapping_sub(media.timestamp) as i32).unsigned_abs();
    assert!(
        ticks < 270_000,
        "sender report and implicit media differ by {ticks} ticks"
    );
}

#[test]
fn pinned_main_original_and_repair_match_native_timestamp_domains() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let sink = capture_socket();
    let address = sink.local_addr().unwrap();
    let mut pinned = rist::Sender::with_flow_id(rist::Profile::Main, FLOW).unwrap();
    pinned
        .add_peer(&format!("rist://{address}?timing-mode=1&buffer=500"))
        .unwrap();
    let mut control = [0; 1500];
    let (_, pinned_address) = sink
        .recv_from(&mut control)
        .expect("pinned caller startup offer");
    let connected = pinned.subscribe_connections(4).unwrap();
    pinned.start().unwrap();
    send_feedback(&sink, pinned_address);
    assert_eq!(
        connected.recv_timeout(TEST_TIMEOUT).unwrap().status,
        rist::ConnectionStatus::Established
    );
    pinned.send(b"pinned warmup").unwrap();
    receive_media(&sink, b"pinned warmup", false);

    pinned
        .send_with_metadata(
            b"pinned arrival",
            rist::SendMetadata {
                timestamp: SOURCE_NTP,
                sequence: Some(12),
                ..Default::default()
            },
        )
        .unwrap();
    let (original, from) = receive_media(&sink, b"pinned arrival", false);
    assert_eq!(from, pinned_address);
    assert_eq!(original.sequence_number, 12);

    let mut native = Sender::builder(Profile::Main)
        .peer_addr(address)
        .timing_mode(TimingMode::Arrival)
        .unwrap()
        .connect()
        .unwrap();
    native
        .send_at(b"native arrival", SOURCE_NTP, Instant::now())
        .unwrap();
    let (native_original, _) = receive_media(&sink, b"native arrival", false);
    let difference =
        (native_original.timestamp.wrapping_sub(original.timestamp) as i32).unsigned_abs();
    assert!(
        difference < 270_000,
        "pinned and native arrival phase differ by {difference} ticks"
    );
    assert_ne!(original.timestamp, mpegts_rtp_timestamp(SOURCE_NTP));

    send_nack(&sink, pinned_address, original);
    let (repair, _) = receive_media(&sink, b"pinned arrival", true);
    assert_repair(original, repair);
    eprintln!(
        "pinned original={} repair={} native original={} difference={} ticks",
        original.timestamp, repair.timestamp, native_original.timestamp, difference,
    );
}

#[test]
fn pinned_and_native_default_media_share_the_sender_reports_rtp_clock() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let sink = capture_socket();
    let address = sink.local_addr().unwrap();
    let mut pinned = rist::Sender::with_flow_id(rist::Profile::Main, FLOW).unwrap();
    pinned
        .add_peer(&format!("rist://{address}?buffer=500"))
        .unwrap();
    let mut control = [0; 1500];
    let (_, pinned_address) = sink.recv_from(&mut control).unwrap();
    let events = pinned.subscribe_connections(4).unwrap();
    pinned.start().unwrap();
    send_feedback(&sink, pinned_address);
    assert_eq!(
        events.recv_timeout(TEST_TIMEOUT).unwrap().status,
        rist::ConnectionStatus::Established
    );
    pinned.send(b"pinned implicit").unwrap();
    let (pinned_media, _) = receive_media(&sink, b"pinned implicit", false);
    let (pinned_report, _) = receive_sender_report(&sink, || {}, "pinned", false);
    drop(pinned);

    let mut native =
        Sender::connect(Profile::Main, "127.0.0.1:0".parse().unwrap(), address).unwrap();
    native.send(b"native implicit").unwrap();
    let (native_media, _) = receive_media(&sink, b"native implicit", false);
    let (native_report, _) = receive_sender_report(
        &sink,
        || {
            native.poll_rtcp().unwrap();
        },
        "native",
        false,
    );
    eprintln!(
        "default sender clock pinned RTP={:?} native RTP={:?}; pinned SR={:?} native SR={:?}",
        pinned_media.timestamp, native_media.timestamp, pinned_report, native_report
    );

    for (rtp, report) in [(pinned_media, pinned_report), (native_media, native_report)] {
        assert_timestamp_near(rtp.timestamp, report.rtp_timestamp);
        assert_report_wall_time(report);
    }
    assert_timestamp_near(pinned_media.timestamp, native_media.timestamp);
}

fn assert_timestamp_near(first: u32, second: u32) {
    let ticks = (second.wrapping_sub(first) as i32).unsigned_abs();
    assert!(ticks < 360_000, "RTP phase differs by {ticks} ticks");
}

fn assert_report_wall_time(report: SenderReport) {
    let ticks = (ntp_now().wrapping_sub(report.ntp_timestamp) as i64).unsigned_abs();
    assert!(ticks < 4 << 32, "sender report did not carry wall time");
}

fn assert_type8_report_clock(media: u32, outer: u32, report: SenderReport) {
    let elapsed = (outer.wrapping_sub(media) as i32).unsigned_abs();
    assert!(
        elapsed < 4_000_000,
        "Direct and Type 8 RTP phases differ by {elapsed} microseconds"
    );
    assert_report_wall_time(report);
    // The 90 kHz field can have wrapped up to eight more times than the
    // selected 1 MHz phase. Both fields use the same clock sample.
    let skew = (0..9)
        .map(|phase| {
            let ticks = u64::from(report.rtp_timestamp) + (phase << 32);
            let rtp = ((100 * ticks + 4) / 9) as u32;
            (outer.wrapping_sub(rtp) as i32).unsigned_abs()
        })
        .min()
        .unwrap();
    assert!(
        skew < 20,
        "Type 8 inner and outer clocks differ by {skew} microseconds"
    );
    eprintln!(
        "native Type 8 media={media}, outer={outer}, inner={}, skew={skew}",
        report.rtp_timestamp
    );
}

fn receive_sender_report(
    socket: &UdpSocket,
    mut service: impl FnMut(),
    backend: &str,
    type8: bool,
) -> (SenderReport, Option<u32>) {
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        assert!(Instant::now() < deadline, "missing {backend} sender report");
        service();
        let (size, _) = match socket.recv_from(&mut scratch) {
            Ok(packet) => packet,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(error) => panic!("waiting for {backend} sender report: {error}"),
        };
        let datagram = &scratch[..size];
        let (wire, outer) = if type8 {
            let Ok(packet) = AdvancedPacket::decode(datagram) else {
                continue;
            };
            if packet.header.encapsulation != AdvancedEncapsulation::MainGre {
                continue;
            }
            (packet.payload, Some(packet.header.timestamp))
        } else {
            (datagram, None)
        };
        let Ok(reduced) = ReducedPacket::decode(wire) else {
            continue;
        };
        let Ok(packets) = decode_compound(reduced.payload) else {
            continue;
        };
        if let Some(report) = packets.into_iter().find_map(|packet| match packet {
            RtcpPacket::SenderReport(report) => Some(report),
            _ => None,
        }) {
            socket.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
            return (report, outer);
        }
    }
}

fn capture_socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    socket
}

fn send_feedback(socket: &UdpSocket, destination: SocketAddr) {
    let feedback = MainReceiverCore::new(FLOW, "capture", NackMode::Range).build_feedback();
    socket.send_to(&feedback.bytes, destination).unwrap();
}

fn send_nack(socket: &UdpSocket, destination: SocketAddr, media: RtpHeader) {
    let nack = encode_nack_compound(
        NackMode::Range,
        media.ssrc,
        "capture",
        &[u32::from(media.sequence_number)],
    );
    let packet = encode_reduced_payload(
        1,
        3,
        ReducedHeader {
            src_port: 9999,
            dst_port: 8888,
        },
        &nack,
    );
    socket.send_to(&packet, destination).unwrap();
}

fn receive_media(
    socket: &UdpSocket,
    expected_payload: &[u8],
    repair: bool,
) -> (RtpHeader, SocketAddr) {
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        assert!(
            Instant::now() < deadline,
            "missing {expected_payload:?}, repair={repair}"
        );
        let (size, source) = socket.recv_from(&mut scratch).expect("waiting for media");
        let Ok(reduced) = ReducedPacket::decode(&scratch[..size]) else {
            continue;
        };
        let Ok(packet) = RtpPacket::decode(reduced.payload) else {
            continue;
        };
        if packet.header.payload_type == RTP_PAYLOAD_TYPE_MPEGTS
            && packet.header.ssrc & 1 == u32::from(repair)
            && packet.payload == expected_payload
        {
            return (packet.header, source);
        }
    }
}

fn wait_for_native_repair(mut poll: impl FnMut(&mut [u8]) -> usize) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    let mut scratch = [0; 1500];
    while poll(&mut scratch) == 0 {
        assert!(Instant::now() < deadline, "sender did not process NACK");
        std::thread::yield_now();
    }
}

fn assert_repair(original: RtpHeader, repair: RtpHeader) {
    assert_eq!(repair.sequence_number, original.sequence_number);
    assert_eq!(repair.ssrc, original.ssrc | 1);
    assert_eq!(repair.timestamp, mpegts_rtp_timestamp(SOURCE_NTP));
}

fn receive_direct(socket: &UdpSocket, expected_payload: &[u8], repair: bool) -> AdvancedHeader {
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + TEST_TIMEOUT;
    loop {
        assert!(
            Instant::now() < deadline,
            "missing Direct {expected_payload:?}, repair={repair}"
        );
        let (size, _) = socket
            .recv_from(&mut scratch)
            .expect("waiting for Direct media");
        let Ok(packet) = AdvancedPacket::decode(&scratch[..size]) else {
            continue;
        };
        if packet.header.encapsulation == AdvancedEncapsulation::Direct
            && packet.header.retransmit == repair
            && packet.payload == expected_payload
        {
            return packet.header;
        }
    }
}
