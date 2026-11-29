#![cfg(feature = "pure-rust")]

use rist::pure::{self, MultiSender, Profile, RtpSendMetadata, Sender, SplitMode};
use rist_core::packet::gre::{encode_reduced_payload, ReducedHeader, ReducedPacket};
use rist_core::packet::rtcp::{decode_compound, encode_nack_compound, NackMode, RtcpPacket};
use rist_core::packet::rtp::{RtpHeader, RtpPacket, RTP_PAYLOAD_TYPE_MPEGTS};
use rist_core::time::mpegts_rtp_timestamp;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const FLOW: u32 = 42;
const SOURCE_TIME: u64 = (123_456 << 32) | 0x1234_5678;

fn sink(profile: Profile) -> (UdpSocket, Option<UdpSocket>) {
    for _ in 0..128 {
        let media = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let local = media.local_addr().unwrap();
        media
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        if profile != Profile::Simple {
            return (media, None);
        }
        if local.port() % 2 == 0 {
            if let Ok(control) = UdpSocket::bind((local.ip(), local.port() + 1)) {
                return (media, Some(control));
            }
        }
    }
    panic!("could not bind test socket pair");
}

fn media(socket: &UdpSocket, profile: Profile, deadline: Instant) -> (RtpHeader, Vec<u8>) {
    let mut buf = [0; 1500];
    loop {
        let size = socket.recv(&mut buf).unwrap();
        let mut payload = &buf[..size];
        if profile != Profile::Simple {
            payload = ReducedPacket::decode(payload).map_or(&[], |packet| packet.payload);
        }
        if let Ok(packet) = RtpPacket::decode(payload) {
            if packet.header.payload_type == RTP_PAYLOAD_TYPE_MPEGTS {
                return (packet.header, packet.payload.to_vec());
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for media");
    }
}

#[test]
fn explicit_media_timestamp_keeps_the_rtcp_clock_independent() {
    let (socket, _) = sink(Profile::Main);
    let mut sender = pure::mio::MainMioSender::connect(
        "127.0.0.1:0".parse().unwrap(),
        socket.local_addr().unwrap(),
        FLOW,
        16,
    )
    .unwrap();
    let start = Instant::now();
    let report_ntp = rist_core::time::ntp_now();
    for (sequence, now) in [(700, start), (701, start + Duration::from_secs(1))] {
        sender
            .send_payload_block_with_rtp_sequence(
                b"source",
                SOURCE_TIME,
                report_ntp,
                now,
                Some(sequence),
            )
            .unwrap();
        let (header, payload) = media(&socket, Profile::Main, start + Duration::from_secs(1));
        assert_eq!(header.sequence_number, sequence);
        assert_eq!(header.timestamp, mpegts_rtp_timestamp(SOURCE_TIME));
        assert_eq!(payload, b"source");
    }
    let mut buf = [0; 1500];
    let size = socket.recv(&mut buf).unwrap();
    let compound = ReducedPacket::decode(&buf[..size]).unwrap();
    let packets = decode_compound(compound.payload).unwrap();
    assert!(packets.iter().any(|packet| matches!(packet,
        RtcpPacket::SenderReport(report) if report.ntp_timestamp == report_ntp
    )));
}

#[test]
fn explicit_sequence_survives_nack_across_automatic_sequence_wrap() {
    for profile in [Profile::Simple, Profile::Main] {
        let (socket, control) = sink(profile);
        let mut sender = Sender::builder(profile)
            .flow_id(FLOW)
            .peer_addr(socket.local_addr().unwrap())
            .connect()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        for (sequence, payload) in [(u16::MAX - 1, b"lead"), (u16::MAX, b"last")] {
            let metadata = RtpSendMetadata {
                timestamp: SOURCE_TIME,
                sequence: Some(sequence),
            };
            assert_eq!(
                sender.send_with_rtp_metadata(payload, metadata).unwrap(),
                payload.len()
            );
            let (header, actual) = media(&socket, profile, deadline);
            assert_eq!(header.sequence_number, sequence);
            assert_eq!(header.timestamp, mpegts_rtp_timestamp(SOURCE_TIME));
            assert_eq!(actual, payload);
        }

        sender.send(b"auto").unwrap();
        let (header, actual) = media(&socket, profile, deadline);
        assert_eq!(header.sequence_number, 0);
        assert_eq!(actual, b"auto");

        let nack = encode_nack_compound(NackMode::Range, FLOW, "sink", &[u32::from(u16::MAX)]);
        let mut destination = sender.local_addr().unwrap();
        destination.set_ip(Ipv4Addr::LOCALHOST.into());
        if let Some(control) = control {
            destination.set_port(destination.port() + 1);
            control.send_to(&nack, destination).unwrap();
        } else {
            let packet = encode_reduced_payload(
                1,
                0,
                ReducedHeader {
                    src_port: 1968,
                    dst_port: 1971,
                },
                &nack,
            );
            socket.send_to(&packet, destination).unwrap();
        }
        let mut scratch = [0; 1500];
        while sender
            .try_recv_feedback_and_retransmit(&mut scratch)
            .unwrap()
            != Some(1)
        {
            assert!(Instant::now() < deadline, "no repair on {profile:?}");
            std::thread::yield_now();
        }
        loop {
            let (header, actual) = media(&socket, profile, deadline);
            if header.sequence_number == u16::MAX {
                assert_eq!(header.timestamp, mpegts_rtp_timestamp(SOURCE_TIME));
                assert_eq!(header.ssrc, FLOW | 1);
                assert_eq!(actual, b"last");
                break;
            }
            assert!(Instant::now() < deadline, "no wire repair on {profile:?}");
        }
    }
}

#[test]
fn two_legs_get_the_same_explicit_sequence_and_timestamp() {
    for profile in [Profile::Simple, Profile::Main, Profile::Advanced] {
        let (first, _first_control) = sink(profile);
        let (second, _second_control) = sink(profile);
        let mut sender = MultiSender::builder(profile)
            .peer_addr(first.local_addr().unwrap(), 0)
            .peer_addr(second.local_addr().unwrap(), 0)
            .connect()
            .unwrap();
        let metadata = RtpSendMetadata {
            timestamp: SOURCE_TIME,
            sequence: Some(5000),
        };
        assert_eq!(
            sender
                .send_with_rtp_metadata(b"duplicated", metadata)
                .unwrap(),
            [0, 1]
        );
        for socket in [first, second] {
            let (header, payload) =
                media(&socket, profile, Instant::now() + Duration::from_secs(1));
            let sequence = if profile == Profile::Advanced {
                0
            } else {
                5000
            };
            assert_eq!(header.sequence_number, sequence);
            assert_eq!(header.timestamp, mpegts_rtp_timestamp(SOURCE_TIME));
            assert_eq!(payload, b"duplicated");
        }
    }
}

fn assert_invalid_split(error: pure::Error) {
    assert!(matches!(error, pure::Error::Io(inner) if inner.kind() == ErrorKind::InvalidInput));
}

#[test]
fn split_rejects_an_explicit_sequence_before_sending() -> io::Result<()> {
    for profile in [Profile::Simple, Profile::Main, Profile::Advanced] {
        let (socket, _control) = sink(profile);
        let local: SocketAddr = socket.local_addr()?;
        let mut sender = Sender::builder(profile)
            .peer_addr(local)
            .split_mode(SplitMode::Half)
            .connect()
            .unwrap();
        let mut multi = MultiSender::builder(profile)
            .peer_url(&format!("rist://{local}?split=half"))
            .unwrap()
            .connect()
            .unwrap();
        let metadata = RtpSendMetadata {
            timestamp: 0,
            sequence: Some(9),
        };
        assert_invalid_split(
            sender
                .send_with_rtp_metadata(b"pair", metadata)
                .unwrap_err(),
        );
        assert_invalid_split(multi.send_with_rtp_metadata(b"pair", metadata).unwrap_err());
        assert_eq!(sender.stats().sent_packets, 0);
        assert_eq!(multi.stats().sent_packets, 0);
    }
    Ok(())
}
