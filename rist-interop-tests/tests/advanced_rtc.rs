#![forbid(unsafe_code)]

use rist::pure::{OrderedReceiver, Profile, ReceiveTimestampClock, Receiver};
use rist_core::advanced::{
    advanced_rtp_timestamp, AdvancedEncapsulation, AdvancedFlowId, AdvancedHeader, AdvancedPacket,
    ADVANCED_CLOCK_HZ,
};
use rist_core::packet::gre::MainPacket;
use rist_core::packet::rtcp::{decode_compound, NackMode, RtcpPacket};
use rist_core::time::ntp_now;
use rist_core::{MainReceiverCore, MainSenderCore, PskKey};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

const FLOW: u32 = 42;
const BUFFER: Duration = Duration::from_millis(350);
const DIRECT_DELAY: Duration = Duration::from_millis(160);
const MIXED_BUFFER: Duration = Duration::from_millis(240);
const MIXED_DELAY: Duration = Duration::from_millis(125);
const MIXED_WIRE: u32 = 0x1000_0200;
const WAIT: Duration = Duration::from_secs(4);

struct MixedDirectSource {
    socket: UdpSocket,
    control: MainSenderCore,
    control_sequence: u32,
}

impl MixedDirectSource {
    fn new(destination: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(destination).unwrap();
        Self {
            socket,
            control: MainSenderCore::new(FLOW, 16),
            control_sequence: 0,
        }
    }

    fn report(&mut self) {
        let ntp = ntp_now();
        let report = self.control.build_sender_report(ntp);
        self.send(
            AdvancedHeader::main_gre(
                self.control_sequence,
                advanced_rtp_timestamp(ntp),
                MIXED_WIRE,
            ),
            &report.bytes,
        );
        self.control_sequence += 1;
    }

    fn media(&self, sequence: u32, capture: u64) {
        let mut header =
            AdvancedHeader::direct(sequence, advanced_rtp_timestamp(capture), MIXED_WIRE);
        header.flow_id = Some(AdvancedFlowId::new(1968, 1970, 0));
        self.send(header, &[0x47; 188]);
    }

    fn send(&self, header: AdvancedHeader, payload: &[u8]) {
        let mut bytes = Vec::new();
        header.encode(payload, &mut bytes).unwrap();
        assert_eq!(self.socket.send(&bytes).unwrap(), bytes.len());
    }
}

fn native_control(receiver: &mut OrderedReceiver) {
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
        assert!(Instant::now() < deadline, "missing wrapped sender report");
        thread::sleep(Duration::from_millis(1));
    }
}

fn mixed_capture() -> u64 {
    ntp_now() - ((MIXED_DELAY.as_nanos() << 32) / 1_000_000_000) as u64
}

#[test]
fn mixed_advanced_direct_uses_the_first_flow_clock_and_an_attached_rtc_report() {
    for rtc_first in [false, true] {
        let receiver = Receiver::builder(Profile::Advanced)
            .bonded_receive_urls(&[
                "rist://@127.0.0.1:0?timing-mode=source&buffer=240",
                "rist://@127.0.0.1:0?timing-mode=rtc&buffer=240",
            ])
            .unwrap()
            .bind()
            .unwrap();
        let endpoints = receiver.listener_addrs().unwrap();
        let mut receiver = receiver.into_ordered(8, MIXED_BUFFER);
        let mut source = MixedDirectSource::new(endpoints[0]);
        let mut realtime = MixedDirectSource::new(endpoints[1]);
        let paths = if rtc_first {
            [&mut realtime, &mut source]
        } else {
            [&mut source, &mut realtime]
        };
        for leg in paths {
            leg.report();
            native_control(&mut receiver);
        }
        let mut scratch = [0; 1500];
        let (sending, receiving) = if rtc_first {
            source.media(99, ntp_now());
            assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
            assert!(receiver.next_output_deadline().is_none());
            realtime.report();
            native_control(&mut receiver);
            (&source, endpoints[0])
        } else {
            realtime.report();
            native_control(&mut receiver);
            (&realtime, endpoints[1])
        };
        let capture = mixed_capture();
        let sent = Instant::now();
        sending.media(100, capture);
        let block = loop {
            if let Some(block) = receiver.recv_block(&mut scratch).unwrap() {
                break block;
            }
            assert!(
                sent.elapsed() < WAIT,
                "Direct media was not played, rtc_first={rtc_first}"
            );
            receiver.receiver_mut().poll_rtcp().unwrap();
            thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(block.metadata.sequence, 100);
        assert_eq!(block.metadata.flow_id, FLOW);
        assert_eq!(block.metadata.wire_ssrc, MIXED_WIRE);
        assert_eq!(block.metadata.path.local, receiving);
        assert_eq!(
            block.metadata.timestamp.clock,
            ReceiveTimestampClock::AdvancedSource
        );
        let expected = if rtc_first {
            let actual = block.metadata.capture_ntp.expect("cross-leg RTC capture");
            assert!(actual.abs_diff(capture) < 1 << 18);
            MIXED_BUFFER - MIXED_DELAY
        } else {
            assert_eq!(block.metadata.capture_ntp, None);
            MIXED_BUFFER
        };
        let elapsed = sent.elapsed();
        assert!(elapsed.max(expected) - elapsed.min(expected) < Duration::from_millis(60));
        eprintln!("native rtc_first={rtc_first}: first Direct output at {elapsed:?}, expected {expected:?}");
    }
}

#[test]
fn pinned_advanced_direct_rtc_flow_waits_for_its_rtc_leg() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for rtc_first in [false, true] {
        let sockets = [(); 2].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
        let endpoints = [
            sockets[0].local_addr().unwrap(),
            sockets[1].local_addr().unwrap(),
        ];
        drop(sockets);
        let mut receiver = rist::Receiver::new(rist::Profile::Advanced).unwrap();
        for (address, mode) in endpoints.into_iter().zip([0, 2]) {
            receiver
                .add_peer(&format!("rist://@{address}?timing-mode={mode}&buffer=240"))
                .unwrap();
        }
        let connections = receiver.subscribe_connections(8).unwrap();
        receiver.start().unwrap();
        let mut source = MixedDirectSource::new(endpoints[0]);
        let mut realtime = MixedDirectSource::new(endpoints[1]);
        let paths = if rtc_first {
            [&mut realtime, &mut source]
        } else {
            [&mut source, &mut realtime]
        };
        for leg in paths {
            leg.report();
            assert_eq!(
                connections.recv_timeout(WAIT).unwrap().status,
                rist::ConnectionStatus::ClientConnected
            );
        }
        let sending = if rtc_first {
            source.media(99, ntp_now());
            assert!(receiver.read(MIXED_BUFFER * 2).unwrap().is_none());
            realtime.report();
            thread::sleep(Duration::from_millis(20));
            &source
        } else {
            &realtime
        };
        let sent = Instant::now();
        sending.media(100, mixed_capture());
        let packet = receiver
            .read(WAIT)
            .unwrap()
            .expect("pinned Direct media played");
        assert_eq!(packet.sequence(), 100);
        assert_eq!(packet.flow_id(), FLOW);
        let elapsed = sent.elapsed();
        if !rtc_first {
            assert!(elapsed >= MIXED_BUFFER - Duration::from_millis(35));
        }
        eprintln!("pinned rtc_first={rtc_first}: first Direct output at {elapsed:?}");
    }
}

#[test]
fn librist_direct_packets_play_at_the_wrapped_sender_report_deadline() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for encrypted in [false, true] {
        exercise_realtime_playout(encrypted);
    }
}

fn exercise_realtime_playout(encrypted: bool) {
    let options = if encrypted {
        "&secret=advanced-rtc-clock&aes-type=128"
    } else {
        ""
    };
    let receiver = Receiver::bind_url(
        Profile::Advanced,
        &format!("rist://@127.0.0.1:0?timing-mode=rtc&buffer=350&keepalive-interval=100{options}"),
    )
    .unwrap();
    let endpoint = receiver.local_addr().unwrap();
    let mut receiver = receiver.into_ordered(128, Duration::ZERO);

    let relay = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    relay.set_nonblocking(true).unwrap();
    let mut sender = rist::Sender::with_flow_id(rist::Profile::Advanced, FLOW).unwrap();
    sender
        .add_peer(&format!(
            "rist://{}?buffer=350&keepalive-interval=100{options}",
            relay.local_addr().unwrap()
        ))
        .unwrap();
    sender.start().unwrap();

    let mut decoder = MainReceiverCore::new(FLOW, "relay", NackMode::Range);
    if encrypted {
        decoder.set_rx_key(PskKey::receiver(128, b"advanced-rtc-clock").unwrap());
    }
    let mut reference = None;
    let mut sender_addr = None;
    let mut delayed = VecDeque::<(Instant, Vec<u8>)>::new();
    let mut expected_playouts = HashMap::new();
    let mut correlated = 0;
    let mut deadline_errors = Vec::new();
    let mut scratch = [0; 1500];
    let until = Instant::now() + Duration::from_secs(8);
    let mut next_media = Instant::now();

    while Instant::now() < until {
        let now = Instant::now();
        if now >= next_media {
            sender.send(&[0x47; 188]).unwrap();
            next_media = now + Duration::from_millis(15);
        }
        loop {
            let (len, from) = match relay.recv_from(&mut scratch) {
                Ok(datagram) => datagram,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("relay receive failed: {error}"),
            };
            let bytes = &scratch[..len];
            if from == endpoint {
                if let Some(sender_addr) = sender_addr {
                    relay.send_to(bytes, sender_addr).unwrap();
                }
                continue;
            }
            assert_eq!(*sender_addr.get_or_insert(from), from);
            if let Ok(packet) = AdvancedPacket::decode(bytes) {
                let observed_at = Instant::now();
                match packet.header.encapsulation {
                    AdvancedEncapsulation::MainGre => {
                        if let Some(ntp) = wrapped_report_time(&mut decoder, packet.payload) {
                            reference =
                                Some((packet.header.ssrc & !1, packet.header.timestamp, ntp));
                        }
                    }
                    AdvancedEncapsulation::Direct if !packet.header.retransmit => {
                        if let Some((_, anchor, ntp)) =
                            reference.filter(|(ssrc, _, _)| *ssrc == packet.header.ssrc & !1)
                        {
                            correlated += 1;
                            // Let queued startup packets finish on their source clock.
                            if correlated > 16 {
                                let expected = wire_deadline(packet.header.timestamp, anchor, ntp);
                                expected_playouts.insert(packet.header.sequence, expected);
                            }
                        }
                        // Delay every Direct original to distinguish absolute
                        // timing from an arrival-anchored source clock.
                        delayed.push_back((observed_at + DIRECT_DELAY, bytes.to_vec()));
                        continue;
                    }
                    _ => {}
                }
            }
            relay.send_to(bytes, endpoint).unwrap();
        }

        while delayed.front().is_some_and(|(at, _)| *at <= Instant::now()) {
            let (_, bytes) = delayed.pop_front().unwrap();
            relay.send_to(&bytes, endpoint).unwrap();
        }
        for _ in 0..32 {
            let Some(packet) = receiver.recv(&mut scratch).unwrap() else {
                break;
            };
            let Some(expected) = expected_playouts.remove(&packet.sequence) else {
                continue;
            };
            let actual = Instant::now();
            let error = actual.max(expected) - actual.min(expected);
            assert!(
                error < Duration::from_millis(65),
                "encrypted={encrypted}, packet {}, deadline error {error:?}",
                packet.sequence
            );
            deadline_errors.push(error);
            if deadline_errors.len() >= 3 {
                eprintln!(
                    "encrypted={encrypted}: absolute playout deadline errors {deadline_errors:?}"
                );
                return;
            }
        }
        receiver.receiver_mut().poll_rtcp().unwrap();
        receiver.receiver_mut().poll_keepalive([0; 6]).unwrap();
        thread::sleep(Duration::from_millis(1));
    }

    panic!("encrypted={encrypted}, wrapped report {reference:?}, correlated {correlated}, deadline errors {deadline_errors:?}");
}

fn wire_deadline(media_tick: u32, report_tick: u32, report_ntp: u64) -> Instant {
    let elapsed = media_tick.wrapping_sub(report_tick) as i32;
    let delta_ntp = (i64::from(elapsed) << 32) / ADVANCED_CLOCK_HZ as i64;
    let capture_ntp = report_ntp.wrapping_add_signed(delta_ntp);
    let age_ntp = ntp_now().wrapping_sub(capture_ntp) as i64;
    let age_ns = (i128::from(age_ntp) * 1_000_000_000) >> 32;
    let wait_ns = (BUFFER.as_nanos() as i128 - age_ns).max(0) as u64;
    Instant::now() + Duration::from_nanos(wait_ns)
}

fn wrapped_report_time(decoder: &mut MainReceiverCore, bytes: &[u8]) -> Option<u64> {
    let MainPacket::Reduced(packet) = decoder.decode_datagram(bytes).ok()? else {
        return None;
    };
    decode_compound(&packet.payload)
        .ok()?
        .into_iter()
        .find_map(|packet| match packet {
            RtcpPacket::SenderReport(report) => Some(report.ntp_timestamp),
            _ => None,
        })
}
