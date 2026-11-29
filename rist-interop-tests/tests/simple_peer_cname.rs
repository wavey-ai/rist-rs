use rist::pure::{self, MainReceiverPeerConfig, MainSessionConfig, RecoveryConfig};
use rist_core::packet::rtcp::{
    decode_compound, decode_nacks_from_compound, encode_echo, encode_empty_receiver_report,
    encode_sdes_cname, Echo, EchoKind, RtcpPacket,
};
use rist_core::packet::rtp::{encode_packet, RtpHeader};
use rist_core::time::ntp_now;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const FLOW: u32 = 42;
const OTHER_FLOW: u32 = 84;
const WAIT: Duration = Duration::from_secs(3);

fn local() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn control_addr(mut rtp: SocketAddr) -> SocketAddr {
    rtp.set_port(rtp.port() + 1);
    rtp
}

struct Source {
    media: UdpSocket,
    control: UdpSocket,
}

impl Source {
    fn new() -> Self {
        for _ in 0..64 {
            let media = UdpSocket::bind(local()).unwrap();
            let address = media.local_addr().unwrap();
            if address.port() % 2 == 0 {
                if let Ok(control) = UdpSocket::bind(control_addr(address)) {
                    control.set_read_timeout(Some(WAIT)).unwrap();
                    return Self { media, control };
                }
            }
        }
        panic!("could not bind consecutive Simple source ports");
    }

    fn address(&self) -> SocketAddr {
        self.media.local_addr().unwrap()
    }

    fn url(&self, options: &str) -> String {
        format!("rist://{}?{options}", self.address())
    }

    fn send(&self, target: SocketAddr, flow: u32, sequence: u16) {
        let packet = encode_packet(
            RtpHeader::new_mpegts(sequence, 3600, flow),
            &sequence.to_be_bytes(),
        );
        self.media.send_to(&packet, target).unwrap();
    }

    fn request_echo(&self, target: SocketAddr) -> u64 {
        let stamp = ntp_now();
        let mut packet = Vec::new();
        encode_empty_receiver_report(FLOW, &mut packet);
        encode_sdes_cname(FLOW, "contributor", &mut packet);
        encode_echo(
            Echo {
                ssrc: FLOW,
                ntp_timestamp: stamp,
                kind: EchoKind::Request,
            },
            &mut packet,
        );
        self.control.send_to(&packet, control_addr(target)).unwrap();
        stamp
    }

    fn read_control(
        &self,
        mut wanted: impl FnMut(&[u8], &[RtcpPacket]) -> bool,
    ) -> Vec<RtcpPacket> {
        self.read_control_by(|_, wire, packets| wanted(wire, packets))
    }

    fn read_control_by(
        &self,
        mut wanted: impl FnMut(SocketAddr, &[u8], &[RtcpPacket]) -> bool,
    ) -> Vec<RtcpPacket> {
        let deadline = Instant::now() + WAIT;
        let mut scratch = [0; 1500];
        loop {
            let (len, from) = self.control.recv_from(&mut scratch).unwrap();
            let bytes = &scratch[..len];
            let packets = decode_compound(bytes).unwrap();
            if wanted(from, bytes, &packets) {
                return packets;
            }
            assert!(Instant::now() < deadline, "expected RTCP did not arrive");
        }
    }
}

fn cname(packets: &[RtcpPacket]) -> &str {
    packets
        .iter()
        .find_map(|packet| match packet {
            RtcpPacket::SourceDescription { cname, .. } => Some(cname.as_str()),
            _ => None,
        })
        .expect("RTCP includes CNAME")
}

fn transport(receiver: &mut pure::Receiver) -> &mut rist_mio::SimpleMioReceiver {
    let pure::Receiver::Simple(transport) = receiver else {
        panic!("Simple transport");
    };
    transport
}

fn check_echo(receiver: &mut pure::Receiver, source: &Source, name: &str) {
    let target = receiver.local_addr().unwrap();
    check_echo_at(receiver, source, target, name);
}

fn check_echo_at(receiver: &mut pure::Receiver, source: &Source, target: SocketAddr, name: &str) {
    let stamp = source.request_echo(target);
    let deadline = Instant::now() + WAIT;
    let mut scratch = [0; 1500];
    loop {
        if transport(receiver)
            .try_recv_rtcp_and_respond(&mut scratch)
            .unwrap()
            .is_some()
        {
            break;
        }
        assert!(Instant::now() < deadline, "RTCP did not reach receiver");
        std::thread::yield_now();
    }
    let packets = source.read_control_by(|from, _, packets| {
        from == control_addr(target)
            && packets.iter().any(|packet| {
                matches!(packet, RtcpPacket::Echo(Echo {
                ntp_timestamp,
                kind: EchoKind::Response { .. },
                ..
            }) if *ntp_timestamp == stamp)
            })
    });
    assert_eq!(cname(&packets), name);
}

fn deliver(
    receiver: &mut pure::Receiver,
    source: &Source,
    flow: u32,
    sequence: u16,
) -> pure::ReceivedPayload {
    let target = receiver.local_addr().unwrap();
    deliver_to(receiver, source, target, flow, sequence)
}

fn deliver_to(
    receiver: &mut pure::Receiver,
    source: &Source,
    target: SocketAddr,
    flow: u32,
    sequence: u16,
) -> pure::ReceivedPayload {
    source.send(target, flow, sequence);
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some((from, packet)) = receiver.recv_from(&mut scratch).unwrap() {
            assert_eq!(from, source.address());
            assert_eq!(packet.sequence as u16, sequence);
            return packet;
        }
        assert!(Instant::now() < deadline, "RTP did not reach receiver");
        std::thread::yield_now();
    }
}

#[test]
fn native_simple_discovered_source_on_two_local_binds_uses_exact_feedback_and_stats() {
    let source = Source::new();
    let other_source = Source::new();
    let first_reservation = Source::new();
    let second_reservation = Source::new();
    let first = first_reservation.address();
    let second = second_reservation.address();
    drop((first_reservation, second_reservation));
    let first_url = format!("rist://@{first}?cname=first-listener&recovery-priority=7");
    let second_url = format!("rist://@{second}?cname=second-listener&recovery-priority=1");
    let mut receiver = pure::Receiver::builder(pure::Profile::Simple)
        .flow_id(FLOW)
        .bonded_receive_urls(&[&first_url, &second_url])
        .unwrap()
        .source_peer_url_on(first, &source.url("cname=first-source&buffer=250"))
        .unwrap()
        .source_peer_on(
            second,
            source.address(),
            MainReceiverPeerConfig {
                cname: Some("second-source".into()),
                ..Default::default()
            },
        )
        .unwrap()
        .bind()
        .unwrap();
    assert_eq!(receiver.listener_addrs().unwrap(), [first, second]);
    for (local, name) in [(first, "first-source"), (second, "second-source")] {
        assert_eq!(
            receiver
                .simple_source_peer_configuration_on(local, source.address())
                .unwrap()
                .cname
                .as_deref(),
            Some(name)
        );
        assert!(receiver
            .path_flow_stats(local, source.address(), FLOW)
            .is_none());
        check_echo_at(&mut receiver, &source, local, name);
    }
    check_echo_at(&mut receiver, &other_source, first, "first-listener");
    check_echo_at(&mut receiver, &other_source, second, "second-listener");
    assert_eq!(
        receiver
            .source_peer_configuration(source.address())
            .unwrap()
            .cname
            .as_deref(),
        Some("first-source")
    );

    deliver_to(&mut receiver, &source, first, FLOW, 0);
    deliver_to(&mut receiver, &source, second, FLOW, 1);
    assert_eq!(
        deliver_to(&mut receiver, &source, second, FLOW, 3).newly_missing,
        [2]
    );
    transport(&mut receiver)
        .poll_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    assert_eq!(
        receiver
            .path_flow_stats(first, source.address(), FLOW)
            .unwrap()
            .nack_entries_sent,
        1
    );
    assert_eq!(
        receiver
            .path_flow_stats(second, source.address(), FLOW)
            .unwrap()
            .nack_entries_sent,
        0
    );
    let feedback = source.read_control_by(|from, wire, _| {
        from == control_addr(first) && decode_nacks_from_compound(wire).unwrap() == [2]
    });
    assert_eq!(cname(&feedback), "first-source");
    transport(&mut receiver)
        .send_feedback_on(second, source.address())
        .unwrap();
    let feedback = source.read_control_by(|from, wire, _| {
        from == control_addr(second) && decode_nacks_from_compound(wire).unwrap() == [2]
    });
    assert_eq!(cname(&feedback), "second-source");
    assert!(deliver_to(&mut receiver, &source, second, FLOW | 1, 2).recovered);
    assert_eq!(
        receiver
            .path_flow_stats(first, source.address(), FLOW)
            .unwrap()
            .received_packets,
        1
    );
    assert_eq!(
        receiver
            .path_flow_stats(second, source.address(), FLOW)
            .unwrap()
            .received_packets,
        3
    );
}

#[test]
fn native_simple_primary_source_options_survive_promotion_to_discovery_bond() {
    let source = Source::new();
    let mut receiver = pure::Receiver::builder(pure::Profile::Simple)
        .local_addr(local())
        .flow_id(FLOW)
        .cname("listener")
        .source_peer_url(&source.url("cname=primary-source&buffer=250"))
        .unwrap()
        .bind()
        .unwrap();
    let first = receiver.local_addr().unwrap();
    let second = transport(&mut receiver)
        .add_bonded_listener(local(), 1)
        .unwrap();
    let options = receiver
        .simple_source_peer_configuration_on(first, source.address())
        .unwrap();
    assert_eq!(options.cname.as_deref(), Some("primary-source"));
    assert_eq!(
        options.recovery.as_ref().unwrap().0.length_min,
        Duration::from_millis(250)
    );
    assert!(receiver
        .simple_source_peer_configuration_on(second, source.address())
        .is_none());
    check_echo_at(&mut receiver, &source, first, "primary-source");
    check_echo_at(&mut receiver, &source, second, "listener");
    deliver_to(&mut receiver, &source, first, FLOW, 0);
    assert!(deliver_to(&mut receiver, &source, second, FLOW, 0).duplicate);
}

#[test]
fn native_simple_bonded_source_urls_keep_the_selected_paths_cname_and_stats() {
    let low = Source::new();
    let high = Source::new();
    let mut receiver = pure::Receiver::builder(pure::Profile::Simple)
        .local_addr(local())
        .flow_id(FLOW)
        .cname("fallback")
        .bonded_peer_url(&low.url("recovery-priority=1&cname=low"))
        .unwrap()
        .bonded_peer_url(&high.url("recovery-priority=6&cname=high"))
        .unwrap()
        .bind()
        .unwrap();
    let local = receiver.local_addr().unwrap();
    check_echo(&mut receiver, &low, "low");
    check_echo(&mut receiver, &high, "high");

    deliver(&mut receiver, &low, FLOW, 10);
    deliver(&mut receiver, &high, FLOW, 11);
    assert_eq!(deliver(&mut receiver, &low, FLOW, 13).newly_missing, [12]);
    transport(&mut receiver)
        .poll_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    let feedback =
        high.read_control(|wire, _| decode_nacks_from_compound(wire).unwrap().contains(&12));
    assert_eq!(cname(&feedback), "high");
    let repair = deliver(&mut receiver, &high, FLOW | 1, 12);
    assert!(repair.recovered);
    for source in [&low, &high] {
        let by_peer = receiver.peer_flow_stats(source.address(), FLOW).unwrap();
        assert_eq!(by_peer.received_packets, 2);
        assert_eq!(
            Some(by_peer),
            receiver.path_flow_stats(local, source.address(), FLOW)
        );
        assert!(receiver
            .peer_flow_stats(source.address(), OTHER_FLOW)
            .is_none());
    }
    assert_eq!(
        receiver
            .peer_flow_stats(high.address(), FLOW)
            .unwrap()
            .recovered_packets,
        1
    );
    assert_eq!(
        receiver
            .source_peer_configuration(high.address())
            .unwrap()
            .cname
            .as_deref(),
        Some("high")
    );
}

#[test]
fn native_simple_standalone_source_options_keep_distinct_flows_and_expiry() {
    let first = Source::new();
    let second = Source::new();
    let mut receiver = pure::Receiver::builder(pure::Profile::Simple)
        .local_addr(local())
        .flow_id(FLOW)
        .source_peer_url(&first.url(
            "cname=source-a&buffer=50&reorder-buffer=2&session-timeout=150&keepalive-interval=20",
        ))
        .unwrap()
        .source_peer(
            second.address(),
            MainReceiverPeerConfig {
                cname: Some("source-b".into()),
                recovery: Some((
                    RecoveryConfig {
                        reorder_buffer: Duration::from_millis(45),
                        ..RecoveryConfig::default()
                    },
                    Default::default(),
                )),
                session: Some(MainSessionConfig {
                    session_timeout: Duration::from_secs(3),
                    keepalive_interval: Duration::from_millis(70),
                }),
                ..Default::default()
            },
        )
        .bind()
        .unwrap();
    let local = receiver.local_addr().unwrap();
    transport(&mut receiver).set_recovery_tuning(rist_core::RecoveryTuning {
        adaptive_first_nack: false,
        ..Default::default()
    });
    check_echo(&mut receiver, &first, "source-a");
    check_echo(&mut receiver, &second, "source-b");
    deliver(&mut receiver, &first, FLOW, 1);
    deliver(&mut receiver, &second, FLOW, 1);
    deliver(&mut receiver, &first, OTHER_FLOW, 1);
    assert_eq!(deliver(&mut receiver, &first, FLOW, 3).newly_missing, [2]);
    assert_eq!(deliver(&mut receiver, &second, FLOW, 3).newly_missing, [2]);
    let now = Instant::now();
    transport(&mut receiver)
        .poll_rtcp_and_send(now + Duration::from_millis(12), ntp_now())
        .unwrap();
    let first_stats = receiver
        .path_flow_stats(local, first.address(), FLOW)
        .unwrap();
    let second_stats = receiver.peer_flow_stats(second.address(), FLOW).unwrap();
    assert_eq!(first_stats.first_nack_delay_micros, 2_000);
    assert_eq!(second_stats.first_nack_delay_micros, 45_000);
    assert!(first_stats.nack_entries_sent > 0);
    assert_eq!(second_stats.nack_entries_sent, 0);
    let feedback =
        first.read_control(|wire, _| decode_nacks_from_compound(wire).unwrap().contains(&2));
    assert_eq!(cname(&feedback), "source-a");
    assert_eq!(
        receiver
            .peer_flow_stats(first.address(), OTHER_FLOW)
            .unwrap()
            .received_packets,
        1
    );
    assert!(receiver
        .peer_flow_stats(second.address(), OTHER_FLOW)
        .is_none());
    transport(&mut receiver)
        .poll_rtcp_and_send(now + Duration::from_millis(150), ntp_now())
        .unwrap();
    assert!(receiver.peer_flow_stats(first.address(), FLOW).is_none());
    assert!(receiver
        .peer_flow_stats(first.address(), OTHER_FLOW)
        .is_none());
    assert!(receiver.peer_flow_stats(second.address(), FLOW).is_some());
}

#[test]
fn native_simple_source_buffer_overrides_explicit_ordered_timing() {
    let source = Source::new();
    let receiver = pure::Receiver::builder(pure::Profile::Simple)
        .listen_url("rist://@127.0.0.1:0?buffer=1500&timing-mode=arrival")
        .unwrap()
        .source_peer_url(&source.url("buffer=300"))
        .unwrap()
        .bind()
        .unwrap();
    let target = receiver.local_addr().unwrap();
    let mut ordered = receiver.into_ordered(16, Duration::ZERO);
    let start = Instant::now();
    source.send(target, FLOW, 10);
    let mut scratch = [0; 1500];
    let deadline = loop {
        assert!(ordered.recv_block(&mut scratch).unwrap().is_none());
        if let Some(deadline) = ordered.next_output_deadline() {
            break deadline;
        }
        assert!(start.elapsed() < WAIT, "no Simple playout deadline");
        std::thread::yield_now();
    };
    let window = Duration::from_millis(300);
    assert!(deadline >= start + window);
    assert!(deadline <= Instant::now() + window);
}

#[test]
fn native_simple_configured_caller_exposes_stats_for_its_received_wire_flow() {
    let source = Source::new();
    let mut receiver = pure::Receiver::builder(pure::Profile::Simple)
        .local_addr(local())
        .flow_id(2)
        .peer_addr(source.address())
        .source_peer_url(&source.url("cname=configured-caller"))
        .unwrap()
        .bind()
        .unwrap();
    let local = receiver.local_addr().unwrap();
    check_echo(&mut receiver, &source, "configured-caller");
    assert!(receiver.peer_flow_stats(source.address(), FLOW).is_none());
    deliver(&mut receiver, &source, FLOW, 100);
    let stats = receiver.peer_flow_stats(source.address(), FLOW).unwrap();
    assert_eq!(stats.flow_id, FLOW);
    assert_eq!(stats.received_packets, 1);
    assert_eq!(stats.received_bytes, 2);
    assert_eq!(
        receiver.path_flow_stats(local, source.address(), FLOW),
        Some(stats)
    );
    assert!(receiver.peer_flow_stats(source.address(), 2).is_none());
    assert!(receiver
        .path_flow_stats(control_addr(local), source.address(), FLOW)
        .is_none());

    assert_eq!(
        deliver(&mut receiver, &source, FLOW, 102).newly_missing,
        [101]
    );
    deliver(&mut receiver, &source, OTHER_FLOW, 500);
    let replacement = receiver
        .peer_flow_stats(source.address(), OTHER_FLOW)
        .unwrap();
    assert_eq!(replacement.received_packets, 1);
    assert_eq!(replacement.received_bytes, 2);
    assert_eq!(replacement.holes_reset, 0);
    assert_eq!(receiver.stats().received_packets, 3);
    assert_eq!(receiver.stats().holes_reset, 1);
    assert!(receiver.peer_flow_stats(source.address(), FLOW).is_none());
}

#[test]
fn pinned_simple_receiver_names_each_listener_pairs_control_reply() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let reserved = [(); 2].map(|()| Source::new());
    let targets = [reserved[0].address(), reserved[1].address()];
    drop(reserved);
    let named = targets.into_iter().zip(["pinned-left", "pinned-right"]);
    let mut receiver = rist::Receiver::new(rist::Profile::Simple).unwrap();
    for (target, name) in named.clone() {
        receiver
            .add_peer(&format!(
                "rist://@{target}?cname={name}&keepalive-interval=50"
            ))
            .unwrap();
    }
    receiver.start().unwrap();
    let source = Source::new();
    for (target, name) in named {
        let stamp = source.request_echo(target);
        let packets = source.read_control_by(|from, _, packets| {
            from == control_addr(target)
                && packets.iter().any(|packet| {
                    matches!(packet, RtcpPacket::Echo(Echo {
                    ntp_timestamp,
                    kind: EchoKind::Response { .. },
                    ..
                }) if *ntp_timestamp == stamp)
                })
        });
        assert_eq!(cname(&packets), name);
        eprintln!("pinned Simple listener {target} sent CNAME {name}");
    }
}
