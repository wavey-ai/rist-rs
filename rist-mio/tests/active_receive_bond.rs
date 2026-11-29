use rist_core::advanced::{
    advanced_rtp_timestamp, main_keepalive_advertises_advanced, AdvancedControl, AdvancedHeader,
    AdvancedPacket,
};
use rist_core::auth::{EapSrpAuthenticatorSession, EapSrpClientSession, EapolFrame};
use rist_core::packet::gre::{decode_main_packet, MainPacket};
use rist_core::packet::rtcp::{decode_compound, decode_nacks_from_compound, NackMode, RtcpPacket};
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, PskKey, RecoveryConfig, SrpCredentialStore};
use rist_mio::{
    MainMioReceiver, MainReceiverBondPathConfig, MainReceiverPeerConfig, WireOrderInput,
};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const LOCAL: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::LOCALHOST,
    0,
));
const FLOW: u32 = 42;
const WAIT: Duration = Duration::from_secs(3);

#[test]
fn callers_to_one_remote_use_distinct_keys_and_wait_for_flow_membership() {
    let peer = test_socket();
    let remote = peer.local_addr().unwrap();
    let keys = [(128, b"higher".as_slice()), (256, b"lower".as_slice())];
    let [high, low] = [Duration::from_millis(340), Duration::from_millis(140)];
    let [high_path, low_path] = [high, low].map(|window| {
        let index = usize::from(window == low);
        let recovery = RecoveryConfig {
            length_min: window,
            length_max: window,
            ..RecoveryConfig::default()
        };
        MainReceiverBondPathConfig {
            remote: Some(remote),
            recovery_priority: [10, 1][index],
            peer: MainReceiverPeerConfig {
                recovery: Some((recovery, Default::default())),
                cname: Some(["high-caller", "low-caller"][index].into()),
                psk: Some(PskKey::new(keys[index].0, keys[index].1).unwrap()),
                ..MainReceiverPeerConfig::default()
            },
            ..MainReceiverBondPathConfig::default()
        }
    });
    let mut receiver = receiver();
    receiver.configure_primary_bond_path(high_path).unwrap();
    let low_local = receiver.add_bond_path(LOCAL, low_path).unwrap();
    let high_local = receiver.local_addr().unwrap();
    let local_addrs = [high_local, low_local];
    assert_eq!(receiver.listener_addrs().unwrap(), local_addrs);
    assert_ne!(high_local, low_local);

    let now = Instant::now();
    assert!(receiver.next_timeout().is_some_and(|at| at <= now));
    assert_eq!(receiver.poll_rtcp_and_send_all(now, ntp_now()).unwrap(), 2);
    let mut receive_keys = keys.map(|(bits, password)| PskKey::receiver(bits, password).unwrap());
    let mut scratch = [0; 1500];
    let mut ready = [false; 2];
    for _ in local_addrs {
        let (len, from) = peer.recv_from(&mut scratch).unwrap();
        let path = local_addrs
            .iter()
            .position(|&address| address == from)
            .unwrap();
        let MainPacket::Reduced(report) =
            decode_main_packet(&scratch[..len], Some(&mut receive_keys[path])).unwrap()
        else {
            panic!("expected caller's initial Receiver Report");
        };
        assert!(decode_compound(&report.payload)
            .unwrap()
            .iter()
            .any(|packet| {
                matches!(packet, RtcpPacket::SourceDescription { cname, .. }
                if *cname == ["high-caller", "low-caller"][path])
            }));
        ready[path] = true;
    }
    assert_eq!(ready, [true, true]);

    let mut senders = keys.map(|(bits, password)| {
        MainSenderCore::new(FLOW, 16).with_tx_key(PskKey::new(bits, password).unwrap())
    });
    let stray = test_socket();
    stray.send_to(b"malformed", high_local).unwrap();
    stray.send_to(&[0; 2000], low_local).unwrap();
    #[cfg(target_os = "linux")]
    stray
        .send_to(&[0; rist_mio::MAX_RIST_DATAGRAM_SIZE + 1], low_local)
        .unwrap();
    send_main(&peer, low_local, &mut senders[1], 20);
    let first = next_media(&mut receiver);
    assert_eq!(first.path.local, low_local);
    assert_eq!(first.path.remote, remote);
    assert!(first.path.bonded);
    assert_eq!(receiver.negotiated_playout_buffer(&first), Some(low));
    assert_eq!(receiver.peer_count(), 2, "foreign sources have no runtime");

    send_main(&peer, low_local, &mut senders[1], 22);
    let gap = next_media(&mut receiver);
    assert_eq!(gap.payload.newly_missing, [21]);
    receiver
        .poll_rtcp_and_send_all(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    loop {
        let (length, from) = peer.recv_from(&mut scratch).unwrap();
        let path = local_addrs
            .iter()
            .position(|&address| address == from)
            .unwrap();
        let MainPacket::Reduced(reduced) =
            decode_main_packet(&scratch[..length], Some(&mut receive_keys[path])).unwrap()
        else {
            continue;
        };
        if decode_nacks_from_compound(&reduced.payload)
            .unwrap()
            .contains(&21)
        {
            assert_eq!(
                from, low_local,
                "a configured address alone cannot take recovery"
            );
            break;
        }
    }
    send_main(&peer, high_local, &mut senders[0], 22);
    let duplicate = next_media(&mut receiver);
    assert!(duplicate.payload.duplicate);
    assert_eq!(duplicate.receive_epoch, first.receive_epoch);
    assert_eq!(receiver.negotiated_playout_buffer(&duplicate), Some(low));
}

#[test]
fn mixed_advanced_bond_advertises_and_routes_full_width_recovery_per_path() {
    let peer = test_socket();
    let remote = peer.local_addr().unwrap();
    let mut receiver = receiver();
    receiver.enable_advanced();
    receiver
        .configure_primary_bond_path(MainReceiverBondPathConfig {
            peer: MainReceiverPeerConfig {
                advanced_virtual_destination_port: Some(4600),
                ..MainReceiverPeerConfig::default()
            },
            ..MainReceiverBondPathConfig::default()
        })
        .unwrap();
    let caller = receiver
        .add_bond_path(
            LOCAL,
            MainReceiverBondPathConfig {
                remote: Some(remote),
                recovery_priority: 5,
                peer: MainReceiverPeerConfig {
                    advanced_virtual_destination_port: Some(4800),
                    ..MainReceiverPeerConfig::default()
                },
                ..MainReceiverBondPathConfig::default()
            },
        )
        .unwrap();
    let listener = receiver.local_addr().unwrap();
    assert_eq!(receiver.poll_bond_callers(Instant::now()).unwrap(), 2);
    let mut scratch = [0; 1500];
    let mut advertised = false;
    for _ in 0..2 {
        let (length, from) = peer.recv_from(&mut scratch).unwrap();
        assert_eq!(from, caller);
        if let MainPacket::Keepalive(keepalive) =
            decode_main_packet(&scratch[..length], None).unwrap()
        {
            advertised |= main_keepalive_advertises_advanced(&keepalive.keepalive.json);
        }
    }
    assert!(advertised);

    let control = MainSenderCore::new(FLOW, 16).build_sender_report(ntp_now());
    let mut bytes = Vec::new();
    let first_sequence = 0x2_1234;
    for (target, source, destination) in [(listener, 32_771, 4600), (caller, 32_770, 4800)] {
        peer.send_to(&control.bytes, target).unwrap();
        AdvancedHeader::direct(first_sequence, advanced_rtp_timestamp(ntp_now()), FLOW)
            .encode(b"shared Direct", &mut bytes)
            .unwrap();
        peer.send_to(&bytes, target).unwrap();
        bytes.clear();
        let received = next_media(&mut receiver);
        let ports = received.virtual_ports.unwrap();
        assert_eq!((ports.src, ports.dst), (source, destination));
        assert_eq!(received.payload.duplicate, target == caller);
    }
    AdvancedHeader::direct(first_sequence + 2, advanced_rtp_timestamp(ntp_now()), FLOW)
        .encode(b"after loss", &mut bytes)
        .unwrap();
    peer.send_to(&bytes, caller).unwrap();
    let gap = next_media(&mut receiver);
    assert_eq!(gap.payload.newly_missing, [first_sequence + 1]);
    receiver
        .poll_rtcp_and_send_all(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    loop {
        let (length, from) = peer.recv_from(&mut scratch).unwrap();
        if let Some(AdvancedControl::Nack(nack)) = AdvancedPacket::decode(&scratch[..length])
            .ok()
            .and_then(|packet| packet.control().ok())
        {
            assert_eq!(from, caller);
            assert_eq!(nack.media_ssrc, FLOW);
            assert_eq!(nack.first, first_sequence + 1);
            break;
        }
    }
}

#[test]
fn dynamic_advanced_caller_reserves_an_implicit_id_after_passive_discovery() {
    let peer = test_socket();
    let mut receiver = receiver();
    receiver.enable_advanced();
    receiver
        .configure_primary_bond_path(MainReceiverBondPathConfig::default())
        .unwrap();
    let listener = receiver.local_addr().unwrap();
    let report = MainSenderCore::new(FLOW, 16).build_sender_report(ntp_now());
    let mut bytes = Vec::new();
    AdvancedHeader::direct(0, advanced_rtp_timestamp(ntp_now()), FLOW)
        .encode(b"implicit ports", &mut bytes)
        .unwrap();
    peer.send_to(&report.bytes, listener).unwrap();
    peer.send_to(&bytes, listener).unwrap();
    assert_eq!(next_media(&mut receiver).virtual_ports.unwrap().src, 32_770);

    let caller = receiver
        .add_bond_path(
            LOCAL,
            MainReceiverBondPathConfig {
                remote: Some(peer.local_addr().unwrap()),
                ..MainReceiverBondPathConfig::default()
            },
        )
        .unwrap();
    assert_eq!(receiver.poll_bond_callers(Instant::now()).unwrap(), 2);
    peer.send_to(&report.bytes, caller).unwrap();
    peer.send_to(&bytes, caller).unwrap();
    let duplicate = next_media(&mut receiver);
    assert!(duplicate.payload.duplicate);
    assert_eq!(duplicate.virtual_ports.unwrap().src, 32_771);

    assert_eq!(receiver.evict_idle_peers(Instant::now(), Duration::ZERO), 2);
    peer.send_to(&report.bytes, caller).unwrap();
    peer.send_to(&bytes, caller).unwrap();
    let restored = next_media(&mut receiver);
    assert!(!restored.payload.duplicate);
    assert_eq!(restored.virtual_ports.unwrap().src, 32_771);
}

#[test]
fn srp_start_retries_stay_on_the_unauthenticated_callers_socket() {
    let remotes = [test_socket(), test_socket()];
    let users = ["primary", "secondary"];
    let password = b"caller test password";
    let configurations = std::array::from_fn::<_, 2, _>(|index| MainReceiverBondPathConfig {
        remote: Some(remotes[index].local_addr().unwrap()),
        srp_client: Some(
            EapSrpClientSession::new(users[index], password).with_session_key_passphrase(false),
        ),
        ..MainReceiverBondPathConfig::default()
    });
    let [primary, secondary] = configurations;
    let mut receiver = receiver();
    receiver.configure_primary_bond_path(primary).unwrap();
    let first = receiver.local_addr().unwrap();
    let second = receiver.add_bond_path(LOCAL, secondary).unwrap();
    let now = Instant::now();
    assert_eq!(receiver.poll_bond_callers(now).unwrap(), 2);
    // Drop the first path's START. The second can finish while it is silent.
    let lost = read_eapol(&remotes[0], first);
    let start = read_eapol(&remotes[1], second);
    authenticate(
        &mut receiver,
        &remotes[1],
        second,
        users[1],
        password,
        start,
    );
    assert_eq!(
        receiver.path_authenticated(first, remotes[0].local_addr().unwrap()),
        Some(false)
    );

    assert!(
        receiver
            .poll_bond_callers(now + Duration::from_millis(500))
            .unwrap()
            >= 1
    );
    let retry = read_eapol(&remotes[0], first);
    assert_eq!(retry, lost);
    authenticate(&mut receiver, &remotes[0], first, users[0], password, retry);
    assert_eq!(
        receiver.path_authenticated(second, remotes[1].local_addr().unwrap()),
        Some(true)
    );
}

#[test]
fn adaptive_receive_bond_uses_the_largest_attached_window() {
    let wire = test_socket();
    let remote = wire.local_addr().unwrap();
    let mut receiver = receiver();
    let path = |min: u64, max: u64| MainReceiverBondPathConfig {
        remote: Some(remote),
        peer: MainReceiverPeerConfig {
            recovery: Some((
                RecoveryConfig {
                    length_min: Duration::from_millis(min),
                    length_max: Duration::from_millis(max),
                    ..RecoveryConfig::default()
                },
                Default::default(),
            )),
            ..MainReceiverPeerConfig::default()
        },
        ..MainReceiverBondPathConfig::default()
    };
    receiver
        .configure_primary_bond_path(path(100, 100))
        .unwrap();
    let first = receiver.local_addr().unwrap();
    let second = receiver.add_bond_path(LOCAL, path(100, 300)).unwrap();
    let third = receiver.add_bond_path(LOCAL, path(250, 250)).unwrap();
    let mut sender = MainSenderCore::new(FLOW, 16);
    for (local, sequence, window) in [(first, 0, 100), (second, 1, 200), (third, 2, 250)] {
        send_main(&wire, local, &mut sender, sequence);
        let input = next_media(&mut receiver);
        assert_eq!(input.path.local, local);
        assert_eq!(
            receiver.negotiated_playout_buffer(&input),
            Some(Duration::from_millis(window))
        );
    }
}

fn authenticate(
    receiver: &mut MainMioReceiver,
    peer: &UdpSocket,
    local: SocketAddr,
    user: &str,
    password: &[u8],
    mut incoming: EapolFrame,
) {
    let mut store = SrpCredentialStore::new();
    store.stage_password(user, password).unwrap();
    let mut server = EapSrpAuthenticatorSession::new(store).with_session_key_passphrase(false);
    let mut core = MainSenderCore::new(FLOW, 16);
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(response) = server.handle_frame(&incoming).unwrap() {
            let packet = core.build_eapol(&response).unwrap();
            peer.send_to(&packet.bytes, local).unwrap();
        }
        if server.authenticated() {
            assert_eq!(
                receiver.path_authenticated(local, peer.local_addr().unwrap()),
                Some(true)
            );
            break;
        }
        loop {
            if receiver.try_recv_event(&mut scratch).unwrap().is_some() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "receiver did not process the SRP frame"
            );
            std::thread::yield_now();
        }
        incoming = read_eapol(peer, local);
    }
}

fn read_eapol(peer: &UdpSocket, local: SocketAddr) -> EapolFrame {
    let mut scratch = [0; 1500];
    let (len, from) = peer.recv_from(&mut scratch).unwrap();
    assert_eq!(from, local);
    let MainPacket::Eapol(packet) = decode_main_packet(&scratch[..len], None).unwrap() else {
        panic!("expected EAPOL");
    };
    packet.frame
}

fn test_socket() -> UdpSocket {
    let socket = UdpSocket::bind(LOCAL).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket
}

fn receiver() -> MainMioReceiver {
    MainMioReceiver::bind(LOCAL, FLOW, "bond", NackMode::Range).unwrap()
}

fn send_main(peer: &UdpSocket, target: SocketAddr, sender: &mut MainSenderCore, sequence: u32) {
    sender.set_next_rtp_sequence(sequence);
    let packet = sender.send_payload(&sequence.to_be_bytes(), ntp_now(), Instant::now());
    peer.send_to(&packet.bytes, target).unwrap();
}

fn next_media(receiver: &mut MainMioReceiver) -> WireOrderInput {
    let deadline = Instant::now() + WAIT;
    let mut scratch = [0; 1500];
    loop {
        if let Some(packet) = receiver
            .try_recv_payload_for_ordering(&mut scratch)
            .unwrap()
        {
            return packet;
        }
        assert!(Instant::now() < deadline, "receiver delivered no media");
        std::thread::yield_now();
    }
}
