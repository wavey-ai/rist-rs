use rist_core::advanced::{
    AdvancedControl, AdvancedEncapsulation, AdvancedHeader, AdvancedPacket,
    MAIN_ADVANCED_CAPABILITIES,
};
use rist_core::packet::gre::{decode_main_packet, GreKeepalive, MainPacket};
use rist_core::packet::rtcp::{decode_compound, Echo, EchoKind, RtcpPacket};
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, MainSenderPeerState, PskKey, SimpleSenderCore, VirtualPorts};
use rist_mio::{MainMioMultiSender, MainMioSender, MainSenderEvent};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const FLOW: u32 = 42;
const SECRET: &[u8] = b"Advanced Type 8 legacy echo";

fn local() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn bind_peer() -> UdpSocket {
    let socket = UdpSocket::bind(local()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    socket
}

fn deliver(
    peer: &UdpSocket,
    sender_addr: SocketAddr,
    request: &[u8],
    poll: &mut impl FnMut(&mut [u8]) -> io::Result<Option<MainSenderEvent>>,
) -> MainSenderEvent {
    peer.send_to(request, sender_addr).unwrap();
    let mut buf = [0; 1500];
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(event) = poll(&mut buf).unwrap() {
            return event;
        }
        assert!(Instant::now() < deadline, "sender did not process feedback");
        std::thread::yield_now();
    }
}

fn legacy_request(core: &MainSenderCore, state: &mut MainSenderPeerState, ntp: u64) -> Vec<u8> {
    let echo = SimpleSenderCore::new(FLOW, 0).build_echo_request(ntp);
    core.wrap_control_for_peer(state, &echo).bytes
}

fn assert_legacy_reply(
    socket: &UdpSocket,
    receiver_key: Option<&mut PskKey>,
    ntp: u64,
    type8: bool,
) {
    let mut buf = [0; 1500];
    let (len, _) = socket.recv_from(&mut buf).unwrap();
    let wire = &buf[..len];
    assert_eq!(AdvancedPacket::looks_like(wire), type8);
    let gre = if type8 {
        let packet = AdvancedPacket::decode(wire).unwrap();
        assert_eq!(packet.header.encapsulation, AdvancedEncapsulation::MainGre);
        packet.payload
    } else {
        wire
    };
    let MainPacket::Reduced(reply) = decode_main_packet(gre, receiver_key).unwrap() else {
        panic!("expected reduced GRE with an RTCP echo response");
    };
    assert!(decode_compound(&reply.payload)
        .unwrap()
        .contains(&RtcpPacket::Echo(Echo {
            ssrc: FLOW,
            ntp_timestamp: ntp,
            kind: EchoKind::Response { delay: 0 },
        })));
}

fn exercise(
    socket: &UdpSocket,
    sender_addr: SocketAddr,
    secret: Option<&[u8]>,
    poll: &mut impl FnMut(&mut [u8]) -> io::Result<Option<MainSenderEvent>>,
) {
    let mut core = MainSenderCore::new(FLOW, 0);
    if let Some(secret) = secret {
        core.set_tx_key(PskKey::new(128, secret).unwrap());
    }
    let mut tx = core.new_peer_state();
    let mut rx = secret.map(|secret| PskKey::receiver(128, secret).unwrap());
    let ntp = ntp_now();
    let feedback = legacy_request(&core, &mut tx, ntp);
    assert!(matches!(
        deliver(socket, sender_addr, &feedback, poll),
        MainSenderEvent::Feedback { .. }
    ));
    assert_legacy_reply(socket, rx.as_mut(), ntp, false);

    let mut advertisement = GreKeepalive::librist_default([0; 6]);
    advertisement.json = &MAIN_ADVANCED_CAPABILITIES;
    let packet = core.build_keepalive_for_peer(&mut tx, advertisement);
    assert!(matches!(
        deliver(socket, sender_addr, &packet.bytes, poll),
        MainSenderEvent::Keepalive { .. }
    ));
    let feedback = legacy_request(&core, &mut tx, ntp + 1);
    deliver(socket, sender_addr, &feedback, poll);
    assert_legacy_reply(socket, rx.as_mut(), ntp + 1, false);

    let mut packet = Vec::new();
    let feedback = legacy_request(&core, &mut tx, ntp + 2);
    AdvancedHeader::main_gre(0, 0, FLOW)
        .encode(&feedback, &mut packet)
        .unwrap();
    deliver(socket, sender_addr, &packet, poll);
    assert_legacy_reply(socket, rx.as_mut(), ntp + 2, true);

    let feedback = legacy_request(&core, &mut tx, ntp + 3);
    deliver(socket, sender_addr, &feedback, poll);
    assert_legacy_reply(socket, rx.as_mut(), ntp + 3, true);

    packet.clear();
    AdvancedControl::EchoRequest {
        requester_ssrc: FLOW,
        ntp_timestamp: ntp + 4,
    }
    .encode_packet(1, ntp, FLOW, &mut packet)
    .unwrap();
    deliver(socket, sender_addr, &packet, poll);
    let mut buf = [0; 1500];
    let (len, _) = socket.recv_from(&mut buf).unwrap();
    assert_eq!(
        AdvancedPacket::decode(&buf[..len])
            .unwrap()
            .control()
            .unwrap(),
        AdvancedControl::EchoResponse {
            requester_ssrc: FLOW,
            ntp_timestamp: ntp + 4,
            processing_delay_us: 0,
        }
    );
}

#[test]
fn advanced_single_sender_wraps_legacy_echo_after_native_negotiation() {
    let peer = bind_peer();
    let mut sender = MainMioSender::connect(local(), peer.local_addr().unwrap(), FLOW, 16).unwrap();
    sender.enable_advanced(VirtualPorts::default());
    let address = sender.local_addr().unwrap();
    exercise(&peer, address, None, &mut |buf| sender.try_recv_event(buf));
}

#[test]
fn advanced_multi_sender_wraps_keyed_legacy_echo_only_on_negotiated_path() {
    let peer = bind_peer();
    let fallback = bind_peer();
    let mut sender = MainMioMultiSender::bind(local(), FLOW, 16).unwrap();
    sender.enable_advanced();
    let index = sender.add_peer(peer.local_addr().unwrap(), 0).unwrap();
    sender.set_peer_psk(
        index,
        PskKey::new(128, SECRET).unwrap(),
        PskKey::receiver(128, SECRET).unwrap(),
    );
    sender.add_peer(fallback.local_addr().unwrap(), 0).unwrap();
    let address = sender.local_addr().unwrap();
    exercise(&peer, address, Some(SECRET), &mut |buf| {
        sender.try_recv_event(buf)
    });

    let core = MainSenderCore::new(FLOW, 0);
    let ntp = ntp_now();
    let feedback = legacy_request(&core, &mut core.new_peer_state(), ntp);
    deliver(&fallback, address, &feedback, &mut |buf| {
        sender.try_recv_event(buf)
    });
    assert_legacy_reply(&fallback, None, ntp, false);
}
