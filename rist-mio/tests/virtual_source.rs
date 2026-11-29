use rist_core::advanced::{
    AdvancedControl, AdvancedEncapsulation, AdvancedNack, AdvancedNackLoss, AdvancedPacket,
    MAIN_ADVANCED_CAPABILITIES,
};
use rist_core::packet::gre::{encode_reduced_payload, GreKeepalive, ReducedHeader, ReducedPacket};
use rist_core::packet::rtcp::{encode_nack_compound, NackMode};
use rist_core::packet::rtp::{RtpPacket, RTP_PAYLOAD_TYPE_MPEGTS};
use rist_core::time::ntp_now;
use rist_core::{MainReceiverCore, SplitMode, VirtualPorts};
use rist_mio::{MainMioListenerConfig, MainMioMultiSender, MainMioSender, MainSenderEvent};
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

const FLOW: u32 = 42;
const SEQUENCE: u32 = 50;
const DEFAULT_SOURCE: u16 = 123;
const OVERRIDE_SOURCE: u16 = 456;
const DESTINATION: u16 = 6100;
const TIMEOUT: Duration = Duration::from_secs(2);

#[test]
fn single_sender_keeps_the_original_virtual_source_for_repairs() {
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    for advanced in [false, true] {
        let receiver = bind_test_peer(local);
        let mut sender =
            MainMioSender::connect(local, receiver.local_addr().unwrap(), FLOW, 16).unwrap();
        let address = sender.local_addr().unwrap();
        sender.set_next_rtp_sequence(SEQUENCE);
        sender.set_ports(DEFAULT_SOURCE, DESTINATION);
        let mut scratch = [0; 1500];
        if advanced {
            sender.enable_advanced(VirtualPorts {
                src: DEFAULT_SOURCE,
                dst: DESTINATION,
            });
            let mut core = MainReceiverCore::new(FLOW, "viewer", NackMode::Range);
            send_direct_advertisement(&receiver, address, &mut core);
            let deadline = Instant::now() + TIMEOUT;
            while sender.try_recv_event(&mut scratch).unwrap().is_none() {
                assert!(
                    Instant::now() < deadline,
                    "Direct advertisement was not read"
                );
                std::thread::yield_now();
            }
        }

        let ntp = ntp_now();
        sender
            .send_payload_block_with_rtp_sequence_and_virtual_source_port(
                b"first",
                ntp,
                ntp,
                Instant::now(),
                None,
                NonZeroU16::new(OVERRIDE_SOURCE),
            )
            .unwrap();
        sender
            .send_payload_block(b"next", ntp, Instant::now())
            .unwrap();
        assert_media(
            &receiver,
            advanced,
            SEQUENCE,
            false,
            OVERRIDE_SOURCE,
            b"first",
        );
        assert_media(
            &receiver,
            advanced,
            SEQUENCE + 1,
            false,
            DEFAULT_SOURCE,
            b"next",
        );

        request_repair(&receiver, address, advanced, SEQUENCE);
        wait_for_repair(|| sender.try_recv_event(&mut scratch).unwrap());
        assert_media(
            &receiver,
            advanced,
            SEQUENCE,
            true,
            OVERRIDE_SOURCE,
            b"first",
        );
    }
}

#[test]
fn listener_children_carry_the_virtual_source_on_split_halves_and_repair() {
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    for advanced in [false, true] {
        let receiver = bind_test_peer(local);
        let mut sender = MainMioMultiSender::bind(local, FLOW, 16).unwrap();
        if advanced {
            sender.enable_advanced();
        }
        sender.set_next_rtp_sequence(SEQUENCE);
        sender.set_split_mode(SplitMode::Half);
        let address = sender
            .add_listener_with_config(
                local,
                MainMioListenerConfig {
                    ports: Some(VirtualPorts {
                        src: DEFAULT_SOURCE,
                        dst: DESTINATION,
                    }),
                    ..MainMioListenerConfig::default()
                },
            )
            .unwrap();
        let idle_listener = sender.add_listener(local, 0).unwrap();
        assert_eq!(sender.listener_addrs().unwrap(), [address, idle_listener]);
        let mut core = MainReceiverCore::new(FLOW, "viewer", NackMode::Range);
        receiver
            .send_to(&core.build_feedback().bytes, address)
            .unwrap();
        if advanced {
            send_direct_advertisement(&receiver, address, &mut core);
        }
        let mut scratch = [0; 1500];
        let deadline = Instant::now() + TIMEOUT;
        while sender.peers().is_empty() || advanced && sender.peer_uses_advanced(0) != Some(true) {
            sender
                .service(Instant::now(), ntp_now(), &mut scratch)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "listener child did not become ready"
            );
            std::thread::yield_now();
        }
        assert_eq!(sender.peer_local_addr(0).unwrap(), Some(address));

        let ntp = ntp_now();
        let sent = sender
            .send_payload_with_rtp_sequence_and_virtual_source_port(
                b"leftright!",
                ntp,
                ntp,
                Instant::now(),
                None,
                NonZeroU16::new(OVERRIDE_SOURCE),
                |_, _, _, _| {},
            )
            .unwrap();
        assert_eq!(sent, 2);
        assert_media(
            &receiver,
            advanced,
            SEQUENCE,
            false,
            OVERRIDE_SOURCE,
            b"leftr",
        );
        assert_media(
            &receiver,
            advanced,
            SEQUENCE + 1,
            false,
            OVERRIDE_SOURCE,
            b"ight!",
        );

        request_repair(&receiver, address, advanced, SEQUENCE + 1);
        wait_for_repair(|| sender.try_recv_event(&mut scratch).unwrap());
        assert_media(
            &receiver,
            advanced,
            SEQUENCE + 1,
            true,
            OVERRIDE_SOURCE,
            b"ight!",
        );
    }
}

fn bind_test_peer(local: SocketAddr) -> UdpSocket {
    let receiver = UdpSocket::bind(local).unwrap();
    receiver.set_read_timeout(Some(TIMEOUT)).unwrap();
    receiver
}

fn send_direct_advertisement(peer: &UdpSocket, address: SocketAddr, core: &mut MainReceiverCore) {
    let mut advertisement = GreKeepalive::librist_default([0; 6]);
    advertisement.json = &MAIN_ADVANCED_CAPABILITIES;
    peer.send_to(&core.build_keepalive(advertisement).bytes, address)
        .unwrap();
}

fn request_repair(peer: &UdpSocket, address: SocketAddr, advanced: bool, sequence: u32) {
    let mut wire = Vec::new();
    if advanced {
        AdvancedControl::Nack(AdvancedNack {
            media_ssrc: FLOW,
            first: sequence,
            loss: AdvancedNackLoss::Range { additional: 0 },
        })
        .encode_packet(3, ntp_now(), FLOW, &mut wire)
        .unwrap();
    } else {
        let nack = encode_nack_compound(NackMode::Range, FLOW, "viewer", &[sequence]);
        wire = encode_reduced_payload(
            1,
            3,
            ReducedHeader {
                src_port: 9999,
                dst_port: 8888,
            },
            &nack,
        );
    }
    peer.send_to(&wire, address).unwrap();
}

fn wait_for_repair(mut next_event: impl FnMut() -> Option<MainSenderEvent>) {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if matches!(next_event(), Some(MainSenderEvent::Feedback { retries, .. }) if !retries.is_empty())
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the loss did not produce a repair"
        );
        std::thread::yield_now();
    }
}

fn assert_media(
    peer: &UdpSocket,
    advanced: bool,
    sequence: u32,
    retry: bool,
    source: u16,
    payload: &[u8],
) {
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + TIMEOUT;
    loop {
        assert!(Instant::now() < deadline, "no media arrived");
        let (size, _) = peer.recv_from(&mut scratch).unwrap();
        let wire = &scratch[..size];
        if AdvancedPacket::looks_like(wire) {
            let packet = AdvancedPacket::decode(wire).unwrap();
            if packet.header.encapsulation != AdvancedEncapsulation::Direct {
                continue;
            }
            assert!(advanced);
            assert_eq!(packet.header.sequence, sequence);
            assert_eq!(packet.header.retransmit, retry);
            let id = packet.header.flow_id.unwrap();
            assert_eq!((id.inner(), id.outer(), id.sub()), (source, DESTINATION, 0));
            assert_eq!(packet.payload, payload);
            return;
        }
        let Ok(packet) = ReducedPacket::decode(wire) else {
            continue;
        };
        let Ok(rtp) = RtpPacket::decode(packet.payload) else {
            continue;
        };
        if rtp.header.payload_type != RTP_PAYLOAD_TYPE_MPEGTS {
            continue;
        }
        assert!(!advanced);
        assert_eq!(u32::from(rtp.header.sequence_number), sequence);
        assert_eq!(rtp.header.ssrc & 1 != 0, retry);
        assert_eq!(
            packet.reduced,
            ReducedHeader {
                src_port: source,
                dst_port: DESTINATION
            }
        );
        assert_eq!(rtp.payload, payload);
        return;
    }
}
