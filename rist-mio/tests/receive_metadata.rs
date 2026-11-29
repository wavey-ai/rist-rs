use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, PskKey, VirtualPorts};
use rist_mio::{MainMioReceiver, WireReceivePath};

#[test]
fn ordered_main_metadata_survives_clear_and_psk_fallback_on_advanced() {
    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    let remote = UdpSocket::bind(loopback).unwrap();
    let flow_id = 42;
    let ports = VirtualPorts {
        src: 12000,
        dst: 34000,
    };
    for keyed in [false, true] {
        let mut receiver =
            MainMioReceiver::bind(loopback, flow_id, "ordered Main", NackMode::Range).unwrap();
        receiver.enable_advanced();
        let mut sender = MainSenderCore::new(flow_id, 16);
        sender.set_ports(ports.src, ports.dst);
        if keyed {
            let passphrase = b"ordered Main metadata";
            receiver.set_rx_key(PskKey::receiver(128, passphrase).unwrap());
            sender.set_tx_key(PskKey::new(128, passphrase).unwrap());
        }
        let local = receiver.local_addr().unwrap();
        let packet = sender.send_payload(b"Main fallback", ntp_now(), Instant::now());
        remote.send_to(&packet.bytes, local).unwrap();

        let mut buffer = [0; 1500];
        let until = Instant::now() + Duration::from_secs(1);
        let input = loop {
            if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buffer).unwrap() {
                break input;
            }
            assert!(Instant::now() < until, "Main media did not arrive");
            std::thread::yield_now();
        };
        assert_eq!(input.payload.payload, b"Main fallback");
        assert_eq!(
            input.path,
            WireReceivePath {
                local,
                remote: remote.local_addr().unwrap(),
                bonded: false,
            }
        );
        assert_eq!(input.from, input.path.remote);
        assert_eq!(input.ssrc, flow_id);
        assert_eq!(input.virtual_ports, Some(ports));
        assert_eq!(input.rtp_media.unwrap().virtual_ports, ports);
        assert_eq!(input.advanced_flow_id, None);
        assert!(input.advanced_media.is_none());
        assert!(input.pair_merge.is_none());
    }
}
