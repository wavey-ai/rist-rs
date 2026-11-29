use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rist_core::advanced::{
    advanced_rtp_timestamp, AdvancedControl, AdvancedFlowId, AdvancedHeader, AdvancedPsk,
};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, MergeMode, PskKey, TimingMode, VirtualPorts};
use rist_mio::{
    MainMioReceiver, MainReceiverEvent, ReceiverPlayoutConfig, WireOrderInput, WireReceivePath,
};

const INNER_SSRC: u32 = 42;
const DIRECT_SSRC: u32 = 0xfeedbeee;
const PASSPHRASE: &[u8] = b"test advanced clock bridge";

struct Peer {
    socket: UdpSocket,
    sender: MainSenderCore,
    direct_key: Option<PskKey>,
}

impl Peer {
    fn new(keyed: bool) -> Self {
        let mut sender = MainSenderCore::new(INNER_SSRC, 16);
        let direct_key = keyed.then(|| PskKey::new(128, PASSPHRASE).unwrap());
        if let Some(key) = &direct_key {
            sender.set_tx_key(key.fresh_sender_copy());
        }
        Self {
            socket: UdpSocket::bind(local()).unwrap(),
            sender,
            direct_key,
        }
    }

    fn report(&mut self, to: SocketAddr, stamp: u64, outer: Option<u32>) {
        let mut bytes = self.sender.build_sender_report(stamp).bytes;
        if let Some(outer) = outer {
            let header =
                AdvancedHeader::main_gre(0, advanced_rtp_timestamp(stamp).wrapping_add(15), outer);
            let mut wrapped = Vec::new();
            header.encode(&bytes, &mut wrapped).unwrap();
            bytes = wrapped;
        }
        self.socket.send_to(&bytes, to).unwrap();
    }

    fn synchronize(&self, to: SocketAddr, flow: Option<AdvancedFlowId>, ntp: u64, rtp: u32) {
        let mut bytes = Vec::new();
        AdvancedControl::Synchronization {
            ntp_timestamp: ntp,
            rtp_timestamp: rtp,
            gateway: false,
        }
        .encode_packet_for_flow(0, ntp_now(), DIRECT_SSRC, flow, &mut bytes)
        .unwrap();
        self.socket.send_to(&bytes, to).unwrap();
    }

    fn media(&mut self, to: SocketAddr, sequence: u32, rtp: u32, flow: Option<AdvancedFlowId>) {
        let mut header = AdvancedHeader::direct(sequence, rtp, DIRECT_SSRC);
        header.flow_id = flow;
        let mut bytes = Vec::new();
        let mut content = sequence.to_be_bytes();
        if let Some(key) = &mut self.direct_key {
            key.encrypt_in_place(1, sequence, &mut content);
            header.psk = AdvancedPsk::AesCtr {
                nonce: key.nonce(),
                iv: sequence,
            };
        }
        header.encode(&content, &mut bytes).unwrap();
        self.socket.send_to(&bytes, to).unwrap();
    }
}

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn receiver(keyed: bool) -> MainMioReceiver {
    let mut receiver =
        MainMioReceiver::bind(local(), INNER_SSRC, "rtc receiver", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_playout_config(Some(ReceiverPlayoutConfig {
        mode: TimingMode::Rtc,
        buffer: Duration::from_millis(250),
    }));
    if keyed {
        receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    }
    receiver
}

fn receive_report(receiver: &mut MainMioReceiver) {
    let mut buffer = [0; 1500];
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until {
        if let Some(event) = receiver.try_recv_event(&mut buffer).unwrap() {
            assert!(matches!(event, MainReceiverEvent::Rtcp { .. }));
            return;
        }
        std::thread::yield_now();
    }
    panic!("receiver did not accept the sender report");
}

fn ordered(receiver: &mut MainMioReceiver, sequence: u32) -> WireOrderInput {
    let mut buffer = [0; 1500];
    let until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < until {
        if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buffer).unwrap() {
            assert_eq!(input.payload.sequence, sequence);
            assert_eq!(input.payload.payload, sequence.to_be_bytes());
            assert!(input.advanced_media.is_some());
            return input;
        }
        std::thread::yield_now();
    }
    panic!("receiver did not accept the Direct data");
}

fn assert_capture(capture: Option<u64>, expected: u64, tolerance_us: u64) {
    let delta = (capture
        .expect("the packet has a capture timestamp")
        .wrapping_sub(expected) as i64)
        .unsigned_abs();
    assert!(delta * 1_000_000 < tolerance_us * (1 << 32));
}

#[test]
fn type8_reports_are_scoped_to_the_physical_listener_and_outer_ssrc() {
    let mut receiver = receiver(true);
    let primary = receiver.local_addr().unwrap();
    let secondary = receiver.add_bonded_listener(local(), 1).unwrap();
    let mut peer = Peer::new(true);
    let capture = ntp_now().wrapping_sub((1 << 32) / 10);
    let timestamp = advanced_rtp_timestamp(capture);

    // Sending the same UDP source to both listeners still creates two paths.
    // A bare report or a report on a different outer SSRC cannot clock Direct.
    peer.report(secondary, capture, Some(DIRECT_SSRC ^ 2));
    receive_report(&mut receiver);
    peer.report(secondary, capture, None);
    receive_report(&mut receiver);
    peer.report(primary, capture, Some(DIRECT_SSRC));
    receive_report(&mut receiver);
    peer.media(secondary, 0, timestamp, None);
    let input = ordered(&mut receiver, 0);
    let remote = peer.socket.local_addr().unwrap();
    assert_eq!(
        input.path,
        WireReceivePath {
            local: secondary,
            remote,
            bonded: true,
        }
    );
    assert_eq!(input.ssrc, DIRECT_SSRC);
    assert_eq!(input.logical_flow_id, DIRECT_SSRC);
    let epoch = input.receive_epoch;
    assert_eq!(input.advanced_flow_id, None);
    assert_eq!(
        input.virtual_ports,
        Some(VirtualPorts {
            src: 32_771,
            dst: 1968
        })
    );
    assert_eq!(input.advanced_capture_ntp, None);

    let flow = Some(AdvancedFlowId::new(3000, 3001, 1));
    peer.media(primary, 1, timestamp, flow);
    let input = ordered(&mut receiver, 1);
    assert_eq!(input.path.local, primary);
    assert_eq!(input.path.remote, remote);
    assert_eq!(input.receive_epoch, epoch);
    assert_eq!(input.logical_flow_id, INNER_SSRC);
    assert_eq!(
        receiver.receive_flow_id_for_epoch(epoch, true),
        Some(INNER_SSRC)
    );
    assert!(!input.sequence_discontinuity);
    assert_eq!(input.advanced_flow_id, flow);
    assert_eq!(
        input.virtual_ports,
        Some(VirtualPorts {
            src: 3001,
            dst: 3000
        })
    );
    assert_capture(input.advanced_capture_ntp, capture, 12);

    // A synchronization control is clear and cannot replace the verified
    // Type 8 correlation on a keyed path.
    let different_capture = capture.wrapping_sub((1 << 32) / 4);
    peer.synchronize(primary, flow, different_capture, timestamp);
    peer.media(primary, 2, timestamp, flow);
    assert_capture(ordered(&mut receiver, 2).advanced_capture_ntp, capture, 12);
}

#[test]
fn direct_sync_uses_the_exact_flow_and_preserves_pending_pair_capture_time() {
    let mut receiver = receiver(false);
    let to = receiver.local_addr().unwrap();
    let mut peer = Peer::new(false);
    let capture = ntp_now().wrapping_sub((1 << 32) / 10);
    let timestamp = 0x9876_5432;
    let flow = Some(AdvancedFlowId::new(3000, 3001, 1));
    let other_flow = Some(AdvancedFlowId::new(3000, 3001, 2));
    peer.report(to, capture, None);
    receive_report(&mut receiver);
    peer.synchronize(to, flow, capture, timestamp);
    peer.media(to, 0, timestamp, other_flow);
    assert_eq!(ordered(&mut receiver, 0).advanced_capture_ntp, None);

    receiver
        .set_merge_mode(MergeMode::Pairs, Duration::from_secs(1))
        .unwrap();
    // Read the half through the arrival adapter, where it stays pending
    // until the ordered adapter takes ownership.
    peer.media(to, 1, timestamp, flow);
    peer.report(to, capture, None);
    receive_report(&mut receiver);
    let pending = ordered(&mut receiver, 1);
    assert!(pending.pair_merge.is_some());
    assert_eq!(
        pending.path,
        WireReceivePath {
            local: to,
            remote: peer.socket.local_addr().unwrap(),
            bonded: false,
        }
    );
    assert_eq!(pending.ssrc, DIRECT_SSRC);
    assert_eq!(pending.advanced_flow_id, flow);
    assert_eq!(
        pending.virtual_ports,
        Some(VirtualPorts {
            src: 3001,
            dst: 3000
        })
    );
    assert_eq!(pending.advanced_capture_ntp, Some(capture));
}
