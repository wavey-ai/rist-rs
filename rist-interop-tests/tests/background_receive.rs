use rist::pure;
use rist::{ConnectionStatus, Profile, Receiver, Sender};
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(4);
const FLOW: u32 = 42;
const PACKET: [u8; 188] = [0x47; 188];

fn send_from_pinned(target: SocketAddr) -> Sender {
    let mut sender = Sender::with_flow_id(Profile::Main, FLOW).unwrap();
    sender.add_peer(&format!("rist://{target}")).unwrap();
    let connection = sender.subscribe_connections(8).unwrap();
    sender.start().unwrap();
    assert_eq!(
        connection.recv_timeout(WAIT).unwrap().status,
        ConnectionStatus::Established
    );
    for seq in 10..13 {
        sender
            .send_with_metadata(
                &PACKET,
                rist::SendMetadata {
                    sequence: Some(seq),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    sender
}

#[test]
fn background_callback_only_matches_pinned_fifo_size_one() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let pinned_target = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut pinned = Receiver::new(Profile::Main).unwrap();
    pinned.set_output_fifo_size(1).unwrap();
    pinned
        .add_peer(&format!("rist://@{pinned_target}?buffer=150"))
        .unwrap();
    let pinned_callback = pinned.subscribe_packets(8).unwrap();
    pinned.start().unwrap();
    let _pinned_sender = send_from_pinned(pinned_target);
    for sequence in 10..13 {
        let received = pinned_callback.recv_timeout(WAIT).unwrap();
        assert_eq!(received.payload(), PACKET);
        assert_eq!(received.flow_id(), FLOW);
        assert_eq!(received.sequence(), sequence);
    }
    assert!(pinned.read(Duration::from_millis(30)).unwrap().is_none());

    let (callback, native_callback) = mpsc::channel();
    let native = pure::Receiver::bind_url(
        pure::Profile::Main,
        "rist://@127.0.0.1:0?buffer=150&timing-mode=source",
    )
    .unwrap()
    .into_ordered(32, Duration::from_millis(150))
    .background()
    .output_fifo_size(1)
    .unwrap()
    .on_packet_concurrent(move |block| callback.send(block.clone()).unwrap())
    .start()
    .unwrap();
    let _native_sender = send_from_pinned(native.local_addr());
    for sequence in 10..13 {
        let received = native_callback.recv_timeout(WAIT).unwrap();
        assert_eq!(received.payload.payload, PACKET);
        assert_eq!(received.metadata.flow_id, FLOW);
        assert_eq!(received.metadata.sequence, sequence);
        eprintln!("pinned and native Main callback released sequence {sequence}");
    }
    assert!(native
        .read(WAIT.min(Duration::from_millis(30)))
        .unwrap()
        .is_none());
}
