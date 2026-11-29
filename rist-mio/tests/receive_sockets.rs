use mio::{Events, Interest, Poll, Token};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, PskKey};
use rist_mio::MainMioReceiver;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

#[test]
fn main_discovers_the_same_sender_on_two_sockets_and_repairs_via_the_priority_socket() {
    const FLOW: u32 = 42;
    const FIRST: u32 = 65_534;
    const LOST: u32 = FIRST + 1;
    const KEY: &[u8] = b"bonded listener pair";

    let raw = UdpSocket::bind(local()).unwrap();
    raw.set_nonblocking(true).unwrap();
    let source = raw.local_addr().unwrap();
    let mut receiver = MainMioReceiver::bind(local(), FLOW, "bond", NackMode::Range).unwrap();
    receiver.set_rx_key(PskKey::receiver(128, KEY).unwrap());
    let primary = receiver.local_addr().unwrap();
    let mut poll = Poll::new().unwrap();
    poll.registry()
        .register(&mut receiver, Token(9), Interest::READABLE)
        .unwrap();
    let preferred = receiver.add_bonded_listener(local(), 100).unwrap();
    assert_eq!(receiver.listener_addrs().unwrap(), [primary, preferred]);

    let mut sender = MainSenderCore::new(FLOW, 64).with_tx_key(PskKey::new(128, KEY).unwrap());
    sender.set_next_rtp_sequence(FIRST);
    let payload = [0x47; 188];
    let first = sender.send_payload(&payload, ntp_now(), Instant::now());
    sender.send_payload(&payload, ntp_now(), Instant::now());
    let third = sender.send_payload(&payload, ntp_now(), Instant::now());

    raw.send_to(&first.bytes, preferred).unwrap();
    let mut events = Events::with_capacity(4);
    poll.poll(&mut events, Some(Duration::from_secs(2)))
        .unwrap();
    assert!(events
        .iter()
        .any(|event| event.token() == Token(9) && event.is_readable()));
    let mut buf = [0; 1500];
    let (_, first) = receiver.try_recv_payload(&mut buf).unwrap().unwrap();
    assert_eq!(first.sequence, FIRST);
    raw.send_to(&third.bytes, primary).unwrap();
    raw.send_to(&third.bytes, preferred).unwrap();

    let until = Instant::now() + Duration::from_secs(3);
    let mut accepted = 0;
    let mut duplicates = 0;
    while accepted < 2 {
        if let Some((_, payload)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert_eq!(payload.sequence, LOST + 1);
            accepted += 1;
            duplicates += usize::from(payload.duplicate);
        }
        assert!(Instant::now() < until, "bond did not read both sockets");
        std::thread::yield_now();
    }
    assert_eq!(duplicates, 1);
    assert_eq!(receiver.peer_count(), 2);
    assert!(receiver.path_flow_stats(primary, source, FLOW).is_some());
    assert!(receiver.path_flow_stats(preferred, source, FLOW).is_some());
    assert_eq!(receiver.missing_sequences(), [LOST]);

    let repair = loop {
        receiver
            .poll_all_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        if let Ok((len, listener)) = raw.recv_from(&mut buf) {
            let repairs = sender.handle_feedback(&buf[..len]).unwrap();
            if let Some(repair) = repairs
                .into_iter()
                .find(|packet| packet.rtp_sequence == LOST)
            {
                assert_eq!(listener, preferred);
                break repair;
            }
        }
        assert!(
            Instant::now() < until,
            "bond did not request the missing packet"
        );
        std::thread::sleep(Duration::from_millis(1));
    };
    raw.send_to(&repair.bytes, primary).unwrap();
    loop {
        if let Some((_, recovered)) = receiver.try_recv_payload(&mut buf).unwrap() {
            assert_eq!(recovered.sequence, LOST);
            assert!(recovered.recovered);
            break;
        }
        assert!(
            Instant::now() < until,
            "repair did not clear the shared hole"
        );
        std::thread::yield_now();
    }
    assert!(receiver.missing_sequences().is_empty());
}
