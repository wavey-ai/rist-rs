use rist::pure::{Profile, Receiver};
use std::time::{Duration, Instant};

#[test]
fn pinned_main_sender_delivers_a_bond_to_two_discovered_rust_listeners() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    const FLOW: u32 = 42;
    let mut receiver = Receiver::builder(Profile::Main)
        .bonded_listener_url("rist://@127.0.0.1:0?recovery-priority=10")
        .unwrap()
        .bonded_listener_url("rist://@127.0.0.1:0?recovery-priority=1")
        .unwrap()
        .psk(128, b"multiple-listeners")
        .flow_id(FLOW)
        .bind()
        .unwrap();
    let listeners = receiver.listener_addrs().unwrap();
    assert_eq!(listeners.len(), 2);
    assert_ne!(listeners[0], listeners[1]);
    assert_eq!(receiver.local_addr().unwrap(), listeners[0]);

    let mut sender = rist::Sender::with_flow_id(rist::Profile::Main, FLOW).unwrap();
    for listener in listeners {
        sender
            .add_peer(&format!(
                "rist://{listener}?weight=0&aes-type=128&secret=multiple-listeners"
            ))
            .unwrap();
    }
    sender.start().unwrap();

    let payload = [0x47; 188];
    let mut buffer = [0; 1500];
    let until = Instant::now() + Duration::from_secs(4);
    loop {
        sender.send(&payload).unwrap();
        while let Some(event) = receiver.recv_main_event(&mut buffer).unwrap() {
            if let rist_mio::MainReceiverEvent::Payload {
                payload: received, ..
            } = event
            {
                assert_eq!(received.payload, payload);
                if received.duplicate {
                    return;
                }
            }
        }
        receiver.poll_rtcp().unwrap();
        assert!(
            Instant::now() < until,
            "the bond did not detect a duplicate across listeners"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}
