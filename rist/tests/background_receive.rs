#![cfg(feature = "pure-rust")]

use rist::pure::{
    mio::MainSenderEvent, Error, MainSenderCore, Profile, ReceiveFraming, Receiver, Sender,
    TimingMode,
};
use rist_core::advanced::AdvancedHeader;
use rist_core::packet::rtcp::{decode_nacks_from_compound, encode_sender_report, SenderReport};
use rist_core::packet::rtp::{encode_packet, RtpHeader};
use rist_core::time::ntp_now;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(4);
const FLOW: u32 = 42;

fn local() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn adjacent(mut rtp: SocketAddr) -> SocketAddr {
    rtp.set_port(rtp.port() + 1);
    rtp
}

fn source_pair() -> (UdpSocket, UdpSocket) {
    for _ in 0..64 {
        let media = UdpSocket::bind(local()).unwrap();
        let address = media.local_addr().unwrap();
        if address.port() % 2 == 0 {
            if let Ok(control) = UdpSocket::bind(adjacent(address)) {
                return (media, control);
            }
        }
    }
    panic!("could not bind a Simple source pair");
}

fn send(media: &UdpSocket, target: SocketAddr, seq: u16, ssrc: u32) {
    media
        .send_to(
            &encode_packet(RtpHeader::new_mpegts(seq, 0, ssrc), &seq.to_be_bytes()),
            target,
        )
        .unwrap();
}

fn wait_for_nack(control: &UdpSocket, target: SocketAddr, missing: u32) {
    control.set_read_timeout(Some(WAIT)).unwrap();
    let deadline = Instant::now() + WAIT;
    let mut scratch = [0; 1500];
    loop {
        let (len, from) = control.recv_from(&mut scratch).unwrap();
        assert_eq!(from, adjacent(target));
        if decode_nacks_from_compound(&scratch[..len])
            .unwrap()
            .contains(&missing)
        {
            break;
        }
        assert!(Instant::now() < deadline, "background did not NACK the gap");
    }
}

#[test]
fn background_simple_repairs_without_application_reads() {
    let (media, control) = source_pair();
    let receiver = Receiver::bind_url(
        Profile::Simple,
        "rist://@127.0.0.1:0?buffer=600&reorder-buffer=2",
    )
    .unwrap()
    .into_ordered(32, Duration::from_millis(100))
    .background()
    .start()
    .unwrap();
    let target = receiver.local_addr();
    send(&media, target, 10, FLOW);
    send(&media, target, 12, FLOW);

    wait_for_nack(&control, target, 11);
    send(&media, target, 11, FLOW | 1);
    let mut peer_id = None;
    for sequence in 10..=12 {
        let block = receiver.read(WAIT).unwrap().unwrap();
        let peer = block.metadata.peer_id.expect("background block has a peer");
        assert_eq!(*peer_id.get_or_insert(peer), peer);
        assert_eq!(block.metadata.sequence, sequence);
        assert_eq!(block.metadata.flow_id, FLOW);
        assert_eq!(block.payload.recovered, sequence == 11);
        assert!(!block.flags.discontinuity);
    }
    assert!(receiver.read(Duration::from_millis(15)).unwrap().is_none());
}

#[test]
fn background_drains_past_unrelated_rtp_and_rtcp_before_receiving() {
    let (media, control) = source_pair();
    let (rtp_peer, rtcp_peer) = (media.local_addr().unwrap(), control.local_addr().unwrap());
    let receiver = Receiver::builder(Profile::Simple)
        .local_addr(local())
        .peer_addr(rtp_peer)
        .simple_source_rtcp(rtp_peer, rtcp_peer)
        .unwrap()
        .flow_id(FLOW)
        .timing_mode(TimingMode::Rtc)
        .unwrap()
        .bind()
        .unwrap();
    let target = receiver.local_addr().unwrap();
    let foreign = UdpSocket::bind(local()).unwrap();
    let capture = ntp_now();
    let mut packet = Vec::new();
    let mut report = SenderReport {
        ssrc: FLOW,
        ntp_timestamp: capture - (1 << 32),
        rtp_timestamp: 0,
        sender_packets: 0,
        sender_bytes: 0,
    };
    encode_sender_report(report, &mut packet);
    foreign.send_to(&packet, adjacent(target)).unwrap();
    packet.clear();
    report.ntp_timestamp = capture;
    encode_sender_report(report, &mut packet);
    control.send_to(&packet, adjacent(target)).unwrap();
    send(&foreign, target, 9, FLOW);
    send(&media, target, 10, FLOW);

    let receiver = receiver
        .into_ordered(32, Duration::ZERO)
        .background()
        .start()
        .unwrap();
    let block = receiver.read(WAIT).unwrap().unwrap();
    assert_eq!(block.metadata.path.remote, rtp_peer);
    assert_eq!(block.metadata.sequence, 10);
    assert_eq!(block.metadata.capture_ntp, Some(capture));
    assert!(receiver.try_read().unwrap().is_none());
}

#[test]
fn background_fifo_reports_backlog_overflow_and_preserves_callbacks() {
    let media = UdpSocket::bind(local()).unwrap();
    let (callback, played) = mpsc::channel();
    let (continue_callback, pause) = mpsc::channel();
    let receiver = Receiver::bind(Profile::Simple, local(), FLOW)
        .unwrap()
        .into_ordered(32, Duration::ZERO)
        .with_output_fifo(4)
        .unwrap()
        .background()
        .on_packet({
            // Receiver is Send but not Sync. Keep the mutable callback API
            // usable for callback state that needs no caller-side mutex.
            move |block| {
                callback
                    .send((block.metadata.flow_id, block.metadata.sequence))
                    .unwrap();
                if block.metadata.sequence == 16 {
                    pause.recv_timeout(WAIT).unwrap();
                }
            }
        })
        .start()
        .unwrap();
    let target = receiver.local_addr();
    for sequence in 10..=16 {
        send(&media, target, sequence, FLOW);
    }
    // The final callback on this stream waits before FIFO admission. Its
    // arrival guarantees all preceding admissions are complete.
    for sequence in 10..=16 {
        assert_eq!(played.recv_timeout(WAIT).unwrap(), (FLOW, sequence));
    }
    send(&media, target, 0, 84);
    for (sequence, remaining) in (10..13).zip([2, 1, 0]) {
        let (block, backlog) = receiver.read_with_backlog(WAIT).unwrap().unwrap();
        assert_eq!(block.metadata.flow_id, FLOW);
        assert_eq!(block.metadata.sequence, sequence);
        assert_eq!(backlog, remaining);
        assert!(block.flags.overflow);
    }
    assert!(receiver.try_read().unwrap().is_none());

    continue_callback.send(()).unwrap();
    assert_eq!(played.recv_timeout(WAIT).unwrap(), (84, 0));
    let first = receiver.read_with_backlog(WAIT).unwrap().unwrap();
    let second = receiver.read_with_backlog(WAIT).unwrap().unwrap();
    let (next, other) = if first.0.metadata.flow_id == FLOW {
        (first, second)
    } else {
        (second, first)
    };
    let (next, remaining) = next;
    assert_eq!(next.metadata.sequence, 16);
    assert_eq!(remaining, 0);
    assert!(!next.flags.overflow);
    assert_eq!(other.0.metadata.flow_id, 84);
    assert_eq!(other.1, 0);
    assert!(!other.0.flags.overflow);
}

#[test]
fn background_concurrent_callback_preserves_other_playout_and_same_flow_repair() {
    let (media, control) = source_pair();
    let (entered_callback, entered) = mpsc::channel();
    let (release_callback, pause) = mpsc::channel();
    let pause = Mutex::new(pause);
    let (callback, played) = mpsc::channel();
    let receiver = Receiver::bind_url(
        Profile::Simple,
        "rist://@127.0.0.1:0?buffer=600&reorder-buffer=2",
    )
    .unwrap()
    .into_ordered(32, Duration::from_millis(100))
    .background()
    .on_packet_concurrent(move |block| {
        let item = (block.metadata.flow_id, block.metadata.sequence);
        if item == (FLOW, 10) {
            entered_callback.send(()).unwrap();
            pause.lock().unwrap().recv_timeout(WAIT).unwrap();
        }
        callback.send(item).unwrap();
    })
    .start()
    .unwrap();
    let target = receiver.local_addr();
    send(&media, target, 10, FLOW);
    entered.recv_timeout(WAIT).unwrap();
    assert!(receiver.try_read().unwrap().is_none());

    send(&media, target, 12, FLOW);
    send(&media, target, 1, 84);
    assert_eq!(played.recv_timeout(WAIT).unwrap(), (84, 1));
    let other = receiver.read(WAIT).unwrap().unwrap();
    assert_eq!((other.metadata.flow_id, other.metadata.sequence), (84, 1));

    wait_for_nack(&control, target, 11);
    send(&media, target, 11, FLOW | 1);
    assert!(receiver.try_read().unwrap().is_none());
    release_callback.send(()).unwrap();
    for seq in 10..=12 {
        assert_eq!(played.recv_timeout(WAIT).unwrap(), (FLOW, seq));
        let block = receiver.read(WAIT).unwrap().unwrap();
        assert_eq!(
            (block.metadata.flow_id, block.metadata.sequence),
            (FLOW, seq)
        );
        assert_eq!(block.payload.recovered, seq == 11);
    }
    assert_eq!(receiver.dropped_callback_blocks(), 0);
}

#[test]
fn background_concurrent_callback_limits_backlog_on_a_stalled_stream() {
    let media = UdpSocket::bind(local()).unwrap();
    let (entered_callback, entered) = mpsc::channel();
    let (release_callback, pause) = mpsc::channel();
    let pause = Mutex::new(pause);
    let (callback, played) = mpsc::channel();
    let receiver = Receiver::bind(Profile::Simple, local(), FLOW)
        .unwrap()
        .into_ordered(2, Duration::ZERO)
        .background()
        .output_fifo_size(1)
        .unwrap()
        .on_packet_concurrent(move |block| {
            let item = (block.metadata.flow_id, block.metadata.sequence);
            if item == (FLOW, 1) {
                entered_callback.send(()).unwrap();
                pause.lock().unwrap().recv_timeout(WAIT).unwrap();
            }
            callback.send(item).unwrap();
        })
        .start()
        .unwrap();
    let target = receiver.local_addr();
    send(&media, target, 1, FLOW);
    entered.recv_timeout(WAIT).unwrap();
    for seq in 2..=6 {
        send(&media, target, seq, FLOW);
    }
    send(&media, target, 1, 84);
    assert_eq!(played.recv_timeout(WAIT).unwrap(), (84, 1));
    assert_eq!(receiver.dropped_callback_blocks(), 3);
    assert!(receiver.try_read().unwrap().is_none());
    release_callback.send(()).unwrap();
    for seq in 1..=3 {
        assert_eq!(played.recv_timeout(WAIT).unwrap(), (FLOW, seq));
    }
    assert!(receiver.try_read().unwrap().is_none());
}

#[test]
fn background_retires_a_callback_before_publishing_a_replaced_generation() {
    let media = UdpSocket::bind(local()).unwrap();
    let (callback, played) = mpsc::channel();
    let (release_callback, pause) = mpsc::channel();
    let pause = Mutex::new(pause);
    let receiver = Receiver::bind(Profile::Advanced, local(), FLOW)
        .unwrap()
        .into_ordered(32, Duration::ZERO)
        .background()
        .on_packet_concurrent(move |block| {
            let framing = block.metadata.framing;
            callback.send(framing).unwrap();
            if framing == ReceiveFraming::Main {
                pause.lock().unwrap().recv_timeout(WAIT).unwrap();
            }
        })
        .start()
        .unwrap();
    let target = receiver.local_addr();
    let mut sender = MainSenderCore::new(FLOW, 8);
    media
        .send_to(
            &sender.send_payload(b"old", 0, Instant::now()).bytes,
            target,
        )
        .unwrap();
    assert_eq!(played.recv_timeout(WAIT).unwrap(), ReceiveFraming::Main);

    let mut wire = Vec::new();
    AdvancedHeader::direct(1, 0, FLOW)
        .encode(b"replacement", &mut wire)
        .unwrap();
    media.send_to(&wire, target).unwrap();
    assert_eq!(
        played.recv_timeout(WAIT).unwrap(),
        ReceiveFraming::AdvancedDirect
    );
    let block = receiver.read(WAIT).unwrap().unwrap();
    assert_eq!(block.payload.payload, b"replacement");
    release_callback.send(()).unwrap();
    assert!(receiver.read(Duration::from_millis(50)).unwrap().is_none());
}

#[test]
fn background_callback_can_drop_its_own_receiver_handle() {
    let media = UdpSocket::bind(local()).unwrap();
    let (completed, done) = mpsc::channel();
    let owner = Arc::new(Mutex::new(None));
    let callback_owner = Arc::clone(&owner);
    let receiver = Receiver::bind(Profile::Simple, local(), FLOW)
        .unwrap()
        .into_ordered(32, Duration::ZERO)
        .background()
        .on_packet_concurrent(move |_| {
            drop(callback_owner.lock().unwrap().take().unwrap());
            completed.send(()).unwrap();
        })
        .start()
        .unwrap();
    let target = receiver.local_addr();
    *owner.lock().unwrap() = Some(receiver);
    send(&media, target, 1, FLOW);
    done.recv_timeout(WAIT).unwrap();
}

#[test]
fn background_main_starts_an_active_receiver_against_a_native_listener() {
    let mut sender = Sender::builder(Profile::Main)
        .flow_id(FLOW)
        .listen_url("rist://@127.0.0.1:0")
        .unwrap()
        .connect()
        .unwrap();
    let remote = sender.local_addr().unwrap();
    let receiver = Receiver::connect(Profile::Main, local(), remote, FLOW)
        .unwrap()
        .into_ordered(32, Duration::ZERO)
        .background()
        .start()
        .unwrap();
    let mut scratch = [0; 1500];
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(MainSenderEvent::Feedback { from, .. }) =
            sender.recv_main_event(&mut scratch).unwrap()
        {
            assert_eq!(from, receiver.local_addr());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "active receiver did not register"
        );
        thread::sleep(Duration::from_millis(1));
    }
    sender.send(b"active").unwrap();
    let block = receiver.read(WAIT).unwrap().unwrap();
    assert_eq!(block.payload.payload, b"active");
    assert_eq!(block.metadata.path.remote, remote);
}

#[test]
fn background_callback_only_can_wake_a_reader_on_shutdown() {
    let media = UdpSocket::bind(local()).unwrap();
    let (callback, played) = mpsc::channel();
    let (release_callback, pause) = mpsc::channel();
    let pause = Mutex::new(pause);
    let receiver = Receiver::bind(Profile::Simple, local(), FLOW)
        .unwrap()
        .into_ordered(32, Duration::ZERO)
        .background()
        .output_fifo_size(1)
        .unwrap()
        .on_packet_concurrent(move |block| {
            callback.send(block.metadata.sequence).unwrap();
            pause.lock().unwrap().recv_timeout(WAIT).unwrap();
        })
        .start()
        .unwrap();
    send(&media, receiver.local_addr(), 10, FLOW);
    assert_eq!(played.recv_timeout(WAIT).unwrap(), 10);
    assert!(receiver.try_read().unwrap().is_none());

    let receiver = Arc::new(receiver);
    let read = Arc::clone(&receiver);
    let (started, waiting) = mpsc::channel();
    let (done, stopped) = mpsc::channel();
    let waiter = thread::spawn(move || {
        started.send(()).unwrap();
        done.send(read.read(Duration::from_secs(60)).unwrap())
            .unwrap();
    });
    waiting.recv_timeout(WAIT).unwrap();
    receiver.request_shutdown();
    assert!(stopped.recv_timeout(WAIT).unwrap().is_none());
    release_callback.send(()).unwrap();
    waiter.join().unwrap();
    let mut receiver = Arc::try_unwrap(receiver).ok().unwrap();
    receiver.shutdown().unwrap();
    receiver.shutdown().unwrap();
}

#[test]
fn background_callback_failure_reaches_readers() {
    let receiver = Receiver::bind(Profile::Simple, local(), FLOW)
        .unwrap()
        .into_ordered(32, Duration::ZERO)
        .background()
        .on_packet(|_| panic!("test callback panic"))
        .start()
        .unwrap();
    send(
        &UdpSocket::bind(local()).unwrap(),
        receiver.local_addr(),
        10,
        FLOW,
    );
    assert!(matches!(
        receiver.read(WAIT),
        Err(Error::BackgroundReceiverStopped(_))
    ));
}

#[cfg(unix)]
#[test]
fn background_notifies_only_for_fifo_admission() {
    use std::io::{ErrorKind, Read};
    use std::os::unix::net::UnixStream;

    for size in [1, 2] {
        let (mut reader, notifier) = UnixStream::pair().unwrap();
        notifier.set_nonblocking(true).unwrap();
        reader.set_read_timeout(Some(WAIT)).unwrap();
        let media = UdpSocket::bind(local()).unwrap();
        let (callback, played) = mpsc::channel();
        let mut receiver = Receiver::bind(Profile::Simple, local(), FLOW)
            .unwrap()
            .into_ordered(32, Duration::ZERO)
            .background()
            .output_fifo_size(size)
            .unwrap()
            .on_packet(move |block| callback.send(block.metadata.sequence).unwrap())
            .notify_fd(notifier.into())
            .unwrap()
            .start()
            .unwrap();
        let target = receiver.local_addr();
        for sequence in 10..13 {
            send(&media, target, sequence, FLOW);
        }
        for sequence in 10..13 {
            assert_eq!(played.recv_timeout(WAIT).unwrap(), sequence);
        }
        if size == 2 {
            let mut byte = [0xFF];
            reader.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [0]);
        }
        reader.set_nonblocking(true).unwrap();
        assert_eq!(
            reader.read(&mut [0; 1]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        receiver.shutdown().unwrap();
        assert_eq!(
            receiver
                .try_read()
                .unwrap()
                .map(|block| block.metadata.sequence),
            (size == 2).then_some(10)
        );
    }
    let (_, notifier) = UnixStream::pair().unwrap();
    let builder = Receiver::bind(Profile::Simple, local(), FLOW)
        .unwrap()
        .into_ordered(32, Duration::ZERO)
        .background();
    assert!(matches!(
        builder.notify_fd(notifier.into()),
        Err(Error::Io(error)) if error.kind() == ErrorKind::InvalidInput
    ));

    let (reader, notifier) = UnixStream::pair().unwrap();
    notifier.set_nonblocking(true).unwrap();
    drop(reader);
    let mut receiver = Receiver::bind(Profile::Simple, local(), FLOW)
        .unwrap()
        .into_ordered(32, Duration::ZERO)
        .background()
        .notify_fd(notifier.into())
        .unwrap()
        .start()
        .unwrap();
    send(
        &UdpSocket::bind(local()).unwrap(),
        receiver.local_addr(),
        10,
        FLOW,
    );
    assert_eq!(receiver.read(WAIT).unwrap().unwrap().metadata.sequence, 10);
    receiver.shutdown().unwrap();
}
