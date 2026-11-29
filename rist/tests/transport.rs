#![cfg(unix)]

use rist::{
    DatagramReceiveBuffer, DatagramTransport, Error, Profile, Receiver, Sender,
    SystemDatagramTransport, TransportOperations, TransportPollFd,
};
use std::io::{self, IoSlice};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MEDIA: [u8; 188] = [0x47; 188];
const WAIT: Duration = Duration::from_secs(3);

#[derive(Debug, Default)]
struct Counts {
    flat: AtomicUsize,
    vectored: AtomicUsize,
    reads: AtomicUsize,
    polls: AtomicUsize,
    drops: AtomicUsize,
    backpressure: AtomicBool,
}

struct MeasuredTransport {
    counts: Arc<Counts>,
    vectored: bool,
}

impl MeasuredTransport {
    fn new(counts: &Arc<Counts>, vectored: bool) -> Self {
        Self {
            counts: Arc::clone(counts),
            vectored,
        }
    }
}

impl Drop for MeasuredTransport {
    fn drop(&mut self) {
        self.counts.drops.fetch_add(1, Relaxed);
    }
}

impl DatagramTransport for MeasuredTransport {
    fn send_to(
        &self,
        fd: RawFd,
        bytes: &[u8],
        destination: Option<SocketAddr>,
        flags: i32,
    ) -> io::Result<usize> {
        if bytes.ends_with(&MEDIA) {
            self.counts.flat.fetch_add(1, Relaxed);
            if self.counts.backpressure.swap(false, Relaxed) {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
        }
        SystemDatagramTransport.send_to(fd, bytes, destination, flags)
    }

    fn receive_from(
        &self,
        fd: RawFd,
        buffer: &mut DatagramReceiveBuffer<'_>,
        flags: i32,
    ) -> io::Result<SocketAddr> {
        let address = SystemDatagramTransport.receive_from(fd, buffer, flags)?;
        if buffer.datagram().ends_with(&MEDIA) {
            self.counts.reads.fetch_add(1, Relaxed);
            *buffer.datagram_mut().last_mut().unwrap() = 0x55;
        }
        Ok(address)
    }

    fn poll(&self, descriptors: &mut [TransportPollFd], timeout_ms: i32) -> io::Result<()> {
        self.counts.polls.fetch_add(1, Relaxed);
        SystemDatagramTransport.poll(descriptors, timeout_ms)
    }

    fn use_vectored_send(&self) -> bool {
        self.vectored
    }

    fn send_vectored(
        &self,
        fd: RawFd,
        parts: &[IoSlice<'_>],
        destination: Option<SocketAddr>,
        flags: i32,
    ) -> io::Result<usize> {
        if parts.last().is_some_and(|part| part.ends_with(&MEDIA)) {
            self.counts.vectored.fetch_add(1, Relaxed);
        }
        SystemDatagramTransport.send_vectored(fd, parts, destination, flags)
    }
}

fn read_media(receiver: &Receiver, sender: &Sender, expected: &[u8]) -> bool {
    let deadline = Instant::now() + WAIT;
    loop {
        sender.send(&MEDIA).unwrap();
        if let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() {
            assert_eq!(block.payload(), expected);
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
    }
}

#[test]
fn owned_datagram_transport_drives_loopback_and_preserves_callback_state() {
    for (loopback, vectored) in [
        ("127.0.0.1:0", false),
        ("127.0.0.1:0", true),
        ("[::1]:0", true),
    ] {
        let address = UdpSocket::bind(loopback).unwrap().local_addr().unwrap();
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        let mut sender = Sender::new(Profile::Main).unwrap();
        let old = Arc::new(Counts::default());
        let inbound = Arc::new(Counts::default());
        let outbound = Arc::new(Counts::default());

        receiver
            .set_datagram_transport(MeasuredTransport::new(&old, false))
            .unwrap();
        receiver.reset_transport().unwrap();
        assert_eq!(old.drops.load(Relaxed), 1);
        receiver
            .set_datagram_transport(MeasuredTransport::new(&inbound, false))
            .unwrap();
        sender
            .set_datagram_transport(MeasuredTransport::new(&old, false))
            .unwrap();
        sender
            .set_datagram_transport(MeasuredTransport::new(&outbound, vectored))
            .unwrap();
        assert_eq!(old.drops.load(Relaxed), 2);

        receiver
            .add_peer(&format!("rist://@{address}?buffer=50"))
            .unwrap();
        sender
            .add_peer(&format!("rist://{address}?buffer=50"))
            .unwrap();
        receiver.start().unwrap();
        sender.start().unwrap();
        assert!(matches!(
            receiver.reset_transport(),
            Err(Error::AlreadyStarted)
        ));
        assert!(matches!(
            sender.set_datagram_transport(SystemDatagramTransport),
            Err(Error::AlreadyStarted)
        ));
        outbound.backpressure.store(!vectored, Relaxed);
        let mut expected = MEDIA;
        expected[187] = 0x55;
        assert!(
            read_media(&receiver, &sender, &expected),
            "librist did not deliver media, address={address}, vectored={vectored}, receiver={inbound:?}, sender={outbound:?}",
        );
        assert!(inbound.reads.load(Relaxed) > 0);
        assert!(inbound.polls.load(Relaxed) > 0);
        if vectored {
            assert!(outbound.vectored.load(Relaxed) > 0);
            assert_eq!(outbound.flat.load(Relaxed), 0);
        } else {
            assert!(outbound.flat.load(Relaxed) >= 2);
            assert!(!outbound.backpressure.load(Relaxed));
            assert_eq!(outbound.vectored.load(Relaxed), 0);
        }
        assert_eq!(inbound.drops.load(Relaxed), 0);
        assert_eq!(outbound.drops.load(Relaxed), 0);
        drop(sender);
        drop(receiver);
        assert_eq!(inbound.drops.load(Relaxed), 1);
        assert_eq!(outbound.drops.load(Relaxed), 1);
        assert_eq!(old.polls.load(Relaxed), 0);
    }
}

#[test]
fn prestart_raw_replacement_restores_system_poll() {
    let address = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut sender = Sender::new(Profile::Main).unwrap();
    let counts = Arc::new(Counts::default());
    let mut receiver = Receiver::new(Profile::Main).unwrap();
    receiver
        .set_datagram_transport(MeasuredTransport::new(&counts, false))
        .unwrap();
    // An empty raw table has no opaque state and delegates all callbacks.
    unsafe { receiver.set_transport(Some(&TransportOperations::default())) }.unwrap();
    assert_eq!(counts.drops.load(Relaxed), 1);
    receiver
        .add_peer(&format!("rist://@{address}?buffer=50"))
        .unwrap();
    sender
        .add_peer(&format!("rist://{address}?buffer=50"))
        .unwrap();
    receiver.start().unwrap();
    sender.start().unwrap();
    assert!(read_media(&receiver, &sender, &MEDIA));
    assert_eq!(counts.polls.load(Relaxed), 0);
    assert_eq!(counts.reads.load(Relaxed), 0);
}
