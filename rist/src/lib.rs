//! Safe Rust bindings for librist (RIST protocol).
//!
//! RIST (Reliable Internet Stream Transport) is a protocol for reliable
//! video streaming over lossy networks with low latency.
//!
//! # Example
//!
//! ```no_run
//! use rist::{Receiver, Profile};
//! use std::time::Duration;
//!
//! let mut receiver = Receiver::new(Profile::Main)?;
//! receiver.add_peer("rist://@:5000")?;
//! receiver.start()?;
//!
//! loop {
//!     if let Some(data) = receiver.read(Duration::from_millis(100))? {
//!         // Process received data
//!     }
//! }
//! # Ok::<(), rist::Error>(())
//! ```

#[cfg(unix)]
mod data_fd;
mod error;
mod events;
mod ffi;
mod logging;
mod oob;
mod options;
mod peer;
mod profile;
mod receiver;
mod sender;
mod srp;
pub mod stats;
mod transport;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tun;

#[cfg(feature = "tokio")]
pub mod tokio;

#[cfg(feature = "pure-rust")]
pub mod pure;

#[cfg(unix)]
pub use data_fd::{DataFdFraming, DataFdStats};
pub use error::Error;
pub use events::{ConnectionEvent, ConnectionStatus, IncomingPeer, ReceiverEvent, ThreadEvent};
pub use logging::{set_logging, LogLevel};
pub use oob::OutOfBandPacket;
pub use options::{parse_udp_url, ReceiverOptions, RecoveryMode, SenderOptions, UdpConfiguration};
pub use peer::{PeerConfiguration, PeerHandle, PeerInfo, PeerSettings};
pub use profile::Profile;
pub use receiver::{DataBlock, NackType, Receiver};
pub use rist_sys::rist_transport_ops as TransportOperations;
pub use sender::{SendMetadata, Sender};
#[cfg(unix)]
pub use srp::{SrpVerifier, SrpVerifierGroup, SrpVerifierHashVersion, SrpVerifierProvider};
pub use stats::{
    ReceiverPeerStats, ReceiverStats, SenderFlowStats, SenderStats, StatsReport, StatsSnapshot,
};
#[cfg(unix)]
pub use transport::{
    DatagramReceiveBuffer, DatagramTransport, SystemDatagramTransport, TransportPollFd,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use tun::TunDevice;

pub type Result<T> = std::result::Result<T, Error>;

/// Generate a stream identifier with the reserved retransmission bit clear.
pub fn generate_flow_id() -> u32 {
    unsafe { rist_sys::rist_flow_id_create() }
}

/// Return the linked C library version and API version.
pub fn librist_versions() -> (&'static std::ffi::CStr, &'static std::ffi::CStr) {
    // Librist returns static, nul-terminated C strings for these values.
    unsafe {
        (
            std::ffi::CStr::from_ptr(rist_sys::librist_version()),
            std::ffi::CStr::from_ptr(rist_sys::librist_api_version()),
        )
    }
}

#[cfg(test)]
pub(crate) static TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn next_test_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|socket| socket.local_addr())
        .map(|addr| addr.port())
        .expect("failed to allocate test UDP port")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_receiver_create() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let result = Receiver::new(Profile::Main);
        assert!(result.is_ok());
    }

    #[test]
    fn test_sender_create() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let result = Sender::new(Profile::Main);
        assert!(result.is_ok());
    }

    #[test]
    fn test_receiver_add_peer() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let url = format!("rist://@:{}", crate::next_test_port());
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        let result = receiver.add_peer(&url);
        assert!(result.is_ok());
    }

    #[test]
    fn test_receiver_add_peer_rejects_invalid_fifo_size() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let url = format!("rist://@:{}", crate::next_test_port());
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        let options = ReceiverOptions::new().fifo_size(3);
        let result = receiver.add_peer_with_options(&url, &options);
        assert!(result.is_err());
    }

    #[test]
    fn test_sender_add_peer() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let url = format!("rist://127.0.0.1:{}", crate::next_test_port());
        let mut sender = Sender::new(Profile::Main).unwrap();
        let result = sender.add_peer(&url);
        assert!(result.is_ok());
    }

    #[test]
    fn test_set_logging() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        set_logging(LogLevel::Warn).unwrap();
        set_logging(LogLevel::Disable).unwrap();
    }

    #[test]
    fn test_receiver_start() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let url = format!("rist://@:{}", crate::next_test_port());
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        receiver.add_peer(&url).unwrap();
        let result = receiver.start();
        assert!(result.is_ok());
    }

    #[test]
    fn test_sender_start() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let url = format!("rist://127.0.0.1:{}", crate::next_test_port());
        let mut sender = Sender::new(Profile::Main).unwrap();
        sender.add_peer(&url).unwrap();
        let result = sender.start();
        assert!(result.is_ok());
    }

    #[test]
    fn test_receiver_read_timeout() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let url = format!("rist://@:{}", crate::next_test_port());
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        receiver.add_peer(&url).unwrap();
        receiver.start().unwrap();

        // Should timeout since nothing is sending
        let result = receiver.read(Duration::from_millis(100));
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn test_sync_roundtrip() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let port = crate::next_test_port();
        let receiver_url = format!("rist://@:{port}");
        let sender_url = format!("rist://127.0.0.1:{port}");
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        receiver.add_peer(&receiver_url).unwrap();
        receiver.start().unwrap();

        let mut sender = Sender::new(Profile::Main).unwrap();
        sender.add_peer(&sender_url).unwrap();
        sender.start().unwrap();

        // Send test data
        let test_data = [0x47u8; 1316];
        let total_packets = 50;

        for _ in 0..total_packets {
            let sent = sender.send(&test_data).unwrap();
            assert_eq!(sent, 1316);
        }

        // Give packets time to arrive
        thread::sleep(Duration::from_millis(100));

        // Receive packets
        let mut received_count = 0;
        for _ in 0..total_packets {
            if let Ok(Some(data)) = receiver.read(Duration::from_millis(100)) {
                assert_eq!(data.payload().len(), 1316);
                assert_eq!(data.payload()[0], 0x47);
                received_count += 1;
            }
        }

        assert!(received_count > 0, "expected to receive some packets");
    }

    #[test]
    fn test_sender_empty_url() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let mut sender = Sender::new(Profile::Main).unwrap();
        let result = sender.add_peer("");
        assert!(result.is_err());
    }

    #[test]
    fn configured_peer_handles_cannot_cross_contexts_or_survive_removal() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let url = format!("rist://127.0.0.1:{}", crate::next_test_port());
        let mut sender = Sender::new(Profile::Main).unwrap();
        let mut unrelated = Sender::new(Profile::Main).unwrap();
        let peer = sender.create_peer(&url).unwrap();
        assert!(sender.peer_info(peer).unwrap().socket >= 0);
        assert!(matches!(
            unrelated.remove_peer(peer),
            Err(Error::UnknownPeer)
        ));
        sender.set_peer_weight(peer, 3).unwrap();
        sender.remove_peer(peer).unwrap();
        assert!(matches!(sender.peer_info(peer), Err(Error::UnknownPeer)));
    }

    #[test]
    fn librist_peer_configuration_updates_are_transactional() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let url = format!("rist://127.0.0.1:{}?buffer=75", crate::next_test_port());
        let mut configuration = PeerConfiguration::parse(&url).unwrap();
        assert_eq!(configuration.settings().recovery_length_max, 75);
        configuration
            .update(|settings| settings.weight = 4)
            .unwrap();
        let invalid = configuration.update(|settings| {
            settings.weight = 6;
            settings.miface.fill(1);
        });
        assert!(matches!(invalid, Err(Error::Configuration(_))));
        assert_eq!(configuration.settings().weight, 4);
        let mut sender = Sender::new(Profile::Main).unwrap();
        let handle = sender.create_configured_peer(&configuration).unwrap();
        assert!(sender.peer_info(handle).is_ok());

        let udp = parse_udp_url("udp://127.0.0.1:5000?cbr-output=1").unwrap();
        assert_eq!(udp.cbr_output_set, 1);
        assert_eq!(udp.cbr_output, 1);
    }

    #[test]
    fn librist_thread_events_cover_startup_and_shutdown() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let created = Arc::new(AtomicUsize::new(0));
        let destroyed = Arc::new(AtomicUsize::new(0));
        let mut sender = Sender::new(Profile::Main).unwrap();
        sender
            .add_peer(&format!("rist://127.0.0.1:{}", crate::next_test_port()))
            .unwrap();
        let notify_created = Arc::clone(&created);
        let notify_destroyed = Arc::clone(&destroyed);
        sender
            .set_thread_callback(move |event| {
                assert!(!event.native_handle().is_null());
                let counter = if event.created {
                    &notify_created
                } else {
                    &notify_destroyed
                };
                counter.fetch_add(1, Ordering::Relaxed);
            })
            .unwrap();
        sender.start().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while created.load(Ordering::Relaxed) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "thread did not report startup"
            );
            std::thread::yield_now();
        }
        drop(sender);
        assert_eq!(
            created.load(Ordering::Relaxed),
            destroyed.load(Ordering::Relaxed)
        );
    }

    #[test]
    fn sync_metadata_stats_and_out_of_band() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let port = crate::next_test_port();
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        let listener = receiver
            .create_peer(&format!("rist://@:{port}?buffer=40"))
            .unwrap();
        receiver.enable_out_of_band().unwrap();
        let admitted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let admitted_by_handler = admitted.clone();
        receiver
            .set_peer_admission(move |peer| {
                let loopback = peer.remote_ip.to_bytes() == b"127.0.0.1";
                admitted_by_handler.store(loopback, std::sync::atomic::Ordering::Relaxed);
                loopback
            })
            .unwrap();
        let packets = receiver.subscribe_packets(8).unwrap();
        let reports = receiver
            .subscribe_stats(Duration::from_millis(50), 32)
            .unwrap();
        receiver.start().unwrap();

        assert_eq!(generate_flow_id() & 1, 0);
        let mut sender = Sender::with_flow_id(Profile::Main, 54).unwrap();
        let peer = sender
            .create_peer(&format!("rist://127.0.0.1:{port}?cname=media-source"))
            .unwrap();
        let flow_stats = sender
            .subscribe_flow_stats(Duration::from_millis(50), 8)
            .unwrap();
        let replies = sender.subscribe_out_of_band(4).unwrap();
        assert_eq!(sender.flow_id().unwrap(), 54);
        sender.start().unwrap();
        assert_eq!(
            sender.peer_cname(peer).unwrap().unwrap().as_bytes(),
            b"media-source"
        );

        let payload = [0x47; 188];
        let mut received = None;
        for sequence in 10..45 {
            sender
                .send_with_metadata(
                    &payload,
                    SendMetadata {
                        virtual_source_port: 6100,
                        virtual_destination_port: 6200,
                        sequence: Some(sequence),
                        ..SendMetadata::default()
                    },
                )
                .unwrap();
            received = packets.recv_timeout(Duration::from_millis(20)).ok();
            if received.is_some() {
                break;
            }
        }
        let received = received.expect("librist delivered a Main data block");
        assert!(admitted.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(received.payload(), &payload);
        assert_eq!(received.flow_id(), 54);
        assert!((10..45).contains(&received.sequence()));
        assert_eq!(received.virtual_source_port(), 6100);
        assert_eq!(received.virtual_destination_port(), 6200);
        assert_ne!(received.timestamp(), 0);

        let report = reports.recv_timeout(Duration::from_secs(2)).unwrap();
        let StatsSnapshot::ReceiverFlow(stats) = report.snapshot else {
            panic!("unexpected report kind");
        };
        assert_eq!(stats.flow_id, 54);
        assert_eq!(stats.seq_bits, 16);
        assert_eq!(stats.peers.len(), stats.peer_count as usize);
        assert!(!stats.peers.is_empty());
        assert!(!report.json.is_empty());
        let report = flow_stats.recv_timeout(Duration::from_secs(2)).unwrap();
        let json = std::str::from_utf8(&report.json).unwrap();
        assert!(json.contains("\"sender-stats\"") && json.contains("\"incoming_queue\""));

        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            sender.send_out_of_band(peer, b"side channel").unwrap();
            if let Some(packet) = receiver.read_out_of_band().unwrap() {
                assert_eq!(packet.payload, b"side channel");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "out-of-band data did not arrive"
            );
            thread::sleep(Duration::from_millis(10));
        }
        receiver.send_out_of_band(listener, b"reply").unwrap();
        let reply = replies.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(reply.payload, b"reply");
        assert_eq!(reply.peer_id, Some(sender.peer_info(peer).unwrap().id));
    }

    #[cfg(unix)]
    #[test]
    fn sync_data_descriptors_forward_datagrams_and_report_bytes() {
        use std::os::unix::net::UnixDatagram;

        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let port = crate::next_test_port();
        let (source, source_fd) = UnixDatagram::pair().unwrap();
        let (sink_fd, sink) = UnixDatagram::pair().unwrap();
        source_fd.set_nonblocking(true).unwrap();
        sink_fd.set_nonblocking(true).unwrap();
        sink.set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        receiver
            .add_peer(&format!("rist://@:{port}?buffer=40"))
            .unwrap();
        receiver
            .set_data_sink(sink_fd.into(), DataFdFraming::Raw)
            .unwrap();
        receiver.start().unwrap();

        let mut sender = Sender::new(Profile::Main).unwrap();
        sender
            .add_peer(&format!("rist://127.0.0.1:{port}"))
            .unwrap();
        sender
            .set_data_source(source_fd.into(), 1024, DataFdFraming::Raw)
            .unwrap();
        sender.start().unwrap();

        let payload = b"descriptor packet";
        let mut buf = [0; 1024];
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            source.send(payload).unwrap();
            match sink.recv(&mut buf) {
                Ok(len) => {
                    assert_eq!(&buf[..len], payload);
                    break;
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("sink descriptor failed: {error}"),
            }
            assert!(
                std::time::Instant::now() < deadline,
                "data descriptor timed out"
            );
        }
        let sender_stats = sender.data_fd_stats().unwrap();
        assert!(sender_stats.tx_packets > 0 && sender_stats.tx_bytes >= payload.len() as u64);
        let receiver_stats = receiver.data_fd_stats().unwrap();
        assert!(receiver_stats.rx_packets > 0 && receiver_stats.rx_bytes >= payload.len() as u64);
    }

    #[test]
    fn test_send_with_flow_id() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        let port = crate::next_test_port();
        let receiver_url = format!("rist://@:{port}");
        let sender_url = format!("rist://127.0.0.1:{port}");
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        receiver.add_peer(&receiver_url).unwrap();
        receiver.start().unwrap();

        let mut sender = Sender::new(Profile::Main).unwrap();
        sender.add_peer(&sender_url).unwrap();
        sender.start().unwrap();

        // Send with specific flow ID
        let test_data = [0x47u8; 1316];
        sender.send_with_flow_id(&test_data, 42).unwrap();

        thread::sleep(Duration::from_millis(100));

        // Try to receive
        if let Ok(Some(data)) = receiver.read(Duration::from_millis(100)) {
            assert_eq!(data.payload().len(), 1316);
        }
    }

    #[test]
    fn test_profiles() {
        let _guard = crate::TEST_MUTEX.lock().unwrap();
        // Test all profiles can be used
        for profile in [Profile::Simple, Profile::Main, Profile::Advanced] {
            let result = Receiver::new(profile);
            assert!(result.is_ok());
        }
    }
}
