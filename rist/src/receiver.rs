use crate::peer::Peers;
use crate::{Error, PeerHandle, PeerInfo, Profile, ReceiverOptions, Result};
use std::ptr;
use std::time::Duration;

/// A received data block from a RIST stream.
pub struct DataBlock {
    payload: Vec<u8>,
    timestamp: u64,
    virtual_source_port: u16,
    virtual_destination_port: u16,
    flow_id: u32,
    sequence: u64,
    flags: u32,
}

impl DataBlock {
    /// Copy a librist-owned block into safe Rust storage and release it.
    pub(crate) unsafe fn copy_from_raw(mut inner: *mut rist_sys::rist_data_block) -> Self {
        debug_assert!(!inner.is_null());
        let block = unsafe { &*inner };
        let payload = if block.payload.is_null() || block.payload_len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(block.payload.cast::<u8>(), block.payload_len) }
                .to_vec()
        };
        let owned = Self {
            payload,
            timestamp: block.ts_ntp,
            virtual_source_port: block.virt_src_port,
            virtual_destination_port: block.virt_dst_port,
            flow_id: block.flow_id,
            sequence: block.seq,
            flags: block.flags,
        };
        unsafe {
            rist_sys::rist_receiver_data_block_free2(&mut inner);
        }
        owned
    }

    /// Get the payload data.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Get the NTP timestamp, with 32-bit seconds and a 32-bit fraction.
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Get the flow ID.
    pub fn flow_id(&self) -> u32 {
        self.flow_id
    }

    /// Get the virtual source port.
    pub fn virtual_source_port(&self) -> u16 {
        self.virtual_source_port
    }

    /// Get the virtual destination port.
    pub fn virtual_destination_port(&self) -> u16 {
        self.virtual_destination_port
    }

    /// Get the packet sequence reported by librist.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Get the packet flags reported by librist.
    pub fn flags(&self) -> u32 {
        self.flags
    }
}

/// RTCP format used for retransmission requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NackType {
    Range,
    Bitmask,
}

/// RIST receiver for receiving data streams.
pub struct Receiver {
    ctx: *mut rist_sys::rist_ctx,
    profile: rist_sys::rist_profile,
    started: bool,
    transport: crate::transport::TransportRegistration,
    peers: Peers,
    stats_callback: Option<crate::stats::StatsCallback>,
    connection_events: Option<crate::events::CallbackQueue<crate::ConnectionEvent>>,
    receiver_events: Option<crate::events::CallbackQueue<crate::ReceiverEvent>>,
    packets: Option<crate::events::CallbackQueue<DataBlock>>,
    admission: Option<Box<crate::events::AdmissionCallback>>,
    thread_callback: Option<Box<crate::events::ThreadCallback>>,
    out_of_band: crate::oob::OutOfBand,
    #[cfg(unix)]
    data_fd: Option<std::os::fd::OwnedFd>,
    #[cfg(unix)]
    notify_fd: Option<std::os::fd::OwnedFd>,
}

impl Receiver {
    /// Create a new RIST receiver with the specified profile.
    pub fn new(profile: Profile) -> Result<Self> {
        let mut ctx: *mut rist_sys::rist_ctx = ptr::null_mut();

        let ret =
            unsafe { rist_sys::rist_receiver_create(&mut ctx, profile.to_raw(), ptr::null_mut()) };

        if ret != 0 || ctx.is_null() {
            return Err(Error::ContextCreation);
        }

        Ok(Self {
            ctx,
            profile: profile.to_raw(),
            started: false,
            transport: Default::default(),
            peers: Peers::default(),
            stats_callback: None,
            connection_events: None,
            receiver_events: None,
            packets: None,
            admission: None,
            thread_callback: None,
            out_of_band: crate::oob::OutOfBand::default(),
            #[cfg(unix)]
            data_fd: None,
            #[cfg(unix)]
            notify_fd: None,
        })
    }

    /// Add a peer by URL (e.g., "rist://@:5000" for listening).
    pub fn add_peer(&mut self, url: &str) -> Result<()> {
        self.add_peer_with_options(url, &ReceiverOptions::default())
    }

    /// Add a peer by URL with custom receiver options.
    pub fn add_peer_with_options(&mut self, url: &str, options: &ReceiverOptions) -> Result<()> {
        self.create_peer_with_options(url, options).map(|_| ())
    }

    /// Create a peer and return its handle.
    pub fn create_peer(&mut self, url: &str) -> Result<PeerHandle> {
        self.create_peer_with_options(url, &ReceiverOptions::default())
    }

    /// Create a peer, applying the supplied options after parsing the URL.
    pub fn create_peer_with_options(
        &mut self,
        url: &str,
        options: &ReceiverOptions,
    ) -> Result<PeerHandle> {
        let mut config = crate::ffi::ParsedPeerConfig::parse(url)?;
        config.configure(|config| options.apply_to_peer_config(config))?;
        self.insert_peer(&config, options.fifo_size)
    }

    /// Create a peer from a previously parsed or edited librist configuration.
    pub fn create_configured_peer(
        &mut self,
        configuration: &crate::PeerConfiguration,
    ) -> Result<PeerHandle> {
        self.insert_peer(&configuration.0, None)
    }

    fn insert_peer(
        &mut self,
        config: &crate::ffi::ParsedPeerConfig,
        fifo_size: Option<u32>,
    ) -> Result<PeerHandle> {
        let profile =
            self.check_peer_address(config.settings(), crate::librist_versions().0.to_bytes())?;
        if let Some(size) = fifo_size {
            self.set_output_fifo_size(size)?;
        }
        // A pre-lock profile override takes effect in C even when opening
        // the peer subsequently fails.
        self.peers
            .insert_after(self.ctx, config, || self.profile = profile)
    }

    fn check_peer_address(
        &self,
        settings: &rist_sys::rist_peer_config,
        version: &[u8],
    ) -> Result<rist_sys::rist_profile> {
        let profile = crate::ffi::requested_peer_profile(settings).unwrap_or(self.profile);
        if self.peers.profile_locked() && profile != self.profile {
            // The native API rejects the override before creating a peer.
            return Ok(self.profile);
        }
        crate::ffi::validate_receiver_peer_address(settings, profile, version)?;
        Ok(profile)
    }

    pub fn remove_peer(&mut self, peer: PeerHandle) -> Result<()> {
        self.peers.remove(self.ctx, peer)
    }

    pub fn set_peer_weight(&mut self, peer: PeerHandle, weight: u32) -> Result<()> {
        self.peers.set_weight(self.ctx, peer, weight)
    }

    pub fn update_peer_secret(&mut self, peer: PeerHandle, secret: &str) -> Result<()> {
        self.peers.update_secret(peer, secret)
    }

    /// Enable an application-supplied SRP verifier on an existing librist
    /// authenticator peer before starting. Changes to the provider's
    /// credential generations are picked up by librist's periodic checks.
    /// If the peer is removed, librist tears down its child sessions before
    /// Rust drops the provider.
    #[cfg(unix)]
    pub fn set_peer_srp_verifier_provider(
        &mut self,
        peer: PeerHandle,
        provider: impl crate::SrpVerifierProvider,
    ) -> Result<()> {
        if self.transport.is_frozen() {
            return Err(Error::AlreadyStarted);
        }
        self.peers.set_srp_provider(peer, provider)
    }

    pub fn peer_info(&self, peer: PeerHandle) -> Result<PeerInfo> {
        self.peers.info(peer)
    }

    /// Read the configured peer's local RTCP canonical name.
    pub fn peer_cname(&self, peer: PeerHandle) -> Result<Option<std::ffi::CString>> {
        self.peers.cname(peer)
    }

    /// Subscribe before starting. Reports are dropped when the queue is full.
    pub fn subscribe_stats(
        &mut self,
        interval: Duration,
        queue_capacity: usize,
    ) -> Result<std::sync::mpsc::Receiver<crate::StatsReport>> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        let (callback, reports) = crate::stats::subscribe(self.ctx, interval, queue_capacity)?;
        self.stats_callback = Some(callback);
        Ok(reports)
    }

    /// Subscribe to connection events before starting. A full queue drops events.
    pub fn subscribe_connections(
        &mut self,
        queue_capacity: usize,
    ) -> Result<std::sync::mpsc::Receiver<crate::ConnectionEvent>> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        let (callback, events) = crate::events::subscribe_connections(self.ctx, queue_capacity)?;
        self.connection_events = Some(callback);
        Ok(events)
    }

    /// Subscribe to session timeouts and flow attributes before starting.
    pub fn subscribe_events(
        &mut self,
        queue_capacity: usize,
    ) -> Result<std::sync::mpsc::Receiver<crate::ReceiverEvent>> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        let (callback, events) = crate::events::subscribe_receiver(self.ctx, queue_capacity)?;
        self.receiver_events = Some(callback);
        Ok(events)
    }

    /// Subscribe to packets delivered by the librist callback. Use either
    /// this queue or the regular FIFO. A full queue drops packets.
    pub fn subscribe_packets(
        &mut self,
        queue_capacity: usize,
    ) -> Result<std::sync::mpsc::Receiver<DataBlock>> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        #[cfg(unix)]
        if self.data_fd.is_some() {
            return Err(Error::Configuration(
                "receiver is configured to deliver packets to a data descriptor".into(),
            ));
        }
        let (callback, packets) = crate::events::subscribe_packets(self.ctx, queue_capacity)?;
        self.packets = Some(callback);
        Ok(packets)
    }

    /// Install a synchronous incoming-peer admission handler before starting.
    pub fn set_peer_admission(
        &mut self,
        handler: impl Fn(crate::IncomingPeer<'_>) -> bool + Send + Sync + 'static,
    ) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        self.admission = Some(crate::events::set_admission(self.ctx, Box::new(handler))?);
        Ok(())
    }

    /// Install a synchronous callback on librist thread startup and shutdown.
    pub fn set_thread_callback(
        &mut self,
        callback: impl Fn(crate::ThreadEvent<'_>) + Send + Sync + 'static,
    ) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        self.thread_callback = Some(crate::events::set_thread_callback(self.ctx, callback)?);
        Ok(())
    }

    /// Enable the out-of-band queue before starting.
    pub fn enable_out_of_band(&mut self) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        self.out_of_band.enable(self.ctx)
    }

    pub fn read_out_of_band(&mut self) -> Result<Option<crate::OutOfBandPacket>> {
        self.out_of_band.read(self.ctx)
    }

    /// Enable out-of-band data and receive packets through a bounded queue.
    pub fn subscribe_out_of_band(
        &mut self,
        queue_capacity: usize,
    ) -> Result<std::sync::mpsc::Receiver<crate::OutOfBandPacket>> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        self.out_of_band.subscribe(self.ctx, queue_capacity)
    }

    pub fn send_out_of_band(&mut self, peer: PeerHandle, payload: &[u8]) -> Result<()> {
        self.out_of_band
            .write(self.ctx, self.peers.get(peer)?, payload)
    }

    /// Have librist write received packets directly to a nonblocking
    /// descriptor owned by the receiver.
    #[cfg(unix)]
    pub fn set_data_sink(
        &mut self,
        fd: std::os::fd::OwnedFd,
        framing: crate::DataFdFraming,
    ) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        if self.packets.is_some() {
            return Err(Error::Configuration(
                "receiver is configured to deliver packets to a callback queue".into(),
            ));
        }
        let raw = crate::data_fd::nonblocking(&fd)?;
        crate::ffi::check(
            unsafe { rist_sys::rist_receiver_data_fd_set(self.ctx, raw, framing.flags()) },
            "set receiver data descriptor",
        )?;
        self.data_fd = Some(fd);
        Ok(())
    }

    #[cfg(unix)]
    pub fn data_fd_stats(&self) -> Result<crate::DataFdStats> {
        crate::data_fd::stats(self.ctx)
    }

    /// Notify a nonblocking descriptor whenever the receiver FIFO is ready.
    /// Librist owns the write end until shutdown. Passing `None` disables it.
    #[cfg(unix)]
    pub fn set_notify_fd(&mut self, fd: Option<std::os::fd::OwnedFd>) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        let raw = match fd.as_ref() {
            Some(fd) => {
                let raw = crate::data_fd::nonblocking(fd)?;
                if raw == 0 {
                    return Err(Error::Configuration(
                        "descriptor zero disables notification".into(),
                    ));
                }
                raw
            }
            None => 0,
        };
        crate::ffi::check(
            unsafe { rist_sys::rist_receiver_data_notify_fd_set(self.ctx, raw) },
            "set receiver notification descriptor",
        )?;
        self.notify_fd = fd;
        Ok(())
    }

    /// Install context-owned datagram callbacks before starting.
    ///
    /// The callbacks remain available until a pre-start replacement or
    /// until librist has finished tearing down the context.
    #[cfg(unix)]
    pub fn set_datagram_transport(
        &mut self,
        transport: impl crate::DatagramTransport,
    ) -> Result<()> {
        self.transport.set(self.ctx, transport)
    }

    /// Restore librist's default UDP transport before starting.
    pub fn reset_transport(&mut self) -> Result<()> {
        self.transport.reset(self.ctx)
    }

    /// Set raw network I/O callbacks before starting. Passing `None`
    /// restores the default UDP transport.
    ///
    /// # Safety
    ///
    /// The callbacks must meet librist's socket, memory, and concurrency
    /// contracts. Callback state must remain valid until replacement,
    /// reset, or the completion of the context's destructor.
    pub unsafe fn set_transport(
        &mut self,
        transport: Option<&crate::TransportOperations>,
    ) -> Result<()> {
        unsafe { self.transport.set_raw(self.ctx, transport) }
    }

    pub fn set_nack_type(&mut self, nack: NackType) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        let nack = match nack {
            NackType::Range => rist_sys::rist_nack_type_RIST_NACK_RANGE,
            NackType::Bitmask => rist_sys::rist_nack_type_RIST_NACK_BITMASK,
        };
        crate::ffi::check(
            unsafe { rist_sys::rist_receiver_nack_type_set(self.ctx, nack) },
            "set NACK type",
        )
    }

    pub fn set_cbr_output(&mut self, enabled: bool) -> Result<()> {
        crate::ffi::check(
            unsafe { rist_sys::rist_receiver_set_cbr_output(self.ctx, enabled) },
            "set CBR output",
        )
    }

    /// Set the output FIFO ring size for every flow before starting the receiver.
    /// librist reserves one slot. The size must be a power of two from 1 to 65536.
    pub fn set_output_fifo_size(&mut self, size: u32) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        crate::options::set_receiver_output_fifo_size(self.ctx, size)
    }

    pub fn set_max_jitter(&mut self, duration: Duration) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        crate::ffi::check(
            unsafe { rist_sys::rist_jitter_max_set(self.ctx, crate::ffi::milliseconds(duration)?) },
            "set maximum jitter",
        )
    }

    pub fn set_recovery_rtt_multiplier(&mut self, multiplier: i32) -> Result<()> {
        crate::ffi::check(
            unsafe { rist_sys::rist_recovery_rtt_multiplier_set(self.ctx, multiplier) },
            "set recovery RTT multiplier",
        )
    }

    pub fn set_recovery_depth(&mut self, depth: u8) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        crate::ffi::check(
            unsafe { rist_sys::rist_recovery_depth_set(self.ctx, depth) },
            "set recovery depth",
        )
    }

    /// Start the receiver.
    pub fn start(&mut self) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }

        self.transport.freeze();
        self.peers.lock_profile();
        let ret = unsafe { rist_sys::rist_start(self.ctx) };

        if ret != 0 {
            return Err(Error::Start);
        }

        self.started = true;
        Ok(())
    }

    /// Read data with a timeout.
    ///
    /// Returns `Ok(None)` on timeout, `Ok(Some(data))` on success.
    pub fn read(&self, timeout: Duration) -> Result<Option<DataBlock>> {
        Ok(self.read_with_backlog(timeout)?.map(|(block, _)| block))
    }

    /// Read data with a timeout and return the number of blocks still queued
    /// for the returned block's flow.
    ///
    /// The count is a snapshot taken as the block is removed from the FIFO.
    /// Returns `Ok(None)` when the read times out.
    pub fn read_with_backlog(&self, timeout: Duration) -> Result<Option<(DataBlock, usize)>> {
        if !self.started {
            return Err(Error::NotStarted);
        }
        #[cfg(unix)]
        if self.data_fd.is_some() {
            return Err(Error::Configuration(
                "receiver is delivering packets to a data descriptor".into(),
            ));
        }

        let timeout_ms = crate::ffi::milliseconds(timeout)?;

        let mut block: *mut rist_sys::rist_data_block = ptr::null_mut();

        let ret = unsafe { rist_sys::rist_receiver_data_read2(self.ctx, &mut block, timeout_ms) };

        if ret < 0 {
            return Err(Error::Read);
        }

        if ret == 0 || block.is_null() {
            return Ok(None);
        }

        let remaining = ret as usize - 1;
        Ok(Some((
            unsafe { DataBlock::copy_from_raw(block) },
            remaining,
        )))
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        unsafe {
            rist_sys::rist_destroy(self.ctx);
        }
    }
}

// SAFETY: Receiver owns its context and librist contexts are thread-safe
unsafe impl Send for Receiver {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::ParsedPeerConfig;
    use std::net::UdpSocket;

    #[test]
    fn pinned_simple_address_guard_is_profile_and_version_specific() {
        let simple = Receiver::new(Profile::Simple).unwrap();
        let main = Receiver::new(Profile::Main).unwrap();
        for url in [
            "rist://@[::1]:5000",
            "rist://@[fe80::1%2]:5000",
            "rist://[::1]:5000",
        ] {
            let config = ParsedPeerConfig::parse(url).unwrap();
            let settings = config.settings();
            assert!(matches!(
                simple.check_peer_address(settings, b"v0.2.20"),
                Err(Error::Configuration(_))
            ));
            assert!(main.check_peer_address(settings, b"v0.2.20").is_ok());
            assert!(simple.check_peer_address(settings, b"v0.2.21").is_ok());
        }
        let configuration = ParsedPeerConfig::parse("rist://@localhost:5000").unwrap();
        assert!(simple
            .check_peer_address(configuration.settings(), b"v0.2.20")
            .is_ok());
        let mut typed = *configuration.settings();
        typed.address_family = 2;
        assert!(matches!(
            simple.check_peer_address(&typed, b"0.2.20"),
            Err(Error::Configuration(_))
        ));
    }

    #[test]
    fn pinned_simple_receive_entry_points_check_addresses_before_peer_creation() {
        if !matches!(
            crate::librist_versions().0.to_bytes(),
            b"v0.2.20" | b"0.2.20"
        ) {
            return;
        }
        // Even with the guard missing, the odd port is refused before C
        // attempts to open the RTCP socket.
        let url = "rist://@[::1]:5001?profile=0";
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        assert!(matches!(
            receiver.add_peer(url),
            Err(Error::Configuration(_))
        ));
        let config = crate::PeerConfiguration::parse(url).unwrap();
        assert!(matches!(
            receiver.create_configured_peer(&config),
            Err(Error::Configuration(_))
        ));
        assert_eq!(receiver.profile, Profile::Main.to_raw());
        #[cfg(feature = "tokio")]
        assert!(matches!(
            crate::tokio::AsyncReceiver::bind(Profile::Main, url),
            Err(Error::Configuration(_))
        ));
    }

    #[test]
    fn failed_ordinary_peer_creation_retains_the_pre_lock_c_profile_override() {
        if !matches!(
            crate::librist_versions().0.to_bytes(),
            b"v0.2.20" | b"0.2.20"
        ) {
            return;
        }
        let reserved = UdpSocket::bind("127.0.0.1:0").unwrap();
        let odd = reserved.local_addr().unwrap().port() | 1;
        drop(reserved);
        let mut receiver = Receiver::new(Profile::Main).unwrap();
        // The native Simple even-port check fails before it creates RTCP.
        assert!(matches!(
            receiver.add_peer(&format!("rist://@127.0.0.1:{odd}?profile=0")),
            Err(Error::PeerCreation(_))
        ));
        assert_eq!(receiver.profile, Profile::Simple.to_raw());
        assert!(!receiver.peers.profile_locked());
        let ipv6 = ParsedPeerConfig::parse("rist://@[::1]:5000").unwrap();
        assert!(matches!(
            receiver.check_peer_address(ipv6.settings(), b"v0.2.20"),
            Err(Error::Configuration(_))
        ));

        receiver.add_peer("rist://@127.0.0.1:0?profile=1").unwrap();
        assert_eq!(receiver.profile, Profile::Main.to_raw());
        assert!(receiver.peers.profile_locked());
        assert!(matches!(
            receiver.add_peer("rist://@127.0.0.1:0?profile=0"),
            Err(Error::PeerCreation(_))
        ));
        assert_eq!(receiver.profile, Profile::Main.to_raw());
    }
}
