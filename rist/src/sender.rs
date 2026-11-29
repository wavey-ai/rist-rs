use crate::peer::Peers;
use crate::{Error, PeerHandle, PeerInfo, Profile, Result, SenderOptions};
use std::ptr;
use std::time::Duration;

/// Metadata supplied alongside an outgoing payload.
#[derive(Debug, Clone, Copy, Default)]
pub struct SendMetadata {
    /// NTP wire timestamp. Zero uses the current time.
    pub timestamp: u64,
    pub virtual_source_port: u16,
    pub virtual_destination_port: u16,
    /// Caller-assigned RTP sequence. Split mode requires automatic sequences.
    pub sequence: Option<u16>,
}

/// RIST sender for sending data streams.
pub struct Sender {
    ctx: *mut rist_sys::rist_ctx,
    started: bool,
    transport: crate::transport::TransportRegistration,
    peers: Peers,
    stats_callback: Option<crate::stats::StatsCallback>,
    flow_stats_callback: Option<crate::stats::SenderFlowStatsCallback>,
    connection_events: Option<crate::events::CallbackQueue<crate::ConnectionEvent>>,
    admission: Option<Box<crate::events::AdmissionCallback>>,
    thread_callback: Option<Box<crate::events::ThreadCallback>>,
    out_of_band: crate::oob::OutOfBand,
    #[cfg(unix)]
    data_fd: Option<std::os::fd::OwnedFd>,
}

impl Sender {
    /// Create a new RIST sender with the specified profile.
    pub fn new(profile: Profile) -> Result<Self> {
        Self::with_flow_id(profile, 0)
    }

    /// Create a sender with a specific flow ID. Zero lets librist assign one.
    pub fn with_flow_id(profile: Profile, flow_id: u32) -> Result<Self> {
        let mut ctx: *mut rist_sys::rist_ctx = ptr::null_mut();

        let ret = unsafe {
            rist_sys::rist_sender_create(&mut ctx, profile.to_raw(), flow_id, ptr::null_mut())
        };

        if ret != 0 || ctx.is_null() {
            return Err(Error::ContextCreation);
        }

        Ok(Self {
            ctx,
            started: false,
            transport: Default::default(),
            peers: Peers::default(),
            stats_callback: None,
            flow_stats_callback: None,
            connection_events: None,
            admission: None,
            thread_callback: None,
            out_of_band: crate::oob::OutOfBand::default(),
            #[cfg(unix)]
            data_fd: None,
        })
    }

    /// Add a peer by URL (e.g., "rist://192.168.1.1:5000").
    pub fn add_peer(&mut self, url: &str) -> Result<()> {
        self.add_peer_with_options(url, &SenderOptions::default())
    }

    /// Add a peer by URL with custom sender options.
    pub fn add_peer_with_options(&mut self, url: &str, options: &SenderOptions) -> Result<()> {
        self.create_peer_with_options(url, options).map(|_| ())
    }

    /// Create a peer and return its handle.
    pub fn create_peer(&mut self, url: &str) -> Result<PeerHandle> {
        self.create_peer_with_options(url, &SenderOptions::default())
    }

    /// Create a peer, applying the supplied options after parsing the URL.
    pub fn create_peer_with_options(
        &mut self,
        url: &str,
        options: &SenderOptions,
    ) -> Result<PeerHandle> {
        let mut config = crate::ffi::ParsedPeerConfig::parse(url)?;
        config.configure(|config| options.apply_to_peer_config(config))?;
        self.peers.insert(self.ctx, &config)
    }

    /// Create a peer from a previously parsed or edited librist configuration.
    pub fn create_configured_peer(
        &mut self,
        configuration: &crate::PeerConfiguration,
    ) -> Result<PeerHandle> {
        self.peers.insert(self.ctx, &configuration.0)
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

    /// Subscribe to aggregate JSON before starting. Reports are dropped when
    /// the queue is full. The last configured stats interval applies to both
    /// aggregate and per-peer reports.
    pub fn subscribe_flow_stats(
        &mut self,
        interval: Duration,
        queue_capacity: usize,
    ) -> Result<std::sync::mpsc::Receiver<crate::SenderFlowStats>> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        let (callback, reports) =
            crate::stats::subscribe_sender_flow(self.ctx, interval, queue_capacity)?;
        self.flow_stats_callback = Some(callback);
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

    /// Configure librist to send packets read from a nonblocking descriptor.
    /// The sender owns the descriptor until librist shuts down.
    #[cfg(unix)]
    pub fn set_data_source(
        &mut self,
        fd: std::os::fd::OwnedFd,
        max_packet_size: usize,
        framing: crate::DataFdFraming,
    ) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        if !(1..=9968).contains(&max_packet_size) {
            return Err(Error::Configuration(
                "data source packet size must be between 1 and 9968 bytes".into(),
            ));
        }
        let raw = crate::data_fd::nonblocking(&fd)?;
        crate::ffi::check(
            unsafe {
                rist_sys::rist_sender_data_fd_set(self.ctx, raw, max_packet_size, framing.flags())
            },
            "set sender data descriptor",
        )?;
        self.data_fd = Some(fd);
        Ok(())
    }

    #[cfg(unix)]
    pub fn data_fd_stats(&self) -> Result<crate::DataFdStats> {
        crate::data_fd::stats(self.ctx)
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

    pub fn flow_id(&self) -> Result<u32> {
        let mut flow_id = 0;
        crate::ffi::check(
            unsafe { rist_sys::rist_sender_flow_id_get(self.ctx, &mut flow_id) },
            "get sender flow ID",
        )?;
        Ok(flow_id)
    }

    /// Set the flow ID before starting the sender. Librist clears its low bit.
    pub fn set_flow_id(&mut self, flow_id: u32) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        crate::ffi::check(
            unsafe { rist_sys::rist_sender_flow_id_set(self.ctx, flow_id) },
            "set sender flow ID",
        )
    }

    pub fn null_packet_suppression(&self) -> Result<bool> {
        let mut enabled = false;
        crate::ffi::check(
            unsafe { rist_sys::rist_sender_npd_get(self.ctx, &mut enabled) },
            "get null-packet suppression",
        )?;
        Ok(enabled)
    }

    /// Set MPEG-TS null-packet suppression before starting the sender.
    pub fn set_null_packet_suppression(&mut self, enabled: bool) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        let status = unsafe {
            if enabled {
                rist_sys::rist_sender_npd_enable(self.ctx)
            } else {
                rist_sys::rist_sender_npd_disable(self.ctx)
            }
        };
        crate::ffi::check(status, "set null-packet suppression")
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

    pub fn set_recovery_depth(&mut self, depth: u8) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }
        crate::ffi::check(
            unsafe { rist_sys::rist_recovery_depth_set(self.ctx, depth) },
            "set recovery depth",
        )
    }

    /// Start the sender.
    pub fn start(&mut self) -> Result<()> {
        if self.started {
            return Err(Error::AlreadyStarted);
        }

        self.transport.freeze();
        let ret = unsafe { rist_sys::rist_start(self.ctx) };

        if ret != 0 {
            return Err(Error::Start);
        }

        self.started = true;
        Ok(())
    }

    /// Send data.
    ///
    /// Returns the number of bytes written on success.
    pub fn send(&self, data: &[u8]) -> Result<usize> {
        self.send_with_metadata(data, SendMetadata::default())
    }

    /// Send data with a flow ID field. Librist 0.2.20 uses the context's flow
    /// ID on the wire. Use `with_flow_id` or `set_flow_id` to set that ID.
    pub fn send_with_flow_id(&self, data: &[u8], flow_id: u32) -> Result<usize> {
        self.send_block(data, SendMetadata::default(), flow_id)
    }

    pub fn send_with_metadata(&self, data: &[u8], metadata: SendMetadata) -> Result<usize> {
        self.send_block(data, metadata, 0)
    }

    fn send_block(&self, data: &[u8], metadata: SendMetadata, flow_id: u32) -> Result<usize> {
        if !self.started {
            return Err(Error::NotStarted);
        }
        #[cfg(unix)]
        if self.data_fd.is_some() {
            return Err(Error::Configuration(
                "sender is taking packets from a data descriptor".into(),
            ));
        }

        let block = rist_sys::rist_data_block {
            payload: data.as_ptr() as *const _,
            payload_len: data.len(),
            ts_ntp: metadata.timestamp,
            flow_id,
            flags: metadata.sequence.map_or(0, |_| {
                rist_sys::rist_data_block_sender_flags_RIST_DATA_FLAGS_USE_SEQ
            }),
            seq: u64::from(metadata.sequence.unwrap_or_default()),
            virt_src_port: metadata.virtual_source_port,
            virt_dst_port: metadata.virtual_destination_port,
            peer: ptr::null_mut(),
            ref_: ptr::null_mut(),
        };

        let ret = unsafe { rist_sys::rist_sender_data_write(self.ctx, &block) };

        if ret < 0 {
            return Err(Error::Send);
        }

        Ok(ret as usize)
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        unsafe {
            rist_sys::rist_destroy(self.ctx);
        }
    }
}

// SAFETY: Sender owns its context and librist contexts are thread-safe
unsafe impl Send for Sender {}
