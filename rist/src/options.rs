//! Configuration options for RIST senders and receivers.

use std::time::Duration;

/// Settings for a UDP input or output URL used by librist tools.
pub use rist_sys::rist_udp_config as UdpConfiguration;

/// Parse a UDP input or output URL using the linked librist parser.
pub fn parse_udp_url(url: &str) -> crate::Result<UdpConfiguration> {
    let input = std::ffi::CString::new(url)?;
    let mut configuration = std::ptr::null_mut();
    let code = unsafe { rist_sys::rist_parse_udp_address2(input.as_ptr(), &mut configuration) };
    let result = if code == 0 && !configuration.is_null() {
        Ok(unsafe { *configuration })
    } else {
        Err(crate::Error::UrlParse(
            url.split('?').next().unwrap_or_default().into(),
        ))
    };
    unsafe { rist_sys::rist_udp_config_free2(&mut configuration) };
    result
}

fn milliseconds(duration: Duration) -> crate::Result<u32> {
    duration
        .as_millis()
        .try_into()
        .map_err(|_| crate::Error::TimeoutOverflow)
}

pub(crate) fn set_receiver_output_fifo_size(
    ctx: *mut rist_sys::rist_ctx,
    size: u32,
) -> crate::Result<()> {
    if size > 65_536 || !size.is_power_of_two() {
        return Err(crate::Error::Configuration(
            "receiver FIFO size must be a power of two between 1 and 65536".to_owned(),
        ));
    }
    crate::ffi::check(
        unsafe { rist_sys::rist_receiver_set_output_fifo_size(ctx, size) },
        "set receiver output FIFO size",
    )
}

/// Recovery mode for packet loss recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecoveryMode {
    /// Recovery is disabled.
    Disabled,
    /// Time-based recovery (default).
    #[default]
    Time,
}

impl RecoveryMode {
    #[allow(dead_code)]
    pub(crate) fn to_raw(self) -> rist_sys::rist_recovery_mode {
        match self {
            RecoveryMode::Disabled => rist_sys::rist_recovery_mode_RIST_RECOVERY_MODE_DISABLED,
            RecoveryMode::Time => rist_sys::rist_recovery_mode_RIST_RECOVERY_MODE_TIME,
        }
    }
}

/// Options for configuring a RIST receiver.
#[derive(Debug, Clone, Default)]
pub struct ReceiverOptions {
    /// Recovery mode for packet loss.
    pub recovery_mode: Option<RecoveryMode>,
    /// Maximum bitrate for recovery (kbps).
    pub recovery_maxbitrate: Option<u32>,
    /// Minimum recovery buffer length.
    pub recovery_length_min: Option<Duration>,
    /// Maximum recovery buffer length.
    pub recovery_length_max: Option<Duration>,
    /// Reorder delay (milliseconds).
    pub recovery_reorder_buffer: Option<u32>,
    /// Minimum RTT for recovery.
    pub recovery_rtt_min: Option<Duration>,
    /// Maximum RTT for recovery.
    pub recovery_rtt_max: Option<Duration>,
    /// Output FIFO size (a nonzero power of two, in packets).
    pub fifo_size: Option<u32>,
}

impl ReceiverOptions {
    /// Create new receiver options with defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the recovery mode.
    pub fn recovery_mode(mut self, mode: RecoveryMode) -> Self {
        self.recovery_mode = Some(mode);
        self
    }

    /// Set maximum recovery bitrate in kbps.
    pub fn recovery_maxbitrate(mut self, bitrate: u32) -> Self {
        self.recovery_maxbitrate = Some(bitrate);
        self
    }

    /// Set minimum recovery buffer length.
    pub fn recovery_length_min(mut self, duration: Duration) -> Self {
        self.recovery_length_min = Some(duration);
        self
    }

    /// Set maximum recovery buffer length.
    pub fn recovery_length_max(mut self, duration: Duration) -> Self {
        self.recovery_length_max = Some(duration);
        self
    }

    /// Set FIFO buffer size.
    pub fn fifo_size(mut self, size: u32) -> Self {
        self.fifo_size = Some(size);
        self
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn apply_to_receiver_ctx(&self, ctx: *mut rist_sys::rist_ctx) -> crate::Result<()> {
        if let Some(size) = self.fifo_size {
            set_receiver_output_fifo_size(ctx, size)?;
        }
        Ok(())
    }

    pub(crate) fn apply_to_peer_config(
        &self,
        config: &mut rist_sys::rist_peer_config,
    ) -> crate::Result<()> {
        if let Some(mode) = self.recovery_mode {
            config.recovery_mode = mode.to_raw();
        }
        if let Some(bitrate) = self.recovery_maxbitrate {
            config.recovery_maxbitrate = bitrate;
        }
        if let Some(duration) = self.recovery_length_min {
            config.recovery_length_min = milliseconds(duration)?;
        }
        if let Some(duration) = self.recovery_length_max {
            config.recovery_length_max = milliseconds(duration)?;
        }
        if let Some(buffer) = self.recovery_reorder_buffer {
            config.recovery_reorder_buffer = buffer;
        }
        if let Some(duration) = self.recovery_rtt_min {
            config.recovery_rtt_min = milliseconds(duration)?;
        }
        if let Some(duration) = self.recovery_rtt_max {
            config.recovery_rtt_max = milliseconds(duration)?;
        }
        Ok(())
    }
}

/// Options for configuring a RIST sender.
#[derive(Debug, Clone, Default)]
pub struct SenderOptions {
    /// Recovery mode for packet loss.
    pub recovery_mode: Option<RecoveryMode>,
    /// Maximum bitrate for recovery (kbps).
    pub recovery_maxbitrate: Option<u32>,
    /// Minimum recovery buffer length.
    pub recovery_length_min: Option<Duration>,
    /// Maximum recovery buffer length.
    pub recovery_length_max: Option<Duration>,
}

impl SenderOptions {
    /// Create new sender options with defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the recovery mode.
    pub fn recovery_mode(mut self, mode: RecoveryMode) -> Self {
        self.recovery_mode = Some(mode);
        self
    }

    /// Set maximum recovery bitrate in kbps.
    pub fn recovery_maxbitrate(mut self, bitrate: u32) -> Self {
        self.recovery_maxbitrate = Some(bitrate);
        self
    }

    /// Set minimum recovery buffer length.
    pub fn recovery_length_min(mut self, duration: Duration) -> Self {
        self.recovery_length_min = Some(duration);
        self
    }

    /// Set maximum recovery buffer length.
    pub fn recovery_length_max(mut self, duration: Duration) -> Self {
        self.recovery_length_max = Some(duration);
        self
    }

    pub(crate) fn apply_to_peer_config(
        &self,
        config: &mut rist_sys::rist_peer_config,
    ) -> crate::Result<()> {
        if let Some(mode) = self.recovery_mode {
            config.recovery_mode = mode.to_raw();
        }
        if let Some(bitrate) = self.recovery_maxbitrate {
            config.recovery_maxbitrate = bitrate;
        }
        if let Some(duration) = self.recovery_length_min {
            config.recovery_length_min = milliseconds(duration)?;
        }
        if let Some(duration) = self.recovery_length_max {
            config.recovery_length_max = milliseconds(duration)?;
        }
        Ok(())
    }
}
