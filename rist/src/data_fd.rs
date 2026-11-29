use crate::{Error, Result};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

/// Framing used by librist's file-descriptor transport.
#[derive(Debug, Clone, Copy, Default)]
pub enum DataFdFraming {
    /// Read and write the packet bytes directly.
    #[default]
    Raw,
    /// Use the platform's TUN packet framing.
    Tun,
}

impl DataFdFraming {
    pub(crate) fn flags(self) -> u32 {
        match self {
            Self::Raw => 0,
            Self::Tun => rist_sys::RIST_DATA_FD_FLAG_TUN,
        }
    }
}

/// Cumulative packet and byte counters for librist's descriptor I/O.
#[derive(Debug, Clone, Copy, Default)]
pub struct DataFdStats {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
}

pub(crate) fn nonblocking(fd: &OwnedFd) -> Result<RawFd> {
    let fd = fd.as_raw_fd();
    let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if status < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if status & libc::O_NONBLOCK == 0 {
        return Err(Error::Configuration(
            "librist data descriptors must operate in nonblocking mode".into(),
        ));
    }
    Ok(fd)
}

pub(crate) fn stats(ctx: *mut rist_sys::rist_ctx) -> Result<DataFdStats> {
    let mut statistics = rist_sys::rist_data_fd_stats::default();
    crate::ffi::check(
        unsafe { rist_sys::rist_data_fd_stats_get(ctx, &mut statistics) },
        "get descriptor statistics",
    )?;
    Ok(DataFdStats {
        tx_packets: statistics.tx_packets,
        tx_bytes: statistics.tx_bytes,
        rx_packets: statistics.rx_packets,
        rx_bytes: statistics.rx_bytes,
    })
}
