use crate::{Error, Result};
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr;

/// A TUN device using librist's platform framing. The descriptor operates
/// in nonblocking mode and can be moved into a sender or receiver.
pub struct TunDevice {
    fd: OwnedFd,
    name: CString,
}

impl TunDevice {
    /// Open a TUN device. An absent name lets the OS choose one.
    pub fn open(requested_name: Option<&str>) -> Result<Self> {
        if requested_name.is_some_and(|name| name.len() >= libc::IFNAMSIZ) {
            return Err(Error::Configuration("TUN device name is too long".into()));
        }
        let requested_name = requested_name.map(CString::new).transpose()?;
        let mut actual = [0u8; libc::IFNAMSIZ];
        let raw = unsafe {
            rist_sys::rist_tun_open(
                requested_name
                    .as_ref()
                    .map_or(ptr::null(), |name| name.as_ptr()),
                actual.as_mut_ptr().cast(),
                actual.len(),
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // A successful open transfers this descriptor to the caller.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags == -1
            || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
            || unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } == -1
        {
            return Err(std::io::Error::last_os_error().into());
        }
        let name = CStr::from_bytes_until_nul(&actual)
            .map_err(|_| {
                Error::Configuration("librist returned an invalid TUN device name".into())
            })?
            .to_owned();
        Ok(Self { fd, name })
    }

    pub fn name(&self) -> &CStr {
        &self.name
    }

    pub fn read_packet(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let status = unsafe {
            rist_sys::rist_tun_read(self.fd.as_raw_fd(), buffer.as_mut_ptr(), buffer.len())
        };
        io_count(status)
    }

    pub fn write_packet(&mut self, payload: &[u8]) -> std::io::Result<usize> {
        if payload.len() > 65_536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "TUN packet exceeds 65536 bytes",
            ));
        }
        let status = unsafe {
            rist_sys::rist_tun_write(self.fd.as_raw_fd(), payload.as_ptr(), payload.len())
        };
        io_count(status)
    }

    pub fn set_address(&mut self, address: IpAddr, prefix: u8) -> Result<()> {
        let max_prefix = if address.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(Error::Configuration("invalid TUN IP prefix".into()));
        }
        let address = CString::new(address.to_string())?;
        crate::ffi::check(
            unsafe {
                rist_sys::rist_tun_set_ip(self.name.as_ptr(), address.as_ptr(), prefix.into())
            },
            "set TUN address",
        )
    }

    pub fn set_mtu(&mut self, mtu: u16) -> Result<()> {
        crate::ffi::check(
            unsafe { rist_sys::rist_tun_set_mtu(self.name.as_ptr(), mtu.into()) },
            "set TUN MTU",
        )
    }

    pub fn bring_up(&mut self) -> Result<()> {
        crate::ffi::check(
            unsafe { rist_sys::rist_tun_bring_up(self.name.as_ptr()) },
            "bring up TUN device",
        )
    }

    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
}

impl AsFd for TunDevice {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

fn io_count(status: i32) -> std::io::Result<usize> {
    usize::try_from(status).map_err(|_| std::io::Error::last_os_error())
}
