use crate::{Error, Result, TransportOperations};
use std::ptr;

#[derive(Default)]
pub(crate) struct TransportRegistration {
    frozen: bool,
    #[cfg(unix)]
    owner: Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
}

impl TransportRegistration {
    pub(crate) fn freeze(&mut self) {
        self.frozen = true;
    }

    #[cfg(unix)]
    pub(crate) fn is_frozen(&self) -> bool {
        self.frozen
    }

    // Librist also caches the poll callback and opaque pointer in its event
    // loop. A replacement that omits poll does not clear that separate cache.
    pub(crate) fn reset(&mut self, ctx: *mut rist_sys::rist_ctx) -> Result<()> {
        if self.frozen {
            return Err(Error::AlreadyStarted);
        }
        crate::ffi::check(
            unsafe { rist_sys::rist_transport_set(ctx, ptr::null()) },
            "restore default transport",
        )?;
        #[cfg(unix)]
        {
            self.owner = None;
        }
        Ok(())
    }

    pub(crate) unsafe fn set_raw(
        &mut self,
        ctx: *mut rist_sys::rist_ctx,
        operations: Option<&TransportOperations>,
    ) -> Result<()> {
        self.reset(ctx)?;
        if let Some(operations) = operations {
            crate::ffi::check(
                unsafe { rist_sys::rist_transport_set(ctx, operations) },
                "set custom transport",
            )?;
        }
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn set<T: DatagramTransport>(
        &mut self,
        ctx: *mut rist_sys::rist_ctx,
        transport: T,
    ) -> Result<()> {
        if self.frozen {
            return Err(Error::AlreadyStarted);
        }
        let transport = std::sync::Arc::new(transport);
        let operations = unix::operations(transport.as_ref());
        unsafe { self.set_raw(ctx, Some(&operations))? };
        self.owner = Some(transport);
        Ok(())
    }
}

#[cfg(unix)]
pub use unix::{
    DatagramReceiveBuffer, DatagramTransport, SystemDatagramTransport, TransportPollFd,
};

#[cfg(unix)]
mod unix {
    use super::TransportOperations;
    use nix::errno::Errno;
    use nix::sys::socket::{
        send, sendmsg, sendto, MsgFlags, SockaddrIn, SockaddrIn6, SockaddrLike,
    };
    use std::ffi::{c_int, c_void};
    use std::io::{self, IoSlice};
    use std::mem::{self, MaybeUninit};
    use std::net::SocketAddr;
    use std::os::fd::RawFd;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::{ptr, slice};

    /// Per-context datagram I/O callbacks for the linked librist transport.
    ///
    /// Librist may call these methods on its own threads, and can call them
    /// concurrently. Descriptors belong to librist and are valid for the
    /// callback. The default methods delegate to the operating system.
    /// Send and receive should respect the supplied POSIX flags, including
    /// nonblocking operation. Poll should respect its timeout so shutdown
    /// can finish. Negative timeouts represent an unbounded wait under POSIX.
    pub trait DatagramTransport: Send + Sync + 'static {
        fn send_to(
            &self,
            fd: RawFd,
            bytes: &[u8],
            destination: Option<SocketAddr>,
            flags: c_int,
        ) -> io::Result<usize> {
            let flags = MsgFlags::from_bits_retain(flags);
            match destination {
                Some(SocketAddr::V4(address)) => {
                    sendto(fd, bytes, &SockaddrIn::from(address), flags)
                }
                Some(SocketAddr::V6(address)) => {
                    sendto(fd, bytes, &SockaddrIn6::from(address), flags)
                }
                None => send(fd, bytes, flags),
            }
            .map_err(io::Error::from)
        }

        fn receive_from(
            &self,
            fd: RawFd,
            buffer: &mut DatagramReceiveBuffer<'_>,
            flags: c_int,
        ) -> io::Result<SocketAddr> {
            buffer.receive_from_socket(fd, flags)
        }

        /// Set the ready events of each descriptor. A successful return
        /// with every ready mask empty reports a timeout to librist.
        fn poll(&self, descriptors: &mut [TransportPollFd], timeout_ms: c_int) -> io::Result<()> {
            let count = libc::nfds_t::try_from(descriptors.len()).map_err(|_| invalid_input())?;
            let result = unsafe { libc::poll(descriptors.as_mut_ptr().cast(), count, timeout_ms) };
            Errno::result(result).map(|_| ()).map_err(io::Error::from)
        }

        /// Install the optional vectored callback. If disabled, librist
        /// joins scatter-gather sends and calls [`Self::send_to`] instead.
        fn use_vectored_send(&self) -> bool {
            false
        }

        /// Send all slices as one datagram when [`Self::use_vectored_send`]
        /// is enabled.
        fn send_vectored(
            &self,
            fd: RawFd,
            parts: &[IoSlice<'_>],
            destination: Option<SocketAddr>,
            flags: c_int,
        ) -> io::Result<usize> {
            let flags = MsgFlags::from_bits_retain(flags);
            match destination {
                Some(SocketAddr::V4(address)) => {
                    sendmsg(fd, parts, &[], flags, Some(&SockaddrIn::from(address)))
                }
                Some(SocketAddr::V6(address)) => {
                    sendmsg(fd, parts, &[], flags, Some(&SockaddrIn6::from(address)))
                }
                None => sendmsg::<SockaddrIn>(fd, parts, &[], flags, None),
            }
            .map_err(io::Error::from)
        }
    }

    /// Delegates custom transport operations to the POSIX socket API.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct SystemDatagramTransport;

    impl DatagramTransport for SystemDatagramTransport {}

    /// Buffer for the datagram returned by [`DatagramTransport::receive_from`].
    pub struct DatagramReceiveBuffer<'a> {
        bytes: &'a mut [MaybeUninit<u8>],
        length: usize,
    }

    impl DatagramReceiveBuffer<'_> {
        pub fn capacity(&self) -> usize {
            self.bytes.len()
        }

        /// Bytes written by a successful receive or [`Self::set_datagram`].
        pub fn datagram(&self) -> &[u8] {
            unsafe { slice::from_raw_parts(self.bytes.as_ptr().cast(), self.length) }
        }

        /// Edit the initialized datagram before returning it to librist.
        pub fn datagram_mut(&mut self) -> &mut [u8] {
            unsafe { slice::from_raw_parts_mut(self.bytes.as_mut_ptr().cast(), self.length) }
        }

        /// Copy one datagram from an application-owned transport.
        pub fn set_datagram(&mut self, bytes: &[u8]) -> io::Result<()> {
            if bytes.len() > self.capacity() {
                return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
            }
            // The destination storage may be uninitialized. Only the copied
            // prefix is returned to C.
            unsafe {
                ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    self.bytes.as_mut_ptr().cast(),
                    bytes.len(),
                );
            }
            self.length = bytes.len();
            Ok(())
        }

        fn receive_from_socket(&mut self, fd: RawFd, flags: c_int) -> io::Result<SocketAddr> {
            let mut source: libc::sockaddr_storage = unsafe { mem::zeroed() };
            let mut source_len = mem::size_of_val(&source) as libc::socklen_t;
            let result = unsafe {
                libc::recvfrom(
                    fd,
                    self.bytes.as_mut_ptr().cast(),
                    self.capacity(),
                    flags,
                    (&mut source as *mut libc::sockaddr_storage).cast(),
                    &mut source_len,
                )
            };
            let length = Errno::result(result).map_err(io::Error::from)? as usize;
            if length > self.capacity() {
                return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
            }
            let address = unsafe {
                socket_addr(
                    (&source as *const libc::sockaddr_storage).cast(),
                    source_len,
                )?
            };
            self.length = length;
            Ok(address)
        }
    }

    /// A descriptor and its requested and observed POSIX poll events.
    #[repr(transparent)]
    pub struct TransportPollFd(libc::pollfd);

    impl TransportPollFd {
        pub fn descriptor(&self) -> RawFd {
            self.0.fd
        }

        pub fn requested_events(&self) -> i16 {
            self.0.events
        }

        pub fn ready_events(&self) -> i16 {
            self.0.revents
        }

        pub fn set_ready_events(&mut self, events: i16) {
            self.0.revents = events;
        }
    }

    pub(super) fn operations<T: DatagramTransport>(transport: &T) -> TransportOperations {
        let vectored = transport.use_vectored_send();
        TransportOperations {
            opaque: (transport as *const T).cast_mut().cast(),
            sendto: Some(send_to::<T>),
            recvfrom: Some(receive_from::<T>),
            poll: Some(poll::<T>),
            sendmsg: if vectored {
                Some(send_vectored::<T>)
            } else {
                None
            },
        }
    }

    unsafe extern "C" fn send_to<T: DatagramTransport>(
        opaque: *mut c_void,
        fd: c_int,
        bytes: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const rist_sys::sockaddr,
        addrlen: rist_sys::socklen_t,
    ) -> isize {
        ffi_result(-1, || {
            let bytes = unsafe { input_slice(bytes.cast(), len)? };
            let destination = unsafe { destination(addr.cast(), addrlen)? };
            let written = unsafe { &*opaque.cast::<T>() }.send_to(fd, bytes, destination, flags)?;
            validate_length(written, len)
        })
    }

    unsafe extern "C" fn receive_from<T: DatagramTransport>(
        opaque: *mut c_void,
        fd: c_int,
        bytes: *mut c_void,
        len: usize,
        flags: c_int,
        addr: *mut rist_sys::sockaddr,
        addrlen: *mut rist_sys::socklen_t,
    ) -> isize {
        ffi_result(-1, || {
            let bytes = unsafe { output_slice(bytes.cast(), len)? };
            let mut buffer = DatagramReceiveBuffer { bytes, length: 0 };
            let source = unsafe { &*opaque.cast::<T>() }.receive_from(fd, &mut buffer, flags)?;
            if !addr.is_null() {
                let available = unsafe { addrlen.as_mut() }.ok_or_else(invalid_input)?;
                match source {
                    SocketAddr::V4(source) => unsafe {
                        copy_address(SockaddrIn::from(source), addr.cast(), available)
                    },
                    SocketAddr::V6(source) => unsafe {
                        copy_address(SockaddrIn6::from(source), addr.cast(), available)
                    },
                }
            }
            validate_length(buffer.length, len)
        })
    }

    unsafe fn copy_address(
        source: impl SockaddrLike,
        destination: *mut u8,
        out_len: &mut libc::socklen_t,
    ) {
        let length = source.len();
        let copied = length.min(*out_len) as usize;
        // POSIX copies the prefix that fits and reports the full length.
        unsafe { ptr::copy_nonoverlapping(source.as_ptr().cast::<u8>(), destination, copied) };
        *out_len = length;
    }

    unsafe extern "C" fn poll<T: DatagramTransport>(
        opaque: *mut c_void,
        descriptors: *mut rist_sys::pollfd,
        count: c_int,
        timeout_ms: c_int,
    ) -> c_int {
        const _: () = {
            assert!(mem::size_of::<TransportPollFd>() == mem::size_of::<rist_sys::pollfd>());
            assert!(mem::align_of::<TransportPollFd>() == mem::align_of::<rist_sys::pollfd>());
        };
        ffi_result(-1, || {
            let count = usize::try_from(count).map_err(|_| invalid_input())?;
            // Librist initializes fd and events when building the poll
            // array. Only the poll syscall or override writes revents.
            let storage = unsafe {
                output_slice(descriptors.cast::<MaybeUninit<rist_sys::pollfd>>(), count)?
            };
            for fd in storage {
                unsafe { ptr::addr_of_mut!((*fd.as_mut_ptr()).revents).write(0) };
            }
            let descriptors =
                unsafe { output_slice(descriptors.cast::<TransportPollFd>(), count)? };
            unsafe { &*opaque.cast::<T>() }.poll(descriptors, timeout_ms)?;
            Ok(descriptors
                .iter()
                .filter(|fd| fd.ready_events() != 0)
                .count() as c_int)
        })
    }

    unsafe extern "C" fn send_vectored<T: DatagramTransport>(
        opaque: *mut c_void,
        fd: c_int,
        message: *const rist_sys::msghdr,
        flags: c_int,
    ) -> isize {
        ffi_result(-1, || {
            let message = unsafe { message.as_ref() }.ok_or_else(invalid_input)?;
            if message.msg_controllen != 0 {
                return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            #[allow(clippy::useless_conversion)]
            let count = usize::try_from(message.msg_iovlen).map_err(|_| invalid_input())?;
            let vectors = unsafe { input_slice(message.msg_iov, count)? };
            let destination = unsafe { destination(message.msg_name.cast(), message.msg_namelen)? };
            let mut stack = [IoSlice::new(&[]); 2];
            let mut extra;
            let parts = if vectors.len() <= stack.len() {
                &mut stack[..vectors.len()]
            } else {
                extra = vec![IoSlice::new(&[]); vectors.len()];
                &mut extra
            };
            let mut len = 0usize;
            for (part, vector) in parts.iter_mut().zip(vectors) {
                *part =
                    IoSlice::new(unsafe { input_slice(vector.iov_base.cast(), vector.iov_len)? });
                len = len.checked_add(part.len()).ok_or_else(invalid_input)?;
            }
            let written =
                unsafe { &*opaque.cast::<T>() }.send_vectored(fd, parts, destination, flags)?;
            validate_length(written, len)
        })
    }

    unsafe fn destination(
        pointer: *const libc::sockaddr,
        len: libc::socklen_t,
    ) -> io::Result<Option<SocketAddr>> {
        if pointer.is_null() && len == 0 {
            Ok(None)
        } else {
            unsafe { socket_addr(pointer, len).map(Some) }
        }
    }

    unsafe fn socket_addr(
        pointer: *const libc::sockaddr,
        len: libc::socklen_t,
    ) -> io::Result<SocketAddr> {
        if pointer.is_null() {
            return Err(invalid_input());
        }
        // Numeric peer addresses in librist leave sin_len/sin6_len unset
        // on BSD. The descriptor's separately supplied length is authoritative.
        let ipv4_size = mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if len >= ipv4_size {
            if let Some(address) = unsafe { SockaddrIn::from_raw(pointer, Some(ipv4_size)) } {
                return Ok(SocketAddr::V4(address.into()));
            }
        }
        let ipv6_size = mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        if len >= ipv6_size {
            if let Some(address) = unsafe { SockaddrIn6::from_raw(pointer, Some(ipv6_size)) } {
                return Ok(SocketAddr::V6(address.into()));
            }
        }
        Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
    }

    unsafe fn input_slice<'a, T>(pointer: *const T, count: usize) -> io::Result<&'a [T]> {
        if count == 0 {
            return Ok(&[]);
        }
        if pointer.is_null() || count > isize::MAX as usize / mem::size_of::<T>() {
            return Err(invalid_input());
        }
        Ok(unsafe { slice::from_raw_parts(pointer, count) })
    }

    unsafe fn output_slice<'a, T>(pointer: *mut T, count: usize) -> io::Result<&'a mut [T]> {
        if count == 0 {
            return Ok(&mut []);
        }
        if pointer.is_null() || count > isize::MAX as usize / mem::size_of::<T>() {
            return Err(invalid_input());
        }
        Ok(unsafe { slice::from_raw_parts_mut(pointer, count) })
    }

    fn invalid_input() -> io::Error {
        io::Error::from_raw_os_error(libc::EINVAL)
    }

    fn validate_length(actual: usize, maximum: usize) -> io::Result<isize> {
        if actual > maximum {
            return Err(invalid_input());
        }
        isize::try_from(actual).map_err(|_| invalid_input())
    }

    fn ffi_result<T>(failure: T, operation: impl FnOnce() -> io::Result<T>) -> T {
        let error = match catch_unwind(AssertUnwindSafe(|| operation().map_err(io_errno))) {
            Ok(Ok(result)) => return result,
            Ok(Err(error)) => error,
            Err(panic_payload) => {
                // A user-defined panic payload can itself panic on drop.
                mem::forget(panic_payload);
                libc::EIO
            }
        };
        Errno::set_raw(error);
        failure
    }

    fn io_errno(error: io::Error) -> c_int {
        error
            .raw_os_error()
            .filter(|&code| code > 0)
            .unwrap_or_else(|| match error.kind() {
                io::ErrorKind::WouldBlock => libc::EAGAIN,
                io::ErrorKind::Interrupted => libc::EINTR,
                io::ErrorKind::TimedOut => libc::ETIMEDOUT,
                io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => libc::EINVAL,
                io::ErrorKind::Unsupported => libc::EOPNOTSUPP,
                _ => libc::EIO,
            })
    }
}
