//! Zero-allocation Linux/BSD `recvmmsg(2)` batching for UDP receive sockets.

use super::{
    is_reported_icmp_error, nix_to_io, OversizedDatagram, TruncatedDatagram,
    MAX_RIST_DATAGRAM_SIZE, SAFE_RECEIVE_CAPACITY,
};
use nix::sys::socket::{recvmmsg, MsgFlags, MultiHeaders, SockaddrStorage};
use std::cell::RefCell;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::RawFd;

pub(crate) const RECVMMSG_BATCH_SIZE: usize = 32;

thread_local! {
    static RECV_HEADERS: RefCell<MultiHeaders<SockaddrStorage>> =
        RefCell::new(MultiHeaders::preallocate(RECVMMSG_BATCH_SIZE, None));
}

pub(crate) struct RecvMmsgRing {
    slab: Vec<u8>,
    entries: [(Option<SocketAddr>, usize); RECVMMSG_BATCH_SIZE],
    head: usize,
    tail: usize,
}

impl RecvMmsgRing {
    pub(crate) fn new() -> Self {
        Self {
            slab: vec![0u8; RECVMMSG_BATCH_SIZE * SAFE_RECEIVE_CAPACITY],
            entries: [(None, 0); RECVMMSG_BATCH_SIZE],
            head: 0,
            tail: 0,
        }
    }

    pub(crate) fn has_buffered(&self) -> bool {
        self.head < self.tail
    }

    pub(crate) fn recv_into(
        &mut self,
        fd: RawFd,
        connected_peer: Option<SocketAddr>,
        buf: &mut [u8],
    ) -> io::Result<Option<(SocketAddr, usize)>> {
        if self.head == self.tail {
            match self.refill(fd, connected_peer) {
                Ok(0) => return Ok(None),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        let index = self.head;
        self.head += 1;
        let (peer, len) = self.entries[index];
        let from = peer.or(connected_peer).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP recvmmsg did not report a peer address",
            )
        })?;
        if len > MAX_RIST_DATAGRAM_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                OversizedDatagram {
                    peer: Some(from),
                    observed_size: Some(len),
                },
            ));
        }
        if len > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TruncatedDatagram {
                    peer: from,
                    datagram_size: len,
                    buffer_capacity: buf.len(),
                },
            ));
        }
        let start = index * SAFE_RECEIVE_CAPACITY;
        buf[..len].copy_from_slice(&self.slab[start..start + len]);
        Ok(Some((from, len)))
    }

    fn refill(&mut self, fd: RawFd, connected_peer: Option<SocketAddr>) -> io::Result<usize> {
        self.head = 0;
        self.tail = 0;
        match self.refill_once(fd) {
            Err(error) if connected_peer.is_some() && is_reported_icmp_error(&error) => {
                self.refill_once(fd)
            }
            result => result,
        }
    }

    fn refill_once(&mut self, fd: RawFd) -> io::Result<usize> {
        let slab = &mut self.slab;
        let entries = &mut self.entries;
        let count = RECV_HEADERS.with(|headers| {
            let mut headers = headers.borrow_mut();
            let mut chunks = slab.chunks_exact_mut(SAFE_RECEIVE_CAPACITY);
            let mut iovecs: [[IoSliceMut<'_>; 1]; RECVMMSG_BATCH_SIZE] =
                std::array::from_fn(|_| {
                    [IoSliceMut::new(
                        chunks.next().expect("slab sized for batch"),
                    )]
                });
            let results = recvmmsg(fd, &mut headers, &mut iovecs, MsgFlags::MSG_DONTWAIT, None)
                .map_err(nix_to_io)?;
            let mut count = 0usize;
            for (slot, msg) in entries.iter_mut().zip(results) {
                *slot = (msg.address.and_then(sockaddr_to_std), msg.bytes);
                count += 1;
            }
            Ok::<usize, io::Error>(count)
        })?;
        self.head = 0;
        self.tail = count;
        Ok(count)
    }
}

fn sockaddr_to_std(addr: SockaddrStorage) -> Option<SocketAddr> {
    addr.as_sockaddr_in()
        .map(|v4| SocketAddr::from(SocketAddrV4::from(*v4)))
        .or_else(|| {
            addr.as_sockaddr_in6()
                .map(|v6| SocketAddr::from(SocketAddrV6::from(*v6)))
        })
}
