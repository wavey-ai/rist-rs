//! Zero-allocation Linux/BSD `sendmmsg(2)` batching for multi-receiver fan-out.

use super::{
    is_reported_icmp_error, normalize_udp_send_error, queue_datagram, queue_multi_datagram,
    PendingDatagram, PendingMultiDatagram, RtpUdpSocket,
};
use nix::sys::socket::{sendmmsg, MsgFlags, MultiHeaders, SockaddrStorage};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

pub(crate) const SENDMMSG_BATCH_SIZE: usize = 64;

thread_local! {
    static SEND_HEADERS: RefCell<MultiHeaders<SockaddrStorage>> =
        RefCell::new(MultiHeaders::preallocate(SENDMMSG_BATCH_SIZE, None));
}

#[derive(Clone, Copy)]
struct TwoSlices<'a> {
    slices: [IoSlice<'a>; 2],
    len: usize,
}

impl<'a> TwoSlices<'a> {
    fn empty() -> Self {
        Self {
            slices: [IoSlice::new(&[]), IoSlice::new(&[])],
            len: 0,
        }
    }

    fn one(a: &'a [u8]) -> Self {
        Self {
            slices: [IoSlice::new(a), IoSlice::new(&[])],
            len: 1,
        }
    }

    fn two(a: &'a [u8], b: &'a [u8]) -> Self {
        Self {
            slices: [IoSlice::new(a), IoSlice::new(b)],
            len: 2,
        }
    }
}

impl<'a> AsRef<[IoSlice<'a>]> for TwoSlices<'a> {
    fn as_ref(&self) -> &[IoSlice<'a>] {
        &self.slices[..self.len]
    }
}

#[derive(Clone, Copy)]
struct BatchEntry {
    peer: SocketAddr,
    head_start: usize,
    head_len: usize,
    uses_shared_body: bool,
    counts_as_media: bool,
}

pub(crate) struct SendMmsgBatch {
    addrs: Vec<Option<SockaddrStorage>>,
    arena: Vec<u8>,
    entries: Vec<BatchEntry>,
    path: Option<usize>,
}

impl Default for SendMmsgBatch {
    fn default() -> Self {
        Self {
            addrs: Vec::with_capacity(SENDMMSG_BATCH_SIZE),
            arena: Vec::new(),
            entries: Vec::with_capacity(SENDMMSG_BATCH_SIZE),
            path: None,
        }
    }
}

impl SendMmsgBatch {
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn path(&self) -> Option<usize> {
        self.path
    }

    pub(crate) fn push(
        &mut self,
        path: Option<usize>,
        peer: SocketAddr,
        sockaddr: SockaddrStorage,
        head: &[u8],
        uses_shared_body: bool,
        counts_as_media: bool,
    ) {
        if self.entries.is_empty() {
            self.path = path;
            self.arena.clear();
            self.addrs.clear();
        }
        debug_assert_eq!(self.path, path);
        debug_assert!(self.entries.len() < SENDMMSG_BATCH_SIZE);
        let head_start = self.arena.len();
        self.arena.extend_from_slice(head);
        self.addrs.push(Some(sockaddr));
        self.entries.push(BatchEntry {
            peer,
            head_start,
            head_len: head.len(),
            uses_shared_body,
            counts_as_media,
        });
    }

    pub(crate) fn push_single(
        &mut self,
        peer: SocketAddr,
        sockaddr: Option<SockaddrStorage>,
        head: &[u8],
        body: &[u8],
        counts_as_media: bool,
    ) {
        if self.entries.is_empty() {
            self.path = None;
            self.arena.clear();
            self.addrs.clear();
        }
        debug_assert!(self.entries.len() < SENDMMSG_BATCH_SIZE);
        let head_start = self.arena.len();
        self.arena.extend_from_slice(head);
        self.arena.extend_from_slice(body);
        self.addrs.push(sockaddr);
        self.entries.push(BatchEntry {
            peer,
            head_start,
            head_len: head.len() + body.len(),
            uses_shared_body: false,
            counts_as_media,
        });
    }

    /// Flushes all staged single-peer datagrams on `socket` with one
    /// `sendmmsg(2)` syscall, queuing any unsent tail into `pending` on
    /// backpressure.
    pub(crate) fn flush_single(
        &mut self,
        socket: &RtpUdpSocket,
        pending: &mut VecDeque<PendingDatagram>,
        spare: &mut Vec<Vec<u8>>,
        capacity: usize,
    ) -> (usize, Option<io::Error>) {
        let count = self.entries.len();
        if count == 0 {
            return (0, None);
        }
        let mut iovecs = [TwoSlices::empty(); SENDMMSG_BATCH_SIZE];
        for (slot, entry) in iovecs[..count].iter_mut().zip(&self.entries) {
            let bytes = &self.arena[entry.head_start..entry.head_start + entry.head_len];
            *slot = TwoSlices::one(bytes);
        }

        let fd = socket.socket.as_raw_fd();
        let connected = socket.connected_peer().is_some();
        let send_once = |headers: &mut MultiHeaders<SockaddrStorage>| {
            sendmmsg(
                fd,
                headers,
                iovecs[..count].iter(),
                &self.addrs[..count],
                [],
                MsgFlags::empty(),
            )
            .map(|results| results.count())
            .map_err(|errno| normalize_udp_send_error(io::Error::from_raw_os_error(errno as i32)))
        };

        let send_result = SEND_HEADERS.with(|headers| {
            let mut headers = headers.borrow_mut();
            match send_once(&mut headers) {
                Err(error) if is_reported_icmp_error(&error) => send_once(&mut headers),
                result => result,
            }
        });

        let mut accepted = 0usize;
        let mut last_error = None;
        match send_result {
            Ok(sent) => {
                for entry in &self.entries[..sent] {
                    if entry.counts_as_media {
                        accepted += 1;
                    }
                }
                for entry in &self.entries[sent..] {
                    if pending.len() >= capacity {
                        last_error = Some(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "RIST pending-send queue is full",
                        ));
                        continue;
                    }
                    let bytes = &self.arena[entry.head_start..entry.head_start + entry.head_len];
                    queue_datagram(pending, spare, entry.peer, bytes, &[]);
                    if entry.counts_as_media {
                        accepted += 1;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                for entry in &self.entries {
                    if pending.len() >= capacity {
                        last_error = Some(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "RIST pending-send queue is full",
                        ));
                        continue;
                    }
                    let bytes = &self.arena[entry.head_start..entry.head_start + entry.head_len];
                    queue_datagram(pending, spare, entry.peer, bytes, &[]);
                    if entry.counts_as_media {
                        accepted += 1;
                    }
                }
            }
            Err(error) if connected && is_reported_icmp_error(&error) => {
                for entry in &self.entries {
                    if entry.counts_as_media {
                        accepted += 1;
                    }
                }
            }
            Err(error) => {
                last_error = Some(error);
            }
        }

        self.entries.clear();
        self.addrs.clear();
        self.arena.clear();
        self.path = None;
        (accepted, last_error)
    }

    pub(crate) fn push_parts(
        &mut self,
        path: Option<usize>,
        peer: SocketAddr,
        sockaddr: SockaddrStorage,
        head: &[u8],
        body: &[u8],
        counts_as_media: bool,
    ) {
        if self.entries.is_empty() {
            self.path = path;
            self.arena.clear();
            self.addrs.clear();
        }
        debug_assert_eq!(self.path, path);
        debug_assert!(self.entries.len() < SENDMMSG_BATCH_SIZE);
        let head_start = self.arena.len();
        self.arena.extend_from_slice(head);
        self.arena.extend_from_slice(body);
        self.addrs.push(Some(sockaddr));
        self.entries.push(BatchEntry {
            peer,
            head_start,
            head_len: head.len() + body.len(),
            uses_shared_body: false,
            counts_as_media,
        });
    }

    /// Attempts to flush up to `SENDMMSG_BATCH_SIZE` contiguous same-path
    /// queued datagrams from the front of `pending` in a single `sendmmsg(2)`
    /// syscall. Returns `Ok(Some((sent, would_block)))` when a batch call ran,
    /// or `Ok(None)` when the caller should handle the front entry singly.
    pub(crate) fn flush_pending(
        &mut self,
        socket: &RtpUdpSocket,
        path: Option<usize>,
        pending: &mut VecDeque<PendingMultiDatagram>,
        spare: &mut Vec<Vec<u8>>,
        capacity: usize,
    ) -> Option<(usize, bool)> {
        if !socket.can_batch_send() {
            return None;
        }
        let count = pending
            .iter()
            .take(SENDMMSG_BATCH_SIZE)
            .take_while(|entry| entry.path == path)
            .count();
        if count < 2 {
            return None;
        }
        self.addrs.clear();
        let mut iovecs = [TwoSlices::empty(); SENDMMSG_BATCH_SIZE];
        for (slot, entry) in iovecs[..count].iter_mut().zip(pending.iter().take(count)) {
            *slot = TwoSlices::one(&entry.datagram.bytes);
            self.addrs
                .push(Some(SockaddrStorage::from(entry.datagram.peer)));
        }
        let fd = socket.socket.as_raw_fd();
        let send_once = |headers: &mut MultiHeaders<SockaddrStorage>| {
            sendmmsg(
                fd,
                headers,
                iovecs[..count].iter(),
                &self.addrs[..count],
                [],
                MsgFlags::empty(),
            )
            .map(|results| results.count())
            .map_err(|errno| normalize_udp_send_error(io::Error::from_raw_os_error(errno as i32)))
        };
        let result = SEND_HEADERS.with(|headers| {
            let mut headers = headers.borrow_mut();
            match send_once(&mut headers) {
                Err(error) if is_reported_icmp_error(&error) => send_once(&mut headers),
                result => result,
            }
        });
        self.addrs.clear();
        match result {
            Ok(sent) => {
                for _ in 0..sent {
                    let entry = pending.pop_front().expect("counted prefix exists");
                    if spare.len() < capacity {
                        spare.push(entry.datagram.bytes);
                    }
                }
                Some((sent, sent < count))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Some((0, true)),
            Err(_) => None,
        }
    }

    /// Flushes all staged datagrams on `socket` with a single `sendmmsg(2)`
    /// syscall, falling back to `pending` for any unsent tail on backpressure.
    /// Returns `(accepted_media_count, last_error)`.
    pub(crate) fn flush(
        &mut self,
        socket: &RtpUdpSocket,
        shared_body: &[u8],
        pending: &mut VecDeque<PendingMultiDatagram>,
        spare: &mut Vec<Vec<u8>>,
        capacity: usize,
    ) -> (usize, Option<io::Error>) {
        let count = self.entries.len();
        if count == 0 {
            return (0, None);
        }
        let path = self.path;
        let mut iovecs = [TwoSlices::empty(); SENDMMSG_BATCH_SIZE];
        for (slot, entry) in iovecs[..count].iter_mut().zip(&self.entries) {
            let head = &self.arena[entry.head_start..entry.head_start + entry.head_len];
            *slot = if entry.uses_shared_body && !shared_body.is_empty() {
                TwoSlices::two(head, shared_body)
            } else {
                TwoSlices::one(head)
            };
        }

        let fd = socket.socket.as_raw_fd();
        let send_once = |headers: &mut MultiHeaders<SockaddrStorage>| {
            sendmmsg(
                fd,
                headers,
                iovecs[..count].iter(),
                &self.addrs[..count],
                [],
                MsgFlags::empty(),
            )
            .map(|results| results.count())
            .map_err(|errno| normalize_udp_send_error(io::Error::from_raw_os_error(errno as i32)))
        };

        let send_result = SEND_HEADERS.with(|headers| {
            let mut headers = headers.borrow_mut();
            match send_once(&mut headers) {
                Err(error) if is_reported_icmp_error(&error) => send_once(&mut headers),
                result => result,
            }
        });

        let mut accepted = 0usize;
        let mut last_error = None;
        match send_result {
            Ok(sent) => {
                for entry in &self.entries[..sent] {
                    if entry.counts_as_media {
                        accepted += 1;
                    }
                }
                for entry in &self.entries[sent..] {
                    if pending.len() >= capacity {
                        last_error = Some(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "RIST pending-send queue is full",
                        ));
                        continue;
                    }
                    let head = &self.arena[entry.head_start..entry.head_start + entry.head_len];
                    let body = if entry.uses_shared_body {
                        shared_body
                    } else {
                        &[]
                    };
                    queue_multi_datagram(pending, spare, (path, entry.peer), head, body);
                    if entry.counts_as_media {
                        accepted += 1;
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                for entry in &self.entries {
                    if pending.len() >= capacity {
                        last_error = Some(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "RIST pending-send queue is full",
                        ));
                        continue;
                    }
                    let head = &self.arena[entry.head_start..entry.head_start + entry.head_len];
                    let body = if entry.uses_shared_body {
                        shared_body
                    } else {
                        &[]
                    };
                    queue_multi_datagram(pending, spare, (path, entry.peer), head, body);
                    if entry.counts_as_media {
                        accepted += 1;
                    }
                }
            }
            Err(error) => {
                last_error = Some(error);
            }
        }

        self.entries.clear();
        self.addrs.clear();
        self.arena.clear();
        self.path = None;
        (accepted, last_error)
    }
}
