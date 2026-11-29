#![forbid(unsafe_code)]
//! Mio transport boundary for the pure Rust RIST implementation.
//!
//! This is intentionally small. The protocol state lives in `rist-core`; this
//! crate only owns nonblocking UDP readiness and datagram movement.
//! UDP send operations report `ENOBUFS` as `WouldBlock` so callers can use one
//! backpressure path.

mod advanced;
mod advanced_clock;
mod advanced_multi;
mod main_listener;
mod main_receive_clock;
mod main_receive_paths;

pub use advanced::AdvancedMediaMetadata;
mod pairing;
mod playout_reanchor;
mod receive_peer;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd"
))]
mod recv_batch;
mod retry_cadence;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd"
))]
mod send_batch;
mod sharded_multi;
mod simple_multi;
mod simple_receive_bond;
mod simple_receive_sessions;
mod simple_rtc_association;

pub use main_listener::MainMioListenerConfig;
pub use main_receive_paths::MainReceiverBondPathConfig;
pub use receive_peer::ReceivePeerId;
pub use sharded_multi::ShardedMainMultiSender;
pub use simple_multi::{SimpleMioListenerConfig, SimpleMioMultiSender};
pub use simple_receive_bond::SimpleReceiverBondPathConfig;

use advanced::{
    advanced_main_keepalive, advanced_receiver_peer_established, send_announcement,
    type8_logical_flow, AdvancedProvisionalIdentity, AdvancedReceiveClocks, AdvancedReceiverPeer,
    AdvancedSender,
};
use main_listener::MainListeningGroup;
use main_receive_paths::{
    either_path_configuration, receiver_caller_matches, receiver_caller_remote,
    receiver_runtime_configuration, MainReceiverCallerStartup,
};
use mio::event::Source;
use mio::net::UdpSocket;
use mio::{Interest, Registry, Token};
pub use pairing::PairMergeMetadata;
use pairing::{PairOutput, PairSource, ReceiverPairMerge, WireOrderMetadata};
use retry_cadence::{RetryCadence, SentRetries, ORIGINAL_BACKLOG_LIMIT};
use rist_core::advanced::{
    advanced_rtp_timestamp, AdvancedEncapsulation, AdvancedHeader, AdvancedPacket,
};
use rist_core::auth::{EapSrpAuthenticatorSession, EapSrpClientSession, EapolFrame, SrpUserRecord};
use rist_core::bonding::{RttMuteConfig, RttMuteState};
use rist_core::crypto::{PskKey, PskReceiveCounters};
use rist_core::packet::gre::{
    BufferNegotiation, GreHeader, GreKeepalive, OwnedBufferNegotiationPacket, OwnedKeepalivePacket,
    OwnedOobPacket, ReducedHeader, ReducedPacket, GRE_PROTOCOL_TYPE_REDUCED, GRE_PROTOCOL_TYPE_VSF,
};
use rist_core::packet::rtcp::{decode_compound, RtcpPacket, SenderReport};
use rist_core::packet::rtp::{encode_packet, RtpHeader, RtpPacket};
use rist_core::pairing::{MergeMode, SplitMode};
use rist_core::time::ntp_now;
use rist_core::{
    packet::rtcp::NackMode, CongestionControlMode, DecodedMainPacket, FeedbackOutcome,
    MainControlPacket, MainOutboundPacket, MainPacket, MainPacketMeta, MainReceiverCore,
    MainReceiverFeedback, MainSenderCore, MainSenderPeerState, MainSessionConfig, MainSessionPoll,
    MainSessionTimers, OutboundPacket, ReceivedPayload, ReceiverStats, RecoveryConfig,
    RecoveryTuning, SenderHistoryRtt, SenderStats, SimpleReceiverCore, SimpleSenderCore,
    SrpCredentialStore, VirtualPorts, WeightedPeerSelector,
};
use simple_receive_bond::{SimpleBondAddr, SimpleReceiverBond};
use simple_rtc_association::{
    same_rtc_host, unambiguous_rtc_report, validated_rtc_report, SimpleRtcAssociations,
    SimpleRtcMatch,
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::num::NonZeroU16;
use std::time::{Duration, Instant};

const PENDING_SEND_CAPACITY: usize = 256;
pub const TARGET_SOCKET_BUFFER_SIZE: usize = 8 * 1024 * 1024;
pub const MINIMUM_SOCKET_BUFFER_SIZE: usize = 1024 * 1024 / 5;
pub const MAX_RIST_DATAGRAM_SIZE: usize = 10_000;
const SAFE_RECEIVE_CAPACITY: usize = MAX_RIST_DATAGRAM_SIZE + 1;
pub const DEFAULT_MAIN_EVENT_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_MAIN_PEER_CAPACITY: usize = 256;
/// Candidate sources whose own copy of the receive key a keyed listening
/// [`MainMioSender`] keeps until it has chosen its peer (the least recently
/// heard one makes room).
pub const MAIN_LISTENER_KEY_CANDIDATES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkInterface {
    Default,
    Address(IpAddr),
    Index(u32),
    Name(String),
}

impl NetworkInterface {
    pub fn from_miface(value: &str) -> Self {
        if let Ok(address) = value.parse() {
            Self::Address(address)
        } else if let Ok(index) = value.parse() {
            Self::Index(index)
        } else {
            Self::Name(value.to_string())
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ResolvedNetworkInterface {
    index: u32,
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
}

pub fn network_interface_index(interface: &NetworkInterface) -> io::Result<u32> {
    Ok(resolve_network_interface(interface)?.index)
}

pub fn network_interface_address(interface: &NetworkInterface, ipv4: bool) -> io::Result<IpAddr> {
    let resolved = resolve_network_interface(interface)?;
    if ipv4 {
        resolve_interface_ipv4(interface, resolved).map(IpAddr::V4)
    } else {
        resolved.ipv6.map(IpAddr::V6).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "network interface has no IPv6 address",
            )
        })
    }
}

fn resolve_interface_ipv4(
    interface: &NetworkInterface,
    resolved: ResolvedNetworkInterface,
) -> io::Result<Ipv4Addr> {
    if resolved.ipv4.is_unspecified()
        && !matches!(
            interface,
            NetworkInterface::Default
                | NetworkInterface::Index(0)
                | NetworkInterface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "network interface has no IPv4 address",
        ));
    }
    Ok(resolved.ipv4)
}

struct PendingDatagram {
    bytes: Vec<u8>,
    peer: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketBufferSizes {
    pub receive: usize,
    pub send: usize,
}

/// Send attempts and losses due to local backpressure in the librist mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SocketBackpressureStats {
    /// Extra immediate send attempts after an EAGAIN or its platform equivalent.
    pub retries: u64,
    /// Datagrams discarded after attempts were exhausted or buffers were unavailable.
    pub drops: u64,
}

impl SocketBackpressureStats {
    fn merge(&mut self, other: Self) {
        self.retries = self.retries.saturating_add(other.retries);
        self.drops = self.drops.saturating_add(other.drops);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimpleSocketBufferSizes {
    pub rtp: SocketBufferSizes,
    pub rtcp: SocketBufferSizes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TruncatedDatagram {
    pub peer: SocketAddr,
    pub datagram_size: usize,
    pub buffer_capacity: usize,
}

impl fmt::Display for TruncatedDatagram {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}-byte UDP datagram from {} exceeded the {}-byte receive buffer",
            self.datagram_size, self.peer, self.buffer_capacity
        )
    }
}

impl std::error::Error for TruncatedDatagram {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OversizedDatagram {
    pub peer: Option<SocketAddr>,
    pub observed_size: Option<usize>,
}

impl fmt::Display for OversizedDatagram {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.peer, self.observed_size) {
            (Some(peer), Some(size)) => write!(
                formatter,
                "{size}-byte UDP datagram from {peer} exceeded the {MAX_RIST_DATAGRAM_SIZE}-byte RIST limit"
            ),
            _ => write!(
                formatter,
                "UDP datagram exceeded the {MAX_RIST_DATAGRAM_SIZE}-byte RIST limit"
            ),
        }
    }
}

impl std::error::Error for OversizedDatagram {}

fn no_remote_peer_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "no remote RIST peer is available",
    )
}

pub struct RtpUdpSocket {
    socket: UdpSocket,
    bound_local: SocketAddr,
    peer: Option<SocketAddr>,
    next_sequence: u16,
    ssrc: u32,
    receive_scratch: Vec<u8>,
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    recv_batch: Option<Box<recv_batch::RecvMmsgRing>>,
    #[cfg(not(unix))]
    send_scratch: Vec<u8>,
    librist_socket_retries: bool,
    backpressure_stats: SocketBackpressureStats,
    #[cfg(all(test, unix))]
    test_send_errors: VecDeque<i32>,
}

impl RtpUdpSocket {
    pub fn bind(local: SocketAddr, ssrc: u32) -> io::Result<Self> {
        Self::from_socket(UdpSocket::bind(local)?, None, ssrc)
    }

    fn bind_preserving_ports(local: SocketAddr, ssrc: u32, ports: &[u16]) -> io::Result<Self> {
        if local.port() != 0 || ports.is_empty() {
            return Self::bind(local, ssrc);
        }
        let mut skipped = Vec::new();
        for _ in 0..EPHEMERAL_BIND_ATTEMPTS {
            let socket = UdpSocket::bind(local)?;
            if !ports.contains(&socket.local_addr()?.port()) {
                return Self::from_socket(socket, None, ssrc);
            }
            // Keep excluded sockets bound until the kernel supplies an allowed port.
            skipped.push(socket);
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "failed to allocate a sender port outside the configured ports",
        ))
    }

    pub fn bind_reuse(local: SocketAddr, ssrc: u32) -> io::Result<Self> {
        Self::from_socket(bind_reuse_udp(local)?, None, ssrc)
    }

    pub fn connect(local: SocketAddr, peer: SocketAddr, ssrc: u32) -> io::Result<Self> {
        ensure_same_address_family(local, peer)?;
        let socket = UdpSocket::bind(local)?;
        socket.connect(peer)?;
        Self::from_socket(socket, Some(peer), ssrc)
    }

    /// The SSRC's least significant bit marks RIST retransmissions, so it
    /// is cleared: with an odd SSRC every packet would read as a repair.
    fn from_socket(socket: UdpSocket, peer: Option<SocketAddr>, ssrc: u32) -> io::Result<Self> {
        let bound_local = socket.local_addr()?;
        let socket = Self {
            socket,
            bound_local,
            peer,
            next_sequence: 0,
            ssrc: ssrc & !1,
            receive_scratch: vec![0u8; SAFE_RECEIVE_CAPACITY],
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "netbsd"
            ))]
            recv_batch: None,
            #[cfg(not(unix))]
            send_scratch: Vec::new(),
            librist_socket_retries: false,
            backpressure_stats: SocketBackpressureStats::default(),
            #[cfg(all(test, unix))]
            test_send_errors: VecDeque::new(),
        };
        socket.configure_optimal_socket_buffers()?;
        Ok(socket)
    }

    pub fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.socket.register(registry, token, interests)
    }

    pub fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.socket.reregister(registry, token, interests)
    }

    pub fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        self.socket.deregister(registry)
    }

    pub fn send_packet(&mut self, packet: &[u8]) -> io::Result<usize> {
        match self.peer {
            Some(_) => self.socket.send(packet).map_err(normalize_udp_send_error),
            None => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no remote peer configured",
            )),
        }
    }

    pub fn send_packet_to(&mut self, peer: SocketAddr, packet: &[u8]) -> io::Result<usize> {
        self.socket
            .send_to(packet, peer)
            .map_err(normalize_udp_send_error)
    }

    /// The peer this socket is connected to, if it was made with
    /// [`Self::connect`].
    pub fn connected_peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// Connects a bound socket to `peer` (see [`Self::connect`]).
    fn connect_to(&mut self, peer: SocketAddr) -> io::Result<()> {
        self.socket.connect(peer)?;
        self.peer = Some(peer);
        Ok(())
    }

    /// Sends `head` and `body` as one datagram without joining them first
    /// (one `sendmsg` with two parts on Unix). `peer` `None` sends to the
    /// connected peer. A connected socket reports an ICMP error an earlier
    /// datagram drew (`is_reported_icmp_error`) on a later call,
    /// which then sends nothing; that datagram was not refused, so the send
    /// is tried once more.
    pub fn send_parts_to(
        &mut self,
        peer: Option<SocketAddr>,
        head: &[u8],
        body: &[u8],
    ) -> io::Result<usize> {
        match self.send_parts_once(peer, head, body) {
            Err(error) if is_reported_icmp_error(&error) => self.send_parts_once(peer, head, body),
            result => result,
        }
        .map_err(normalize_udp_send_error)
    }

    #[cfg(unix)]
    fn send_parts_once(
        &mut self,
        peer: Option<SocketAddr>,
        head: &[u8],
        body: &[u8],
    ) -> io::Result<usize> {
        #[cfg(test)]
        if let Some(error) = self.test_send_errors.pop_front() {
            return Err(io::Error::from_raw_os_error(error));
        }
        use nix::sys::socket::{sendmsg, MsgFlags, SockaddrStorage};
        use std::io::IoSlice;
        use std::os::fd::AsRawFd;
        let parts_two = [IoSlice::new(head), IoSlice::new(body)];
        let parts = if body.is_empty() {
            &parts_two[..1]
        } else if head.is_empty() {
            &parts_two[1..]
        } else {
            &parts_two[..]
        };
        let address = peer.map(SockaddrStorage::from);
        sendmsg(
            self.socket.as_raw_fd(),
            parts,
            &[],
            MsgFlags::empty(),
            address.as_ref(),
        )
        .map_err(nix_to_io)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    pub(crate) fn can_batch_send(&self) -> bool {
        #[cfg(test)]
        if !self.test_send_errors.is_empty() {
            return false;
        }
        !self.librist_socket_retries && self.peer.is_none()
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    pub(crate) fn can_batch_single(&self) -> bool {
        #[cfg(test)]
        if !self.test_send_errors.is_empty() {
            return false;
        }
        !self.librist_socket_retries
    }

    #[cfg(not(unix))]
    fn send_parts_once(
        &mut self,
        peer: Option<SocketAddr>,
        head: &[u8],
        body: &[u8],
    ) -> io::Result<usize> {
        let datagram = if body.is_empty() {
            head
        } else if head.is_empty() {
            body
        } else {
            self.send_scratch.clear();
            self.send_scratch.reserve(head.len() + body.len());
            self.send_scratch.extend_from_slice(head);
            self.send_scratch.extend_from_slice(body);
            &self.send_scratch
        };
        match peer {
            Some(peer) => self.socket.send_to(datagram, peer),
            None => self.socket.send(datagram),
        }
    }

    pub fn set_multicast_loop_v4(&self, on: bool) -> io::Result<()> {
        self.socket.set_multicast_loop_v4(on)
    }

    pub fn set_multicast_loop_v6(&self, on: bool) -> io::Result<()> {
        SockRef::from(&self.socket).set_multicast_loop_v6(on)
    }

    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> io::Result<()> {
        self.socket.set_multicast_ttl_v4(ttl)
    }

    pub fn set_multicast_hops_v6(&self, hops: u32) -> io::Result<()> {
        SockRef::from(&self.socket).set_multicast_hops_v6(hops)
    }

    fn set_multicast_hop_limit(&self, limit: u8) -> io::Result<()> {
        if self.local_addr()?.is_ipv4() {
            self.set_multicast_ttl_v4(u32::from(limit))
        } else {
            self.set_multicast_hops_v6(u32::from(limit))
        }
    }

    pub fn set_multicast_if_v4(&self, interface: Ipv4Addr) -> io::Result<()> {
        SockRef::from(&self.socket).set_multicast_if_v4(&interface)
    }

    pub fn set_multicast_if_v6(&self, interface: u32) -> io::Result<()> {
        SockRef::from(&self.socket).set_multicast_if_v6(interface)
    }

    pub fn set_multicast_interface(&self, interface: &NetworkInterface) -> io::Result<()> {
        let resolved = resolve_network_interface(interface)?;
        if self.local_addr()?.is_ipv4() {
            self.set_multicast_if_v4(resolve_interface_ipv4(interface, resolved)?)
        } else {
            self.set_multicast_if_v6(resolved.index)
        }
    }

    pub fn socket_buffer_sizes(&self) -> io::Result<SocketBufferSizes> {
        let socket = SockRef::from(&self.socket);
        Ok(SocketBufferSizes {
            receive: socket.recv_buffer_size()?,
            send: socket.send_buffer_size()?,
        })
    }

    pub fn set_socket_buffer_sizes(
        &self,
        receive: usize,
        send: usize,
    ) -> io::Result<SocketBufferSizes> {
        validate_socket_buffer_size(receive)?;
        validate_socket_buffer_size(send)?;
        let socket = SockRef::from(&self.socket);
        socket.set_recv_buffer_size(receive)?;
        socket.set_send_buffer_size(send)?;
        self.socket_buffer_sizes()
    }

    pub fn configure_optimal_socket_buffers(&self) -> io::Result<SocketBufferSizes> {
        let socket = SockRef::from(&self.socket);
        configure_optimal_socket_buffer(
            || socket.recv_buffer_size(),
            |size| socket.set_recv_buffer_size(size),
            "receive",
        )?;
        configure_optimal_socket_buffer(
            || socket.send_buffer_size(),
            |size| socket.set_send_buffer_size(size),
            "send",
        )?;
        self.socket_buffer_sizes()
    }

    pub fn join_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        SockRef::from(&self.socket).set_multicast_all_v4(false)?;
        self.socket.join_multicast_v4(&multiaddr, &interface)
    }

    pub fn leave_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> io::Result<()> {
        self.socket.leave_multicast_v4(&multiaddr, &interface)
    }

    pub fn join_ssm_v4(
        &self,
        source: Ipv4Addr,
        group: Ipv4Addr,
        interface: Ipv4Addr,
    ) -> io::Result<()> {
        validate_ssm_v4(source, group)?;
        #[cfg(target_os = "linux")]
        SockRef::from(&self.socket).set_multicast_all_v4(false)?;
        SockRef::from(&self.socket).join_ssm_v4(&source, &group, &interface)
    }

    pub fn leave_ssm_v4(
        &self,
        source: Ipv4Addr,
        group: Ipv4Addr,
        interface: Ipv4Addr,
    ) -> io::Result<()> {
        validate_ssm_v4(source, group)?;
        SockRef::from(&self.socket).leave_ssm_v4(&source, &group, &interface)
    }

    pub fn join_multicast_v6(&self, multiaddr: Ipv6Addr, interface: u32) -> io::Result<()> {
        if !multiaddr.is_multicast() {
            return Err(invalid_multicast_group(IpAddr::V6(multiaddr)));
        }
        #[cfg(target_os = "linux")]
        SockRef::from(&self.socket).set_multicast_all_v6(false)?;
        self.socket.join_multicast_v6(&multiaddr, interface)
    }

    pub fn leave_multicast_v6(&self, multiaddr: Ipv6Addr, interface: u32) -> io::Result<()> {
        if !multiaddr.is_multicast() {
            return Err(invalid_multicast_group(IpAddr::V6(multiaddr)));
        }
        self.socket.leave_multicast_v6(&multiaddr, interface)
    }

    pub fn join_multicast(
        &self,
        group: IpAddr,
        interface: &NetworkInterface,
        source: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        let resolved = resolve_network_interface(interface)?;
        match (group, source) {
            (IpAddr::V4(group), Some(source)) => {
                self.join_ssm_v4(source, group, resolve_interface_ipv4(interface, resolved)?)
            }
            (IpAddr::V4(group), None) if group.is_multicast() => {
                self.join_multicast_v4(group, resolve_interface_ipv4(interface, resolved)?)
            }
            (IpAddr::V4(group), None) => Err(invalid_multicast_group(IpAddr::V4(group))),
            (IpAddr::V6(group), None) => self.join_multicast_v6(group, resolved.index),
            (IpAddr::V6(_), Some(_)) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 source-specific multicast is not supported by current librist",
            )),
        }
    }

    pub fn leave_multicast(
        &self,
        group: IpAddr,
        interface: &NetworkInterface,
        source: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        let resolved = resolve_network_interface(interface)?;
        match (group, source) {
            (IpAddr::V4(group), Some(source)) => {
                self.leave_ssm_v4(source, group, resolve_interface_ipv4(interface, resolved)?)
            }
            (IpAddr::V4(group), None) if group.is_multicast() => {
                self.leave_multicast_v4(group, resolve_interface_ipv4(interface, resolved)?)
            }
            (IpAddr::V4(group), None) => Err(invalid_multicast_group(IpAddr::V4(group))),
            (IpAddr::V6(group), None) => self.leave_multicast_v6(group, resolved.index),
            (IpAddr::V6(_), Some(_)) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 source-specific multicast is not supported by current librist",
            )),
        }
    }

    pub fn send_mpegts_payload(&mut self, timestamp: u32, payload: &[u8]) -> io::Result<usize> {
        let header = RtpHeader::new_mpegts(self.next_sequence, timestamp, self.ssrc);
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let packet = encode_packet(header, payload);
        self.send_packet(&packet)
    }

    pub fn send_mpegts_payload_to(
        &mut self,
        peer: SocketAddr,
        timestamp: u32,
        payload: &[u8],
    ) -> io::Result<usize> {
        let header = RtpHeader::new_mpegts(self.next_sequence, timestamp, self.ssrc);
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let packet = encode_packet(header, payload);
        self.socket
            .send_to(&packet, peer)
            .map_err(normalize_udp_send_error)
    }

    pub fn recv_packet<'a>(
        &mut self,
        buf: &'a mut [u8],
    ) -> io::Result<Option<(SocketAddr, RtpPacket<'a>)>> {
        let Some((from, data)) = self.recv_datagram(buf)? else {
            return Ok(None);
        };
        let packet = RtpPacket::decode(data)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(Some((from, packet)))
    }

    pub fn recv_datagram<'a>(
        &mut self,
        buf: &'a mut [u8],
    ) -> io::Result<Option<(SocketAddr, &'a [u8])>> {
        let received = match self.recv_datagram_len(buf) {
            // A connected socket reports an ICMP error for an earlier send
            // on the next call; it says nothing about what is queued.
            Err(error) if self.peer.is_some() && is_reported_icmp_error(&error) => {
                self.recv_datagram_len(buf)
            }
            result => result,
        }?;
        Ok(received.map(|(from, len)| (from, &buf[..len])))
    }

    /// Enables or disables batched UDP reads (`recvmmsg(2)` on Linux/BSD).
    /// Callers using edge-triggered `mio::Poll` with batching enabled should
    /// check [`Self::has_buffered_datagrams`] before waiting for readiness.
    pub fn set_recv_batching(&mut self, enabled: bool) {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        ))]
        {
            if enabled {
                self.recv_batch
                    .get_or_insert_with(|| Box::new(recv_batch::RecvMmsgRing::new()));
            } else {
                self.recv_batch = None;
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        )))]
        let _ = enabled;
    }

    /// Returns whether batched UDP reads are enabled on this socket.
    pub fn recv_batching_enabled(&self) -> bool {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        ))]
        {
            self.recv_batch.is_some()
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        )))]
        {
            false
        }
    }

    /// Returns whether datagrams already read by a `recvmmsg(2)` batch are
    /// waiting to be consumed from this socket's user-space ring.
    pub fn has_buffered_datagrams(&self) -> bool {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        ))]
        {
            self.recv_batch
                .as_deref()
                .is_some_and(recv_batch::RecvMmsgRing::has_buffered)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        )))]
        {
            false
        }
    }

    fn recv_datagram_len(&mut self, buf: &mut [u8]) -> io::Result<Option<(SocketAddr, usize)>> {
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        ))]
        {
            use std::os::fd::AsRawFd;
            let Self {
                socket,
                peer,
                recv_batch,
                ..
            } = self;
            if let Some(ring) = recv_batch.as_deref_mut() {
                return ring.recv_into(socket.as_raw_fd(), *peer, buf);
            }
        }
        if buf.len() >= SAFE_RECEIVE_CAPACITY {
            return match self.socket.recv_from(buf) {
                Ok((len, from)) if len > MAX_RIST_DATAGRAM_SIZE => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    OversizedDatagram {
                        peer: Some(from),
                        observed_size: Some(len),
                    },
                )),
                Ok((len, from)) => Ok(Some((from, len))),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
                #[cfg(windows)]
                Err(err) if err.raw_os_error() == Some(10040) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    OversizedDatagram {
                        peer: None,
                        observed_size: None,
                    },
                )),
                Err(err) => Err(err),
            };
        }

        match self.socket.recv_from(&mut self.receive_scratch) {
            Ok((len, from)) if len > MAX_RIST_DATAGRAM_SIZE => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                OversizedDatagram {
                    peer: Some(from),
                    observed_size: Some(len),
                },
            )),
            Ok((len, from)) if len > buf.len() => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TruncatedDatagram {
                    peer: from,
                    datagram_size: len,
                    buffer_capacity: buf.len(),
                },
            )),
            Ok((len, from)) => {
                buf[..len].copy_from_slice(&self.receive_scratch[..len]);
                Ok(Some((from, len)))
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            #[cfg(windows)]
            Err(err) if err.raw_os_error() == Some(10040) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                OversizedDatagram {
                    peer: None,
                    observed_size: None,
                },
            )),
            Err(err) => Err(err),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

fn validate_socket_buffer_size(size: usize) -> io::Result<()> {
    if !(MINIMUM_SOCKET_BUFFER_SIZE..=i32::MAX as usize).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "socket buffer size must be between {MINIMUM_SOCKET_BUFFER_SIZE} and i32::MAX bytes"
            ),
        ));
    }
    Ok(())
}

fn validate_rtp_sequence(split: SplitMode, sequence: Option<u16>) -> io::Result<()> {
    if split != SplitMode::Off && sequence.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "split mode requires automatic RTP sequences",
        ));
    }
    Ok(())
}

fn ensure_split_pair_capacity(payload: &[u8], pending: usize) -> io::Result<()> {
    if !(1..=MAX_RIST_DATAGRAM_SIZE - 32).contains(&payload.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "split payload length exceeds librist's sender limits",
        ));
    }
    if pending > PENDING_SEND_CAPACITY - 2 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "pending-send queue has no room for both split datagrams",
        ));
    }
    Ok(())
}

fn configure_optimal_socket_buffer(
    get: impl Fn() -> io::Result<usize>,
    set: impl Fn(usize) -> io::Result<()>,
    direction: &str,
) -> io::Result<usize> {
    let mut size = get()?;
    if size < TARGET_SOCKET_BUFFER_SIZE {
        let _ = set(TARGET_SOCKET_BUFFER_SIZE);
        size = get()?;
    }
    if size < MINIMUM_SOCKET_BUFFER_SIZE {
        set(MINIMUM_SOCKET_BUFFER_SIZE)?;
        size = get()?;
    }
    if size < MINIMUM_SOCKET_BUFFER_SIZE {
        return Err(io::Error::other(format!(
            "UDP {direction} buffer is {size} bytes; at least {MINIMUM_SOCKET_BUFFER_SIZE} bytes are required"
        )));
    }
    Ok(size)
}

fn simple_rtcp_addr(rtp: SocketAddr) -> io::Result<SocketAddr> {
    if rtp.port() % 2 != 0 || rtp.port() == u16::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Simple-profile RTP port must be even",
        ));
    }
    let mut rtcp = rtp;
    rtcp.set_port(rtp.port() + 1);
    Ok(rtcp)
}

fn ensure_same_address_family(local: SocketAddr, peer: SocketAddr) -> io::Result<()> {
    if local.is_ipv4() == peer.is_ipv4() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("local address {local} and peer address {peer} use different IP families"),
    ))
}

fn invalid_multicast_group(group: IpAddr) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{group} is not a multicast group"),
    )
}

fn validate_ssm_v4(source: Ipv4Addr, group: Ipv4Addr) -> io::Result<()> {
    if !group.is_multicast() {
        return Err(invalid_multicast_group(IpAddr::V4(group)));
    }
    if source.is_unspecified() || source.is_multicast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{source} is not a valid unicast multicast source"),
        ));
    }
    Ok(())
}

fn resolve_network_interface(interface: &NetworkInterface) -> io::Result<ResolvedNetworkInterface> {
    match interface {
        NetworkInterface::Default | NetworkInterface::Index(0) => Ok(ResolvedNetworkInterface {
            index: 0,
            ipv4: Ipv4Addr::UNSPECIFIED,
            ipv6: Some(Ipv6Addr::UNSPECIFIED),
        }),
        NetworkInterface::Address(IpAddr::V4(ipv4)) => Ok(ResolvedNetworkInterface {
            index: interface_index_for_address(IpAddr::V4(*ipv4))?.unwrap_or(0),
            ipv4: *ipv4,
            ipv6: None,
        }),
        NetworkInterface::Address(IpAddr::V6(ipv6)) => Ok(ResolvedNetworkInterface {
            index: interface_index_for_address(IpAddr::V6(*ipv6))?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no network interface owns IPv6 address {ipv6}"),
                )
            })?,
            ipv4: Ipv4Addr::UNSPECIFIED,
            ipv6: Some(*ipv6),
        }),
        NetworkInterface::Index(index) => {
            let ipv4 = interface_ipv4_for_index(*index)?.unwrap_or(Ipv4Addr::UNSPECIFIED);
            let ipv6 = interface_ipv6_for_index(*index)?;
            Ok(ResolvedNetworkInterface {
                index: *index,
                ipv4,
                ipv6,
            })
        }
        NetworkInterface::Name(name) => {
            let index = interface_index_for_name(name)?;
            let ipv4 = interface_ipv4_for_name(name)?.unwrap_or(Ipv4Addr::UNSPECIFIED);
            let ipv6 = interface_ipv6_for_name(name)?;
            Ok(ResolvedNetworkInterface { index, ipv4, ipv6 })
        }
    }
}

#[cfg(unix)]
fn interface_index_for_name(name: &str) -> io::Result<u32> {
    nix::net::if_::if_nametoindex(name).map_err(nix_to_io)
}

#[cfg(not(unix))]
fn interface_index_for_name(name: &str) -> io::Result<u32> {
    name.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "this platform requires a numeric multicast interface index",
        )
    })
}

#[cfg(unix)]
fn interface_ipv4_for_name(name: &str) -> io::Result<Option<Ipv4Addr>> {
    let addresses = nix::ifaddrs::getifaddrs().map_err(nix_to_io)?;
    Ok(addresses
        .filter(|address| address.interface_name == name)
        .filter_map(|address| address.address)
        .find_map(|address| address.as_sockaddr_in().map(|address| address.ip())))
}

#[cfg(not(unix))]
fn interface_ipv4_for_name(_name: &str) -> io::Result<Option<Ipv4Addr>> {
    Ok(None)
}

#[cfg(unix)]
fn interface_ipv6_for_name(name: &str) -> io::Result<Option<Ipv6Addr>> {
    let addresses = nix::ifaddrs::getifaddrs().map_err(nix_to_io)?;
    Ok(addresses
        .filter(|address| address.interface_name == name)
        .filter_map(|address| address.address)
        .find_map(|address| address.as_sockaddr_in6().map(|address| address.ip())))
}

#[cfg(not(unix))]
fn interface_ipv6_for_name(_name: &str) -> io::Result<Option<Ipv6Addr>> {
    Ok(None)
}

#[cfg(unix)]
fn interface_ipv4_for_index(index: u32) -> io::Result<Option<Ipv4Addr>> {
    let name = nix::net::if_::if_indextoname(index)
        .map_err(nix_to_io)?
        .to_string_lossy()
        .into_owned();
    interface_ipv4_for_name(&name)
}

#[cfg(not(unix))]
fn interface_ipv4_for_index(_index: u32) -> io::Result<Option<Ipv4Addr>> {
    Ok(None)
}

#[cfg(unix)]
fn interface_ipv6_for_index(index: u32) -> io::Result<Option<Ipv6Addr>> {
    let name = nix::net::if_::if_indextoname(index)
        .map_err(nix_to_io)?
        .to_string_lossy()
        .into_owned();
    interface_ipv6_for_name(&name)
}

#[cfg(not(unix))]
fn interface_ipv6_for_index(_index: u32) -> io::Result<Option<Ipv6Addr>> {
    Ok(None)
}

#[cfg(unix)]
fn interface_index_for_address(address: IpAddr) -> io::Result<Option<u32>> {
    let addresses = nix::ifaddrs::getifaddrs().map_err(nix_to_io)?;
    for interface in addresses {
        let matches = match (address, interface.address) {
            (IpAddr::V4(expected), Some(actual)) => actual
                .as_sockaddr_in()
                .is_some_and(|actual| actual.ip() == expected),
            (IpAddr::V6(expected), Some(actual)) => actual
                .as_sockaddr_in6()
                .is_some_and(|actual| actual.ip() == expected),
            _ => false,
        };
        if matches {
            return interface_index_for_name(&interface.interface_name).map(Some);
        }
    }
    Ok(None)
}

#[cfg(not(unix))]
fn interface_index_for_address(_address: IpAddr) -> io::Result<Option<u32>> {
    Ok(None)
}

#[cfg(unix)]
fn nix_to_io(error: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(error as i32)
}

fn simple_rtp_addr(rtcp: SocketAddr) -> io::Result<SocketAddr> {
    if rtcp.port() % 2 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Simple-profile RTCP port must be odd",
        ));
    }
    let mut rtp = rtcp;
    rtp.set_port(rtcp.port() - 1);
    Ok(rtp)
}

fn rtcp_reports_match_flow(packets: &[RtcpPacket], flow: u32) -> bool {
    packets.iter().all(
        |packet| !matches!(packet, RtcpPacket::SenderReport(report) if report.ssrc & !1 != flow),
    )
}

const EPHEMERAL_BIND_ATTEMPTS: usize = 128;

fn bind_simple_pair(
    local: SocketAddr,
    ssrc: u32,
    reuse: bool,
) -> io::Result<(RtpUdpSocket, RtpUdpSocket)> {
    bind_simple_pair_preserving_ports(local, ssrc, reuse, &[])
}

fn bind_simple_pair_preserving_ports(
    local: SocketAddr,
    ssrc: u32,
    reuse: bool,
    ports: &[u16],
) -> io::Result<(RtpUdpSocket, RtpUdpSocket)> {
    let bind = |addr| {
        if reuse {
            RtpUdpSocket::bind_reuse(addr, ssrc)
        } else {
            RtpUdpSocket::bind(addr, ssrc)
        }
    };
    if local.port() != 0 {
        let rtcp_addr = simple_rtcp_addr(local)?;
        return Ok((bind(local)?, bind(rtcp_addr)?));
    }

    let mut last_error = None;
    let mut skipped = Vec::new();
    for _ in 0..EPHEMERAL_BIND_ATTEMPTS {
        let first = bind(local)?;
        let first_addr = first.local_addr()?;
        let even = first_addr.port() & !1;
        if ports.contains(&even) || ports.contains(&(even + 1)) {
            skipped.push(first);
            continue;
        }
        if first_addr.port() % 2 == 0 {
            match bind(simple_rtcp_addr(first_addr)?) {
                Ok(rtcp) => return Ok((first, rtcp)),
                Err(error) => last_error = Some(error),
            }
        } else {
            let mut rtp_addr = first_addr;
            rtp_addr.set_port(first_addr.port() - 1);
            match bind(rtp_addr) {
                Ok(rtp) => return Ok((rtp, first)),
                Err(error) => last_error = Some(error),
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "failed to allocate an adjacent Simple-profile port pair",
        )
    }))
}

/// Errors a connected UDP socket returns, on the next send or receive, for
/// an ICMP error an earlier datagram drew (Linux reports hard ICMP errors
/// only to connected sockets): port unreachable (`ECONNREFUSED`), host or
/// administratively prohibited (`EHOSTUNREACH`), network unknown
/// (`ENETUNREACH`), host unknown (`EHOSTDOWN`), protocol unreachable
/// (`ENOPROTOOPT`) and source route failed (`EOPNOTSUPP`). The call that
/// returns one did nothing else.
fn is_reported_icmp_error(error: &io::Error) -> bool {
    let connection_refused = error.kind() == io::ErrorKind::ConnectionRefused;
    #[cfg(unix)]
    {
        connection_refused
            || matches!(
                error.raw_os_error(),
                Some(
                    libc::ECONNREFUSED
                        | libc::EHOSTUNREACH
                        | libc::ENETUNREACH
                        | libc::EHOSTDOWN
                        | libc::ENOPROTOOPT
                        | libc::EOPNOTSUPP
                )
            )
    }
    #[cfg(not(unix))]
    {
        connection_refused
    }
}

fn normalize_udp_send_error(error: io::Error) -> io::Error {
    if is_udp_enobufs(&error) {
        io::Error::new(io::ErrorKind::WouldBlock, error)
    } else {
        error
    }
}

#[cfg(unix)]
fn is_udp_enobufs(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ENOBUFS)
}

#[cfg(windows)]
fn is_udp_enobufs(error: &io::Error) -> bool {
    // WSAENOBUFS is the WinSock error for exhausted kernel buffers.
    error.raw_os_error() == Some(10055)
}

#[cfg(not(any(unix, windows)))]
fn is_udp_enobufs(_error: &io::Error) -> bool {
    false
}

fn bind_reuse_udp(local: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if local.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&local.into())?;
    socket.set_nonblocking(true)?;
    let socket: StdUdpSocket = socket.into();
    Ok(UdpSocket::from_std(socket))
}

/// Sends a datagram at once when nothing is queued ahead of it (FIFO), or
/// queues it, joined into a reused buffer, when the socket would block. A
/// datagram to the socket's connected peer goes without an address. A
/// connected peer that is not listening drops it, as the path would.
fn send_or_queue(
    socket: &mut RtpUdpSocket,
    pending: &mut VecDeque<PendingDatagram>,
    spare: &mut Vec<Vec<u8>>,
    peer: SocketAddr,
    head: &[u8],
    body: &[u8],
) -> io::Result<()> {
    write_or_queue(socket, pending, spare, peer, head, body).map(|_| ())
}

fn write_or_queue(
    socket: &mut RtpUdpSocket,
    pending: &mut VecDeque<PendingDatagram>,
    spare: &mut Vec<Vec<u8>>,
    peer: SocketAddr,
    head: &[u8],
    body: &[u8],
) -> io::Result<DatagramWrite> {
    if pending.is_empty() {
        match send_parts(socket, peer, head, body) {
            Ok(write) => return Ok(write),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    if pending.len() >= PENDING_SEND_CAPACITY {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "RIST pending-send queue is full",
        ));
    }
    queue_datagram(pending, spare, peer, head, body);
    Ok(DatagramWrite::Sent)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DatagramWrite {
    Sent,
    Dropped,
}

fn send_scheduled_repairs<S, P>(
    sender: &mut S,
    repairs: Vec<rist_core::simple::ScheduledRepair<P>>,
    mut send: impl FnMut(&mut S, &mut P, usize) -> io::Result<bool>,
    mut rollback: impl FnMut(&mut S, rist_core::simple::ScheduledRepair<P>),
) -> io::Result<usize> {
    let mut repairs = repairs.into_iter();
    let mut sent = 0;
    while let Some(mut repair) = repairs.next() {
        match send(sender, &mut repair.packet, repairs.len() + 1) {
            Ok(true) => sent += 1,
            Ok(false) => rollback(sender, repair),
            Err(error) => {
                // Core has already accounted the complete selected batch.
                rollback(sender, repair);
                for unsent in repairs {
                    rollback(sender, unsent);
                }
                return Err(error);
            }
        }
    }
    Ok(sent)
}

const LIBRIST_SOCKET_ATTEMPTS: u8 = 10;

fn send_parts(
    socket: &mut RtpUdpSocket,
    peer: SocketAddr,
    head: &[u8],
    body: &[u8],
) -> io::Result<DatagramWrite> {
    let connected = socket.connected_peer() == Some(peer);
    let target = if connected { None } else { Some(peer) };
    let result = if socket.librist_socket_retries {
        let mut result = socket.send_parts_once(target, head, body);
        // Connected UDP can report an earlier datagram's ICMP error.
        if connected && result.as_ref().is_err_and(is_reported_icmp_error) {
            result = socket.send_parts_once(target, head, body);
        }
        if result.as_ref().is_err_and(retryable_socket_send_error) {
            // Advanced Control and Type 8 use their own one-shot socket writes.
            let one_attempt = AdvancedPacket::looks_like(head)
                && AdvancedPacket::decode(head).is_ok_and(|packet| {
                    packet.header.encapsulation != AdvancedEncapsulation::Direct
                });
            if !one_attempt {
                for _ in 1..LIBRIST_SOCKET_ATTEMPTS {
                    socket.backpressure_stats.retries =
                        socket.backpressure_stats.retries.saturating_add(1);
                    result = socket.send_parts_once(target, head, body);
                    if !result.as_ref().is_err_and(retryable_socket_send_error) {
                        break;
                    }
                }
            }
        }
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock || is_udp_enobufs(error))
        {
            socket.backpressure_stats.drops = socket.backpressure_stats.drops.saturating_add(1);
            return Ok(DatagramWrite::Dropped);
        }
        result
    } else {
        socket.send_parts_to(target, head, body)
    };
    match result {
        Ok(len) if len == head.len() + body.len() => Ok(DatagramWrite::Sent),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "UDP send accepted a partial datagram",
        )),
        // Reported again on the retry: the path drops it, as it would
        // have dropped it on an unconnected socket, which never hears.
        Err(error) if connected && is_reported_icmp_error(&error) => {
            Ok(if socket.librist_socket_retries {
                DatagramWrite::Dropped
            } else {
                DatagramWrite::Sent
            })
        }
        Err(error) => Err(error),
    }
}

fn retryable_socket_send_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock && !is_udp_enobufs(error)
}

fn queue_datagram(
    pending: &mut VecDeque<PendingDatagram>,
    spare: &mut Vec<Vec<u8>>,
    peer: SocketAddr,
    head: &[u8],
    body: &[u8],
) {
    let mut bytes = spare.pop().unwrap_or_default();
    bytes.clear();
    bytes.extend_from_slice(head);
    bytes.extend_from_slice(body);
    pending.push_back(PendingDatagram { bytes, peer });
}

/// Sends queued datagrams in FIFO order until the socket would block; the
/// buffers sent are kept for reuse.
fn flush_queue(
    socket: &mut RtpUdpSocket,
    pending: &mut VecDeque<PendingDatagram>,
    spare: &mut Vec<Vec<u8>>,
) -> io::Result<usize> {
    let mut sent = 0;
    while let Some(packet) = pending.front() {
        match send_parts(socket, packet.peer, &packet.bytes, &[]) {
            Ok(write) => {
                let packet = pending.pop_front().expect("front was checked");
                if spare.len() < PENDING_SEND_CAPACITY {
                    spare.push(packet.bytes);
                }
                sent += usize::from(write == DatagramWrite::Sent);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        }
    }
    Ok(sent)
}

pub struct SimpleMioSender {
    rtp_socket: RtpUdpSocket,
    rtcp_socket: RtpUdpSocket,
    core: SimpleSenderCore,
    retry_cadence: RetryCadence,
    arrival_clock: Option<fn() -> u64>,
    split_mode: SplitMode,
    peer: Option<SocketAddr>,
    listening: bool,
    pending: VecDeque<PendingDatagram>,
    rtcp_pending: VecDeque<PendingDatagram>,
    spare: Vec<Vec<u8>>,
    /// When the SR/echo timer is next due (see [`MainMioSender`]).
    next_timer_at: Option<Instant>,
    /// Feedback served from inside the send path (see
    /// [`INLINE_SERVICE_EVERY`]).
    inline: InlineService,
}

/// Readiness of a Simple sender covers both its sockets under one token
/// (feedback arrives on the RTCP port). Sleep until the
/// [`SimpleMioSender::service`] deadline and call it on wakeup.
impl Source for SimpleMioSender {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.rtp_socket.register(registry, token, interests)?;
        self.rtcp_socket.register(registry, token, interests)
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.rtp_socket.reregister(registry, token, interests)?;
        self.rtcp_socket.reregister(registry, token, interests)
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        self.rtp_socket.deregister(registry)?;
        self.rtcp_socket.deregister(registry)
    }
}

impl SimpleMioSender {
    pub fn set_cname(&mut self, cname: impl Into<String>) {
        self.core.set_cname(cname);
    }

    pub fn connect(
        local: SocketAddr,
        peer: SocketAddr,
        ssrc: u32,
        history_packets: usize,
    ) -> io::Result<Self> {
        ensure_same_address_family(local, peer)?;
        simple_rtcp_addr(peer)?;
        let (mut rtp_socket, rtcp_socket) = bind_simple_pair(local, ssrc, false)?;
        // Let the kernel cache the unicast route. Multicast interface
        // selection can happen after construction, so route each send.
        if !peer.ip().is_multicast() {
            rtp_socket.connect_to(peer)?;
        }
        Ok(Self::with_sockets(
            rtp_socket,
            rtcp_socket,
            ssrc,
            history_packets,
            Some(peer),
        ))
    }

    pub fn listen(local: SocketAddr, ssrc: u32, history_packets: usize) -> io::Result<Self> {
        let (rtp_socket, rtcp_socket) = bind_simple_pair(local, ssrc, false)?;
        Ok(Self::with_sockets(
            rtp_socket,
            rtcp_socket,
            ssrc,
            history_packets,
            None,
        ))
    }

    fn with_sockets(
        rtp_socket: RtpUdpSocket,
        rtcp_socket: RtpUdpSocket,
        ssrc: u32,
        history_packets: usize,
        peer: Option<SocketAddr>,
    ) -> Self {
        Self {
            rtp_socket,
            rtcp_socket,
            core: SimpleSenderCore::new(ssrc, history_packets),
            retry_cadence: RetryCadence::default(),
            arrival_clock: None,
            split_mode: SplitMode::Off,
            peer,
            listening: peer.is_none(),
            pending: VecDeque::with_capacity(PENDING_SEND_CAPACITY),
            rtcp_pending: VecDeque::with_capacity(PENDING_SEND_CAPACITY),
            spare: Vec::new(),
            next_timer_at: None,
            inline: InlineService::default(),
        }
    }

    pub fn build_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> OutboundPacket {
        self.core.send_payload(payload, ntp_timestamp, now)
    }

    pub fn build_payload_with_sequence(
        &mut self,
        sequence: u32,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> OutboundPacket {
        self.core
            .send_payload_with_sequence(sequence, payload, ntp_timestamp, now)
    }

    pub fn enable_null_packet_suppression(&mut self) {
        self.core.enable_null_packet_suppression();
    }

    pub fn disable_null_packet_suppression(&mut self) {
        self.core.disable_null_packet_suppression();
    }

    pub fn null_packet_suppression_enabled(&self) -> bool {
        self.core.null_packet_suppression_enabled()
    }

    pub fn set_next_sequence(&mut self, sequence: u32) {
        self.core.set_next_sequence(sequence);
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        self.retry_cadence.register_single(&recovery);
        self.core.set_recovery_config(recovery, congestion_control);
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        self.rtp_socket.librist_socket_retries = tuning.librist_socket_retries;
        self.rtcp_socket.librist_socket_retries = tuning.librist_socket_retries;
        if self.retry_cadence.set_enabled(tuning.librist_retry_pacing) {
            self.retry_cadence
                .register_single(self.core.send_recovery_settings(None).0);
        }
        self.core.set_recovery_tuning(tuning);
    }

    pub fn stats(&self) -> SenderStats {
        self.core.stats()
    }

    pub fn socket_backpressure_stats(&self) -> SocketBackpressureStats {
        let mut stats = self.rtp_socket.backpressure_stats;
        stats.merge(self.rtcp_socket.backpressure_stats);
        stats
    }

    pub fn send_outbound(&mut self, packet: &OutboundPacket) -> io::Result<usize> {
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        self.flush_pending()?;
        let write = write_or_queue(
            &mut self.rtp_socket,
            &mut self.pending,
            &mut self.spare,
            peer,
            &packet.bytes,
            &[],
        )?;
        Ok(packet.bytes.len() * usize::from(write == DatagramWrite::Sent))
    }

    /// Sends one payload and returns the packet sent. Also sends the SR and
    /// echo request when due (see [`MainMioSender::send_payload`]). Use
    /// [`Self::send_payload_meta`] when the bytes are not needed.
    pub fn send_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<OutboundPacket> {
        let mut bytes = Vec::new();
        let sequence =
            self.send_payload_parts(payload, ntp_timestamp, ntp_timestamp, now, None, |rtp| {
                bytes = rtp.to_vec();
            })?;
        Ok(OutboundPacket {
            sequence,
            retry: false,
            bytes,
        })
    }

    /// [`Self::send_payload`] without the bytes: sent straight from the
    /// history slot it was encoded into. Returns the RTP sequence.
    pub fn send_payload_meta(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<u32> {
        self.send_payload_parts(payload, ntp_timestamp, ntp_timestamp, now, None, |_| {})
    }

    pub fn set_split_mode(&mut self, mode: SplitMode) {
        self.split_mode = mode;
    }

    /// Sample an egress clock in NTP units for original media. Repairs keep source time.
    pub fn set_arrival_clock(&mut self, clock: Option<fn() -> u64>) {
        self.arrival_clock = clock;
    }

    /// Select the media clock for the RTP field of sender reports.
    pub fn set_sender_report_clock(&mut self, clock: Option<fn() -> u64>) {
        self.core.set_sender_report_clock(clock);
    }

    /// Sends an application block using the configured split policy.
    pub fn send_payload_block(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<()> {
        self.send_payload_block_with_rtp_sequence(payload, ntp_timestamp, ntp_timestamp, now, None)
    }

    /// Sends a media block with an optional explicit RTP sequence.
    /// `control_ntp` drives the sender's RTCP independently of source time.
    pub fn send_payload_block_with_rtp_sequence(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
    ) -> io::Result<()> {
        validate_rtp_sequence(self.split_mode, sequence)?;
        let Some((first, second)) = self.split_mode.split(payload) else {
            return self
                .send_payload_parts(payload, ntp_timestamp, control_ntp, now, sequence, |_| {})
                .map(|_| ());
        };
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        self.flush_pending()?;
        ensure_split_pair_capacity(payload, self.pending.len())?;
        let sequence = self.core.next_sequence();
        self.core
            .set_next_sequence(sequence.wrapping_add(sequence & 1));
        let Self {
            core,
            arrival_clock,
            pending,
            spare,
            ..
        } = self;
        for half in [first, second] {
            core.send_payload_with_original_timestamp(
                half,
                ntp_timestamp,
                arrival_clock.map(|clock| clock()),
                now,
                None,
                |_, bytes| queue_datagram(pending, spare, peer, bytes, &[]),
            );
        }
        self.flush_pending()?;
        self.after_payload(now, control_ntp);
        Ok(())
    }

    fn send_payload_parts(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
        observe: impl FnOnce(&[u8]),
    ) -> io::Result<u32> {
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        self.ensure_pending_capacity()?;
        if !self.pending.is_empty() {
            self.flush_pending()?;
        }
        let Self {
            core,
            rtp_socket,
            pending,
            spare,
            ..
        } = self;
        let sequence = core.send_payload_with_original_timestamp(
            payload,
            ntp_timestamp,
            self.arrival_clock.map(|clock| clock()),
            now,
            sequence,
            |sequence, rtp| {
                observe(rtp);
                send_or_queue(rtp_socket, pending, spare, peer, rtp, &[]).map(|()| sequence)
            },
        )?;
        self.after_payload(now, control_ntp);
        Ok(sequence)
    }

    fn after_payload(&mut self, now: Instant, ntp_timestamp: u64) {
        self.retry_cadence.observe_original(now);
        if self.next_timer_at.map_or(true, |at| now >= at) {
            if let Some(packet) = self.core.poll_rtcp(now, ntp_timestamp) {
                let _ = self.send_rtcp(&packet);
            }
            self.next_timer_at = Some(
                self.core
                    .next_rtcp_at()
                    .unwrap_or(now + std::time::Duration::from_millis(100)),
            );
        }
        if self.inline.due() {
            self.serve_inline(now);
        } else if self.retry_cadence.ready(now) {
            let _ = self.poll_paced_retries(now, None);
        }
    }

    /// The send path's own feedback service, as
    /// [`MainMioSender`]'s: up to 64 waiting feedback datagrams served
    /// (their retransmissions are not reported), then due repairs.
    fn serve_inline(&mut self, now: Instant) {
        let mut buf = self.inline.take_buf();
        let mut drained = false;
        for _ in 0..INLINE_READ_LIMIT {
            if self.pending.len() >= PENDING_SEND_CAPACITY {
                break;
            }
            match self.service_read(&mut buf) {
                Ok(ServiceRead::Read) => {}
                Ok(ServiceRead::Drained) => {
                    drained = true;
                    break;
                }
                Err(_) => break,
            }
        }
        self.inline.buf = buf;
        if !drained {
            self.inline.wake(now);
        }
        let _ = self.poll_repairs_and_send(now);
    }

    /// The Simple-profile [`MainMioSender::service`]: flushes the queues,
    /// serves feedback until the RTCP socket is drained (at most 512
    /// datagrams; feedback from another address is read and ignored),
    /// sends the SR/echo request and due repairs, and returns when to call
    /// it again (`now` when it stopped at the read limit).
    pub fn service(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
        buf: &mut [u8],
    ) -> io::Result<Option<Instant>> {
        self.inline.wake_at = None;
        self.inline.sends = 0;
        self.flush_pending()?;
        let mut more_to_read = true;
        for _ in 0..SERVICE_READ_LIMIT {
            if self.pending.len() >= PENDING_SEND_CAPACITY
                || self.service_read(buf)? == ServiceRead::Drained
            {
                more_to_read = false;
                break;
            }
        }
        if self.peer.is_some() {
            match self.poll_rtcp_and_send(now, ntp_timestamp) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        self.next_timer_at = self.core.next_rtcp_at();
        Ok(service_deadline(
            now,
            self.next_timeout(),
            more_to_read,
            !(self.pending.is_empty() && self.rtcp_pending.is_empty()),
        ))
    }

    /// One read of the `service` loop.
    fn service_read(&mut self, buf: &mut [u8]) -> io::Result<ServiceRead> {
        let (from, feedback) = match self.rtcp_socket.recv_datagram(buf) {
            Ok(Some(received)) => received,
            Ok(None) => return Ok(ServiceRead::Drained),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Ok(ServiceRead::Read)
            }
            Err(error) => return Err(error),
        };
        match self.handle_feedback_and_retransmit_from(from, feedback) {
            Ok(_) => Ok(ServiceRead::Read),
            Err(error) if service_read_error_is_local(&error) => Ok(ServiceRead::Read),
            Err(error) => Err(error),
        }
    }

    /// Retries queued datagrams in FIFO order. A `WouldBlock` condition keeps
    /// the exact encoded bytes at the head of the bounded queue.
    pub fn flush_pending(&mut self) -> io::Result<usize> {
        let sent = flush_queue(&mut self.rtp_socket, &mut self.pending, &mut self.spare)?;
        Ok(sent
            + flush_queue(
                &mut self.rtcp_socket,
                &mut self.rtcp_pending,
                &mut self.spare,
            )?)
    }

    pub fn pending_send_len(&self) -> usize {
        self.pending.len() + self.rtcp_pending.len()
    }

    fn ensure_pending_capacity(&self) -> io::Result<()> {
        if self.pending.len() >= PENDING_SEND_CAPACITY {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "RIST pending-send queue is full",
            ))
        } else {
            Ok(())
        }
    }

    pub fn set_multicast_loop_v4(&self, on: bool) -> io::Result<()> {
        self.rtp_socket.set_multicast_loop_v4(on)?;
        self.rtcp_socket.set_multicast_loop_v4(on)
    }

    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> io::Result<()> {
        self.rtp_socket.set_multicast_ttl_v4(ttl)?;
        self.rtcp_socket.set_multicast_ttl_v4(ttl)
    }

    pub fn set_multicast_if_v4(&self, interface: Ipv4Addr) -> io::Result<()> {
        self.rtp_socket.set_multicast_if_v4(interface)?;
        self.rtcp_socket.set_multicast_if_v4(interface)
    }

    pub fn configure_multicast(
        &self,
        interface: &NetworkInterface,
        ttl_or_hops: Option<u8>,
        loopback: bool,
    ) -> io::Result<()> {
        self.rtp_socket.set_multicast_interface(interface)?;
        self.rtcp_socket.set_multicast_interface(interface)?;
        if self.local_addr()?.is_ipv4() {
            self.set_multicast_loop_v4(loopback)?;
            if let Some(ttl) = ttl_or_hops {
                self.set_multicast_ttl_v4(u32::from(ttl))?;
            }
        } else {
            self.rtp_socket.set_multicast_loop_v6(loopback)?;
            self.rtcp_socket.set_multicast_loop_v6(loopback)?;
            if let Some(hops) = ttl_or_hops {
                self.rtp_socket.set_multicast_hops_v6(u32::from(hops))?;
                self.rtcp_socket.set_multicast_hops_v6(u32::from(hops))?;
            }
        }
        Ok(())
    }

    pub fn send_rtcp(&mut self, packet: &[u8]) -> io::Result<usize> {
        let peer = simple_rtcp_addr(self.peer.ok_or_else(no_remote_peer_error)?)?;
        self.send_rtcp_to(peer, packet, Instant::now())
    }

    fn send_rtcp_to(&mut self, peer: SocketAddr, packet: &[u8], now: Instant) -> io::Result<usize> {
        self.ensure_rtcp_pending_capacity()?;
        self.rtcp_pending.push_back(PendingDatagram {
            bytes: packet.to_vec(),
            peer,
        });
        self.flush_pending()?;
        self.core.record_control_bandwidth(now, packet.len());
        Ok(packet.len())
    }

    pub fn send_echo_request_at(&mut self, ntp_timestamp: u64) -> io::Result<usize> {
        let packet = self.core.build_echo_request(ntp_timestamp);
        self.send_rtcp(&packet)
    }

    pub fn poll_rtcp_and_send(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
    ) -> io::Result<Option<usize>> {
        self.poll_repairs_and_send(now)?;
        self.ensure_rtcp_pending_capacity()?;
        let Some(packet) = self.core.poll_rtcp(now, ntp_timestamp) else {
            return Ok(None);
        };
        let peer = simple_rtcp_addr(self.peer.ok_or_else(no_remote_peer_error)?)?;
        self.send_rtcp_to(peer, &packet, now).map(Some)
    }

    /// Reads one feedback datagram and sends what it asks for. When the
    /// socket is drained, sends the repairs due on the sender's own
    /// schedule (see [`Self::poll_repairs_and_send`]) and returns `None`.
    pub fn try_recv_feedback_and_retransmit(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<Vec<OutboundPacket>>> {
        let Some((from, feedback)) = self.rtcp_socket.recv_datagram(buf)? else {
            self.inline.wake_at = None;
            self.poll_due_repairs()?;
            return Ok(None);
        };
        self.handle_feedback_and_retransmit_from(from, feedback)
    }

    pub fn try_recv_feedback_and_retransmit_at(
        &mut self,
        buf: &mut [u8],
        now_ntp: u64,
    ) -> io::Result<Option<Vec<OutboundPacket>>> {
        let Some((from, feedback)) = self.rtcp_socket.recv_datagram(buf)? else {
            self.inline.wake_at = None;
            self.poll_due_repairs()?;
            return Ok(None);
        };
        self.handle_feedback_and_retransmit_at_from(from, feedback, now_ntp)
            .map(|retries| Some(retries.unwrap_or_default()))
    }

    fn handle_feedback_and_retransmit_from(
        &mut self,
        from: SocketAddr,
        feedback: &[u8],
    ) -> io::Result<Option<Vec<OutboundPacket>>> {
        self.handle_feedback_and_retransmit_at_from(from, feedback, ntp_now())
    }

    /// Sends the repairs the sender owes on its own schedule that are due at
    /// `now`: second copies of late repairs (and tail probes). The receive
    /// calls and [`Self::poll_rtcp_and_send`] call this; a caller that
    /// sleeps can wake at [`Self::next_timeout`]. Repairs go out at once
    /// or queue; the core hands over only what the queue has room for, and
    /// the queue is flushed whenever it fills. Only when the socket itself
    /// would block with the queue full are the rest dropped (they are extra
    /// copies), counted in `repairs_dropped_queue_full`. Returns the
    /// repairs sent or queued.
    pub fn poll_repairs_and_send(&mut self, now: Instant) -> io::Result<usize> {
        let Some(peer) = self.peer else {
            return Ok(0);
        };
        let mut queued = self.poll_paced_retries(now, None)?.count;
        if self.core.next_repair_at().map_or(true, |at| at > now) {
            return Ok(queued);
        }
        if self.rtp_socket.librist_socket_retries && !self.pending.is_empty() {
            self.flush_pending()?;
        }
        loop {
            let mut room = PENDING_SEND_CAPACITY.saturating_sub(self.pending.len());
            if room == 0 {
                flush_queue(&mut self.rtp_socket, &mut self.pending, &mut self.spare)?;
                room = PENDING_SEND_CAPACITY.saturating_sub(self.pending.len());
            }
            if room == 0 {
                self.core.discard_due_repairs_at(now);
                break;
            }
            let repairs = self.core.poll_scheduled_repairs_limited_at(now, room);
            if repairs.is_empty() {
                break;
            }
            queued += send_scheduled_repairs(
                self,
                repairs,
                |sender, packet, _| {
                    write_or_queue(
                        &mut sender.rtp_socket,
                        &mut sender.pending,
                        &mut sender.spare,
                        peer,
                        &packet.bytes,
                        &[],
                    )
                    .map(|write| write == DatagramWrite::Sent)
                },
                |sender, repair| {
                    sender.core.scheduled_repair_not_sent(
                        repair.packet.sequence,
                        repair.packet.bytes.len(),
                        repair.kind,
                    );
                },
            )?;
        }
        self.flush_pending()?;
        Ok(queued)
    }

    fn poll_due_repairs(&mut self) -> io::Result<()> {
        if self.core.next_repair_at().is_some() || self.retry_cadence.next_due().is_some() {
            self.poll_repairs_and_send(Instant::now())?;
        }
        Ok(())
    }

    /// When the sender next has something to send on its own: an SR or
    /// echo request ([`Self::poll_rtcp_and_send`]) or a scheduled repair;
    /// `now` when the send path left feedback unread.
    pub fn next_timeout(&self) -> Option<Instant> {
        [
            self.core.next_rtcp_at(),
            self.core.next_repair_at(),
            self.retry_cadence.next_due(),
            self.inline.wake_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Echo responses first (best effort: a full queue drops them, as a
    /// lost datagram would), then the retransmissions.
    fn send_feedback_outcome(
        &mut self,
        from: SocketAddr,
        outcome: &mut FeedbackOutcome,
        now: Instant,
    ) -> io::Result<()> {
        for response in &outcome.responses {
            match self.send_rtcp_to(from, response, now) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        let mut retained = 0;
        for index in 0..outcome.retries.len() {
            let retry = &outcome.retries[index];
            match self.send_outbound(retry) {
                Ok(0) => self.core.retransmit_not_sent(retry.sequence),
                Ok(_) => {
                    outcome.retries.swap(retained, index);
                    retained += 1;
                }
                // Preserve the native queue-full feedback result.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    for unsent in &outcome.retries[index..] {
                        self.core.retransmit_not_sent(unsent.sequence);
                    }
                    outcome.retries.drain(retained..index);
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
        outcome.retries.truncate(retained);
        Ok(())
    }

    fn handle_feedback_and_retransmit_at_from(
        &mut self,
        from: SocketAddr,
        feedback: &[u8],
        now_ntp: u64,
    ) -> io::Result<Option<Vec<OutboundPacket>>> {
        let rtp_peer = simple_rtp_addr(from)?;
        if self
            .peer
            .is_some_and(|peer| !peer.ip().is_multicast() && peer != rtp_peer)
        {
            return Ok(None);
        }
        let now = Instant::now();
        if self.retry_cadence.enabled() {
            let requests = self
                .core
                .decode_feedback_requests(feedback, now_ntp, now)
                .map_err(core_to_io_error)?;
            self.peer.get_or_insert(rtp_peer);
            // A configured Simple caller contributes RTP and RTCP peers in C.
            self.core.admit_paced_requests(
                &requests.sequences,
                now,
                !self.listening,
                |sequence, congestion| self.retry_cadence.enqueue(0, sequence, now, congestion),
            );
            let mut outcome = FeedbackOutcome {
                retries: Vec::new(),
                responses: requests.responses,
            };
            self.send_feedback_outcome(from, &mut outcome, now)?;
            return self
                .poll_paced_retries(now, Some(0))
                .map(|sent| Some(sent.packets));
        }
        let mut outcome = self
            .core
            .handle_feedback_outcome_at(feedback, now_ntp, now)
            .map_err(core_to_io_error)?;
        self.peer.get_or_insert(rtp_peer);
        self.send_feedback_outcome(from, &mut outcome, now)?;
        Ok(Some(outcome.retries))
    }

    fn poll_paced_retries(
        &mut self,
        now: Instant,
        report_peer: Option<usize>,
    ) -> io::Result<SentRetries<OutboundPacket>> {
        let mut sent = SentRetries::new(report_peer);
        if !self.retry_cadence.start_cycle(now) {
            return Ok(sent);
        }
        if self.pending.len() >= ORIGINAL_BACKLOG_LIMIT {
            self.flush_pending()?;
            if self.pending.len() >= ORIGINAL_BACKLOG_LIMIT {
                return Ok(sent);
            }
        }
        while self.pending.len() < ORIGINAL_BACKLOG_LIMIT {
            let Some(request) = self.retry_cadence.pop() else {
                break;
            };
            if let Some(repair) =
                self.core
                    .retransmit_queued_at(request.sequence, request.requested_at, now)
            {
                match self.send_outbound(&repair) {
                    Ok(0) => self.core.retransmit_not_sent(repair.sequence),
                    Ok(_) => {
                        self.retry_cadence.sent();
                        sent.record(0, || repair);
                    }
                    Err(error) => {
                        self.core.retransmit_not_sent(repair.sequence);
                        return Err(error);
                    }
                }
            }
        }
        Ok(sent)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.rtp_socket.local_addr()
    }

    pub fn rtcp_local_addr(&self) -> io::Result<SocketAddr> {
        self.rtcp_socket.local_addr()
    }

    pub fn socket_buffer_sizes(&self) -> io::Result<SimpleSocketBufferSizes> {
        Ok(SimpleSocketBufferSizes {
            rtp: self.rtp_socket.socket_buffer_sizes()?,
            rtcp: self.rtcp_socket.socket_buffer_sizes()?,
        })
    }

    pub fn set_socket_buffer_sizes(
        &self,
        receive: usize,
        send: usize,
    ) -> io::Result<SimpleSocketBufferSizes> {
        self.rtp_socket.set_socket_buffer_sizes(receive, send)?;
        self.rtcp_socket.set_socket_buffer_sizes(receive, send)?;
        self.socket_buffer_sizes()
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    pub fn join_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> io::Result<()> {
        self.rtp_socket.join_multicast_v4(multiaddr, interface)?;
        self.rtcp_socket.join_multicast_v4(multiaddr, interface)
    }

    pub fn leave_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> io::Result<()> {
        self.rtp_socket.leave_multicast_v4(multiaddr, interface)?;
        self.rtcp_socket.leave_multicast_v4(multiaddr, interface)
    }

    pub fn join_multicast(
        &self,
        group: IpAddr,
        interface: &NetworkInterface,
        source: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        self.rtp_socket.join_multicast(group, interface, source)?;
        let result = self.rtcp_socket.join_multicast(group, interface, source);
        if result.is_err() {
            let _ = self.rtp_socket.leave_multicast(group, interface, source);
        }
        result
    }

    pub fn leave_multicast(
        &self,
        group: IpAddr,
        interface: &NetworkInterface,
        source: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        self.rtp_socket.leave_multicast(group, interface, source)?;
        self.rtcp_socket.leave_multicast(group, interface, source)
    }

    fn ensure_rtcp_pending_capacity(&self) -> io::Result<()> {
        if self.rtcp_pending.len() >= PENDING_SEND_CAPACITY {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "RIST RTCP pending-send queue is full",
            ))
        } else {
            Ok(())
        }
    }
}

pub struct SimpleMioReceiver {
    rtp_socket: RtpUdpSocket,
    rtcp_socket: RtpUdpSocket,
    primary_bond_priority: Option<u32>,
    bonded_listeners: Vec<SimpleBondedListener>,
    registration: Option<MultiSenderRegistration>,
    next_rtp_listener: usize,
    next_rtcp_listener: usize,
    core: SimpleReceiverCore,
    sessions: simple_receive_sessions::SimpleReceiverSessions,
    bond: SimpleReceiverBond,
    last_bonded: Option<(u32, SimpleBondAddr)>,
    pair_merge: Option<ReceiverPairMerge>,
    playout: Option<ReceiverPlayoutConfig>,
    path_playout_modes: HashMap<SocketAddr, rist_core::TimingMode>,
    has_path_realtime: bool,
    last_rtcp_peer: Option<SocketAddr>,
    configured_peer: Option<SocketAddr>,
    configured_receive_peer_id: Option<ReceivePeerId>,
    configured_rtcp_fixed: bool,
    configured_rtc: SimpleRtcAssociations,
    configured_rtc_inference: Option<(u32, u64)>,
    configured_media_flow: Option<Box<ConfiguredSimpleFlowStats>>,
}

#[derive(Clone, Copy)]
struct ConfiguredSimpleFlowStats {
    flow_id: u32,
    before: ReceiverStats,
}

impl ConfiguredSimpleFlowStats {
    fn snapshot(self, mut current: ReceiverStats) -> ReceiverStats {
        macro_rules! subtract_counters {
            ($($field:ident),+ $(,)?) => {
                $(current.$field = current.$field.saturating_sub(self.before.$field);)+
            };
        }
        subtract_counters!(
            received_packets,
            received_bytes,
            duplicate_packets,
            recovered_packets,
            recovered_on_third_request,
            recovered_after_third_request,
            total_missing_packets,
            feedback_packets,
            nack_packets,
            nack_entries_sent,
            nack_entries_deferred,
            holes_expired,
            holes_unaddressable,
            holes_reset,
            late_packets,
            retries_exhausted,
            nack_too_late,
            retry_packets_received,
            rtt_samples_echo,
            rtt_samples_karn,
            echo_requests_sent,
            reorder_samples,
            nack_copies_sent,
            forward_jumps,
            rtt_samples_karn_rejected,
            stale_far_behind,
            startup_holes,
            startup_packets,
            clear_packets_dropped,
            decrypt_rejected,
            decrypt_latched,
            nonce_latches,
        );
        current.flow_id = self.flow_id;
        current
    }
}

struct SimpleBondedListener {
    rtp: RtpUdpSocket,
    rtcp: RtpUdpSocket,
    priority: u32,
}

/// Media and its optional timing data before the ordered adapter changes its
/// output timestamp or wire sequence.
#[derive(Debug)]
pub struct WireOrderInput {
    /// The sending endpoint, also available as `path.remote`.
    pub from: SocketAddr,
    pub path: WireReceivePath,
    /// The transport peer that received this packet.
    pub peer_id: Option<ReceivePeerId>,
    /// Receiver-local generation of this packet's recovery and playout state.
    pub receive_epoch: u64,
    /// This packet starts a new sequence run within the existing flow.
    pub sequence_discontinuity: bool,
    /// The RTP SSRC with the retry or unprotected bit cleared.
    pub ssrc: u32,
    /// The receive flow's identifier after any validated Direct association.
    pub logical_flow_id: u32,
    /// The wire virtual ports on Main or the inner and outer Direct Flow IDs.
    pub virtual_ports: Option<VirtualPorts>,
    /// The complete Flow ID extension, when present on a Direct packet.
    pub advanced_flow_id: Option<rist_core::advanced::AdvancedFlowId>,
    pub payload: ReceivedPayload,
    pub pair_merge: Option<PairMergeMetadata>,
    pub rtp_media: Option<RtpMediaMetadata>,
    pub advanced_media: Option<AdvancedMediaMetadata>,
    /// Sender wall-clock NTP correlated to this Direct packet, when available.
    pub advanced_capture_ntp: Option<u64>,
    /// The sender report for this RTP source and flow in realtime mode.
    pub sender_report: Option<SenderReport>,
    /// Physical Simple RTCP source and generation selected for this packet.
    pub sender_report_association: Option<WireRtpClockAssociation>,
}

/// The Simple RTCP connection supplying a packet's realtime clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireRtpClockAssociation {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// Changes when the association is replaced, even if the tuple is reused.
    pub revision: u64,
}

/// The UDP media socket and source that received an accepted wire packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WireReceivePath {
    /// The socket's bound address, which may use a wildcard IP address.
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// The receiving path participates in a shared receive bond.
    pub bonded: bool,
}

/// Source-clock and arrival information for an accepted 90 kHz RTP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpMediaMetadata {
    pub flow_id: u32,
    pub timestamp: u32,
    pub virtual_ports: VirtualPorts,
    pub bonded: bool,
    pub arrived_at: Instant,
}

/// Configuration carried by a transport for its ordered output adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverPlayoutConfig {
    pub mode: rist_core::TimingMode,
    pub buffer: Duration,
}

pub use rist_core::recovery::ReceiveBufferState;

fn set_path_playout_mode(
    modes: &mut HashMap<SocketAddr, rist_core::TimingMode>,
    listeners: &[SocketAddr],
    local: SocketAddr,
    mode: rist_core::TimingMode,
) -> io::Result<()> {
    if mode == rist_core::TimingMode::Rtc || !listeners.contains(&local) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path timing requires a bound socket and source or arrival mode",
        ));
    }
    modes.insert(local, mode);
    Ok(())
}

/// Mio readiness for a Simple Profile receiver covers all its sockets under
/// the one token: RTP payloads and the RTCP the sender sends (echo requests
/// and answers, sender reports). [`SimpleMioReceiver::try_recv_event`] reads
/// both; RTCP sending stays deadline-driven
/// ([`SimpleMioReceiver::next_timeout`]).
impl Source for SimpleMioReceiver {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        let registry_copy = registry.try_clone()?;
        let mut registered = 0;
        let result = self.listener_sockets_mut().try_for_each(|socket| {
            socket.register(registry, token, interests)?;
            registered += 1;
            Ok(())
        });
        if result.is_ok() {
            self.registration = Some(MultiSenderRegistration {
                registry: registry_copy,
                token,
                interests,
            });
        } else {
            for socket in self.listener_sockets_mut().take(registered) {
                let _ = socket.deregister(registry);
            }
        }
        result
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.listener_sockets_mut()
            .try_for_each(|socket| socket.reregister(registry, token, interests))?;
        if let Some(active) = &mut self.registration {
            active.token = token;
            active.interests = interests;
        }
        Ok(())
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        self.registration = None;
        let mut first_error = None;
        for socket in self.listener_sockets_mut() {
            if let Err(error) = socket.deregister(registry) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

/// One datagram read by [`SimpleMioReceiver::try_recv_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimpleReceiverEvent {
    Payload {
        from: SocketAddr,
        payload: ReceivedPayload,
    },
    /// An RTCP compound from the sender, handled; `responses` answers (echo
    /// responses) were sent back.
    Rtcp { from: SocketAddr, responses: usize },
}

impl SimpleMioReceiver {
    pub fn bind(
        local: SocketAddr,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
    ) -> io::Result<Self> {
        let (rtp_socket, rtcp_socket) = bind_simple_pair(local, flow_id, false)?;
        Ok(Self::with_sockets(
            rtp_socket,
            rtcp_socket,
            flow_id,
            cname,
            nack_mode,
        ))
    }

    pub fn bind_reuse(
        local: SocketAddr,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
    ) -> io::Result<Self> {
        let (rtp_socket, rtcp_socket) = bind_simple_pair(local, flow_id, true)?;
        Ok(Self::with_sockets(
            rtp_socket,
            rtcp_socket,
            flow_id,
            cname,
            nack_mode,
        ))
    }

    pub fn connect(
        local: SocketAddr,
        peer: SocketAddr,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
    ) -> io::Result<Self> {
        ensure_same_address_family(local, peer)?;
        let rtcp_peer = simple_rtcp_addr(peer)?;
        Self::connect_with_control(local, peer, rtcp_peer, flow_id, cname, nack_mode, false)
    }

    /// Connects to an explicitly specified Simple RTP and RTCP source pair.
    pub fn connect_with_rtcp(
        local: SocketAddr,
        peer: SocketAddr,
        rtcp: SocketAddr,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
    ) -> io::Result<Self> {
        Self::validate_source_rtcp(local, peer, rtcp)?;
        Self::connect_with_control(local, peer, rtcp, flow_id, cname, nack_mode, true)
    }

    fn connect_with_control(
        local: SocketAddr,
        peer: SocketAddr,
        rtcp_peer: SocketAddr,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
        fixed_control: bool,
    ) -> io::Result<Self> {
        let (rtp_socket, rtcp_socket) = bind_simple_pair(local, flow_id, false)?;
        let mut receiver = Self::with_sockets(rtp_socket, rtcp_socket, flow_id, cname, nack_mode);
        receiver.last_rtcp_peer = Some(rtcp_peer);
        receiver.configured_peer = Some(peer);
        receiver.configured_receive_peer_id = Some(ReceivePeerId::allocate());
        receiver.configured_rtcp_fixed = fixed_control;
        Ok(receiver)
    }

    fn validate_source_rtcp(
        local: SocketAddr,
        rtp: SocketAddr,
        rtcp: SocketAddr,
    ) -> io::Result<()> {
        ensure_same_address_family(local, rtp)?;
        ensure_same_address_family(local, rtcp)?;
        if [rtp, rtcp].into_iter().any(|source| {
            source.port() == 0 || source.ip().is_multicast() || source.ip().is_unspecified()
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple source tuples require unicast addresses and nonzero ports",
            ));
        }
        Ok(())
    }

    fn with_sockets(
        rtp_socket: RtpUdpSocket,
        rtcp_socket: RtpUdpSocket,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
    ) -> Self {
        Self {
            rtp_socket,
            rtcp_socket,
            primary_bond_priority: None,
            bonded_listeners: Vec::new(),
            registration: None,
            next_rtp_listener: 0,
            next_rtcp_listener: 0,
            core: SimpleReceiverCore::new(flow_id, cname, nack_mode),
            sessions: simple_receive_sessions::SimpleReceiverSessions::default(),
            bond: SimpleReceiverBond::default(),
            last_bonded: None,
            pair_merge: None,
            playout: None,
            path_playout_modes: HashMap::new(),
            has_path_realtime: false,
            last_rtcp_peer: None,
            configured_peer: None,
            configured_receive_peer_id: None,
            configured_rtcp_fixed: false,
            configured_rtc: SimpleRtcAssociations::default(),
            configured_rtc_inference: None,
            configured_media_flow: None,
        }
    }

    pub fn try_recv_payload(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<(SocketAddr, ReceivedPayload)>> {
        while let Some((from, packet)) = self.recv_listener_datagram(buf, false)? {
            let output =
                self.accept_rtp_datagram(from, packet, Instant::now(), PairOutput::Arrival)?;
            if output.is_some() || self.pair_merge.is_none() {
                return Ok(output);
            }
        }
        Ok(self
            .pair_merge
            .as_mut()
            .and_then(|merge| merge.release_expired(Instant::now())))
    }

    /// Declare an incoming Simple RTP leg. Its RTCP leg is the next UDP port.
    /// Configured legs carrying the same SSRC share loss tracking.
    pub fn add_bonded_peer(&mut self, peer: SocketAddr, recovery_priority: u32) -> io::Result<()> {
        ensure_same_address_family(self.local_addr()?, peer)?;
        if self.configured_peer.is_some()
            || self.bond.caller_remote(0, false).is_some()
            || peer.ip().is_multicast()
            || peer.port() == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receive bonds require a listener and a unicast RTP source",
            ));
        }
        let path = SimpleBondAddr {
            listener: 0,
            remote: peer,
        };
        let rtcp = match self
            .sessions
            .configured_rtcp(peer)
            .or_else(|| self.bond.fixed_rtcp(path))
        {
            Some(rtcp) => rtcp,
            None => simple_rtcp_addr(peer)?,
        };
        if self
            .sessions
            .configured_rtp(rtcp)
            .is_some_and(|rtp| rtp != peer)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple control tuple is already assigned",
            ));
        }
        let options = self.sessions.peer_configuration(peer);
        if options.is_some() {
            self.bond
                .check_peer_options_capacity(std::iter::once(path))?;
        }
        self.bond
            .add_peer(path, rtcp, recovery_priority, &self.core)?;
        if let Some(options) = options {
            self.bond.configure_peer_options(path, options)?;
        }
        self.sessions.forget_peer(peer);
        Ok(())
    }

    /// Associates an RTP source with an exact RTCP source on the primary
    /// listener. This controls feedback and the Sender Reports used by RTC.
    /// On a bonded receiver this maps the source to its primary RTP/RTCP pair.
    pub fn configure_source_rtcp(&mut self, rtp: SocketAddr, rtcp: SocketAddr) -> io::Result<()> {
        Self::validate_source_rtcp(self.local_addr()?, rtp, rtcp)?;
        let now = Instant::now();
        if let Some(peer) = self.configured_peer {
            if peer != rtp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "RTP source does not match the configured peer",
                ));
            }
            if self.last_rtcp_peer != Some(rtcp) {
                self.last_rtcp_peer = Some(rtcp);
                self.core.reset_rtcp_path(now);
                self.configured_rtc = SimpleRtcAssociations::default();
            }
            self.configured_rtcp_fixed = true;
            self.configured_rtc_inference = None;
            return Ok(());
        }
        if self
            .bond
            .caller_remote(0, false)
            .is_some_and(|peer| peer != rtp)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RTP source does not match the primary bonded caller",
            ));
        }

        let path = SimpleBondAddr {
            listener: 0,
            remote: rtp,
        };
        if self
            .sessions
            .configured_rtp(rtcp)
            .is_some_and(|other| other != rtp)
            || self
                .bond
                .control_peer(SimpleBondAddr {
                    remote: rtcp,
                    ..path
                })
                .is_some_and(|other| other != path)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple control tuple is already assigned",
            ));
        }
        if self.bond.contains(path) {
            return self.bond.configure_source_rtcp(path, rtcp, now);
        }
        if let Some(priority) = self.primary_bond_priority {
            return self.bond.add_peer(path, rtcp, priority, &self.core);
        }
        self.sessions.configure_source_rtcp(rtp, rtcp, now)
    }

    /// Adds a local RTP/RTCP pair to the receiver-wide bond. The original
    /// listener joins the bond at priority zero unless explicitly set here.
    /// Call with an existing bound RTP address to change its priority.
    /// Valid media on these pairs automatically discovers sources by SSRC.
    pub fn add_bonded_listener(
        &mut self,
        local: SocketAddr,
        recovery_priority: u32,
    ) -> io::Result<SocketAddr> {
        if self.configured_peer.is_some() || local.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receiver bonds require unicast listener pairs",
            ));
        }
        if let Some(index) = self.listener_index(local)? {
            if self.bond.caller_remote(index, false).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a Simple caller pair cannot also listen for other peers",
                ));
            }
            if index == 0 {
                self.enable_primary_bond(recovery_priority)?;
            } else {
                self.bonded_listeners[index - 1].priority = recovery_priority;
                self.bond.set_listener_priority(index, recovery_priority);
            }
            return Ok(local);
        }
        self.bind_bonded_pair(local, recovery_priority, None)
    }

    /// Configures the primary bound pair for a Simple receive bond.
    /// A caller starts advertising on its RTCP socket when first polled.
    pub fn configure_primary_bond_path(
        &mut self,
        mut config: SimpleReceiverBondPathConfig,
    ) -> io::Result<()> {
        self.validate_bond_path(self.local_addr()?, &mut config)?;
        if self.bond.path_configured(0)
            || config.remote.is_some()
                && (self.primary_bond_priority.is_some() || self.bond.has_legs_on(0))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the primary Simple bond path is already configured",
            ));
        }
        if config.remote.is_none() {
            self.enable_primary_bond(config.recovery_priority)?;
        }
        let existing = config.remote.and_then(|remote| {
            let options = self.sessions.peer_configuration(remote)?;
            Some((
                SimpleBondAddr {
                    listener: 0,
                    remote,
                },
                options,
            ))
        });
        self.bond
            .check_peer_options_capacity(existing.iter().map(|(path, _)| *path))?;
        self.bond.configure_path(0, config, &self.core)?;
        if let Some((path, options)) = existing {
            self.bond.configure_peer_options(path, options)?;
        }
        self.sessions.clear();
        Ok(())
    }

    /// Binds one more RTP/RTCP pair for a caller or passive path in this bond.
    pub fn add_bonded_path(
        &mut self,
        local: SocketAddr,
        mut config: SimpleReceiverBondPathConfig,
    ) -> io::Result<SocketAddr> {
        self.validate_bond_path(local, &mut config)?;
        if self.listener_index(local)?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "Simple bond already has this RTP bind address",
            ));
        }
        self.bind_bonded_pair(local, config.recovery_priority, Some(config))
    }

    fn validate_bond_path(
        &self,
        local: SocketAddr,
        config: &mut SimpleReceiverBondPathConfig,
    ) -> io::Result<()> {
        if self.configured_peer.is_some() || local.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receive bonds require bound unicast socket pairs",
            ));
        }
        if let Some(remote) = config.remote {
            let rtcp = match config.remote_rtcp {
                Some(rtcp) => rtcp,
                None => simple_rtcp_addr(remote)?,
            };
            Self::validate_source_rtcp(local, remote, rtcp)?;
            config.remote_rtcp = Some(rtcp);
        } else if config.remote_rtcp.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a Simple bonded caller RTCP address requires an RTP peer",
            ));
        }
        Ok(())
    }

    fn bind_bonded_pair(
        &mut self,
        local: SocketAddr,
        recovery_priority: u32,
        config: Option<SimpleReceiverBondPathConfig>,
    ) -> io::Result<SocketAddr> {
        if 1 + self.bonded_listeners.len() >= DEFAULT_MAIN_PEER_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple receiver bond listener capacity reached",
            ));
        }
        let enable_primary = self.primary_bond_priority.is_none() && !self.bond.path_configured(0);
        if config
            .as_ref()
            .is_some_and(|config| config.remote.is_some())
        {
            let primary_sources = if enable_primary {
                self.sessions.configured_sources().len()
            } else {
                0
            };
            self.bond.check_caller_capacity(primary_sources)?;
        }
        let (mut rtp, mut rtcp) = bind_simple_pair(local, self.core.stats().flow_id, false)?;
        let bound = rtp.local_addr()?;
        if let Some(active) = &self.registration {
            rtp.register(&active.registry, active.token, active.interests)?;
            if let Err(error) = rtcp.register(&active.registry, active.token, active.interests) {
                let _ = rtp.deregister(&active.registry);
                return Err(error);
            }
        }
        let setup = (|| {
            if enable_primary {
                self.enable_primary_bond(0)?;
            }
            if let Some(config) = config {
                self.bond
                    .configure_path(1 + self.bonded_listeners.len(), config, &self.core)?;
            }
            Ok(())
        })();
        if let Err(error) = setup {
            if let Some(active) = &self.registration {
                let _ = rtp.deregister(&active.registry);
                let _ = rtcp.deregister(&active.registry);
            }
            return Err(error);
        }
        if self.rtp_socket.recv_batching_enabled() {
            rtp.set_recv_batching(true);
            rtcp.set_recv_batching(true);
        }
        self.bonded_listeners.push(SimpleBondedListener {
            rtp,
            rtcp,
            priority: recovery_priority,
        });
        Ok(bound)
    }

    /// Enables or disables batched UDP reads (`recvmmsg(2)` on Linux/BSD) on
    /// all receive sockets owned by this receiver.
    pub fn set_recv_batching(&mut self, enabled: bool) {
        self.rtp_socket.set_recv_batching(enabled);
        self.rtcp_socket.set_recv_batching(enabled);
        for listener in &mut self.bonded_listeners {
            listener.rtp.set_recv_batching(enabled);
            listener.rtcp.set_recv_batching(enabled);
        }
    }

    /// Returns whether any receive socket holds datagrams already read by a
    /// `recvmmsg(2)` batch.
    pub fn has_buffered_datagrams(&self) -> bool {
        self.rtp_socket.has_buffered_datagrams()
            || self.rtcp_socket.has_buffered_datagrams()
            || self.bonded_listeners.iter().any(|listener| {
                listener.rtp.has_buffered_datagrams() || listener.rtcp.has_buffered_datagrams()
            })
    }

    fn enable_primary_bond(&mut self, priority: u32) -> io::Result<()> {
        if self.primary_bond_priority.is_none() {
            self.bond
                .check_peer_options_capacity(self.sessions.peer_configurations().map(
                    |(remote, _)| SimpleBondAddr {
                        listener: 0,
                        remote,
                    },
                ))?;
            self.bond.add_primary_sources(
                self.sessions.configured_sources(),
                priority,
                &self.core,
            )?;
            for (remote, options) in self.sessions.peer_configurations() {
                self.bond.configure_peer_options(
                    SimpleBondAddr {
                        listener: 0,
                        remote,
                    },
                    options,
                )?;
            }
            self.sessions.clear();
        }
        self.primary_bond_priority = Some(priority);
        self.bond.set_listener_priority(0, priority);
        Ok(())
    }

    fn listener_index(&self, local: SocketAddr) -> io::Result<Option<usize>> {
        for (index, socket) in std::iter::once(&self.rtp_socket)
            .chain(self.bonded_listeners.iter().map(|listener| &listener.rtp))
            .enumerate()
        {
            if socket.local_addr()? == local {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    fn listener_priority(&self, index: usize) -> Option<u32> {
        if self.bond.caller_remote(index, false).is_some() {
            return None;
        }
        if index == 0 {
            self.primary_bond_priority
        } else {
            Some(self.bonded_listeners[index - 1].priority)
        }
    }

    fn listener_sockets_mut(&mut self) -> impl Iterator<Item = &mut RtpUdpSocket> {
        [&mut self.rtp_socket, &mut self.rtcp_socket]
            .into_iter()
            .chain(
                self.bonded_listeners
                    .iter_mut()
                    .flat_map(|listener| [&mut listener.rtp, &mut listener.rtcp]),
            )
    }

    fn recv_listener_datagram<'a>(
        &mut self,
        buf: &'a mut [u8],
        control: bool,
    ) -> io::Result<Option<(SimpleBondAddr, &'a [u8])>> {
        let count = 1 + self.bonded_listeners.len();
        let cursor = if control {
            &mut self.next_rtcp_listener
        } else {
            &mut self.next_rtp_listener
        };
        for _ in 0..count {
            let index = *cursor;
            *cursor = (index + 1) % count;
            let socket = if index == 0 {
                if control {
                    &mut self.rtcp_socket
                } else {
                    &mut self.rtp_socket
                }
            } else {
                let listener = &mut self.bonded_listeners[index - 1];
                if control {
                    &mut listener.rtcp
                } else {
                    &mut listener.rtp
                }
            };
            if let Some((remote, len)) = socket.recv_datagram_len(buf)? {
                return Ok(Some((
                    SimpleBondAddr {
                        listener: index,
                        remote,
                    },
                    &buf[..len],
                )));
            }
        }
        Ok(None)
    }

    fn rtcp_listener<'a>(
        primary: &'a mut RtpUdpSocket,
        listeners: &'a mut [SimpleBondedListener],
        index: usize,
    ) -> &'a mut RtpUdpSocket {
        if index == 0 {
            primary
        } else {
            &mut listeners[index - 1].rtcp
        }
    }

    /// Override one leg's control and session settings. The receiver's global
    /// recovery buffer and tuning are used by the shared stream.
    pub fn configure_bonded_peer(
        &mut self,
        peer: SocketAddr,
        recovery: Option<(RecoveryConfig, CongestionControlMode)>,
        session: Option<MainSessionConfig>,
    ) -> io::Result<()> {
        self.bond.configure_peer(
            SimpleBondAddr {
                listener: 0,
                remote: peer,
            },
            recovery,
            session,
        )
    }

    /// Set recovery, session, and CNAME overrides for a Simple RTP source
    /// on the primary RTP/RTCP pair, including sources discovered later.
    pub fn configure_source_peer(
        &mut self,
        peer: SocketAddr,
        options: MainReceiverPeerConfig,
    ) -> io::Result<()> {
        self.configure_source_peer_on(self.rtp_socket.bound_local, peer, options)
    }

    /// Set Simple source overrides on an exact local RTP bind address. Bonded
    /// paths inherit fields left unset from the listener and retain overrides
    /// when a source expires and rejoins. Use [`Self::listener_addrs`] for the
    /// actual address of an ephemeral bind.
    pub fn configure_source_peer_on(
        &mut self,
        local: SocketAddr,
        peer: SocketAddr,
        options: MainReceiverPeerConfig,
    ) -> io::Result<()> {
        let listener = self.listener_index(local)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Simple RTP listener is not configured",
            )
        })?;
        ensure_same_address_family(local, peer)?;
        if peer.ip().is_multicast() || peer.ip().is_unspecified() || peer.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Simple source options require a unicast RTP source",
            ));
        }
        if options.psk.is_some() || options.advanced_virtual_destination_port.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Simple peer options support recovery, session, and CNAME",
            ));
        }
        let caller = if listener == 0 {
            self.configured_peer
                .or_else(|| self.bond.caller_remote(listener, false))
        } else {
            self.bond.caller_remote(listener, false)
        };
        if caller.is_some_and(|configured| configured != peer) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RTP source does not match the configured Simple peer",
            ));
        }
        let path = SimpleBondAddr {
            listener,
            remote: peer,
        };
        if options == MainReceiverPeerConfig::default() {
            return Ok(());
        }
        if self.bond.contains(path) || self.listener_priority(listener).is_some() {
            return self.bond.configure_peer_options(path, &options);
        }
        if self.configured_peer == Some(peer) {
            self.sessions.configure_peer(peer, options.clone())?;
            simple_receive_sessions::apply_peer_options(&mut self.core, &options);
            return Ok(());
        }
        self.sessions.configure_peer(peer, options)
    }

    /// Overrides explicitly applied to a Simple source on the primary pair.
    pub fn peer_configuration(&self, peer: SocketAddr) -> Option<&MainReceiverPeerConfig> {
        self.bond
            .peer_configuration(SimpleBondAddr {
                listener: 0,
                remote: peer,
            })
            .or_else(|| self.sessions.peer_configuration(peer))
    }

    /// Explicit source overrides on this RTP bind address, before inheritance.
    pub fn path_peer_configuration(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> Option<&MainReceiverPeerConfig> {
        let listener = self.listener_index(local).ok()??;
        if listener == 0 {
            self.peer_configuration(peer)
        } else {
            self.bond.peer_configuration(SimpleBondAddr {
                listener,
                remote: peer,
            })
        }
    }

    /// Scoped playout window for a live independent Simple receive stream.
    /// The caller's legacy reorder delay applies when no timing is set.
    pub fn source_playout_buffer_state(
        &self,
        path: WireReceivePath,
        flow: u32,
        epoch: u64,
    ) -> Option<ReceiveBufferState> {
        self.playout?;
        if path.bonded || self.rtp_socket.bound_local != path.local {
            return None;
        }
        let (recovery, _) = self.peer_configuration(path.remote)?.recovery.as_ref()?;
        let current = if self.configured_peer == Some(path.remote) {
            epoch == 0
                && self
                    .configured_media_flow
                    .as_ref()
                    .is_some_and(|media| media.flow_id == flow)
        } else {
            self.sessions.owns_flow(path.remote, flow, epoch)
        };
        current.then_some(ReceiveBufferState {
            window: recovery.length_min
                + recovery.length_max.saturating_sub(recovery.length_min) / 2,
            scaling: false,
            next_update: None,
        })
    }

    /// Whether this receiver can merge pairs in the ordered output path.
    pub fn merges_pairs(&self) -> bool {
        self.pair_merge.is_some()
    }

    pub fn set_playout_config(&mut self, playout: Option<ReceiverPlayoutConfig>) {
        self.playout = playout;
    }

    pub fn playout_config(&self) -> Option<ReceiverPlayoutConfig> {
        self.playout
    }

    /// Configure timing on a bound media socket. A typed Simple bond can
    /// correlate realtime RTP with the RTCP source on that local pair.
    pub fn set_path_playout_mode(
        &mut self,
        local: SocketAddr,
        mode: rist_core::TimingMode,
    ) -> io::Result<()> {
        let listeners = self.listener_addrs()?;
        if mode == rist_core::TimingMode::Rtc
            && listeners
                .iter()
                .position(|&address| address == local)
                .is_some_and(|listener| self.bond.path_configured(listener))
        {
            self.has_path_realtime = true;
            self.path_playout_modes.insert(local, mode);
            return Ok(());
        }
        set_path_playout_mode(&mut self.path_playout_modes, &listeners, local, mode)?;
        if self.has_path_realtime {
            self.has_path_realtime = self
                .path_playout_modes
                .values()
                .any(|&mode| mode == rist_core::TimingMode::Rtc);
        }
        Ok(())
    }

    /// Timing explicitly selected for a bound media socket.
    pub fn path_playout_mode(&self, local: SocketAddr) -> Option<rist_core::TimingMode> {
        self.path_playout_modes.get(&local).copied()
    }

    /// The effective clock for a packet in a mixed Simple bond.
    pub fn mixed_bond_playout_mode(&self, input: &WireOrderInput) -> Option<rist_core::TimingMode> {
        (self.has_path_realtime && input.path.bonded)
            .then(|| self.path_playout_mode(input.path.local).unwrap_or_default())
    }

    /// Receives one accepted RTP packet before any pair is merged.
    pub fn try_recv_payload_for_ordering(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<WireOrderInput>> {
        Ok(self.recv_ordering_input(buf, false)?.0)
    }

    /// Process one RTP datagram, including ones that do not release media.
    /// The boolean reports progress. Drive RTCP separately before this call.
    pub fn try_recv_payload_for_ordering_with_progress(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<(Option<WireOrderInput>, bool)> {
        self.recv_ordering_input(buf, true)
    }

    fn recv_ordering_input(
        &mut self,
        buf: &mut [u8],
        one_datagram: bool,
    ) -> io::Result<(Option<WireOrderInput>, bool)> {
        let use_rtc = self
            .playout
            .is_some_and(|config| config.mode == rist_core::TimingMode::Rtc);
        let drain_control = use_rtc || self.has_path_realtime;
        if drain_control && !one_datagram {
            while let Some((from, packet)) = self.recv_listener_datagram(buf, true)? {
                self.handle_rtcp_datagram(from, packet)?;
            }
        }
        if let Some(mut pending) = self
            .pair_merge
            .as_mut()
            .and_then(ReceiverPairMerge::take_pending_wire)
        {
            if !use_rtc
                && self.mixed_bond_playout_mode(&pending) != Some(rist_core::TimingMode::Rtc)
            {
                return Ok((Some(pending), true));
            }
            if let Some(matched) = pending.rtp_media.and_then(|media| {
                let source = pending.pair_merge?.source();
                self.rtc_sender_report(
                    SimpleBondAddr {
                        listener: source.listener,
                        remote: source.path.remote,
                    },
                    media.flow_id,
                    None,
                    Instant::now(),
                )
            }) {
                pending.sender_report = Some(matched.report);
                pending.sender_report_association = Some(self.wire_rtcp_clock(matched));
                return Ok((Some(pending), true));
            }
        }
        while let Some((from, packet)) = self.recv_listener_datagram(buf, false)? {
            let mut metadata = WireOrderMetadata::new(use_rtc);
            let payload = self.accept_rtp_datagram(
                from,
                packet,
                Instant::now(),
                PairOutput::Wire(&mut metadata),
            )?;
            if payload.is_some() || !drain_control || one_datagram {
                return Ok((
                    payload.map(|(_, payload)| metadata.into_input(payload)),
                    true,
                ));
            }
        }
        Ok((None, false))
    }

    fn rtc_sender_report(
        &mut self,
        from: SimpleBondAddr,
        flow: u32,
        original: Option<RtpHeader>,
        now: Instant,
    ) -> Option<SimpleRtcMatch> {
        let buffer = self.playout.map(|config| config.buffer);
        if self.bond.contains(from) || self.listener_priority(from.listener).is_some() {
            return self
                .bond
                .rtc_sender_report(from, flow, original, now, buffer);
        }
        let buffer = buffer.unwrap_or_else(|| self.core.recovery_age());
        if let Some(peer) = self.configured_peer {
            let lifetime = self.configured_rtc_lifetime(buffer);
            if let Some(header) = original {
                self.configured_rtc
                    .observe_original(from, header, now, lifetime);
            }
            let exact = if self.configured_rtcp_fixed {
                self.last_rtcp_peer
            } else {
                simple_rtcp_addr(peer).ok()
            };
            if let Some(control) = exact.map(|remote| SimpleBondAddr { remote, ..from }) {
                if let Some(report) = self
                    .configured_rtc
                    .report_from(control, flow, now, lifetime)
                {
                    return Some(self.configured_rtc.exact(from, control, report, now));
                }
            }
            if self.configured_rtcp_fixed {
                return None;
            }
            return self
                .configured_rtc
                .matched(from, flow, now, lifetime, buffer, |_| true);
        }
        match original {
            Some(header) => self.sessions.rtc_sender_report(from, header, now, buffer),
            None => self
                .sessions
                .current_rtc_sender_report(from, flow, now, buffer),
        }
    }

    fn configured_rtc_lifetime(&self, buffer: Duration) -> Duration {
        let options = self
            .configured_peer
            .and_then(|peer| self.peer_configuration(peer));
        simple_receive_sessions::peer_idle_limit(options, buffer)
    }

    fn wire_rtcp_clock(&self, matched: SimpleRtcMatch) -> WireRtpClockAssociation {
        let control = matched.control;
        let local = if control.listener == 0 {
            self.rtcp_socket.bound_local
        } else {
            self.bonded_listeners[control.listener - 1].rtcp.bound_local
        };
        WireRtpClockAssociation {
            local,
            remote: control.remote,
            revision: matched.revision,
        }
    }

    /// `None` for a foreign datagram or a split half still waiting.
    fn accept_rtp_datagram(
        &mut self,
        from: SimpleBondAddr,
        packet: &[u8],
        now: Instant,
        mut output: PairOutput<'_>,
    ) -> io::Result<Option<(SocketAddr, ReceivedPayload)>> {
        if self
            .configured_peer
            .or_else(|| self.bond.caller_remote(from.listener, false))
            .is_some_and(|peer| peer != from.remote)
        {
            return Ok(None);
        }
        let discover = self.listener_priority(from.listener);
        let bonded = discover.is_some() || self.bond.contains(from);
        let legacy_rtc = self
            .playout
            .is_some_and(|config| config.mode == rist_core::TimingMode::Rtc);
        let socket = if let Some(index) = from.listener.checked_sub(1) {
            &self.bonded_listeners[index].rtp
        } else {
            &self.rtp_socket
        };
        let mut source = PairSource {
            path: WireReceivePath {
                local: socket.bound_local,
                remote: from.remote,
                bonded,
            },
            listener: from.listener,
            receive_epoch: 0,
            peer_id: None,
        };
        let path_rtc = self.has_path_realtime
            && bonded
            && self.path_playout_mode(source.path.local) == Some(rist_core::TimingMode::Rtc);
        let rtc_only = legacy_rtc || path_rtc;
        let rtc = if output.uses_rtc() || (path_rtc && matches!(output, PairOutput::Wire(_))) {
            let header = RtpPacket::decode(packet).map_err(core_to_io_error)?.header;
            if header.payload_type != rist_core::packet::rtp::RTP_PAYLOAD_TYPE_MPEGTS {
                return Err(core_to_io_error(
                    rist_core::Error::UnsupportedRtpPayloadType(header.payload_type),
                ));
            }
            let Some(matched) = self.rtc_sender_report(from, header.ssrc & !1, Some(header), now)
            else {
                return Ok(None);
            };
            output.capture_simple_rtc(
                source,
                header,
                now,
                matched.report,
                self.wire_rtcp_clock(matched),
            );
            Some(matched)
        } else {
            output.capture_rtp(source, None, packet, |_| None)?;
            None
        };
        let (receive_epoch, peer_id, payload) = if bonded {
            let Some((flow, epoch, peer_id, payload)) = self
                .bond
                .accept_rtp(from, packet, now, &self.core, discover, rtc_only)?
            else {
                return Ok(None);
            };
            if let Some(matched) = rtc {
                self.bond.adopt_rtc_report(from, flow, matched, now);
            }
            self.last_bonded = Some((flow, from));
            (epoch, peer_id, payload)
        } else {
            let media = if let Some(peer_id) = self.configured_receive_peer_id {
                let packet = RtpPacket::decode(packet).map_err(core_to_io_error)?;
                let flow_id = packet.header.ssrc & !1;
                let baseline = match self.configured_media_flow.as_deref() {
                    None => Some(ReceiverStats::new(flow_id)),
                    Some(current) if current.flow_id != flow_id => Some(self.core.stats()),
                    Some(_) => None,
                };
                let payload = self
                    .core
                    .accept_rtp_packet_at(packet, now)
                    .map_err(core_to_io_error)?;
                if let Some(mut before) = baseline {
                    if self.configured_media_flow.is_some() {
                        // Retiring holes from the previous wire flow is
                        // counted in the caller's lifetime totals only.
                        before.holes_reset = self.core.stats().holes_reset;
                    }
                    let next = ConfiguredSimpleFlowStats { flow_id, before };
                    **self
                        .configured_media_flow
                        .get_or_insert_with(|| Box::new(next)) = next;
                }
                if let Some(matched) = rtc {
                    let control = matched.control.remote;
                    self.configured_rtc_inference = (matched.revision != 0)
                        .then_some((matched.report.ssrc & !1, matched.revision));
                    if self.last_rtcp_peer != Some(control)
                        || self.core.sender_report() != Some(matched.report)
                    {
                        if self.last_rtcp_peer != Some(control) {
                            self.last_rtcp_peer = Some(control);
                            self.core.reset_rtcp_path(now);
                        }
                        self.core.handle_rtcp_packets(
                            [RtcpPacket::SenderReport(matched.report)],
                            matched.arrived_ntp,
                        );
                    }
                }
                (0, peer_id, payload)
            } else {
                let Some(payload) =
                    self.sessions
                        .accept_rtp(from.remote, packet, now, &self.core, rtc_only)?
                else {
                    return Ok(None);
                };
                if let Some(matched) = rtc {
                    self.sessions
                        .adopt_rtc_report(from, matched.report.ssrc & !1, matched, now);
                }
                payload
            };
            self.last_bonded = None;
            media
        };
        source.receive_epoch = receive_epoch;
        source.peer_id = Some(peer_id);
        output.set_receive_source(source);
        if let Some(merge) = &mut self.pair_merge {
            merge.push(source, None, packet, payload, false, output)
        } else {
            Ok(Some((from.remote, payload)))
        }
    }

    /// Reads one datagram from any listener: a payload first, else an RTCP
    /// compound (answered as [`Self::try_recv_rtcp_and_respond`] does).
    /// `None` only when all sockets are drained, so a caller that
    /// registers the receiver with mio and loops on this until `None`
    /// serves each listener.
    pub fn try_recv_event(&mut self, buf: &mut [u8]) -> io::Result<Option<SimpleReceiverEvent>> {
        while let Some((from, packet)) = self.recv_listener_datagram(buf, false)? {
            if let Some((from, payload)) =
                self.accept_rtp_datagram(from, packet, Instant::now(), PairOutput::Arrival)?
            {
                return Ok(Some(SimpleReceiverEvent::Payload { from, payload }));
            }
        }
        if let Some((from, payload)) = self
            .pair_merge
            .as_mut()
            .and_then(|merge| merge.release_expired(Instant::now()))
        {
            return Ok(Some(SimpleReceiverEvent::Payload { from, payload }));
        }
        loop {
            let Some((from, packet)) = self.recv_listener_datagram(buf, true)? else {
                return Ok(None);
            };
            if let Some(responses) = self.handle_rtcp_datagram(from, packet)? {
                return Ok(Some(SimpleReceiverEvent::Rtcp {
                    from: from.remote,
                    responses,
                }));
            }
        }
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        self.bond.set_recovery_config(&recovery, congestion_control);
        self.sessions
            .set_recovery_config(&recovery, congestion_control);
        if !self
            .configured_peer
            .and_then(|peer| self.peer_configuration(peer))
            .is_some_and(|options| options.recovery.is_some())
        {
            self.core.set_recovery_config(recovery, congestion_control);
        }
    }

    pub fn set_merge_mode(&mut self, mode: MergeMode, hold: Duration) {
        self.pair_merge = if mode == MergeMode::Pairs {
            ReceiverPairMerge::new(mode, hold)
        } else {
            None
        };
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        self.bond.set_recovery_tuning(tuning);
        self.sessions.set_recovery_tuning(tuning);
        self.core.set_recovery_tuning(tuning);
    }

    /// Current receive feedback and startup recovery policy.
    pub fn recovery_tuning(&self) -> RecoveryTuning {
        self.core.recovery_tuning()
    }

    /// When [`Self::poll_rtcp_and_send`] next has something to send (a due
    /// NACK, echo request or report), so a caller can sleep until then
    /// instead of polling on a fixed period. `None`: nothing scheduled (or
    /// no RTCP peer known yet); wait for data. It can be early, never late.
    pub fn next_timeout(&self) -> Option<Instant> {
        self.last_rtcp_peer
            .and_then(|_| self.core.next_poll_at())
            .into_iter()
            .chain(self.sessions.next_timeout())
            .chain(self.bond.next_timeout())
            .chain(
                self.pair_merge
                    .as_ref()
                    .and_then(ReceiverPairMerge::next_timeout),
            )
            .min()
    }

    /// Current recovery buffer selected for a configured Simple bond flow.
    pub fn bonded_playout_buffer(&self, input: &WireOrderInput) -> Option<Duration> {
        if !input.path.bonded {
            return None;
        }
        self.bond
            .playout_buffer(input.logical_flow_id, input.receive_epoch)
    }

    /// Current buffer and adjustment status for a retained Simple bond epoch.
    pub fn bonded_playout_buffer_state(&self, flow: u32, epoch: u64) -> Option<ReceiveBufferState> {
        self.bond.playout_buffer_state(flow, epoch)
    }

    pub fn feedback_packet(&mut self) -> Vec<u8> {
        if let Some((flow, _)) = self.last_bonded {
            if let Some((_, packet)) = self.bond.feedback_for_flow(flow, Instant::now()) {
                return packet;
            }
        }
        self.current_feedback_flow().build_feedback_and_record()
    }

    pub fn poll_rtcp_packet(&mut self, now: Instant, now_ntp: u64) -> Option<Vec<u8>> {
        self.current_feedback_flow().poll_rtcp(now, now_ntp)
    }

    /// Sends every due RTCP packet (all due NACK packets, oldest holes
    /// first, or a periodic receiver report) and returns the bytes sent.
    ///
    /// Holes count as NACKed only when their packet was sent. When a send
    /// fails, the rest of the batch is not sent and its holes stay due for
    /// the next poll; the bytes already sent are returned, or the error when
    /// nothing went out.
    pub fn poll_rtcp_and_send(&mut self, now: Instant, now_ntp: u64) -> io::Result<Option<usize>> {
        let socket = &mut self.rtcp_socket;
        let mut sent = 0;
        let mut error = None;
        let mut send = |socket: &mut RtpUdpSocket, peer: SocketAddr, packet: &[u8]| match socket
            .send_packet_to(peer, packet)
        {
            Ok(bytes) => {
                sent += bytes;
                true
            }
            Err(err) => {
                error = Some(err);
                false
            }
        };
        if let Some(peer) = self.last_rtcp_peer {
            self.core.poll_rtcp_with(
                now,
                now_ntp,
                rist_core::simple::MAX_NACK_PACKETS_PER_POLL,
                |packet| send(socket, peer, packet),
            );
        }
        self.sessions
            .poll(now, now_ntp, |peer, packet| send(socket, peer, packet));
        let listeners = &mut self.bonded_listeners;
        self.bond.poll(now, now_ntp, |target, packet| {
            send(
                Self::rtcp_listener(socket, listeners, target.listener),
                target.remote,
                packet,
            )
        });
        match error {
            Some(error) if sent == 0 => Err(error),
            _ if sent == 0 => Ok(None),
            _ => Ok(Some(sent)),
        }
    }

    pub fn send_feedback(&mut self) -> io::Result<Option<usize>> {
        let (peer, feedback) = if let Some((flow, _)) = self.last_bonded {
            let Some(feedback) = self.bond.feedback_for_flow(flow, Instant::now()) else {
                return Ok(None);
            };
            feedback
        } else {
            let Some(remote) = self
                .last_rtcp_peer
                .or_else(|| self.sessions.latest_control())
            else {
                return Ok(None);
            };
            (
                SimpleBondAddr {
                    listener: 0,
                    remote,
                },
                self.feedback_packet(),
            )
        };
        Self::rtcp_listener(
            &mut self.rtcp_socket,
            &mut self.bonded_listeners,
            peer.listener,
        )
        .send_packet_to(peer.remote, &feedback)
        .map(Some)
    }

    pub fn send_feedback_to(&mut self, peer: SocketAddr) -> io::Result<usize> {
        let primary = SimpleBondAddr {
            listener: 0,
            remote: peer,
        };
        let path = self
            .last_bonded
            .map(|(_, path)| path)
            .filter(|path| path.remote == peer)
            .unwrap_or(primary);
        self.send_feedback_to_path(path)
    }

    /// Send feedback from one exact bonded RTP/RTCP pair to its admitted peer.
    /// For the primary pair this also supports independent and caller sessions.
    pub fn send_feedback_on(&mut self, local: SocketAddr, peer: SocketAddr) -> io::Result<usize> {
        let listener = self.listener_index(local)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "Simple RTP listener is not configured",
            )
        })?;
        let path = SimpleBondAddr {
            listener,
            remote: peer,
        };
        if !self.bond.contains(path)
            && (self.bond.path_configured(listener) || self.listener_priority(listener).is_some())
        {
            return Err(no_remote_peer_error());
        }
        self.send_feedback_to_path(path)
    }

    fn send_feedback_to_path(&mut self, path: SimpleBondAddr) -> io::Result<usize> {
        if self.bond.contains(path) {
            let (target, feedback) = self.bond.feedback_to(path)?;
            Self::rtcp_listener(
                &mut self.rtcp_socket,
                &mut self.bonded_listeners,
                target.listener,
            )
            .send_packet_to(target.remote, &feedback)
        } else {
            if path.listener != 0 {
                return Err(no_remote_peer_error());
            }
            let peer = path.remote;
            if let Some((target, feedback)) = self.sessions.feedback_to(peer) {
                return self.rtcp_socket.send_packet_to(target, &feedback);
            }
            let rtcp = if self.configured_peer == Some(peer) {
                self.last_rtcp_peer.ok_or_else(no_remote_peer_error)?
            } else if let Some(rtcp) = self.sessions.configured_rtcp(peer) {
                rtcp
            } else {
                simple_rtcp_addr(peer)?
            };
            let feedback = self.core.build_feedback_and_record();
            self.rtcp_socket.send_packet_to(rtcp, &feedback)
        }
    }

    pub fn try_recv_rtcp_and_respond(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(self.try_recv_rtcp_and_respond_with_progress(buf)?.0)
    }

    /// Process one RTCP datagram and report whether one was consumed.
    pub fn try_recv_rtcp_and_respond_with_progress(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<(Option<usize>, bool)> {
        let Some((from, packet)) = self.recv_listener_datagram(buf, true)? else {
            return Ok((None, false));
        };
        Ok((self.handle_rtcp_datagram(from, packet)?, true))
    }

    /// `None` for a datagram that does not identify a listener or caller path.
    fn handle_rtcp_datagram(
        &mut self,
        from: SimpleBondAddr,
        packet: &[u8],
    ) -> io::Result<Option<usize>> {
        let now = Instant::now();
        if let Some(peer) = self.configured_peer {
            return self.handle_configured_rtcp(peer, from, packet, now);
        }
        if self
            .bond
            .caller_remote(from.listener, true)
            .is_some_and(|peer| peer != from.remote)
        {
            return Ok(None);
        }
        let discover = self.listener_priority(from.listener).is_some();
        let mut rtc_only = self
            .playout
            .is_some_and(|config| config.mode == rist_core::TimingMode::Rtc);
        if self.has_path_realtime && !rtc_only {
            let local = from
                .listener
                .checked_sub(1)
                .map_or(self.rtp_socket.bound_local, |index| {
                    self.bonded_listeners[index].rtp.bound_local
                });
            rtc_only = self.path_playout_mode(local) == Some(rist_core::TimingMode::Rtc);
        }
        let responses = match self
            .bond
            .handle_rtcp(from, packet, discover, &self.core, now, rtc_only)?
        {
            Some(responses) => responses,
            None if discover => return Ok(None),
            None => self
                .sessions
                .handle_rtcp(from.remote, packet, now, &self.core, rtc_only)?,
        };
        let socket = Self::rtcp_listener(
            &mut self.rtcp_socket,
            &mut self.bonded_listeners,
            from.listener,
        );
        for response in &responses {
            socket.send_packet_to(from.remote, response)?;
        }
        Ok(Some(responses.len()))
    }

    fn handle_configured_rtcp(
        &mut self,
        media: SocketAddr,
        from: SimpleBondAddr,
        packet: &[u8],
        now: Instant,
    ) -> io::Result<Option<usize>> {
        let known = self.last_rtcp_peer == Some(from.remote);
        let playout = self
            .playout
            .filter(|config| config.mode == rist_core::TimingMode::Rtc);
        if !known
            && (self.configured_rtcp_fixed
                || playout.is_none()
                || !same_rtc_host(media, from.remote))
        {
            return Ok(None);
        }
        let canonical =
            !self.configured_rtcp_fixed && simple_rtcp_addr(media).ok() == Some(from.remote);
        let packets = match decode_compound(packet) {
            Ok(packets) => packets,
            Err(error)
                if known && (playout.is_none() || self.configured_rtc_inference.is_none()) =>
            {
                return Err(core_to_io_error(error));
            }
            Err(_) => return Ok(None),
        };
        let lifetime =
            self.configured_rtc_lifetime(playout.map_or(Duration::ZERO, |config| config.buffer));
        let validated = validated_rtc_report(&packets);
        if let Some(report) = validated {
            self.configured_rtc
                .observe_report(from, report, now, lifetime);
        } else if known || canonical {
            if let Some(report) = unambiguous_rtc_report(&packets) {
                self.configured_rtc
                    .observe_exact_report(from, report, now, lifetime);
            }
        }
        if !known {
            // Candidate reports can clock a matching RTP original. The
            // return route still belongs to its last confirmed source.
            return Ok((validated.is_some() || canonical).then_some(0));
        }
        if let Some((flow, revision)) = self.configured_rtc_inference.filter(|_| playout.is_some())
        {
            let source = SimpleBondAddr {
                remote: media,
                ..from
            };
            if !self
                .configured_rtc
                .inferred_is_current(source, flow, revision, now)
                || !rtcp_reports_match_flow(&packets, flow)
            {
                return Ok(validated.is_some().then_some(0));
            }
        }
        let (responses, _) = self.core.handle_rtcp_packets(packets, ntp_now());
        for response in &responses {
            self.rtcp_socket.send_packet_to(from.remote, response)?;
        }
        Ok(Some(responses.len()))
    }

    fn current_feedback_flow(&mut self) -> &mut SimpleReceiverCore {
        self.last_bonded
            .and_then(|(flow, _)| self.bond.flow_mut(flow))
            .or_else(|| self.sessions.latest_mut())
            .unwrap_or(&mut self.core)
    }

    pub fn missing_sequences(&self) -> Vec<u32> {
        self.last_bonded
            .and_then(|(flow, _)| self.bond.flow(flow))
            .or_else(|| self.sessions.latest())
            .unwrap_or(&self.core)
            .missing_sequences()
    }

    pub fn stats(&self) -> ReceiverStats {
        self.last_bonded
            .and_then(|(flow, _)| self.bond.flow(flow))
            .or_else(|| self.sessions.latest())
            .unwrap_or(&self.core)
            .stats()
    }

    pub fn bonded_flow_stats(&self, flow: u32) -> Option<ReceiverStats> {
        self.bond.flow(flow).map(SimpleReceiverCore::stats)
    }

    pub fn bonded_peer_stats(&self, peer: SocketAddr) -> Option<ReceiverStats> {
        self.bond.peer_stats(SimpleBondAddr {
            listener: 0,
            remote: peer,
        })
    }

    /// Statistics for one physical RTP leg, using its bound local address.
    pub fn bonded_listener_peer_stats(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> io::Result<Option<ReceiverStats>> {
        Ok(self.listener_index(local)?.and_then(|listener| {
            self.bond.peer_stats(SimpleBondAddr {
                listener,
                remote: peer,
            })
        }))
    }

    /// Statistics for a flow on its physical receive path.
    pub fn path_flow_stats(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        flow_id: u32,
    ) -> Option<ReceiverStats> {
        let flow_id = flow_id & !1;
        self.bonded_listener_peer_stats(local, peer)
            .ok()
            .flatten()
            .filter(|stats| stats.flow_id == flow_id)
            .or_else(|| {
                if self.rtp_socket.bound_local != local {
                    return None;
                }
                if self.configured_peer == Some(peer) {
                    let active = self
                        .configured_media_flow
                        .as_deref()
                        .filter(|current| current.flow_id == flow_id)?;
                    return Some(active.snapshot(self.core.stats()));
                }
                self.sessions
                    .flow(peer, flow_id)
                    .map(SimpleReceiverCore::stats)
            })
    }

    /// Statistics for one peer's flow. Use the most recently received
    /// bonded path if it matches this peer and flow, then the primary path
    /// and the first matching secondary path. Use [`Self::path_flow_stats`]
    /// to address an exact local socket.
    pub fn peer_flow_stats(&self, peer: SocketAddr, flow_id: u32) -> Option<ReceiverStats> {
        let flow_id = flow_id & !1;
        self.last_bonded
            .filter(|(flow, path)| *flow == flow_id && path.remote == peer)
            .and_then(|(_, path)| self.bond.peer_stats(path))
            .or_else(|| self.path_flow_stats(self.rtp_socket.bound_local, peer, flow_id))
            .or_else(|| {
                self.bonded_listeners
                    .iter()
                    .enumerate()
                    .find_map(|(index, _)| {
                        self.bond
                            .peer_stats(SimpleBondAddr {
                                listener: index + 1,
                                remote: peer,
                            })
                            .filter(|stats| stats.flow_id == flow_id)
                    })
            })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.rtp_socket.local_addr()
    }

    pub fn rtcp_local_addr(&self) -> io::Result<SocketAddr> {
        self.rtcp_socket.local_addr()
    }

    /// The bound RTP address of every listener pair, primary first.
    pub fn listener_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        std::iter::once(&self.rtp_socket)
            .chain(self.bonded_listeners.iter().map(|listener| &listener.rtp))
            .map(RtpUdpSocket::local_addr)
            .collect()
    }

    pub fn socket_buffer_sizes(&self) -> io::Result<SimpleSocketBufferSizes> {
        Ok(SimpleSocketBufferSizes {
            rtp: self.rtp_socket.socket_buffer_sizes()?,
            rtcp: self.rtcp_socket.socket_buffer_sizes()?,
        })
    }

    pub fn set_socket_buffer_sizes(
        &self,
        receive: usize,
        send: usize,
    ) -> io::Result<SimpleSocketBufferSizes> {
        self.rtp_socket.set_socket_buffer_sizes(receive, send)?;
        self.rtcp_socket.set_socket_buffer_sizes(receive, send)?;
        for listener in &self.bonded_listeners {
            listener.rtp.set_socket_buffer_sizes(receive, send)?;
            listener.rtcp.set_socket_buffer_sizes(receive, send)?;
        }
        self.socket_buffer_sizes()
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.configured_peer
            .or(self.last_bonded.map(|(_, addr)| addr.remote))
            .or_else(|| self.sessions.latest_peer())
    }

    pub fn join_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> io::Result<()> {
        self.rtp_socket.join_multicast_v4(multiaddr, interface)?;
        self.rtcp_socket.join_multicast_v4(multiaddr, interface)
    }

    pub fn leave_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> io::Result<()> {
        self.rtp_socket.leave_multicast_v4(multiaddr, interface)?;
        self.rtcp_socket.leave_multicast_v4(multiaddr, interface)
    }

    pub fn join_multicast(
        &self,
        group: IpAddr,
        interface: &NetworkInterface,
        source: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        self.rtp_socket.join_multicast(group, interface, source)?;
        let result = self.rtcp_socket.join_multicast(group, interface, source);
        if result.is_err() {
            let _ = self.rtp_socket.leave_multicast(group, interface, source);
        }
        result
    }

    pub fn set_multicast_hop_limit(&self, limit: u8) -> io::Result<()> {
        self.rtp_socket.set_multicast_hop_limit(limit)?;
        self.rtcp_socket.set_multicast_hop_limit(limit)
    }

    pub fn leave_multicast(
        &self,
        group: IpAddr,
        interface: &NetworkInterface,
        source: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        self.rtp_socket.leave_multicast(group, interface, source)?;
        self.rtcp_socket.leave_multicast(group, interface, source)
    }
}

pub struct MainMioSender {
    socket: RtpUdpSocket,
    core: MainSenderCore,
    retry_cadence: RetryCadence,
    buffer_offers_remaining: u8,
    buffer_offer_gre_v2_seen: bool,
    arrival_clock: Option<fn() -> u64>,
    split_mode: SplitMode,
    split_announcement_due: bool,
    advanced: Option<AdvancedSender>,
    timers: MainSessionTimers,
    srp: Option<EapSrpClientSession>,
    srp_tx_publication: SrpPassphraseRetry,
    srp_authenticator: Option<EapSrpAuthenticatorSession>,
    srp_candidates: HashMap<SocketAddr, EapSrpAuthenticatorSession>,
    srp_candidate_activity: HashMap<SocketAddr, Instant>,
    /// With a receive key, until a listening sender has chosen its peer:
    /// each candidate source's own copy of the key (least recently heard
    /// first), so one source's packets never touch another's nonce state.
    rx_candidates: VecDeque<(SocketAddr, PskKey)>,
    peer: Option<SocketAddr>,
    listening: bool,
    last_reauthentication: Option<Instant>,
    pending: VecDeque<PendingDatagram>,
    /// Buffers of sent queued datagrams, reused by the next ones queued.
    spare: Vec<Vec<u8>>,
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    send_batch: send_batch::SendMmsgBatch,
    /// When the SR/echo or keepalive timer is next due: `send_payload`
    /// serves them itself once this has passed (`None`: not armed yet).
    next_timer_at: Option<Instant>,
    /// The keepalive `send_payload` sends on its own once due; `None` (the
    /// default) leaves keepalives to the caller's
    /// `poll_session_and_send_keepalive`.
    auto_keepalive: Option<KeepaliveTemplate>,
    /// Feedback served from inside the send path (see
    /// [`INLINE_SERVICE_EVERY`]).
    inline: InlineService,
    /// Events other than feedback read by the send path, returned first
    /// by [`MainMioSender::try_recv_event`].
    inline_events: VecDeque<MainSenderEvent>,
}

// librist sends three copies at startup. Carry them in GRE v2 independently
// of the media version, after the ordinary control on the same socket.
const INITIAL_BUFFER_OFFER_COPIES: u8 = 3;
const SRP_PASSPHRASE_RETRY: Duration = Duration::from_millis(500);
const SRP_PASSPHRASE_ATTEMPTS: u8 = 6;

#[derive(Default)]
struct SrpPassphraseRetry {
    due: Option<Instant>,
    sent: u8,
}

enum SrpPassphraseAttempt {
    Publish(EapolFrame),
    RestartAuthentication,
}

impl SrpPassphraseRetry {
    fn observe_client(
        &mut self,
        client: &mut EapSrpClientSession,
        publish: bool,
        now: Instant,
    ) -> io::Result<()> {
        if publish {
            if let Err(error) = client.stage_tx_passphrase_publication() {
                client.start();
                *self = Self::default();
                return Err(core_to_io_error(error));
            }
        }
        if client.pending_tx_passphrase_publication().is_some() {
            self.due.get_or_insert(now);
        } else {
            *self = Self::default();
        }
        Ok(())
    }

    fn attempt(
        &self,
        client: Option<&EapSrpClientSession>,
        now: Instant,
    ) -> Option<SrpPassphraseAttempt> {
        if now < self.due? {
            return None;
        }
        let frame = client?.pending_tx_passphrase_publication()?;
        Some(if self.sent >= SRP_PASSPHRASE_ATTEMPTS {
            SrpPassphraseAttempt::RestartAuthentication
        } else {
            SrpPassphraseAttempt::Publish(frame.clone())
        })
    }

    fn record_send(&mut self, now: Instant) {
        self.due = Some(now + SRP_PASSPHRASE_RETRY);
        self.sent += 1;
    }
}

fn confirms_buffer_offer_upgrade(packet: &MainPacket) -> bool {
    match packet {
        MainPacket::Keepalive(packet) => packet.gre.version >= 2,
        MainPacket::Reduced(packet) => packet.gre.version >= 2 && looks_like_rtcp(&packet.payload),
        MainPacket::BufferNegotiation(packet) => packet.gre.version >= 2,
        MainPacket::Oob(packet) => packet.gre.version >= 2,
        _ => false,
    }
}

/// Readiness of a Main sender is its socket's: feedback to read (with
/// `Interest::READABLE`). Sleep until [`MainMioSender::next_timeout`] (or
/// the `service` result) and call [`MainMioSender::service`] on wakeup.
impl Source for MainMioSender {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.socket.register(registry, token, interests)
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.socket.reregister(registry, token, interests)
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        self.socket.deregister(registry)
    }
}

/// The most feedback datagrams one [`MainMioSender::service`] call reads.
const SERVICE_READ_LIMIT: usize = 512;

/// Every this many data packets the send path itself reads and serves
/// waiting feedback (NACKs are repaired, echo requests answered) and sends
/// due repairs: a repair never waits behind a large frame for the caller's
/// next `service`. One non-blocking read when nothing waits.
pub const INLINE_SERVICE_EVERY: u32 = 32;

/// The most feedback datagrams one inline service reads.
const INLINE_READ_LIMIT: usize = 64;

/// The most events (other than feedback) the send path keeps for
/// `try_recv_event`; the oldest is dropped past it.
const INLINE_EVENT_LIMIT: usize = 64;

/// State of the feedback service inside the send path.
#[derive(Debug, Default)]
struct InlineService {
    /// Data packets sent since the last inline service.
    sends: u32,
    /// The receive buffer (allocated at the first inline read).
    buf: Vec<u8>,
    /// When the caller should come back: datagrams were left unread, or
    /// events wait for `try_recv_event` (the socket's readiness may have
    /// been consumed by the inline read).
    wake_at: Option<Instant>,
}

impl InlineService {
    /// Counts one data packet; true when the inline service is due.
    fn due(&mut self) -> bool {
        self.sends += 1;
        if self.sends < INLINE_SERVICE_EVERY {
            return false;
        }
        self.sends = 0;
        true
    }

    fn take_buf(&mut self) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.buf);
        if buf.len() < SAFE_RECEIVE_CAPACITY {
            buf.resize(SAFE_RECEIVE_CAPACITY, 0);
        }
        buf
    }

    fn wake(&mut self, at: Instant) {
        self.wake_at = Some(self.wake_at.map_or(at, |wake| wake.min(at)));
    }
}

/// How soon `service` asks to be called again while datagrams wait in the
/// send queue.
const PENDING_RETRY: std::time::Duration = std::time::Duration::from_millis(1);

/// An owned [`GreKeepalive`]: what a sender sends on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KeepaliveTemplate {
    mac: [u8; 6],
    capabilities1: u8,
    capabilities2: u8,
    json: Vec<u8>,
}

impl KeepaliveTemplate {
    fn from_gre(keepalive: GreKeepalive<'_>) -> Self {
        Self {
            mac: keepalive.mac,
            capabilities1: keepalive.capabilities1,
            capabilities2: keepalive.capabilities2,
            json: keepalive.json.to_vec(),
        }
    }

    fn as_gre(&self) -> GreKeepalive<'_> {
        GreKeepalive {
            mac: self.mac,
            capabilities1: self.capabilities1,
            capabilities2: self.capabilities2,
            json: &self.json,
        }
    }

    /// Sets the MAC of `template`, starting from librist's default.
    fn set_mac(template: &mut Option<Self>, mac: [u8; 6]) {
        match template {
            Some(template) => template.mac = mac,
            None => *template = Some(Self::from_gre(GreKeepalive::librist_default(mac))),
        }
    }

    /// The keepalive `service` sends: the template, or librist's default.
    fn or_default(template: Option<&Self>) -> GreKeepalive<'_> {
        template.map_or(GreKeepalive::librist_default([0; 6]), Self::as_gre)
    }
}

/// What one read in a `service` loop found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceRead {
    /// The socket is empty.
    Drained,
    /// A datagram was read (handled, ignored or malformed): read on.
    Read,
}

/// Whether an error from handling one datagram that was read leaves the
/// `service` loop reading: malformed or unexpected input, or a full queue
/// (the loop checks the queue itself).
fn service_read_error_is_local(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::WouldBlock
    )
}

/// The deadline `service` returns: `now` when reads stopped at the limit,
/// soon when datagrams wait in the send queue, else `next`.
fn service_deadline(
    now: Instant,
    next: Option<Instant>,
    more_to_read: bool,
    pending: bool,
) -> Option<Instant> {
    if more_to_read {
        return Some(now);
    }
    if !pending {
        return next;
    }
    let retry = now + PENDING_RETRY;
    Some(next.map_or(retry, |next| next.min(retry)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainMioSessionPoll {
    pub poll: MainSessionPoll,
    pub keepalive: Option<MainControlPacket>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MainSenderEvent {
    Feedback {
        from: SocketAddr,
        retries: Vec<MainOutboundPacket>,
    },
    Eapol {
        from: SocketAddr,
        frame: EapolFrame,
    },
    Keepalive {
        from: SocketAddr,
        packet: OwnedKeepalivePacket,
    },
    BufferNegotiation {
        from: SocketAddr,
        packet: OwnedBufferNegotiationPacket,
    },
    Oob {
        from: SocketAddr,
        packet: OwnedOobPacket,
    },
    Unhandled {
        from: SocketAddr,
        packet: MainPacket,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MainReceiverEvent {
    Payload {
        from: SocketAddr,
        payload: ReceivedPayload,
    },
    Rtcp {
        from: SocketAddr,
        responses: Vec<MainReceiverFeedback>,
    },
    Eapol {
        from: SocketAddr,
        frame: EapolFrame,
    },
    Keepalive {
        from: SocketAddr,
        packet: OwnedKeepalivePacket,
    },
    BufferNegotiation {
        from: SocketAddr,
        packet: OwnedBufferNegotiationPacket,
    },
    Oob {
        from: SocketAddr,
        packet: OwnedOobPacket,
    },
    Unhandled {
        from: SocketAddr,
        packet: MainPacket,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainEventQueue {
    Data,
    Rtcp,
    Eapol,
    Keepalive,
    BufferNegotiation,
    Oob,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainEventQueueCapacities {
    pub data: usize,
    pub rtcp: usize,
    pub eapol: usize,
    pub keepalive: usize,
    pub buffer_negotiation: usize,
    pub oob: usize,
    pub unknown: usize,
}

impl MainEventQueueCapacities {
    pub const fn uniform(capacity: usize) -> Self {
        Self {
            data: capacity,
            rtcp: capacity,
            eapol: capacity,
            keepalive: capacity,
            buffer_negotiation: capacity,
            oob: capacity,
            unknown: capacity,
        }
    }
}

impl Default for MainEventQueueCapacities {
    fn default() -> Self {
        Self::uniform(DEFAULT_MAIN_EVENT_QUEUE_CAPACITY)
    }
}

pub trait MainDispatchEvent {
    fn event_queue(&self) -> MainEventQueue;
}

impl MainDispatchEvent for MainSenderEvent {
    fn event_queue(&self) -> MainEventQueue {
        match self {
            Self::Feedback { .. } => MainEventQueue::Rtcp,
            Self::Eapol { .. } => MainEventQueue::Eapol,
            Self::Keepalive { .. } => MainEventQueue::Keepalive,
            Self::BufferNegotiation { .. } => MainEventQueue::BufferNegotiation,
            Self::Oob { .. } => MainEventQueue::Oob,
            Self::Unhandled { .. } => MainEventQueue::Unknown,
        }
    }
}

impl MainDispatchEvent for MainReceiverEvent {
    fn event_queue(&self) -> MainEventQueue {
        match self {
            Self::Payload { .. } => MainEventQueue::Data,
            Self::Rtcp { .. } => MainEventQueue::Rtcp,
            Self::Eapol { .. } => MainEventQueue::Eapol,
            Self::Keepalive { .. } => MainEventQueue::Keepalive,
            Self::BufferNegotiation { .. } => MainEventQueue::BufferNegotiation,
            Self::Oob { .. } => MainEventQueue::Oob,
            Self::Unhandled { .. } => MainEventQueue::Unknown,
        }
    }
}

#[derive(Debug)]
struct BoundedEventQueue<E> {
    events: VecDeque<E>,
    capacity: usize,
    dropped: u64,
}

impl<E> BoundedEventQueue<E> {
    fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(capacity),
            capacity,
            dropped: 0,
        }
    }
}

#[derive(Debug)]
pub struct MainEventQueues<E> {
    data: BoundedEventQueue<E>,
    rtcp: BoundedEventQueue<E>,
    eapol: BoundedEventQueue<E>,
    keepalive: BoundedEventQueue<E>,
    buffer_negotiation: BoundedEventQueue<E>,
    oob: BoundedEventQueue<E>,
    unknown: BoundedEventQueue<E>,
}

#[derive(Debug)]
pub struct MainEventQueueFull<E> {
    pub queue: MainEventQueue,
    pub capacity: usize,
    pub event: E,
}

pub type MainSenderEventQueues = MainEventQueues<MainSenderEvent>;
pub type MainReceiverEventQueues = MainEventQueues<MainReceiverEvent>;

impl<E> MainEventQueues<E> {
    pub fn new(capacity: usize) -> Self {
        Self::with_capacities(MainEventQueueCapacities::uniform(capacity))
    }

    pub fn with_capacities(capacities: MainEventQueueCapacities) -> Self {
        Self {
            data: BoundedEventQueue::new(capacities.data),
            rtcp: BoundedEventQueue::new(capacities.rtcp),
            eapol: BoundedEventQueue::new(capacities.eapol),
            keepalive: BoundedEventQueue::new(capacities.keepalive),
            buffer_negotiation: BoundedEventQueue::new(capacities.buffer_negotiation),
            oob: BoundedEventQueue::new(capacities.oob),
            unknown: BoundedEventQueue::new(capacities.unknown),
        }
    }

    pub fn pop(&mut self, queue: MainEventQueue) -> Option<E> {
        self.queue_mut(queue).events.pop_front()
    }

    pub fn len(&self, queue: MainEventQueue) -> usize {
        self.queue(queue).events.len()
    }

    pub fn capacity(&self, queue: MainEventQueue) -> usize {
        self.queue(queue).capacity
    }

    pub fn dropped(&self, queue: MainEventQueue) -> u64 {
        self.queue(queue).dropped
    }

    pub fn is_empty(&self) -> bool {
        self.data.events.is_empty()
            && self.rtcp.events.is_empty()
            && self.eapol.events.is_empty()
            && self.keepalive.events.is_empty()
            && self.buffer_negotiation.events.is_empty()
            && self.oob.events.is_empty()
            && self.unknown.events.is_empty()
    }

    fn queue(&self, queue: MainEventQueue) -> &BoundedEventQueue<E> {
        match queue {
            MainEventQueue::Data => &self.data,
            MainEventQueue::Rtcp => &self.rtcp,
            MainEventQueue::Eapol => &self.eapol,
            MainEventQueue::Keepalive => &self.keepalive,
            MainEventQueue::BufferNegotiation => &self.buffer_negotiation,
            MainEventQueue::Oob => &self.oob,
            MainEventQueue::Unknown => &self.unknown,
        }
    }

    fn queue_mut(&mut self, queue: MainEventQueue) -> &mut BoundedEventQueue<E> {
        match queue {
            MainEventQueue::Data => &mut self.data,
            MainEventQueue::Rtcp => &mut self.rtcp,
            MainEventQueue::Eapol => &mut self.eapol,
            MainEventQueue::Keepalive => &mut self.keepalive,
            MainEventQueue::BufferNegotiation => &mut self.buffer_negotiation,
            MainEventQueue::Oob => &mut self.oob,
            MainEventQueue::Unknown => &mut self.unknown,
        }
    }
}

impl<E: MainDispatchEvent> MainEventQueues<E> {
    pub fn push(&mut self, event: E) -> Result<MainEventQueue, MainEventQueueFull<E>> {
        let queue = event.event_queue();
        let target = self.queue_mut(queue);
        if target.events.len() >= target.capacity {
            target.dropped = target.dropped.saturating_add(1);
            return Err(MainEventQueueFull {
                queue,
                capacity: target.capacity,
                event,
            });
        }
        target.events.push_back(event);
        Ok(queue)
    }
}

impl<E> Default for MainEventQueues<E> {
    fn default() -> Self {
        Self::with_capacities(MainEventQueueCapacities::default())
    }
}

impl MainMioSender {
    pub fn set_cname(&mut self, cname: impl Into<String>) {
        self.core.set_cname(cname);
    }

    pub fn connect(
        local: SocketAddr,
        peer: SocketAddr,
        flow_id: u32,
        history_packets: usize,
    ) -> io::Result<Self> {
        ensure_same_address_family(local, peer)?;
        let socket = if peer.ip().is_multicast() {
            // Feedback comes from receivers' unicast addresses. Connecting
            // to the group in the kernel would discard it.
            RtpUdpSocket::bind(local, flow_id)?
        } else {
            RtpUdpSocket::connect(local, peer, flow_id)?
        };
        Ok(Self::with_socket(
            socket,
            flow_id,
            history_packets,
            Some(peer),
        ))
    }

    pub fn listen(local: SocketAddr, flow_id: u32, history_packets: usize) -> io::Result<Self> {
        let socket = RtpUdpSocket::bind(local, flow_id)?;
        Ok(Self::with_socket(socket, flow_id, history_packets, None))
    }

    fn with_socket(
        socket: RtpUdpSocket,
        flow_id: u32,
        history_packets: usize,
        peer: Option<SocketAddr>,
    ) -> Self {
        Self {
            socket,
            core: MainSenderCore::new(flow_id, history_packets),
            retry_cadence: RetryCadence::default(),
            buffer_offers_remaining: INITIAL_BUFFER_OFFER_COPIES,
            buffer_offer_gre_v2_seen: false,
            arrival_clock: None,
            split_mode: SplitMode::Off,
            split_announcement_due: false,
            advanced: None,
            timers: MainSessionTimers::new(),
            srp: None,
            srp_tx_publication: SrpPassphraseRetry::default(),
            srp_authenticator: None,
            srp_candidates: HashMap::new(),
            srp_candidate_activity: HashMap::new(),
            rx_candidates: VecDeque::new(),
            peer,
            listening: peer.is_none(),
            last_reauthentication: None,
            pending: VecDeque::with_capacity(PENDING_SEND_CAPACITY),
            spare: Vec::new(),
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "netbsd"
            ))]
            send_batch: send_batch::SendMmsgBatch::default(),
            next_timer_at: None,
            auto_keepalive: None,
            inline: InlineService::default(),
            inline_events: VecDeque::new(),
        }
    }

    /// Has [`Self::send_payload`] send librist's default keepalive with
    /// this MAC-like id once due (keeping the capabilities and JSON of a
    /// keepalive set with [`Self::set_auto_keepalive`]), and
    /// [`Self::service`] send it too. Without it `send_payload` leaves
    /// keepalives to [`Self::poll_session_and_send_keepalive`], and
    /// `service` sends librist's default with a zero MAC.
    pub fn set_keepalive_mac(&mut self, mac: [u8; 6]) {
        KeepaliveTemplate::set_mac(&mut self.auto_keepalive, mac);
    }

    /// Has [`Self::send_payload`] and [`Self::service`] send `keepalive`
    /// (copied) once due: see [`Self::set_keepalive_mac`].
    pub fn set_auto_keepalive(&mut self, keepalive: GreKeepalive<'_>) {
        self.auto_keepalive = Some(KeepaliveTemplate::from_gre(keepalive));
    }

    /// Leaves keepalives to the caller again: `send_payload` sends none.
    pub fn disable_auto_keepalive(&mut self) {
        self.auto_keepalive = None;
    }

    pub fn build_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> MainOutboundPacket {
        self.core.send_payload(payload, ntp_timestamp, now)
    }

    pub fn enable_null_packet_suppression(&mut self) {
        self.core.enable_null_packet_suppression();
    }

    pub fn disable_null_packet_suppression(&mut self) {
        self.core.disable_null_packet_suppression();
    }

    pub fn null_packet_suppression_enabled(&self) -> bool {
        self.core.null_packet_suppression_enabled()
    }

    pub fn set_next_rtp_sequence(&mut self, sequence: u32) {
        self.core.set_next_rtp_sequence(sequence);
    }

    pub fn set_ports(&mut self, virt_src_port: u16, virt_dst_port: u16) {
        self.core.set_ports(virt_src_port, virt_dst_port);
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        self.retry_cadence.register_single(&recovery);
        self.core.set_recovery_config(recovery, congestion_control);
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        self.socket.librist_socket_retries = tuning.librist_socket_retries;
        if self.retry_cadence.set_enabled(tuning.librist_retry_pacing) {
            self.retry_cadence
                .register_single(self.core.send_recovery_settings(None).0);
        }
        self.core.set_recovery_tuning(tuning);
    }

    pub fn session_config(&self) -> MainSessionConfig {
        self.timers.config()
    }

    pub fn set_session_config(&mut self, config: MainSessionConfig) {
        self.timers.set_config(config);
        self.last_reauthentication = None;
    }

    pub fn observe_peer_activity(&mut self, now: Instant) {
        self.timers.observe_peer_activity(now);
    }

    pub fn poll_session(&mut self, now: Instant) -> MainSessionPoll {
        self.timers.poll(now)
    }

    pub fn poll_session_and_send_keepalive(
        &mut self,
        now: Instant,
        keepalive: GreKeepalive<'_>,
    ) -> io::Result<MainMioSessionPoll> {
        let poll = self.poll_session(now);
        if poll.timed_out {
            if let Some(advanced) = &mut self.advanced {
                advanced.reset_negotiation();
            }
        }
        if poll.timed_out && self.srp_tx_publication.due.is_none() && self.reauthentication_due(now)
        {
            self.start_srp_authentication()?;
            self.last_reauthentication = Some(now);
        }
        let keepalive = if poll.keepalive_due {
            Some(self.send_keepalive(keepalive)?)
        } else {
            None
        };
        Ok(MainMioSessionPoll { poll, keepalive })
    }

    pub fn set_tx_key(&mut self, key: PskKey) {
        self.core.set_tx_key(key);
        self.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
        if let Some(advanced) = &mut self.advanced {
            advanced.set_tx_key(self.core.fresh_tx_key());
        }
        self.rx_candidates.clear();
    }

    pub fn set_rx_key(&mut self, key: PskKey) {
        self.core.set_rx_key(key);
        if let Some(advanced) = &mut self.advanced {
            advanced.set_tx_key(self.core.fresh_tx_key());
        }
        self.rx_candidates.clear();
    }

    pub fn enable_srp_client(&mut self, username: impl Into<String>, password: impl AsRef<[u8]>) {
        self.set_srp_client_session(
            EapSrpClientSession::new(username, password).with_session_key_passphrase(false),
        );
    }

    pub fn update_srp_client_password(&mut self, password: impl AsRef<[u8]>) -> io::Result<()> {
        let Some(session) = &mut self.srp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP client session is not configured",
            ));
        };
        session.set_password(password);
        self.srp_tx_publication = SrpPassphraseRetry::default();
        self.last_reauthentication = None;
        Ok(())
    }

    pub fn set_srp_client_session(&mut self, session: EapSrpClientSession) {
        self.srp = Some(session);
        self.srp_tx_publication = SrpPassphraseRetry::default();
        self.srp_authenticator = None;
        self.srp_candidates.clear();
        self.srp_candidate_activity.clear();
        self.last_reauthentication = None;
        self.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
    }

    pub fn enable_srp_authenticator(&mut self, store: SrpCredentialStore) {
        self.set_srp_authenticator_session(
            EapSrpAuthenticatorSession::new(store).with_session_key_passphrase(false),
        );
    }

    pub fn set_srp_authenticator_session(&mut self, session: EapSrpAuthenticatorSession) {
        self.srp = None;
        self.srp_tx_publication = SrpPassphraseRetry::default();
        self.srp_authenticator = Some(session);
        self.srp_candidates.clear();
        self.srp_candidate_activity.clear();
        self.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
    }

    pub fn stage_srp_password(
        &mut self,
        username: impl Into<String>,
        password: impl AsRef<[u8]>,
    ) -> io::Result<SrpUserRecord> {
        let Some(session) = &mut self.srp_authenticator else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP authenticator session is not configured",
            ));
        };
        let record = session
            .stage_password(username, password)
            .map_err(core_to_io_error)?;
        self.srp_candidates.clear();
        self.srp_candidate_activity.clear();
        Ok(record)
    }

    pub fn srp_authenticated(&self) -> bool {
        if let Some(session) = &self.srp {
            return session.authenticated()
                && session.pending_tx_passphrase_publication().is_none();
        }
        if self.srp_authenticator.is_some() {
            return self
                .peer
                .and_then(|peer| self.srp_candidates.get(&peer))
                .is_some_and(EapSrpAuthenticatorSession::authenticated);
        }
        true
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// The sender's statistics, with the PSK counters of candidate sources
    /// not chosen yet (see [`MAIN_LISTENER_KEY_CANDIDATES`]).
    pub fn stats(&self) -> SenderStats {
        let mut stats = self.core.stats();
        for (_, key) in &self.rx_candidates {
            let counters = key.receive_counters();
            stats.clear_packets_dropped += counters.clear_packets_dropped;
            stats.decrypt_rejected += counters.decrypt_rejected;
            stats.decrypt_latched += counters.decrypt_latched;
            stats.nonce_latches += counters.nonce_latches;
        }
        stats
    }

    pub fn socket_backpressure_stats(&self) -> SocketBackpressureStats {
        self.socket.backpressure_stats
    }

    pub fn send_outbound(&mut self, packet: &MainOutboundPacket) -> io::Result<usize> {
        self.ensure_srp_authenticated()?;
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        self.flush_pending()?;
        let write = write_or_queue(
            &mut self.socket,
            &mut self.pending,
            &mut self.spare,
            peer,
            &packet.bytes,
            &[],
        )?;
        Ok(packet.bytes.len() * usize::from(write == DatagramWrite::Sent))
    }

    /// Sends one payload and returns the datagram sent. Also serves the
    /// SR/echo and keepalive timers when they are due, so a caller that
    /// only sends still sends reports and echo requests (the receiver
    /// needs them for its RTT). Use [`Self::send_payload_meta`] when the
    /// bytes are not needed: it allocates nothing.
    pub fn send_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<MainOutboundPacket> {
        let mut bytes = Vec::new();
        let meta = self.send_payload_parts(
            payload,
            ntp_timestamp,
            ntp_timestamp,
            now,
            None,
            None,
            |head, body| {
                bytes.reserve_exact(head.len() + body.len());
                bytes.extend_from_slice(head);
                bytes.extend_from_slice(body);
            },
        )?;
        Ok(MainOutboundPacket {
            rtp_sequence: meta.rtp_sequence,
            gre_sequence: meta.gre_sequence,
            retry: false,
            bytes,
        })
    }

    /// [`Self::send_payload`] without the bytes: the RTP packet is encoded
    /// into its history slot and sent from there with its GRE header in one
    /// `sendmsg`. One copy of the payload, no allocation once warm.
    pub fn send_payload_meta(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<MainPacketMeta> {
        self.send_payload_parts(
            payload,
            ntp_timestamp,
            ntp_timestamp,
            now,
            None,
            None,
            |_, _| {},
        )
    }

    /// Sends a batch of media payloads to the peer, coalescing up to 64
    /// datagrams per `sendmmsg(2)` syscall on Linux/BSD when backpressure
    /// queuing, pair splitting, and librist retry emulation are inactive.
    ///
    /// Returns the number of payloads accepted (sent or queued).
    pub fn send_payload_batch(
        &mut self,
        payloads: &[&[u8]],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<usize> {
        if payloads.is_empty() {
            return Ok(0);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        ))]
        if payloads.len() >= 2
            && self.split_mode == SplitMode::Off
            && self.socket.can_batch_single()
        {
            let peer = self.peer.ok_or_else(no_remote_peer_error)?;
            if self
                .next_srp_reauthentication_at()
                .is_some_and(|at| now >= at)
            {
                self.poll_srp_reauthentication(now)?;
            }
            self.ensure_srp_authenticated()?;
            if !self.pending.is_empty() {
                self.flush_pending()?;
            }
            if self.pending.is_empty() {
                let send_advanced = self.sends_direct_media();
                let header_len = if self
                    .advanced
                    .as_ref()
                    .is_some_and(AdvancedSender::has_tx_key)
                {
                    28
                } else {
                    20
                };
                if send_advanced
                    && payloads
                        .iter()
                        .any(|payload| payload.len() > MAX_RIST_DATAGRAM_SIZE - header_len)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Advanced payload is too large",
                    ));
                }
                let sockaddr = (self.socket.connected_peer() != Some(peer))
                    .then(|| nix::sys::socket::SockaddrStorage::from(peer));
                let arrival_clock = self.arrival_clock;
                let Self {
                    core,
                    advanced,
                    socket,
                    pending,
                    spare,
                    send_batch,
                    ..
                } = self;
                let mut total_accepted = 0usize;
                let mut last_error = None;
                let needed_slots = if send_advanced { 2 } else { 1 };
                for &payload in payloads {
                    if !pending.is_empty() {
                        if !send_batch.is_empty() {
                            let (accepted, error) = send_batch.flush_single(
                                socket,
                                pending,
                                spare,
                                PENDING_SEND_CAPACITY,
                            );
                            total_accepted += accepted;
                            if let Some(error) = error {
                                last_error = Some(error);
                            }
                        }
                        if pending.len() >= PENDING_SEND_CAPACITY {
                            last_error = Some(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "RIST pending-send queue is full",
                            ));
                            break;
                        }
                    }
                    if send_batch.len() + needed_slots > send_batch::SENDMMSG_BATCH_SIZE {
                        let (accepted, error) =
                            send_batch.flush_single(socket, pending, spare, PENDING_SEND_CAPACITY);
                        total_accepted += accepted;
                        if let Some(error) = error {
                            last_error = Some(error);
                        }
                    }
                    let original_timestamp = arrival_clock.map(|clock| clock());
                    if send_advanced {
                        let (announcement, bytes, meta) = advanced
                            .as_mut()
                            .expect("negotiated Direct")
                            .encode_original(
                                core,
                                payload,
                                ntp_timestamp,
                                original_timestamp.unwrap_or(ntp_timestamp),
                                now,
                                None,
                            )?;
                        if pending
                            .len()
                            .saturating_add(send_batch.len())
                            .saturating_add(1)
                            < PENDING_SEND_CAPACITY
                        {
                            if let Some(announcement) = announcement {
                                send_batch.push_single(
                                    peer,
                                    sockaddr,
                                    &announcement.bytes,
                                    &[],
                                    false,
                                );
                            }
                        }
                        send_batch.push_single(peer, sockaddr, bytes, &[], true);
                        core.record_primary_bandwidth(now, meta.len);
                    } else {
                        core.try_transmit_original(
                            payload,
                            ntp_timestamp,
                            original_timestamp,
                            now,
                            None,
                            None,
                            |meta, head, body| {
                                send_batch.push_single(peer, sockaddr, head, body, true);
                                Ok::<_, io::Error>((meta, true))
                            },
                        )?;
                    }
                }
                if !send_batch.is_empty() {
                    let (accepted, error) =
                        send_batch.flush_single(socket, pending, spare, PENDING_SEND_CAPACITY);
                    total_accepted += accepted;
                    if let Some(error) = error {
                        last_error = Some(error);
                    }
                }
                if total_accepted > 0 {
                    self.retry_cadence.observe_original(now);
                    self.drive_timers(now, ntp_timestamp);
                    if self.inline.due() {
                        self.serve_inline(now);
                    } else if self.retry_cadence.ready(now) {
                        let _ = self.poll_paced_retries(now, None);
                    }
                }
                return match last_error {
                    Some(error) if total_accepted == 0 => Err(error),
                    _ => Ok(total_accepted),
                };
            }
        }
        let mut accepted = 0usize;
        for &payload in payloads {
            match self.send_payload_meta(payload, ntp_timestamp, now) {
                Ok(_) => accepted += 1,
                Err(error) if accepted == 0 => return Err(error),
                Err(_) => break,
            }
        }
        Ok(accepted)
    }

    /// Stamp original media with the given arrival clock at egress.
    /// The clock returns a monotonic timestamp in NTP units. Repairs use
    /// the supplied source timestamp. With no clock, originals use it too.
    pub fn set_arrival_clock(&mut self, clock: Option<fn() -> u64>) {
        self.arrival_clock = clock;
    }

    /// Select the media clock for the RTP field of sender reports.
    pub fn set_sender_report_clock(&mut self, clock: Option<fn() -> u64>) {
        self.core.set_sender_report_clock(clock);
    }

    pub fn set_split_mode(&mut self, mode: SplitMode) {
        self.split_mode = mode;
        self.core.set_pair_split_advertised(mode != SplitMode::Off);
        self.split_announcement_due = mode != SplitMode::Off;
        if mode != SplitMode::Off && self.auto_keepalive.is_none() {
            self.set_keepalive_mac([0; 6]);
        }
    }

    /// Sends an application block using the configured split policy.
    pub fn send_payload_block(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<()> {
        self.send_payload_block_with_rtp_sequence(payload, ntp_timestamp, ntp_timestamp, now, None)
    }

    /// Sends a media block with an optional explicit RTP sequence. When
    /// Advanced is enabled, its sequence counter also drives Main fallback.
    /// `control_ntp` drives the sender's RTCP independently of source time.
    pub fn send_payload_block_with_rtp_sequence(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
    ) -> io::Result<()> {
        self.send_payload_block_with_rtp_sequence_and_virtual_source_port(
            payload,
            ntp_timestamp,
            control_ntp,
            now,
            sequence,
            None,
        )
    }

    /// Sends a block using an optional per-packet virtual source port.
    /// Split halves and subsequent repairs retain the block's source port.
    /// Advanced Direct carries its low 12 bits in the inner Flow ID.
    pub fn send_payload_block_with_rtp_sequence_and_virtual_source_port(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
    ) -> io::Result<()> {
        validate_rtp_sequence(self.split_mode, sequence)?;
        let Some((first, second)) = self.split_mode.split(payload) else {
            return self
                .send_payload_parts(
                    payload,
                    ntp_timestamp,
                    control_ntp,
                    now,
                    sequence,
                    source_port,
                    |_, _| {},
                )
                .map(|_| ());
        };
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        if self
            .next_srp_reauthentication_at()
            .is_some_and(|at| now >= at)
        {
            self.poll_srp_reauthentication(now)?;
        }
        self.ensure_srp_authenticated()?;
        self.flush_pending()?;
        ensure_split_pair_capacity(payload, self.pending.len())?;
        if self.split_announcement_due && self.auto_keepalive.is_some() {
            if self.core.has_rx_key() || self.advanced.is_some() {
                let report = self.core.build_sender_report(control_ntp);
                if self.send_control(&report.bytes)? == DatagramWrite::Sent {
                    self.core.record_primary_bandwidth(now, report.bytes.len());
                }
            }
            let template = self.auto_keepalive.take();
            let keepalive = KeepaliveTemplate::or_default(template.as_ref());
            let result = self.send_keepalive(keepalive);
            self.auto_keepalive = template;
            result?;
            self.split_announcement_due = false;
            self.timers.poll(now);
            ensure_split_pair_capacity(payload, self.pending.len())?;
        }
        let sequence = self.core.next_rtp_sequence();
        self.core
            .set_next_rtp_sequence(sequence.wrapping_add(sequence & 1));
        let direct = self.sends_direct_media();
        let arrival_clock = self.arrival_clock;
        let announcement_capacity = PENDING_SEND_CAPACITY - self.pending.len() - 2;
        let Self {
            core,
            advanced,
            socket,
            pending,
            spare,
            ..
        } = self;
        let mut write = |head: &[u8], body: &[u8]| {
            if socket.librist_socket_retries {
                send_parts(socket, peer, head, body)
            } else {
                queue_datagram(pending, spare, peer, head, body);
                Ok(DatagramWrite::Sent)
            }
        };
        let mut advanced = advanced.as_mut().filter(|_| direct);
        let mut announcements = 0;
        for half in [first, second] {
            let original_timestamp = arrival_clock.map(|clock| clock());
            if let Some(advanced) = &mut advanced {
                let (announcement, wire, _) = advanced.encode_original(
                    core,
                    half,
                    ntp_timestamp,
                    original_timestamp.unwrap_or(ntp_timestamp),
                    now,
                    source_port,
                )?;
                if announcements < announcement_capacity {
                    if let Some(packet) = announcement {
                        let _ = write(&packet.bytes, &[]);
                        announcements += 1;
                    }
                }
                if write(wire, &[])? == DatagramWrite::Sent {
                    core.record_primary_bandwidth(now, wire.len());
                }
            } else {
                core.try_transmit_original(
                    half,
                    ntp_timestamp,
                    original_timestamp,
                    now,
                    None,
                    source_port,
                    |_, head, body| {
                        write(head, body).map(|write| ((), write == DatagramWrite::Sent))
                    },
                )?;
            }
        }
        self.flush_pending()?;
        self.retry_cadence.observe_original(now);
        self.drive_timers(now, control_ntp);
        if self.inline.due() {
            self.serve_inline(now);
        } else if self.retry_cadence.ready(now) {
            let _ = self.poll_paced_retries(now, None);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn send_payload_parts(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        observe: impl FnOnce(&[u8], &[u8]),
    ) -> io::Result<MainPacketMeta> {
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        if self
            .next_srp_reauthentication_at()
            .is_some_and(|at| now >= at)
        {
            self.poll_srp_reauthentication(now)?;
        }
        self.ensure_srp_authenticated()?;
        // A full queue refuses before the sequence and history commit.
        self.ensure_pending_capacity()?;
        if !self.pending.is_empty() {
            self.flush_pending()?;
        }
        let send_advanced = self.sends_direct_media();
        let header_len = if self
            .advanced
            .as_ref()
            .is_some_and(AdvancedSender::has_tx_key)
        {
            28
        } else {
            20
        };
        if send_advanced && payload.len() > MAX_RIST_DATAGRAM_SIZE - header_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Advanced payload is too large",
            ));
        }
        let sequence = sequence.filter(|_| self.advanced.is_none());
        let arrival_clock = self.arrival_clock;
        let Self {
            core,
            advanced,
            socket,
            pending,
            spare,
            ..
        } = self;
        let original_timestamp = arrival_clock.map(|clock| clock());
        let meta = if send_advanced {
            let (announcement, bytes, meta) = advanced
                .as_mut()
                .expect("negotiated Direct")
                .encode_original(
                    core,
                    payload,
                    ntp_timestamp,
                    original_timestamp.unwrap_or(ntp_timestamp),
                    now,
                    source_port,
                )?;
            send_announcement(socket, pending, spare, peer, announcement);
            observe(bytes, &[]);
            if write_or_queue(socket, pending, spare, peer, bytes, &[])? == DatagramWrite::Sent {
                core.record_primary_bandwidth(now, meta.len);
            }
            meta
        } else {
            core.try_transmit_original(
                payload,
                ntp_timestamp,
                original_timestamp,
                now,
                sequence,
                source_port,
                |meta, head, body| {
                    observe(head, body);
                    write_or_queue(socket, pending, spare, peer, head, body)
                        .map(|write| (meta, write == DatagramWrite::Sent))
                },
            )?
        };
        self.retry_cadence.observe_original(now);
        self.drive_timers(now, control_ntp);
        if self.inline.due() {
            self.serve_inline(now);
        } else if self.retry_cadence.ready(now) {
            let _ = self.poll_paced_retries(now, None);
        }
        Ok(meta)
    }

    /// The send path's own feedback service (every
    /// [`INLINE_SERVICE_EVERY`] data packets): reads up to 64 waiting
    /// datagrams and handles them as [`Self::service`] does (feedback
    /// repaired, echo requests answered; other events kept for
    /// [`Self::try_recv_event`]), then sends due repairs. Errors are left
    /// for `service`: the data packet already went out.
    fn serve_inline(&mut self, now: Instant) {
        if !self.srp_authenticated() {
            return;
        }
        let mut buf = self.inline.take_buf();
        let mut drained = false;
        for _ in 0..INLINE_READ_LIMIT {
            if self.pending.len() >= PENDING_SEND_CAPACITY {
                break;
            }
            let (from, datagram) = match self.socket.recv_datagram(&mut buf) {
                Ok(Some(received)) => received,
                Ok(None) => {
                    drained = true;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                Err(_) => break,
            };
            match self.handle_datagram(from, datagram, false) {
                Ok(MainSenderEvent::Feedback { .. }) => {}
                Ok(event) => {
                    if self.inline_events.len() >= INLINE_EVENT_LIMIT {
                        self.inline_events.pop_front();
                    }
                    self.inline_events.push_back(event);
                    self.inline.wake(now);
                }
                Err(_) => {}
            }
        }
        self.inline.buf = buf;
        if !drained {
            self.inline.wake(now);
        }
        let _ = self.poll_repairs_and_send(now);
    }

    /// Sends the SR/echo request when due, and the keepalive when the
    /// caller opted in ([`Self::set_keepalive_mac`]); two `Instant`
    /// comparisons when nothing is due. Errors are left for
    /// [`Self::service`] or the next poll: the data packet already went out.
    fn drive_timers(&mut self, now: Instant, ntp_timestamp: u64) {
        if self.next_timer_at.is_some_and(|at| now < at) {
            return;
        }
        if let Some((mut packet, media_ntp)) =
            self.core.poll_rtcp_with_media_time(now, ntp_timestamp)
        {
            if let Some(advanced) = &mut self.advanced {
                if let Ok(wrapped) = advanced.wrap_control(packet, media_ntp) {
                    packet = wrapped;
                } else {
                    return;
                }
            }
            if let Ok(write) = self.send_control(&packet.bytes) {
                if write == DatagramWrite::Sent {
                    self.core.record_primary_bandwidth(now, packet.bytes.len());
                }
                let _ = self.send_advanced_echo(ntp_timestamp);
                self.send_initial_buffer_offers();
            }
        }
        if let Some(keepalive) = self.auto_keepalive.take() {
            if self.timers.poll(now).keepalive_due {
                let _ = self.send_keepalive(keepalive.as_gre());
            }
            self.auto_keepalive = Some(keepalive);
        }
        self.next_timer_at = Some(
            self.send_timer_at()
                .unwrap_or(now + std::time::Duration::from_millis(100)),
        );
    }

    /// When `send_payload` next has a timer to serve: the SR/echo request,
    /// and the keepalive if it sends them.
    fn send_timer_at(&self) -> Option<Instant> {
        let keepalive = self
            .auto_keepalive
            .as_ref()
            .and_then(|_| self.timers.next_keepalive_at());
        [
            self.core.next_rtcp_at(),
            keepalive,
            self.next_srp_reauthentication_at(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn send_control(&mut self, bytes: &[u8]) -> io::Result<DatagramWrite> {
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        write_or_queue(
            &mut self.socket,
            &mut self.pending,
            &mut self.spare,
            peer,
            bytes,
            &[],
        )
    }

    fn write_queued_control(
        &mut self,
        peer: SocketAddr,
        bytes: &[u8],
    ) -> io::Result<DatagramWrite> {
        if self.socket.librist_socket_retries {
            self.flush_pending()?;
            send_parts(&mut self.socket, peer, bytes, &[])
        } else {
            self.enqueue_packet_to(peer, bytes)
                .map(|()| DatagramWrite::Sent)
        }
    }

    /// Everything a sender owes besides its data, for a caller that sleeps
    /// between events: flushes the send queue, reads and serves feedback
    /// until the socket is drained (at most 512 datagrams; NACKs are
    /// repaired, echo requests answered), sends the SR/echo request and the
    /// keepalive when due (and starts SRP re-authentication after a
    /// timeout), and sends due repairs. Returns when to call it again
    /// (`None`: only when the socket is readable; `now` when it stopped at
    /// the read limit). Malformed or ignored datagrams are skipped. Without
    /// a peer (listening) only the reads happen. The keepalive is the one
    /// set with [`Self::set_auto_keepalive`], else librist's default.
    pub fn service(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
        buf: &mut [u8],
    ) -> io::Result<Option<Instant>> {
        // Events the send path kept are dropped here, as `service` drops
        // the events it reads itself.
        self.inline_events.clear();
        self.inline.wake_at = None;
        self.inline.sends = 0;
        self.flush_pending()?;
        // Reads until the socket is empty or the queue cannot take repairs;
        // stopped at the limit, datagrams may still wait, and an
        // edge-triggered source gets no new readiness for them.
        let mut more_to_read = true;
        for _ in 0..SERVICE_READ_LIMIT {
            if self.pending.len() >= PENDING_SEND_CAPACITY
                || self.service_read(buf)? == ServiceRead::Drained
            {
                more_to_read = false;
                break;
            }
        }
        if self.peer.is_some() {
            self.poll_srp_tx_publication(now)?;
            match self.poll_rtcp_and_send(now, ntp_timestamp) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::PermissionDenied
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        if self.peer.is_some() {
            let template = self.auto_keepalive.take();
            let keepalive = KeepaliveTemplate::or_default(template.as_ref());
            let result = self.poll_session_and_send_keepalive(now, keepalive);
            self.auto_keepalive = template;
            match result {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            self.poll_repairs_and_send(now)?;
        }
        self.next_timer_at = self.send_timer_at();
        Ok(service_deadline(
            now,
            self.next_timeout(),
            more_to_read,
            !self.pending.is_empty(),
        ))
    }

    /// One read of the `service` loop.
    fn service_read(&mut self, buf: &mut [u8]) -> io::Result<ServiceRead> {
        let (from, datagram) = match self.socket.recv_datagram(buf) {
            Ok(Some(received)) => received,
            Ok(None) => return Ok(ServiceRead::Drained),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Ok(ServiceRead::Read)
            }
            Err(error) => return Err(error),
        };
        match self.handle_datagram(from, datagram, false) {
            Ok(_) => Ok(ServiceRead::Read),
            Err(error) if service_read_error_is_local(&error) => Ok(ServiceRead::Read),
            Err(error) => Err(error),
        }
    }

    fn send_or_queue(&mut self, peer: SocketAddr, head: &[u8], body: &[u8]) -> io::Result<()> {
        send_or_queue(
            &mut self.socket,
            &mut self.pending,
            &mut self.spare,
            peer,
            head,
            body,
        )
    }

    fn next_srp_reauthentication_at(&self) -> Option<Instant> {
        if !self.srp_authenticator.as_ref()?.has_verifier_provider() {
            return None;
        }
        self.peer
            .and_then(|peer| self.srp_candidates.get(&peer))
            .and_then(EapSrpAuthenticatorSession::next_reauthentication_at)
    }

    fn poll_srp_tx_publication(&mut self, now: Instant) -> io::Result<()> {
        if self.pending.len() == PENDING_SEND_CAPACITY {
            return Ok(());
        }
        match self.srp_tx_publication.attempt(self.srp.as_ref(), now) {
            Some(SrpPassphraseAttempt::Publish(frame)) => {
                self.send_eapol_frame(&frame)?;
                self.srp_tx_publication.record_send(now);
            }
            Some(SrpPassphraseAttempt::RestartAuthentication) => {
                self.start_srp_authentication()?;
            }
            None => {}
        }
        Ok(())
    }

    /// Poll the listening peer's application verifier for reauthentication.
    pub fn poll_srp_reauthentication(&mut self, now: Instant) -> io::Result<usize> {
        let Some(peer) = self.peer else {
            return Ok(0);
        };
        let Some(session) = self.srp_candidates.get_mut(&peer) else {
            return Ok(0);
        };
        let Some(frame) = session
            .poll_reauthentication(now)
            .map_err(core_to_io_error)?
        else {
            return Ok(0);
        };
        self.send_eapol_frame_to(peer, &frame)?;
        Ok(1)
    }

    pub fn poll_rtcp_and_send(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
    ) -> io::Result<Option<MainControlPacket>> {
        self.ensure_peer_available()?;
        self.poll_srp_reauthentication(now)?;
        self.ensure_srp_authenticated()?;
        self.poll_repairs_and_send(now)?;
        self.ensure_pending_capacity()?;
        let Some((mut packet, media_ntp)) = self.core.poll_rtcp_with_media_time(now, ntp_timestamp)
        else {
            return Ok(None);
        };
        if let Some(advanced) = &mut self.advanced {
            packet = advanced.wrap_control(packet, media_ntp)?;
        }
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        if self.write_queued_control(peer, &packet.bytes)? == DatagramWrite::Sent {
            self.core.record_primary_bandwidth(now, packet.bytes.len());
        }
        self.send_advanced_echo(ntp_timestamp)?;
        self.send_initial_buffer_offers();
        self.flush_pending()?;
        Ok(Some(packet))
    }

    /// Announce a configured caller's buffer before its first media or timer poll.
    /// Compatibility mode sends these offers after the peer settings are complete.
    pub fn announce_registered_peer(&mut self) {
        if self.core.librist_session_buffer_offers() && !self.listening && self.peer.is_some() {
            self.send_initial_buffer_offers();
            let _ = self.flush_pending();
        }
    }

    fn send_initial_buffer_offers(&mut self) {
        if self.buffer_offers_remaining == 0 || !self.srp_authenticated() {
            return;
        }
        let max_ms = self.core.recovery_offer_ms();
        if max_ms == 0 {
            self.buffer_offers_remaining = 0;
            return;
        }
        let negotiation = BufferNegotiation::session(max_ms, 0);
        while self.buffer_offers_remaining > 0 && self.pending.len() < PENDING_SEND_CAPACITY {
            let packet = self.core.build_buffer_negotiation(negotiation);
            if self.send_control(&packet.bytes).is_err() {
                break;
            }
            self.buffer_offers_remaining -= 1;
        }
    }

    /// Sends the repairs the sender owes on its own schedule that are due at
    /// `now`: second copies of late repairs (and tail probes). The receive
    /// calls and [`Self::poll_rtcp_and_send`] call this; a caller that
    /// sleeps can wake at [`Self::next_timeout`]. Repairs go out at once
    /// or queue; the core hands over only what the queue has room for, and
    /// the queue is flushed whenever it fills. Only when the socket itself
    /// would block with the queue full are the rest dropped (they are extra
    /// copies), counted in `repairs_dropped_queue_full`. Returns the
    /// repairs sent or queued.
    pub fn poll_repairs_and_send(&mut self, now: Instant) -> io::Result<usize> {
        if self.peer.is_none() {
            return Ok(0);
        }
        if !self.srp_authenticated() {
            return Ok(0);
        }
        let mut queued = self.poll_paced_retries(now, None)?.count;
        if self.core.next_repair_at().map_or(true, |at| at > now) {
            return Ok(queued);
        }
        let direct = self.sends_direct_media();
        loop {
            let mut room = PENDING_SEND_CAPACITY.saturating_sub(self.pending.len());
            if room == 0 {
                self.flush_pending()?;
                room = PENDING_SEND_CAPACITY.saturating_sub(self.pending.len());
            }
            if room == 0 {
                self.core.discard_due_repairs(now);
                break;
            }
            if direct {
                let repairs = self.core.poll_scheduled_direct_repairs_limited(now, room);
                if repairs.is_empty() {
                    break;
                }
                queued += send_scheduled_repairs(
                    self,
                    repairs,
                    |sender, packet, _| {
                        sender
                            .send_direct_repair(*packet, now)
                            .map(|bytes| bytes.is_some())
                    },
                    |sender, repair| {
                        sender.core.scheduled_repair_not_sent(
                            repair.packet.rtp_sequence,
                            0,
                            repair.kind,
                        );
                    },
                )?;
            } else {
                let repairs = self.core.poll_scheduled_repairs_limited(now, room);
                if repairs.is_empty() {
                    break;
                }
                queued += send_scheduled_repairs(
                    self,
                    repairs,
                    |sender, packet, _| sender.send_outbound(packet).map(|size| size != 0),
                    |sender, repair| {
                        sender.core.scheduled_repair_not_sent(
                            repair.packet.rtp_sequence,
                            repair.packet.bytes.len(),
                            repair.kind,
                        );
                    },
                )?;
            }
        }
        self.flush_pending()?;
        Ok(queued)
    }

    fn enqueue_paced_retries(&mut self, sequences: Vec<u32>, now: Instant) {
        self.core
            .admit_paced_requests(&sequences, now, |sequence, congestion| {
                self.retry_cadence.enqueue(0, sequence, now, congestion)
            });
    }

    fn poll_paced_retries(
        &mut self,
        now: Instant,
        report_peer: Option<usize>,
    ) -> io::Result<SentRetries<MainOutboundPacket>> {
        let mut sent = SentRetries::new(report_peer);
        if self.peer.is_none() || !self.srp_authenticated() || !self.retry_cadence.start_cycle(now)
        {
            return Ok(sent);
        }
        if self.pending.len() >= ORIGINAL_BACKLOG_LIMIT {
            self.flush_pending()?;
            if self.pending.len() >= ORIGINAL_BACKLOG_LIMIT {
                return Ok(sent);
            }
        }
        let direct = self.sends_direct_media();
        while self.pending.len() < ORIGINAL_BACKLOG_LIMIT {
            let Some(request) = self.retry_cadence.pop() else {
                break;
            };
            if direct {
                if let Some(meta) =
                    self.core
                        .retransmit_queued_direct(request.sequence, request.requested_at, now)
                {
                    match self.send_direct_repair(meta, now) {
                        Ok(Some(bytes)) => {
                            sent.record(0, || MainOutboundPacket {
                                rtp_sequence: meta.rtp_sequence,
                                gre_sequence: meta.gre_sequence,
                                retry: true,
                                bytes: bytes.to_vec(),
                            });
                            self.retry_cadence.sent();
                        }
                        Ok(None) => self.core.retransmit_not_sent_wire(meta.rtp_sequence, 0),
                        Err(error) => {
                            self.core.retransmit_not_sent_wire(meta.rtp_sequence, 0);
                            return Err(error);
                        }
                    }
                }
            } else if let Some(repair) =
                self.core
                    .retransmit_queued(request.sequence, request.requested_at, now)
            {
                match self.send_outbound(&repair) {
                    Ok(0) => self
                        .core
                        .retransmit_not_sent_wire(repair.rtp_sequence, repair.bytes.len()),
                    Ok(_) => {
                        self.retry_cadence.sent();
                        sent.record(0, || repair);
                    }
                    Err(error) => {
                        self.core
                            .retransmit_not_sent_wire(repair.rtp_sequence, repair.bytes.len());
                        return Err(error);
                    }
                }
            }
        }
        Ok(sent)
    }

    /// When the sender next has something to send on its own: an SR or
    /// echo request ([`Self::poll_rtcp_and_send`]), a keepalive
    /// ([`Self::poll_session_and_send_keepalive`]) or a scheduled repair.
    /// Without a peer, or while SRP is not authenticated (say during a
    /// re-authentication), only keepalives go out, so only their timer
    /// counts: the others stay where they were until data may flow again.
    ///
    /// It is `now` (or earlier) when the send path read feedback on its own
    /// and left datagrams or events waiting: the socket may not signal
    /// readiness for them again.
    pub fn next_timeout(&self) -> Option<Instant> {
        let sending = self.peer.is_some() && self.srp_authenticated();
        let (rtcp, repair) = if sending {
            (
                self.core.next_rtcp_at(),
                self.core
                    .next_repair_at()
                    .into_iter()
                    .chain(self.retry_cadence.next_due())
                    .min(),
            )
        } else {
            (None, None)
        };
        [
            rtcp,
            repair,
            self.timers.next_keepalive_at(),
            self.inline.wake_at,
            self.next_srp_reauthentication_at(),
            self.srp_tx_publication.due,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn build_keepalive(&mut self, keepalive: GreKeepalive<'_>) -> MainControlPacket {
        self.core.build_keepalive(if self.advanced.is_some() {
            advanced_main_keepalive(keepalive)
        } else {
            keepalive
        })
    }

    pub fn send_keepalive(&mut self, keepalive: GreKeepalive<'_>) -> io::Result<MainControlPacket> {
        self.ensure_peer_available()?;
        self.ensure_pending_capacity()?;
        if let Some(packet) = self.send_advanced_keepalive(keepalive)? {
            return Ok(packet);
        }
        let packet = self.build_keepalive(keepalive);
        self.enqueue_packet(&packet.bytes)?;
        self.flush_pending()?;
        Ok(packet)
    }

    pub fn build_buffer_negotiation(
        &mut self,
        negotiation: BufferNegotiation<'_>,
    ) -> MainControlPacket {
        self.core.build_buffer_negotiation(negotiation)
    }

    pub fn send_buffer_negotiation(
        &mut self,
        negotiation: BufferNegotiation<'_>,
    ) -> io::Result<MainControlPacket> {
        self.ensure_peer_available()?;
        self.ensure_pending_capacity()?;
        let packet = self.build_buffer_negotiation(negotiation);
        self.enqueue_packet(&packet.bytes)?;
        self.flush_pending()?;
        Ok(packet)
    }

    pub fn start_srp_authentication(&mut self) -> io::Result<MainControlPacket> {
        self.ensure_peer_available()?;
        let Some(session) = &mut self.srp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP client session is not configured",
            ));
        };
        let frame = session.start();
        self.srp_tx_publication = SrpPassphraseRetry::default();
        self.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
        self.last_reauthentication = Some(Instant::now());
        self.send_eapol_frame(&frame)
    }

    pub fn send_eapol_frame(&mut self, frame: &EapolFrame) -> io::Result<MainControlPacket> {
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        self.send_eapol_frame_to(peer, frame)
    }

    fn send_eapol_frame_to(
        &mut self,
        peer: SocketAddr,
        frame: &EapolFrame,
    ) -> io::Result<MainControlPacket> {
        self.ensure_pending_capacity()?;
        let packet = self.core.build_eapol(frame).map_err(core_to_io_error)?;
        self.enqueue_packet_to(peer, &packet.bytes)?;
        self.flush_pending()?;
        Ok(packet)
    }

    pub fn send_oob(&mut self, payload: &[u8]) -> io::Result<MainControlPacket> {
        self.ensure_peer_available()?;
        self.ensure_srp_authenticated()?;
        self.ensure_pending_capacity()?;
        let packet = self.core.build_oob(payload);
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        if self.write_queued_control(peer, &packet.bytes)? == DatagramWrite::Sent {
            self.core
                .record_primary_bandwidth(Instant::now(), packet.bytes.len());
        }
        self.flush_pending()?;
        Ok(packet)
    }

    /// Reads one datagram and handles it (feedback is answered and its
    /// retransmissions sent). When the socket is drained, sends the repairs
    /// due on the sender's own schedule (see [`Self::poll_repairs_and_send`])
    /// and returns `None`.
    ///
    /// Events the send path read on its own (see [`INLINE_SERVICE_EVERY`])
    /// come first; feedback it served is not reported again.
    pub fn try_recv_event(&mut self, buf: &mut [u8]) -> io::Result<Option<MainSenderEvent>> {
        if let Some(event) = self.inline_events.pop_front() {
            return Ok(Some(event));
        }
        let Some((from, datagram)) = self.socket.recv_datagram(buf)? else {
            self.inline.wake_at = None;
            self.poll_srp_tx_publication(Instant::now())?;
            if self.core.next_repair_at().is_some() || self.retry_cadence.next_due().is_some() {
                self.poll_repairs_and_send(Instant::now())?;
            }
            return Ok(None);
        };
        self.handle_datagram(from, datagram, false).map(Some)
    }

    /// Handles one datagram read from the socket.
    fn handle_datagram(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
        type8: bool,
    ) -> io::Result<MainSenderEvent> {
        let multicast_feedback = self.peer.is_some_and(|peer| peer.ip().is_multicast())
            && self.srp.is_none()
            && self.srp_authenticator.is_none();
        if !multicast_feedback && self.peer.is_some_and(|peer| peer != from) {
            return self.foreign_datagram(from, datagram);
        }
        if self.advanced.is_some() && AdvancedPacket::looks_like(datagram) {
            let packet = AdvancedPacket::decode(datagram).map_err(core_to_io_error)?;
            return self.handle_advanced(from, packet);
        }
        let packet = if (multicast_feedback || self.listening && self.peer.is_none())
            && self.core.has_rx_key()
        {
            self.decode_candidate_datagram(from, datagram)
        } else {
            self.core.decode_datagram(datagram)
        }
        .map_err(core_to_io_error)?;
        let session_offer = self.core.librist_session_buffer_offers()
            && !self.buffer_offer_gre_v2_seen
            && self.srp_authenticated()
            && confirms_buffer_offer_upgrade(&packet);
        let event = match packet {
            MainPacket::Eapol(eapol) => {
                if self.handle_eapol_frame_from(from, &eapol.frame)? {
                    self.timers.observe_peer_activity(Instant::now());
                }
                if self.srp_authenticated() {
                    self.last_reauthentication = None;
                }
                MainSenderEvent::Eapol {
                    from,
                    frame: eapol.frame,
                }
            }
            packet if !self.srp_authenticated() => {
                return Ok(MainSenderEvent::Unhandled { from, packet });
            }
            MainPacket::Reduced(packet) if looks_like_rtcp(&packet.payload) => {
                let now = Instant::now();
                let now_ntp = ntp_now();
                let direct = self.sends_direct_media();
                let (responses, retries, direct_retries) = if self.retry_cadence.enabled() {
                    let requests = self
                        .core
                        .decode_reduced_feedback_requests(&packet.payload, now_ntp, now)
                        .map_err(core_to_io_error)?;
                    self.enqueue_paced_retries(requests.sequences, now);
                    (requests.responses, Vec::new(), Vec::new())
                } else if direct {
                    let (responses, repairs) = self
                        .core
                        .handle_reduced_feedback_for_direct(&packet.payload, now_ntp, now)
                        .map_err(core_to_io_error)?;
                    (responses, Vec::new(), repairs)
                } else {
                    let outcome = self
                        .core
                        .handle_reduced_feedback_outcome(
                            packet.reduced,
                            &packet.payload,
                            now_ntp,
                            now,
                        )
                        .map_err(core_to_io_error)?;
                    (outcome.responses, outcome.retries, Vec::new())
                };
                // With a key only RTCP that passed the checks (a structure
                // a forger without the key reproduces about once in 2^22)
                // chooses the peer: keepalives, buffer negotiation and
                // out-of-band data prove nothing.
                if self.select_unsecured_listener_peer(from) && self.core.has_rx_key() {
                    self.adopt_candidate_rx_key(from);
                    self.core.upgrade_gre_version(packet.gre.version);
                    self.send_keepalive(GreKeepalive::librist_default([0; 6]))?;
                }
                let replies = !responses.is_empty();
                let has_retries = !retries.is_empty() || !direct_retries.is_empty();
                let negotiated = self.peer == Some(from) && self.advanced_peer_established();
                if type8 {
                    self.advanced
                        .as_mut()
                        .expect("Type 8 sender")
                        .saw_native_control();
                }
                for mut response in responses {
                    if let Some(advanced) = self.advanced.as_mut().filter(|_| negotiated) {
                        response = advanced.wrap_control(response, now_ntp)?;
                    }
                    // Best effort: a full queue drops an echo response as a
                    // lost datagram would.
                    match self.write_queued_control(from, &response.bytes) {
                        Ok(DatagramWrite::Sent) => self
                            .core
                            .record_primary_bandwidth(now, response.bytes.len()),
                        Ok(DatagramWrite::Dropped) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) => return Err(error),
                    }
                }
                let retries = if self.retry_cadence.enabled() {
                    self.poll_paced_retries(now, Some(0))?.packets
                } else if direct {
                    self.send_direct_retries(&direct_retries, now)?
                } else {
                    let mut retries = retries;
                    let mut retained = 0;
                    for index in 0..retries.len() {
                        let retry = &retries[index];
                        match self.send_outbound(retry) {
                            Ok(0) => self
                                .core
                                .retransmit_not_sent_wire(retry.rtp_sequence, retry.bytes.len()),
                            Ok(_) => {
                                retries.swap(retained, index);
                                retained += 1;
                            }
                            // Preserve the native queue-full feedback result.
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                for unsent in &retries[index..] {
                                    self.core.retransmit_not_sent_wire(
                                        unsent.rtp_sequence,
                                        unsent.bytes.len(),
                                    );
                                }
                                retries.drain(retained..index);
                                retained = retries.len();
                                break;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    retries.truncate(retained);
                    retries
                };
                if !has_retries && replies {
                    self.flush_pending()?;
                }
                self.timers.observe_peer_activity(now);
                MainSenderEvent::Feedback { from, retries }
            }
            MainPacket::Keepalive(packet) => {
                let discovered = self.select_listener_peer_without_key(from);
                if self.listening && self.peer == Some(from) {
                    self.core.upgrade_gre_version(packet.gre.version);
                }
                if self.peer == Some(from) {
                    if let Some(advanced) = &mut self.advanced {
                        advanced.observe_main(&packet.keepalive.json);
                    }
                }
                if discovered {
                    self.send_keepalive(GreKeepalive::librist_default([0; 6]))?;
                }
                self.observe_activity_from(from);
                MainSenderEvent::Keepalive { from, packet }
            }
            MainPacket::BufferNegotiation(packet) => {
                self.select_listener_peer_without_key(from);
                self.observe_activity_from(from);
                MainSenderEvent::BufferNegotiation { from, packet }
            }
            MainPacket::Oob(packet) => {
                self.select_listener_peer_without_key(from);
                self.observe_activity_from(from);
                MainSenderEvent::Oob { from, packet }
            }
            packet => MainSenderEvent::Unhandled { from, packet },
        };
        if session_offer && self.peer == Some(from) {
            self.buffer_offer_gre_v2_seen = true;
            self.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
            self.send_initial_buffer_offers();
            self.flush_pending()?;
        }
        Ok(event)
    }

    pub fn try_recv_and_dispatch(
        &mut self,
        buf: &mut [u8],
        queues: &mut MainSenderEventQueues,
    ) -> io::Result<Option<MainEventQueue>> {
        let Some(event) = self.try_recv_event(buf)? else {
            return Ok(None);
        };
        queues.push(event).map(Some).map_err(queue_full_to_io)
    }

    pub fn try_recv_eapol_and_respond(&mut self, buf: &mut [u8]) -> io::Result<Option<EapolFrame>> {
        match self.try_recv_event(buf)? {
            Some(MainSenderEvent::Eapol { frame, .. }) => Ok(Some(frame)),
            _ => Ok(None),
        }
    }

    pub fn try_recv_keepalive(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<(SocketAddr, OwnedKeepalivePacket)>> {
        match self.try_recv_event(buf)? {
            Some(MainSenderEvent::Keepalive { from, packet }) => Ok(Some((from, packet))),
            _ => Ok(None),
        }
    }

    pub fn try_recv_buffer_negotiation(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<(SocketAddr, OwnedBufferNegotiationPacket)>> {
        match self.try_recv_event(buf)? {
            Some(MainSenderEvent::BufferNegotiation { from, packet }) => Ok(Some((from, packet))),
            _ => Ok(None),
        }
    }

    pub fn try_recv_feedback_and_retransmit(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<Vec<MainOutboundPacket>>> {
        match self.try_recv_event(buf)? {
            Some(MainSenderEvent::Feedback { retries, .. }) => Ok(Some(retries)),
            _ => Ok(None),
        }
    }

    pub fn flush_pending(&mut self) -> io::Result<usize> {
        flush_queue(&mut self.socket, &mut self.pending, &mut self.spare)
    }

    pub fn pending_send_len(&self) -> usize {
        self.pending.len()
    }

    fn ensure_pending_capacity(&self) -> io::Result<()> {
        if self.pending.len() >= PENDING_SEND_CAPACITY {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "RIST pending-send queue is full",
            ))
        } else {
            Ok(())
        }
    }

    fn enqueue_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        let peer = self.peer.ok_or_else(no_remote_peer_error)?;
        self.enqueue_packet_to(peer, packet)
    }

    fn enqueue_packet_to(&mut self, peer: SocketAddr, packet: &[u8]) -> io::Result<()> {
        self.ensure_pending_capacity()?;
        queue_datagram(&mut self.pending, &mut self.spare, peer, packet, &[]);
        Ok(())
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn socket_buffer_sizes(&self) -> io::Result<SocketBufferSizes> {
        self.socket.socket_buffer_sizes()
    }

    pub fn set_socket_buffer_sizes(
        &self,
        receive: usize,
        send: usize,
    ) -> io::Result<SocketBufferSizes> {
        self.socket.set_socket_buffer_sizes(receive, send)
    }

    pub fn set_multicast_loop_v4(&self, on: bool) -> io::Result<()> {
        self.socket.set_multicast_loop_v4(on)
    }

    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> io::Result<()> {
        self.socket.set_multicast_ttl_v4(ttl)
    }

    pub fn set_multicast_if_v4(&self, interface: Ipv4Addr) -> io::Result<()> {
        self.socket.set_multicast_if_v4(interface)
    }

    pub fn configure_multicast(
        &self,
        interface: &NetworkInterface,
        ttl_or_hops: Option<u8>,
        loopback: bool,
    ) -> io::Result<()> {
        self.socket.set_multicast_interface(interface)?;
        if self.local_addr()?.is_ipv4() {
            self.socket.set_multicast_loop_v4(loopback)?;
            if let Some(ttl) = ttl_or_hops {
                self.socket.set_multicast_ttl_v4(u32::from(ttl))?;
            }
        } else {
            self.socket.set_multicast_loop_v6(loopback)?;
            if let Some(hops) = ttl_or_hops {
                self.socket.set_multicast_hops_v6(u32::from(hops))?;
            }
        }
        Ok(())
    }

    fn handle_eapol_frame_from(
        &mut self,
        from: SocketAddr,
        frame: &EapolFrame,
    ) -> io::Result<bool> {
        let advanced = self.advanced.is_some();
        let configured_tx = advanced.then(|| self.core.transmit_passphrase()).flatten();
        if let Some(session) = &mut self.srp {
            let authenticated = session.authenticated();
            let (response, accepted) =
                match session.handle_frame_with_passphrase(frame, configured_tx) {
                    Ok(response) => (response, true),
                    Err(rist_core::Error::InvalidEapPacket) if authenticated => (None, false),
                    Err(err) => return Err(core_to_io_error(err)),
                };
            self.srp_tx_publication.observe_client(
                session,
                advanced && accepted && !authenticated,
                Instant::now(),
            )?;
            let waiting_for_tx = session.pending_tx_passphrase_publication().is_some();
            let request = if advanced && accepted && session.negotiated_v4() {
                let changed = self
                    .core
                    .install_srp_media_keys(
                        if waiting_for_tx {
                            None
                        } else {
                            session.tx_media_passphrase()
                        },
                        session.rx_passphrase(),
                    )
                    .map_err(core_to_io_error)?;
                if changed {
                    self.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
                    self.advanced
                        .as_mut()
                        .expect("the Advanced sender is enabled")
                        .set_tx_key(self.core.fresh_tx_key());
                }
                if !authenticated && session.rx_passphrase().is_none() {
                    session
                        .request_peer_passphrase()
                        .map_err(core_to_io_error)?
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(response) = response {
                self.send_eapol_frame_to(from, &response)?;
            }
            self.poll_srp_tx_publication(Instant::now())?;
            if let Some(request) = request {
                self.send_eapol_frame_to(from, &request)?;
            }
            return Ok(accepted);
        }

        let Some(template) = &self.srp_authenticator else {
            return Ok(false);
        };
        let now = Instant::now();
        if !self.srp_candidates.contains_key(&from)
            && self.srp_candidates.len() >= DEFAULT_MAIN_PEER_CAPACITY
        {
            let idle_limit = self.timers.config().session_timeout;
            let active_peer = self.peer;
            let candidates = &self.srp_candidates;
            let mut expired = Vec::new();
            for (&addr, &last) in &self.srp_candidate_activity {
                if active_peer == Some(addr) {
                    continue;
                }
                let unauthenticated = candidates
                    .get(&addr)
                    .map_or(true, |session| !session.authenticated());
                if unauthenticated && now.saturating_duration_since(last) >= idle_limit {
                    expired.push(addr);
                }
            }
            for addr in expired {
                self.srp_candidates.remove(&addr);
                self.srp_candidate_activity.remove(&addr);
            }
            if self.srp_candidates.len() >= DEFAULT_MAIN_PEER_CAPACITY {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Main sender SRP candidate capacity is full",
                ));
            }
        }
        let template = template.clone();
        self.srp_candidate_activity.insert(from, now);
        let session = self.srp_candidates.entry(from).or_insert_with(|| template);
        let authenticated = session.authenticated();
        let was_proved = session.proof_complete();
        let (response, accepted) = match session.handle_frame_with_passphrase(frame, configured_tx)
        {
            Ok(response) => (response, true),
            Err(rist_core::Error::InvalidEapPacket) if authenticated => (None, false),
            Err(err) => return Err(core_to_io_error(err)),
        };
        let completed = session.authenticated();
        let request = if advanced && accepted && session.negotiated_v4() {
            let changed = self
                .core
                .install_srp_media_keys(session.tx_media_passphrase(), session.rx_passphrase())
                .map_err(core_to_io_error)?;
            if changed {
                self.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
                self.advanced
                    .as_mut()
                    .expect("the Advanced sender is enabled")
                    .set_tx_key(self.core.fresh_tx_key());
            }
            if !was_proved && session.rx_passphrase().is_none() {
                session
                    .request_peer_passphrase()
                    .map_err(core_to_io_error)?
            } else {
                None
            }
        } else {
            None
        };
        if let Some(response) = response {
            self.send_eapol_frame_to(from, &response)?;
        }
        if completed && self.peer.is_none() {
            self.peer = Some(from);
            if !advanced {
                self.adopt_candidate_rx_key(from);
            }
        }
        if !authenticated && completed {
            self.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
        }
        if let Some(request) = request {
            self.send_eapol_frame_to(from, &request)?;
        }
        Ok(accepted)
    }

    /// Chooses `from` as the listening sender's peer if none is chosen and
    /// SRP does not choose it. Returns whether it was chosen now.
    fn select_unsecured_listener_peer(&mut self, from: SocketAddr) -> bool {
        if self.listening && self.peer.is_none() && self.srp_authenticator.is_none() {
            self.peer = Some(from);
            return true;
        }
        false
    }

    /// [`Self::select_unsecured_listener_peer`] on a keepalive, buffer
    /// negotiation or out-of-band packet: only without a receive key. With
    /// one, such a packet chooses nothing: a host without the key can make
    /// one that passes (they carry too little structure to check).
    fn select_listener_peer_without_key(&mut self, from: SocketAddr) -> bool {
        !self.core.has_rx_key() && self.select_unsecured_listener_peer(from)
    }

    /// Valid traffic from the chosen peer keeps the session alive; a keyed
    /// listening sender's candidates do not.
    fn observe_activity_from(&mut self, from: SocketAddr) {
        if self.peer == Some(from) {
            self.timers.observe_peer_activity(Instant::now());
        }
    }

    /// A datagram from a source other than the chosen peer. With a receive
    /// key it is not decrypted, so it cannot touch the peer's nonce state
    /// (librist, too, picks the peer by address before it picks a key): it
    /// is returned as `Unhandled`, `MainPacket::Unknown` with its GRE header
    /// and its payload as it arrived. Without a key it is decoded as before.
    fn foreign_datagram(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
    ) -> io::Result<MainSenderEvent> {
        let packet = if self.core.has_rx_key() {
            let (gre, offset) = GreHeader::decode(datagram).map_err(core_to_io_error)?;
            MainPacket::Unknown {
                gre,
                vsf: None,
                payload: datagram[offset..].to_vec(),
            }
        } else {
            self.core
                .decode_datagram(datagram)
                .map_err(core_to_io_error)?
        };
        Ok(MainSenderEvent::Unhandled { from, packet })
    }

    /// Decodes a datagram for a keyed listening sender that has not chosen
    /// its peer, with the source's own copy of the receive key.
    fn decode_candidate_datagram(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
    ) -> rist_core::Result<MainPacket> {
        let entry = match self
            .rx_candidates
            .iter()
            .position(|(addr, _)| *addr == from)
        {
            Some(index) => self
                .rx_candidates
                .remove(index)
                .expect("candidate index was just found"),
            None => {
                let Some(key) = self.core.fresh_rx_key() else {
                    return self.core.decode_datagram(datagram);
                };
                if self.rx_candidates.len() >= MAIN_LISTENER_KEY_CANDIDATES {
                    if let Some((_, evicted)) = self.rx_candidates.pop_front() {
                        self.core.absorb_psk_counters(evicted.receive_counters());
                    }
                }
                (from, key)
            }
        };
        // Most recently heard last.
        self.rx_candidates.push_back(entry);
        let (_, key) = self
            .rx_candidates
            .back_mut()
            .expect("candidate was just pushed");
        self.core.decode_datagram_with_rx_key(key, datagram)
    }

    /// The peer is chosen: its candidate copy of the receive key becomes
    /// the receive key (its nonce state goes on), and the other candidates'
    /// copies are dropped, their counters kept.
    fn adopt_candidate_rx_key(&mut self, peer: SocketAddr) {
        for (addr, key) in self.rx_candidates.drain(..) {
            if addr == peer {
                self.core.adopt_rx_key(key);
            } else {
                self.core.absorb_psk_counters(key.receive_counters());
            }
        }
    }

    fn ensure_srp_authenticated(&self) -> io::Result<()> {
        if self.srp_authenticated() {
            Ok(())
        } else {
            Err(srp_not_authenticated_error())
        }
    }

    fn ensure_peer_available(&self) -> io::Result<()> {
        self.peer.map(|_| ()).ok_or_else(no_remote_peer_error)
    }

    fn reauthentication_due(&self, now: Instant) -> bool {
        if self.srp.is_none() || self.listening {
            return false;
        }
        let Some(last_activity) = self.timers.last_peer_activity() else {
            return false;
        };
        let config = self.timers.config();
        let minimum_silence = config
            .session_timeout
            .max(config.keepalive_interval.saturating_mul(4));
        if now.saturating_duration_since(last_activity) <= minimum_silence {
            return false;
        }
        self.last_reauthentication.map_or(true, |last| {
            now.saturating_duration_since(last) >= config.session_timeout
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainMioPeer {
    pub addr: SocketAddr,
    pub weight: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainMioPeerPath {
    pub smoothed_rtt: Option<Duration>,
    pub stalled: bool,
    pub rtt_muted: bool,
    pub rtt_mute_events: u64,
}

/// Source bind and multicast settings for one Main caller path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainMioPeerNetwork {
    pub local: SocketAddr,
    pub interface: NetworkInterface,
    pub multicast_hop_limit: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainMioMultiSend {
    pub peers: Vec<usize>,
    pub peer_packets: Vec<MainMioPeerPacket>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainMioPeerPacket {
    pub peer: usize,
    pub packet: MainOutboundPacket,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainMioPeerControlPacket {
    pub peer: usize,
    pub packet: MainControlPacket,
}

pub struct MainMioMultiSender {
    socket: RtpUdpSocket,
    configured_ports: Vec<u16>,
    paths: Vec<(MainMioPeerNetwork, RtpUdpSocket)>,
    listeners: HashMap<usize, MainListeningGroup>,
    read_cursor: usize,
    registration: Option<MultiSenderRegistration>,
    flow_id: u32,
    core: MainSenderCore,
    retry_cadence: RetryCadence,
    librist_buffer_offer: LibristBufferOffer,
    advanced_compression: Option<bool>,
    shared_lz4: Option<(rist_core::advanced::Lz4Compressor, Vec<u8>)>,
    session_config: MainSessionConfig,
    srp: Option<EapSrpClientSession>,
    peers: Vec<MainMioPeer>,
    peer_index: HashMap<(Option<usize>, SocketAddr), usize>,
    peer_runtime: Vec<MainMultiSenderPeerRuntime>,
    selector: WeightedPeerSelector,
    pending: VecDeque<PendingMultiDatagram>,
    spare: Vec<Vec<u8>>,
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    send_batch: send_batch::SendMmsgBatch,
    selected: Vec<usize>,
    split_selected: Vec<usize>,
    split_mode: SplitMode,
    split_announcement_due: bool,
    encrypted: Vec<u8>,
    recovery_buffer: Duration,
    next_path_check: Option<Instant>,
    sole_carrier: Option<(usize, Instant)>,
    /// When the SR/echo or a keepalive timer is next due (see
    /// [`MainMioSender`]).
    next_timer_at: Option<Instant>,
    /// The keepalive `send_payload` sends on its own (see
    /// [`MainMioSender`]); `None` leaves them to the caller.
    auto_keepalive: Option<KeepaliveTemplate>,
    /// Feedback served from inside the send path, and the other events it
    /// read (see [`MainMioSender`]).
    inline: InlineService,
    inline_events: VecDeque<MainSenderEvent>,
}

/// All sender sockets report readiness on the same token. Call
/// [`MainMioMultiSender::service`] to drain feedback across the paths.
impl Source for MainMioMultiSender {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        let registered = registry.try_clone()?;
        self.socket.register(registry, token, interests)?;
        for index in 0..self.paths.len() {
            if let Err(error) = self.paths[index].1.register(registry, token, interests) {
                let _ = self.socket.deregister(registry);
                for (_, socket) in &mut self.paths[..index] {
                    let _ = socket.deregister(registry);
                }
                return Err(error);
            }
        }
        self.registration = Some(MultiSenderRegistration {
            registry: registered,
            token,
            interests,
        });
        Ok(())
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.socket.reregister(registry, token, interests)?;
        for (_, socket) in &mut self.paths {
            socket.reregister(registry, token, interests)?;
        }
        if let Some(registered) = &mut self.registration {
            registered.token = token;
            registered.interests = interests;
        }
        Ok(())
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        self.registration = None;
        let mut result = self.socket.deregister(registry);
        for (_, socket) in &mut self.paths {
            result = socket.deregister(registry).and(result);
        }
        result
    }
}

struct MultiSenderRegistration {
    registry: Registry,
    token: Token,
    interests: Interest,
}

struct PendingMultiDatagram {
    path: Option<usize>,
    datagram: PendingDatagram,
}

type MultiPathDatagram<'a> = (Option<usize>, SocketAddr, &'a [u8]);

struct MainMultiSenderPeerRuntime {
    sender: MainSenderPeerState,
    arrival_clock: Option<fn() -> u64>,
    buffer_offers_remaining: u8,
    buffer_offer_gre_v2_seen: bool,
    advanced: Option<AdvancedSender>,
    path: Option<usize>,
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    sockaddr: nix::sys::socket::SockaddrStorage,
    own_psk: bool,
    multicast_feedback_keys: VecDeque<(SocketAddr, PskKey)>,
    timers: MainSessionTimers,
    srp: Option<EapSrpClientSession>,
    srp_tx_publication: SrpPassphraseRetry,
    srp_authenticator: Option<EapSrpAuthenticatorSession>,
    last_reauthentication: Option<Instant>,
    mute_config: RttMuteConfig,
    mute: RttMuteState,
    recovery_buffer: Option<Duration>,
    stalled: bool,
}

#[derive(Default)]
struct LibristBufferOffer {
    target_ms: u64,
    // An immediately supplied per-peer override completes the provisional
    // registration that initially used the sender-wide recovery config.
    inherited: Option<(u64, Option<usize>)>,
}

impl LibristBufferOffer {
    fn register(
        &mut self,
        core: &MainSenderCore,
        peer: Option<usize>,
        recovery: Option<&RecoveryConfig>,
    ) {
        let previous = self
            .inherited
            .filter(|&(_, implicit)| recovery.is_some() && peer.is_some() && implicit == peer)
            .map_or(self.target_ms, |(previous, _)| previous);
        self.target_ms = core.librist_buffer_offer_target_ms(previous, recovery);
        self.inherited = recovery.is_none().then_some((previous, peer));
    }

    fn update_inherited(&mut self, core: &MainSenderCore) {
        if let Some((previous, _)) = self.inherited {
            self.target_ms = core.librist_buffer_offer_target_ms(previous, None);
        }
    }
}

impl MainMultiSenderPeerRuntime {
    fn stats(&self) -> SenderStats {
        let mut stats = self.sender.stats();
        for (_, key) in &self.multicast_feedback_keys {
            let counters = key.receive_counters();
            stats.clear_packets_dropped += counters.clear_packets_dropped;
            stats.decrypt_rejected += counters.decrypt_rejected;
            stats.decrypt_latched += counters.decrypt_latched;
            stats.nonce_latches += counters.nonce_latches;
        }
        stats
    }

    fn decode_multicast_feedback(
        &mut self,
        core: &MainSenderCore,
        from: SocketAddr,
        datagram: &[u8],
    ) -> rist_core::Result<MainPacket> {
        let entry = if let Some(index) = self
            .multicast_feedback_keys
            .iter()
            .position(|(addr, _)| *addr == from)
        {
            self.multicast_feedback_keys
                .remove(index)
                .expect("feedback source index exists")
        } else {
            let Some(key) = self.sender.fresh_rx_key() else {
                return core.decode_datagram_for_peer(&mut self.sender, datagram);
            };
            if self.multicast_feedback_keys.len() >= MAIN_LISTENER_KEY_CANDIDATES {
                if let Some((_, key)) = self.multicast_feedback_keys.pop_front() {
                    self.sender.absorb_psk_counters(key.receive_counters());
                }
            }
            (from, key)
        };
        self.multicast_feedback_keys.push_back(entry);
        let (_, key) = self
            .multicast_feedback_keys
            .back_mut()
            .expect("feedback key was inserted");
        core.decode_datagram_with_rx_key(key, datagram)
    }
}

impl MainMioMultiSender {
    pub fn bind(local: SocketAddr, flow_id: u32, history_packets: usize) -> io::Result<Self> {
        Self::bind_preserving_ports(local, flow_id, history_packets, Vec::new())
    }

    /// Bind a sender without assigning any configured port to an automatic
    /// socket. Explicit listeners and peer source sockets can still use those
    /// ports when added to the sender.
    pub fn bind_preserving_ports(
        local: SocketAddr,
        flow_id: u32,
        history_packets: usize,
        configured_ports: Vec<u16>,
    ) -> io::Result<Self> {
        Ok(Self {
            socket: RtpUdpSocket::bind_preserving_ports(local, flow_id, &configured_ports)?,
            configured_ports,
            paths: Vec::new(),
            listeners: HashMap::new(),
            read_cursor: 0,
            registration: None,
            flow_id,
            core: MainSenderCore::new(flow_id, history_packets),
            retry_cadence: RetryCadence::default(),
            librist_buffer_offer: LibristBufferOffer::default(),
            advanced_compression: None,
            shared_lz4: None,
            session_config: MainSessionConfig::default(),
            srp: None,
            peers: Vec::new(),
            peer_index: HashMap::new(),
            peer_runtime: Vec::new(),
            selector: WeightedPeerSelector::new(),
            pending: VecDeque::with_capacity(PENDING_SEND_CAPACITY),
            spare: Vec::new(),
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "netbsd"
            ))]
            send_batch: send_batch::SendMmsgBatch::default(),
            selected: Vec::new(),
            split_selected: Vec::new(),
            split_mode: SplitMode::Off,
            split_announcement_due: false,
            encrypted: Vec::new(),
            recovery_buffer: RecoveryConfig::default().length_max,
            next_path_check: None,
            sole_carrier: None,
            next_timer_at: None,
            auto_keepalive: None,
            inline: InlineService::default(),
            inline_events: VecDeque::new(),
        })
    }

    /// Split application blocks into two consecutive RTP packets before path
    /// selection. Each half goes through the regular weighted scheduler.
    pub fn set_split_mode(&mut self, mode: SplitMode) {
        self.split_mode = mode;
        self.split_announcement_due = mode != SplitMode::Off;
        self.core.set_pair_split_advertised(mode != SplitMode::Off);
        if mode != SplitMode::Off && self.auto_keepalive.is_none() {
            self.set_keepalive_mac([0; 6]);
        }
    }

    /// Has `send_payload` send every peer librist's default keepalive with
    /// this MAC-like id once due; see [`MainMioSender::set_keepalive_mac`].
    pub fn set_keepalive_mac(&mut self, mac: [u8; 6]) {
        KeepaliveTemplate::set_mac(&mut self.auto_keepalive, mac);
    }

    /// Has `send_payload` and `service` send `keepalive` (copied) once due.
    pub fn set_auto_keepalive(&mut self, keepalive: GreKeepalive<'_>) {
        self.auto_keepalive = Some(KeepaliveTemplate::from_gre(keepalive));
    }

    /// Leaves keepalives to the caller again: `send_payload` sends none.
    pub fn disable_auto_keepalive(&mut self) {
        self.auto_keepalive = None;
    }

    /// Everything the sender owes besides data (see
    /// [`MainMioSender::service`]): flushes the queue, serves feedback from
    /// every peer until the socket is drained (at most 512 datagrams;
    /// datagrams from unknown sources are read and ignored), sends the
    /// SR/echo request to the authenticated peers, keepalives and due
    /// repairs, and returns when to call it again (`now` when it stopped at
    /// the read limit).
    pub fn service(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
        buf: &mut [u8],
    ) -> io::Result<Option<Instant>> {
        self.inline_events.clear();
        self.inline.wake_at = None;
        self.inline.sends = 0;
        self.flush_pending()?;
        let mut more_to_read = true;
        for _ in 0..SERVICE_READ_LIMIT {
            if self.pending.len() >= PENDING_SEND_CAPACITY
                || self.service_read(buf)? == ServiceRead::Drained
            {
                more_to_read = false;
                break;
            }
        }
        if !self.peers.is_empty() {
            self.update_paths(now);
            self.serve_timers(now, ntp_timestamp, true)?;
            self.poll_repairs_and_send(now)?;
        }
        Ok(service_deadline(
            now,
            self.next_timeout(),
            more_to_read,
            !self.pending.is_empty(),
        ))
    }

    /// One read of the `service` loop.
    fn service_read(&mut self, buf: &mut [u8]) -> io::Result<ServiceRead> {
        let (path, from, datagram) = match self.recv_from_path(buf) {
            Ok(Some(received)) => received,
            Ok(None) => return Ok(ServiceRead::Drained),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Ok(ServiceRead::Read)
            }
            Err(error) => return Err(error),
        };
        match self.handle_datagram(path, from, datagram, false) {
            Ok(_) => Ok(ServiceRead::Read),
            Err(error) if service_read_error_is_local(&error) => Ok(ServiceRead::Read),
            Err(error) => Err(error),
        }
    }

    fn recv_from_path<'a>(
        &mut self,
        buf: &'a mut [u8],
    ) -> io::Result<Option<MultiPathDatagram<'a>>> {
        if self.paths.is_empty() {
            return Ok(self
                .socket
                .recv_datagram(buf)?
                .map(|(from, packet)| (None, from, packet)));
        }
        let sockets = self.paths.len() + 1;
        for _ in 0..sockets {
            let path = self.read_cursor.checked_sub(1);
            self.read_cursor = (self.read_cursor + 1) % sockets;
            let socket = match path {
                Some(index) => &mut self.paths[index].1,
                None => &mut self.socket,
            };
            if let Some((from, size)) = socket.recv_datagram_len(buf)? {
                return Ok(Some((path, from, &buf[..size])));
            }
        }
        Ok(None)
    }

    /// SR/echo (to the authenticated peers) and, with `keepalives`, the
    /// keepalives (the auto keepalive, else librist's default); a full
    /// queue (`WouldBlock`) leaves them for the next call.
    fn serve_timers(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
        keepalives: bool,
    ) -> io::Result<()> {
        match self.poll_rtcp_and_send(now, ntp_timestamp) {
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::PermissionDenied
                ) => {}
            Err(error) => return Err(error),
        }
        if keepalives {
            let template = self.auto_keepalive.take();
            let keepalive = KeepaliveTemplate::or_default(template.as_ref());
            let result = self.poll_session_and_send_keepalive(now, keepalive);
            self.auto_keepalive = template;
            match result {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
        let keepalive_at = self
            .auto_keepalive
            .as_ref()
            .and_then(|_| self.next_keepalive_at());
        self.next_timer_at = [
            self.next_rtcp_at(),
            keepalive_at,
            self.next_srp_reauthentication_at(),
            self.next_srp_publication_at(),
        ]
        .into_iter()
        .flatten()
        .min();
        Ok(())
    }

    /// The SR/echo timer, while any peer is authenticated to take them.
    fn next_rtcp_at(&self) -> Option<Instant> {
        if self.peer_runtime.iter().any(peer_authenticated) {
            self.core.next_rtcp_at()
        } else {
            None
        }
    }

    fn next_keepalive_at(&self) -> Option<Instant> {
        self.peer_runtime
            .iter()
            .filter_map(|runtime| runtime.timers.next_keepalive_at())
            .min()
    }

    pub fn add_peer(&mut self, peer: SocketAddr, weight: u32) -> io::Result<usize> {
        ensure_same_address_family(self.socket.local_addr()?, peer)?;
        Ok(self.push_peer(peer, weight, None))
    }

    /// Adds a peer on a configured source socket. Compatible network
    /// settings share a socket. Each distinct multicast group uses its own
    /// source socket so unicast feedback can be assigned to that group.
    pub fn add_peer_with_network(
        &mut self,
        peer: SocketAddr,
        weight: u32,
        network: MainMioPeerNetwork,
    ) -> io::Result<usize> {
        ensure_same_address_family(network.local, peer)?;
        if network
            .multicast_hop_limit
            .is_some_and(|limit| limit == 0 || !peer.ip().is_multicast())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a nonzero hop limit requires a multicast peer",
            ));
        }
        let existing =
            self.paths
                .iter()
                .enumerate()
                .find_map(|(index, (config, _))| {
                    if *config != network || self.listeners.contains_key(&index) {
                        return None;
                    }
                    let another_group =
                        peer.ip().is_multicast()
                            && self.peers.iter().zip(&self.peer_runtime).any(
                                |(existing, runtime)| {
                                    runtime.path == Some(index)
                                        && existing.addr.ip().is_multicast()
                                        && existing.addr != peer
                                },
                            );
                    (!another_group).then_some(index)
                });
        let path = if let Some(index) = existing {
            index
        } else {
            let mut socket = RtpUdpSocket::bind_preserving_ports(
                network.local,
                self.flow_id,
                &self.configured_ports,
            )?;
            socket.librist_socket_retries = self.socket.librist_socket_retries;
            if peer.ip().is_multicast() || !matches!(network.interface, NetworkInterface::Default) {
                socket.set_multicast_interface(&network.interface)?;
            }
            if let Some(limit) = network.multicast_hop_limit {
                socket.set_multicast_hop_limit(limit)?;
            }
            if let Some(registered) = &self.registration {
                socket.register(&registered.registry, registered.token, registered.interests)?;
            }
            let index = self.paths.len();
            self.paths.push((network, socket));
            index
        };
        Ok(self.push_peer(peer, weight, Some(path)))
    }

    /// The UDP address that this peer's media and RTCP use as their source.
    pub fn peer_local_addr(&self, peer: usize) -> io::Result<Option<SocketAddr>> {
        self.peer_runtime
            .get(peer)
            .map(|runtime| {
                runtime
                    .path
                    .map_or(&self.socket, |path| &self.paths[path].1)
                    .local_addr()
            })
            .transpose()
    }

    fn push_peer(&mut self, peer: SocketAddr, weight: u32, path: Option<usize>) -> usize {
        let index = self.peers.len();
        let runtime = self.new_peer_runtime(peer, path);
        self.peers.push(MainMioPeer { addr: peer, weight });
        self.peer_index.insert((path, peer), index);
        self.peer_runtime.push(runtime);
        if !path.is_some_and(|path| self.listeners.contains_key(&path)) {
            self.retry_cadence
                .register_inherited(index, self.core.send_recovery_settings(None).0);
            self.librist_buffer_offer
                .register(&self.core, Some(index), None);
        }
        self.core.peer_history_changed();
        self.selector.add_peer(weight);
        self.selected.reserve(self.peers.len());
        self.next_path_check = None;
        self.split_announcement_due |= self.split_mode != SplitMode::Off;
        index
    }

    fn new_peer_runtime(
        &self,
        peer: SocketAddr,
        path: Option<usize>,
    ) -> MainMultiSenderPeerRuntime {
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "freebsd",
            target_os = "netbsd"
        )))]
        let _ = peer;
        let sender = self.core.new_peer_state();
        MainMultiSenderPeerRuntime {
            buffer_offers_remaining: INITIAL_BUFFER_OFFER_COPIES,
            buffer_offer_gre_v2_seen: false,
            advanced: self.advanced_compression.map(|compression| {
                let mut advanced = AdvancedSender::new(
                    self.flow_id,
                    self.core.ports_for_peer(&sender),
                    sender.fresh_tx_key(),
                );
                advanced.set_compression(compression);
                advanced
            }),
            sender,
            arrival_clock: None,
            path,
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "netbsd"
            ))]
            sockaddr: nix::sys::socket::SockaddrStorage::from(peer),
            own_psk: false,
            multicast_feedback_keys: VecDeque::new(),
            timers: MainSessionTimers::with_config(self.session_config),
            srp: self.srp.clone(),
            srp_tx_publication: SrpPassphraseRetry::default(),
            srp_authenticator: None,
            last_reauthentication: None,
            mute_config: RttMuteConfig::default(),
            mute: RttMuteState::default(),
            recovery_buffer: None,
            stalled: false,
        }
    }

    pub fn peers(&self) -> &[MainMioPeer] {
        &self.peers
    }

    pub fn set_peer_weight(&mut self, index: usize, weight: u32) -> bool {
        let Some(runtime) = self.peer_runtime.get(index) else {
            return false;
        };
        if let Some(path) = runtime.path {
            if let Some(group) = self.listeners.get_mut(&path) {
                group.set_weight(weight);
                for (peer_index, (peer, runtime)) in
                    self.peers.iter_mut().zip(&self.peer_runtime).enumerate()
                {
                    if runtime.path == Some(path) {
                        peer.weight = weight;
                        self.selector.set_weight(peer_index, weight);
                    }
                }
                self.next_path_check = None;
                return true;
            }
        }
        self.peers[index].weight = weight;
        self.next_path_check = None;
        self.selector.set_weight(index, weight)
    }

    pub fn set_peer_rtt_mute(&mut self, index: usize, config: RttMuteConfig) -> bool {
        let Some(peer) = self.peer_runtime.get_mut(index) else {
            return false;
        };
        peer.mute_config = config;
        self.next_path_check = None;
        true
    }

    pub fn set_peer_session_config(&mut self, index: usize, config: MainSessionConfig) -> bool {
        let Some(peer) = self.peer_runtime.get_mut(index) else {
            return false;
        };
        peer.timers.set_config(config);
        peer.last_reauthentication = None;
        true
    }

    pub fn set_peer_cname(&mut self, index: usize, cname: impl Into<String>) -> bool {
        let Some(peer) = self.peer_runtime.get_mut(index) else {
            return false;
        };
        peer.sender.set_cname(cname);
        true
    }

    pub fn set_peer_ports(&mut self, index: usize, src: u16, dst: u16) -> bool {
        let Some(peer) = self.peer_runtime.get_mut(index) else {
            return false;
        };
        peer.sender.set_ports(src, dst);
        if let Some(advanced) = &mut peer.advanced {
            advanced.set_ports(VirtualPorts { src, dst });
        }
        true
    }

    pub fn set_peer_recovery_config(
        &mut self,
        index: usize,
        config: RecoveryConfig,
        congestion: CongestionControlMode,
    ) -> bool {
        let Some(peer) = self.peer_runtime.get_mut(index) else {
            return false;
        };
        peer.recovery_buffer = Some(config.length_max);
        self.retry_cadence.register_override(index, &config);
        self.librist_buffer_offer
            .register(&self.core, Some(index), Some(&config));
        peer.sender.set_recovery_config(config, congestion);
        self.core.peer_history_changed();
        true
    }

    pub fn set_peer_psk(&mut self, index: usize, tx: PskKey, rx: PskKey) -> bool {
        let Some(peer) = self.peer_runtime.get_mut(index) else {
            return false;
        };
        peer.own_psk = true;
        peer.sender.set_tx_key(tx);
        peer.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
        peer.sender.set_rx_key(rx);
        if let Some(advanced) = &mut peer.advanced {
            advanced.set_tx_key(peer.sender.fresh_tx_key());
        }
        peer.multicast_feedback_keys.clear();
        true
    }

    pub fn set_peer_srp_client(&mut self, index: usize, session: EapSrpClientSession) -> bool {
        let Some(peer) = self.peer_runtime.get_mut(index) else {
            return false;
        };
        if peer
            .path
            .is_some_and(|path| self.listeners.contains_key(&path))
        {
            return false;
        }
        peer.srp = Some(session);
        peer.srp_tx_publication = SrpPassphraseRetry::default();
        peer.last_reauthentication = None;
        self.next_path_check = None;
        true
    }

    pub fn peer_path(&self, index: usize) -> Option<MainMioPeerPath> {
        let runtime = self.peer_runtime.get(index)?;
        Some(MainMioPeerPath {
            smoothed_rtt: peer_smoothed_rtt(runtime),
            stalled: runtime.stalled,
            rtt_muted: runtime.mute.muted,
            rtt_mute_events: runtime.mute.mute_events,
        })
    }

    /// Use a path-local egress clock for originals while retaining source time for repair.
    pub fn set_peer_arrival_clock(&mut self, peer: usize, clock: Option<fn() -> u64>) -> bool {
        let Some(runtime) = self.peer_runtime.get_mut(peer) else {
            return false;
        };
        runtime.arrival_clock = clock;
        true
    }

    /// Select the shared media clock for the RTP field of sender reports.
    pub fn set_sender_report_clock(&mut self, clock: Option<fn() -> u64>) {
        self.core.set_sender_report_clock(clock);
    }

    pub fn build_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> MainOutboundPacket {
        self.refresh_shared_sender_history(now);
        self.core.send_payload(payload, ntp_timestamp, now)
    }

    fn refresh_shared_sender_history(&mut self, now: Instant) {
        let tuning = self.core.recovery_tuning();
        let target_ms = self.librist_buffer_offer.target_ms;
        if tuning.librist_session_buffer_offers
            && tuning.sender_history_rtt == SenderHistoryRtt::ConfiguredMinimum
            && target_ms != 0
        {
            self.core.refresh_history_to_session_offer(now, target_ms);
        } else {
            self.core.refresh_history_for_peers(
                now,
                self.peer_runtime.iter().map(|runtime| &runtime.sender),
            );
        }
    }

    pub fn send_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<MainMioMultiSend> {
        let mut peers = Vec::new();
        let mut peer_packets = Vec::new();
        self.send_payload_with(payload, ntp_timestamp, now, |peer, meta, head, body| {
            let mut bytes = Vec::with_capacity(meta.len);
            bytes.extend_from_slice(head);
            bytes.extend_from_slice(body);
            peers.push(peer);
            peer_packets.push(MainMioPeerPacket {
                peer,
                packet: MainOutboundPacket {
                    rtp_sequence: meta.rtp_sequence,
                    gre_sequence: meta.gre_sequence,
                    retry: false,
                    bytes,
                },
            });
        })?;
        Ok(MainMioMultiSend {
            peers,
            peer_packets,
        })
    }

    /// Sends media and reports each accepted destination's packet metadata.
    /// Media buffers are reused after warmup and the observer sees the wire
    /// datagram as header and body slices with callback-scoped lifetimes.
    pub fn send_payload_with(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        observe: impl FnMut(usize, MainPacketMeta, &[u8], &[u8]),
    ) -> io::Result<usize> {
        self.send_payload_with_rtp_sequence(
            payload,
            ntp_timestamp,
            ntp_timestamp,
            now,
            None,
            observe,
        )
    }

    /// Sends one payload with an optional explicit sequence shared by all
    /// selected Main legs. Advanced uses its own sequence counter.
    /// `control_ntp` drives the sender's RTCP independently of source time.
    pub fn send_payload_with_rtp_sequence(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
        observe: impl FnMut(usize, MainPacketMeta, &[u8], &[u8]),
    ) -> io::Result<usize> {
        self.send_payload_with_rtp_sequence_and_virtual_source_port(
            payload,
            ntp_timestamp,
            control_ntp,
            now,
            sequence,
            None,
            observe,
        )
    }

    /// Sends a block using an optional per-packet virtual source port across
    /// the selected legs. Split halves and repairs retain that source port.
    /// Advanced Direct carries its low 12 bits in the inner Flow ID.
    #[allow(clippy::too_many_arguments)]
    pub fn send_payload_with_rtp_sequence_and_virtual_source_port(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        mut observe: impl FnMut(usize, MainPacketMeta, &[u8], &[u8]),
    ) -> io::Result<usize> {
        validate_rtp_sequence(self.split_mode, sequence)?;
        self.flush_pending()?;
        if self.next_timer_at.map_or(true, |at| now >= at) {
            self.poll_srp_reauthentication(now)?;
            self.poll_srp_publications(now)?;
        }
        self.update_paths(now);
        self.refresh_shared_sender_history(now);
        let count = if let Some((first, second)) = self.split_mode.split(payload) {
            ensure_split_pair_capacity(payload, self.pending.len())?;
            self.send_split_pair(
                [first, second],
                ntp_timestamp,
                control_ntp,
                now,
                source_port,
                &mut observe,
            )?
        } else {
            let sequence = sequence.filter(|_| self.advanced_compression.is_none());
            self.send_one_payload(
                payload,
                ntp_timestamp,
                now,
                sequence,
                source_port,
                &mut observe,
            )?
        };
        // A sender that is only handed data still sends its SR/echo request
        // and keepalives once due; errors wait for `service`.
        if count != 0 {
            self.retry_cadence.observe_original(now);
        }
        let keepalives = self.auto_keepalive.is_some();
        if self.next_timer_at.map_or(true, |at| now >= at)
            && (self.serve_timers(now, control_ntp, keepalives).is_err()
                || self.next_timer_at.is_none())
        {
            self.next_timer_at = Some(now + std::time::Duration::from_millis(100));
        }
        if self.inline.due() {
            self.serve_inline(now);
        } else if self.retry_cadence.ready(now) {
            let _ = self.poll_paced_retries(now, None);
        }
        Ok(count)
    }

    fn send_one_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
        sequence: Option<u16>,
        source_port: Option<NonZeroU16>,
        observe: &mut impl FnMut(usize, MainPacketMeta, &[u8], &[u8]),
    ) -> io::Result<usize> {
        self.select_data_peers(now)?;
        self.ensure_pending_capacity_for(self.selected.len())?;
        let pending_capacity = self.pending_capacity();
        let mut any_compressed = false;
        for &peer in &self.selected {
            let runtime = &self.peer_runtime[peer];
            if runtime.advanced_media(self.peers[peer].addr) {
                if let Some(advanced) = runtime.advanced.as_ref() {
                    if payload.len() > advanced.payload_limit() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Advanced payload is too large",
                        ));
                    }
                    any_compressed |= advanced.compression_enabled();
                }
            }
        }
        let Self {
            core,
            socket,
            paths,
            pending,
            spare,
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "netbsd"
            ))]
            send_batch,
            encrypted,
            shared_lz4,
            selected,
            peers,
            peer_runtime,
            ..
        } = self;
        let precompressed = if any_compressed {
            let (compressor, scratch) = shared_lz4.get_or_insert_with(|| {
                (
                    rist_core::advanced::Lz4Compressor::new(),
                    Vec::with_capacity(MAX_RIST_DATAGRAM_SIZE),
                )
            });
            if compressor.compress(payload, scratch) {
                Some(Some(scratch.as_slice()))
            } else {
                Some(None)
            }
        } else {
            None
        };
        core.prepare_payload_with_rtp_sequence_and_source_port(
            payload,
            ntp_timestamp,
            now,
            sequence,
            source_port,
            |mut packet| {
                let mut accepted = 0;
                let mut error = None;
                #[cfg(any(
                    target_os = "linux",
                    target_os = "android",
                    target_os = "freebsd",
                    target_os = "netbsd"
                ))]
                let batch_enabled = selected.len() >= 2;
                for (position, &peer) in selected.iter().enumerate() {
                    let runtime = &mut peer_runtime[peer];
                    let destination = peers[peer].addr;
                    let path = runtime.path;
                    let is_advanced = runtime.advanced_media(destination);
                    #[cfg(any(
                        target_os = "linux",
                        target_os = "android",
                        target_os = "freebsd",
                        target_os = "netbsd"
                    ))]
                    let mut use_batch = batch_enabled && {
                        let target_socket = match path {
                            Some(index) => &paths[index].1,
                            None => &*socket,
                        };
                        target_socket.can_batch_send()
                            && (pending.is_empty()
                                || !pending.iter().any(|entry| entry.path == path))
                    };
                    #[cfg(any(
                        target_os = "linux",
                        target_os = "android",
                        target_os = "freebsd",
                        target_os = "netbsd"
                    ))]
                    {
                        let needed_slots = if is_advanced { 2 } else { 1 };
                        if !send_batch.is_empty()
                            && (!use_batch
                                || send_batch.path() != path
                                || send_batch.len() + needed_slots
                                    > send_batch::SENDMMSG_BATCH_SIZE)
                        {
                            let batch_socket = match send_batch.path() {
                                Some(index) => &paths[index].1,
                                None => &*socket,
                            };
                            let (batch_accepted, batch_error) = send_batch.flush(
                                batch_socket,
                                packet.rtp_bytes(),
                                pending,
                                spare,
                                pending_capacity,
                            );
                            accepted += batch_accepted;
                            if let Some(err) = batch_error {
                                error = Some(err);
                            }
                            if use_batch
                                && !pending.is_empty()
                                && pending.iter().any(|entry| entry.path == path)
                            {
                                use_batch = false;
                            }
                        }
                    }
                    let original_timestamp = runtime.arrival_clock.map(|clock| clock());
                    #[cfg(any(
                        target_os = "linux",
                        target_os = "android",
                        target_os = "freebsd",
                        target_os = "netbsd"
                    ))]
                    if use_batch {
                        let sockaddr = runtime.sockaddr;
                        let result = if is_advanced {
                            let advanced = runtime.advanced.as_mut().expect("negotiated Advanced");
                            packet.send_advanced_with_wire_len(&mut runtime.sender, |meta| {
                                let (announcement, bytes, meta) = advanced
                                    .encode_media_with_precompressed(
                                        meta,
                                        advanced_rtp_timestamp(
                                            original_timestamp.unwrap_or(ntp_timestamp),
                                        ),
                                        payload,
                                        packet.source_port_override(),
                                        precompressed,
                                    )?;
                                if pending
                                    .len()
                                    .saturating_add(send_batch.len())
                                    .saturating_add(selected.len() - position)
                                    < pending_capacity
                                {
                                    if let Some(announcement) = announcement {
                                        send_batch.push(
                                            path,
                                            destination,
                                            sockaddr,
                                            &announcement.bytes,
                                            false,
                                            false,
                                        );
                                    }
                                }
                                send_batch.push(path, destination, sockaddr, bytes, false, true);
                                observe(peer, meta, bytes, &[]);
                                Ok(((), meta.len))
                            })
                        } else {
                            packet.try_transmit_original(
                                &mut runtime.sender,
                                encrypted,
                                original_timestamp,
                                |meta, head, body| {
                                    if body.is_empty() {
                                        send_batch.push(
                                            path,
                                            destination,
                                            sockaddr,
                                            head,
                                            false,
                                            true,
                                        );
                                    } else if original_timestamp.is_none() {
                                        send_batch.push(
                                            path,
                                            destination,
                                            sockaddr,
                                            head,
                                            true,
                                            true,
                                        );
                                    } else {
                                        send_batch.push_parts(
                                            path,
                                            destination,
                                            sockaddr,
                                            head,
                                            body,
                                            true,
                                        );
                                    }
                                    observe(peer, meta, head, body);
                                    Ok::<_, io::Error>(((), true))
                                },
                            )
                        };
                        if let Err(err) = result {
                            error = Some(err);
                        }
                        continue;
                    }
                    let socket = match path {
                        Some(index) => &mut paths[index].1,
                        None => &mut *socket,
                    };
                    let result = if is_advanced {
                        let advanced = runtime.advanced.as_mut().expect("negotiated Advanced");
                        packet.send_advanced_with_wire_len(&mut runtime.sender, |meta| {
                            let (announcement, bytes, meta) = advanced
                                .encode_media_with_precompressed(
                                    meta,
                                    advanced_rtp_timestamp(
                                        original_timestamp.unwrap_or(ntp_timestamp),
                                    ),
                                    payload,
                                    packet.source_port_override(),
                                    precompressed,
                                )?;
                            advanced_multi::send_announcement_on_path(
                                socket,
                                pending,
                                spare,
                                pending_capacity,
                                (path, destination),
                                selected.len() - position,
                                announcement,
                            );
                            let write = write_multi_or_queue(
                                socket,
                                pending,
                                spare,
                                pending_capacity,
                                (path, destination),
                                bytes,
                                &[],
                            )?;
                            observe(peer, meta, bytes, &[]);
                            let accounted = if write == DatagramWrite::Sent {
                                meta.len
                            } else {
                                0
                            };
                            Ok(((), accounted))
                        })
                    } else {
                        packet.try_transmit_original(
                            &mut runtime.sender,
                            encrypted,
                            original_timestamp,
                            |meta, head, body| {
                                let write = write_multi_or_queue(
                                    socket,
                                    pending,
                                    spare,
                                    pending_capacity,
                                    (path, destination),
                                    head,
                                    body,
                                )?;
                                observe(peer, meta, head, body);
                                Ok::<_, io::Error>(((), write == DatagramWrite::Sent))
                            },
                        )
                    };
                    match result {
                        Ok(()) => accepted += 1,
                        Err(err) => error = Some(err),
                    }
                }
                #[cfg(any(
                    target_os = "linux",
                    target_os = "android",
                    target_os = "freebsd",
                    target_os = "netbsd"
                ))]
                if !send_batch.is_empty() {
                    let batch_socket = match send_batch.path() {
                        Some(index) => &paths[index].1,
                        None => &*socket,
                    };
                    let (batch_accepted, batch_error) = send_batch.flush(
                        batch_socket,
                        packet.rtp_bytes(),
                        pending,
                        spare,
                        pending_capacity,
                    );
                    accepted += batch_accepted;
                    if let Some(err) = batch_error {
                        error = Some(err);
                    }
                }
                match error {
                    Some(error) if accepted == 0 => Err(error),
                    _ => Ok(accepted),
                }
            },
        )
    }

    fn send_split_pair(
        &mut self,
        halves: [&[u8]; 2],
        ntp_timestamp: u64,
        control_ntp: u64,
        now: Instant,
        source_port: Option<NonZeroU16>,
        observe: &mut impl FnMut(usize, MainPacketMeta, &[u8], &[u8]),
    ) -> io::Result<usize> {
        self.select_data_peers(now)?;
        std::mem::swap(&mut self.selected, &mut self.split_selected);
        self.select_data_peers(now)?;
        let count = self
            .split_selected
            .len()
            .saturating_add(self.selected.len());
        self.ensure_pending_capacity_for(count)?;
        // Advertise pairing before the first data burst. Keyed peers use the
        // sender report to validate the peer before honoring its keepalive.
        if self.split_announcement_due && self.auto_keepalive.is_some() {
            for peer in 0..self.peers.len() {
                if peer_authenticated(&self.peer_runtime[peer]) {
                    let report = self.core.build_sender_report_for_peer(
                        &mut self.peer_runtime[peer].sender,
                        control_ntp,
                    );
                    self.enqueue_datagram(&report.bytes, peer)?;
                }
            }
            let template = self.auto_keepalive.take();
            let result =
                self.send_keepalive_to_all(KeepaliveTemplate::or_default(template.as_ref()));
            self.auto_keepalive = template;
            result?;
            self.split_announcement_due = false;
            self.ensure_pending_capacity_for(count)?;
        }
        let sequence = self.core.next_rtp_sequence();
        self.core
            .set_next_rtp_sequence(sequence.wrapping_add(sequence & 1));
        let Self {
            core,
            socket,
            paths,
            pending,
            spare,
            encrypted,
            selected,
            split_selected,
            peers,
            peer_runtime,
            ..
        } = self;
        let mut remaining = count;
        for (half, destinations) in halves.into_iter().zip([split_selected, selected]) {
            core.prepare_payload_with_rtp_sequence_and_source_port(
                half,
                ntp_timestamp,
                now,
                None,
                source_port,
                |mut packet| {
                    for &peer in destinations.iter() {
                        let runtime = &mut peer_runtime[peer];
                        let destination = (runtime.path, peers[peer].addr);
                        let socket = match destination.0 {
                            Some(index) => &mut paths[index].1,
                            None => &mut *socket,
                        };
                        let announcement_room = pending.len() + remaining
                            < PENDING_SEND_CAPACITY.max(peers.len().saturating_mul(4));
                        let mut write = |head: &[u8], body: &[u8]| {
                            if socket.librist_socket_retries {
                                send_parts(socket, destination.1, head, body)
                            } else {
                                queue_multi_datagram(pending, spare, destination, head, body);
                                Ok(DatagramWrite::Sent)
                            }
                        };
                        let original_timestamp = runtime.arrival_clock.map(|clock| clock());
                        if runtime.advanced_media(destination.1) {
                            let advanced = runtime.advanced.as_mut().expect("negotiated Advanced");
                            packet.send_advanced_with_wire_len(&mut runtime.sender, |meta| {
                                let (announcement, wire, meta) = advanced.encode_media(
                                    meta,
                                    advanced_rtp_timestamp(
                                        original_timestamp.unwrap_or(ntp_timestamp),
                                    ),
                                    half,
                                    packet.source_port_override(),
                                )?;
                                if announcement_room {
                                    if let Some(packet) = announcement {
                                        let _ = write(&packet.bytes, &[]);
                                    }
                                }
                                let write = write(wire, &[])?;
                                observe(peer, meta, wire, &[]);
                                let accounted = if write == DatagramWrite::Sent {
                                    meta.len
                                } else {
                                    0
                                };
                                Ok::<_, io::Error>(((), accounted))
                            })?;
                        } else {
                            packet.try_transmit_original(
                                &mut runtime.sender,
                                encrypted,
                                original_timestamp,
                                |meta, head, body| {
                                    let write = write(head, body)?;
                                    observe(peer, meta, head, body);
                                    Ok::<_, io::Error>(((), write == DatagramWrite::Sent))
                                },
                            )?;
                        }
                        remaining -= 1;
                    }
                    Ok::<_, io::Error>(())
                },
            )?;
        }
        // Both halves are accepted together. Service can retry the queued
        // packets after an I/O failure without consuming another sequence.
        let _ = self.flush_pending();
        Ok(count)
    }

    /// The send path's own feedback service; see [`MainMioSender`].
    fn serve_inline(&mut self, now: Instant) {
        let mut buf = self.inline.take_buf();
        let mut drained = false;
        for _ in 0..INLINE_READ_LIMIT {
            if self.pending.len() >= self.pending_capacity() {
                break;
            }
            let (path, from, datagram) = match self.recv_from_path(&mut buf) {
                Ok(Some(received)) => received,
                Ok(None) => {
                    drained = true;
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                Err(_) => break,
            };
            match self.handle_datagram(path, from, datagram, false) {
                Ok(Some(MainSenderEvent::Feedback { .. })) | Ok(None) | Err(_) => {}
                Ok(Some(event)) => {
                    if self.inline_events.len() >= INLINE_EVENT_LIMIT {
                        self.inline_events.pop_front();
                    }
                    self.inline_events.push_back(event);
                    self.inline.wake(now);
                }
            }
        }
        self.inline.buf = buf;
        if !drained {
            self.inline.wake(now);
        }
        let _ = self.poll_repairs_and_send(now);
    }

    fn next_srp_reauthentication_at(&self) -> Option<Instant> {
        self.peer_runtime
            .iter()
            .filter_map(|runtime| {
                runtime
                    .srp_authenticator
                    .as_ref()?
                    .next_reauthentication_at()
            })
            .min()
    }

    /// Poll application verifiers for all admitted listener peers.
    pub fn poll_srp_reauthentication(&mut self, now: Instant) -> io::Result<usize> {
        let mut sent = 0;
        for peer in 0..self.peer_runtime.len() {
            let Some(session) = &mut self.peer_runtime[peer].srp_authenticator else {
                continue;
            };
            let was_authenticated = session.authenticated();
            let frame = session
                .poll_reauthentication(now)
                .map_err(core_to_io_error)?;
            if was_authenticated != session.authenticated() {
                self.next_path_check = None;
            }
            if let Some(frame) = frame {
                self.send_eapol_frame_to(peer, &frame)?;
                sent += 1;
            }
        }
        Ok(sent)
    }

    fn next_srp_publication_at(&self) -> Option<Instant> {
        self.peer_runtime
            .iter()
            .filter_map(|runtime| runtime.srp_tx_publication.due)
            .min()
    }

    fn poll_srp_publications(&mut self, now: Instant) -> io::Result<()> {
        for peer in 0..self.peer_runtime.len() {
            self.poll_peer_srp_publication(peer, now)?;
        }
        Ok(())
    }

    fn poll_peer_srp_publication(&mut self, peer: usize, now: Instant) -> io::Result<()> {
        if self.pending.len() >= self.pending_capacity() {
            return Ok(());
        }
        let runtime = &self.peer_runtime[peer];
        match runtime
            .srp_tx_publication
            .attempt(runtime.srp.as_ref(), now)
        {
            Some(SrpPassphraseAttempt::Publish(frame)) => {
                self.send_eapol_frame_to(peer, &frame)?;
                self.peer_runtime[peer].srp_tx_publication.record_send(now);
            }
            Some(SrpPassphraseAttempt::RestartAuthentication) => {
                self.start_srp_authentication(peer)?;
            }
            None => {}
        }
        Ok(())
    }

    /// Sends the SR/echo request when due to every authenticated peer so
    /// muted and stalled legs continue to receive probes.
    pub fn poll_rtcp_and_send(
        &mut self,
        now: Instant,
        ntp_timestamp: u64,
    ) -> io::Result<Option<(MainControlPacket, Vec<usize>)>> {
        self.poll_srp_reauthentication(now)?;
        self.poll_srp_publications(now)?;
        if self.peers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no remote peers configured",
            ));
        }
        if !self.peer_runtime.iter().any(peer_authenticated) {
            return Err(srp_not_authenticated_error());
        }
        self.poll_repairs_and_send(now)?;
        let Some(report) = self.core.poll_rtcp_for_peers(now, ntp_timestamp) else {
            return Ok(None);
        };
        let peers = (0..self.peers.len())
            .filter(|&peer| peer_authenticated(&self.peer_runtime[peer]))
            .collect::<Vec<_>>();
        self.ensure_pending_capacity_for(peers.len())?;
        let mut first_packet = None;
        for &peer in &peers {
            let runtime = &mut self.peer_runtime[peer];
            let mut packet = self.core.wrap_rtcp_for_peer(&mut runtime.sender, &report);
            if runtime.advanced_media(self.peers[peer].addr) {
                packet = runtime
                    .advanced
                    .as_mut()
                    .expect("negotiated Advanced")
                    .wrap_control(packet, report.media_ntp())?;
            }
            if self.write_datagram_to(&packet.bytes, peer, self.peers[peer].addr)?
                == DatagramWrite::Sent
            {
                self.core.record_primary_bandwidth_for_peer(
                    &mut self.peer_runtime[peer].sender,
                    now,
                    packet.bytes.len(),
                );
            }
            first_packet.get_or_insert(packet);
        }
        for &peer in &peers {
            self.send_path_echo(peer, ntp_timestamp)?;
        }
        for &peer in &peers {
            self.send_initial_buffer_offers(peer);
        }
        self.flush_pending()?;
        Ok(first_packet.map(|packet| (packet, peers)))
    }

    /// Announce a configured caller's buffer at the end of its registration.
    /// Compatibility mode uses the session target active at that point.
    pub fn announce_registered_peer(&mut self, peer: usize) {
        if self.core.librist_session_buffer_offers()
            && self.peer_runtime.get(peer).is_some_and(|runtime| {
                peer_authenticated(runtime)
                    && !runtime
                        .path
                        .is_some_and(|path| self.listeners.contains_key(&path))
            })
        {
            self.send_initial_buffer_offers(peer);
            let _ = self.flush_pending();
        }
    }

    fn send_initial_buffer_offers(&mut self, peer: usize) {
        let runtime = &mut self.peer_runtime[peer];
        if runtime.buffer_offers_remaining == 0 {
            return;
        }
        let max_ms = if self.core.librist_session_buffer_offers() {
            if self.core.history_capacity() == 0 {
                0
            } else {
                // The pinned sender serializes its context target as a u16.
                self.librist_buffer_offer.target_ms as u16
            }
        } else {
            self.core.recovery_offer_for_peer_ms(&runtime.sender)
        };
        if max_ms == 0 {
            runtime.buffer_offers_remaining = 0;
            return;
        }
        let negotiation = BufferNegotiation::session(max_ms, 0);
        while self.peer_runtime[peer].buffer_offers_remaining > 0
            && self.pending.len() < self.pending_capacity()
        {
            let packet = self.core.build_buffer_negotiation_for_peer(
                &mut self.peer_runtime[peer].sender,
                negotiation,
            );
            if self.enqueue_datagram(&packet.bytes, peer).is_err() {
                break;
            }
            self.peer_runtime[peer].buffer_offers_remaining -= 1;
        }
    }

    /// Sends every authenticated peer's repairs due at `now` (second copies
    /// of late repairs). The core hands over only what the send queue has
    /// room for, and the queue is flushed whenever it fills; only when the
    /// socket itself would block with the queue full are a peer's due
    /// repairs dropped, counted in `repairs_dropped_queue_full`. Returns
    /// the repairs queued.
    pub fn poll_repairs_and_send(&mut self, now: Instant) -> io::Result<usize> {
        if self.next_repair_at().map_or(true, |at| at > now) {
            return Ok(0);
        }
        self.update_paths(now);
        let mut queued = self.poll_paced_retries(now, None)?.count;
        for peer in 0..self.peers.len() {
            if !peer_authenticated(&self.peer_runtime[peer]) {
                continue;
            }
            loop {
                let room = self.pending_room()?;
                if room == 0 {
                    self.core
                        .discard_due_repairs_for_peer(&mut self.peer_runtime[peer].sender, now);
                    break;
                }
                let egress = self.repair_egress(peer, now);
                let (state, alternate) =
                    split_sender_peer_states(&mut self.peer_runtime, peer, egress);
                let repairs = self
                    .core
                    .poll_scheduled_repairs_routed_for_peer(state, alternate, now, room);
                if repairs.is_empty() {
                    break;
                }
                queued += send_scheduled_repairs(
                    self,
                    repairs,
                    |sender, packet, reserved| {
                        sender
                            .send_path_repair(peer, egress, packet, reserved, now)
                            .map(|write| write == DatagramWrite::Sent)
                    },
                    |sender, repair| {
                        sender.core.scheduled_repair_not_sent_for_peer(
                            &mut sender.peer_runtime[peer].sender,
                            repair.packet.rtp_sequence,
                            repair.packet.bytes.len(),
                            repair.kind,
                        );
                    },
                )?;
            }
        }
        self.flush_pending()?;
        Ok(queued)
    }

    fn enqueue_paced_retries(&mut self, peer: usize, sequences: Vec<u32>, now: Instant) {
        let multiple_peers = self.peer_runtime.len() > 1;
        self.core.admit_paced_requests_for_peer(
            &mut self.peer_runtime[peer].sender,
            &sequences,
            now,
            multiple_peers,
            |sequence, congestion| self.retry_cadence.enqueue(peer, sequence, now, congestion),
        );
    }

    fn poll_paced_retries(
        &mut self,
        now: Instant,
        report_peer: Option<usize>,
    ) -> io::Result<SentRetries<MainOutboundPacket>> {
        let mut sent = SentRetries::new(report_peer);
        if !self.retry_cadence.start_cycle(now) {
            return Ok(sent);
        }
        if self.pending.len() >= ORIGINAL_BACKLOG_LIMIT {
            self.flush_pending()?;
            if self.pending.len() >= ORIGINAL_BACKLOG_LIMIT {
                return Ok(sent);
            }
        }
        while self.pending.len() < ORIGINAL_BACKLOG_LIMIT {
            let Some(request) = self.retry_cadence.pop() else {
                break;
            };
            let peer = request.peer;
            let runtime = &self.peer_runtime[peer];
            if !peer_authenticated(runtime) {
                continue;
            }
            let egress = self.repair_egress(peer, now);
            let (state, alternate) = split_sender_peer_states(&mut self.peer_runtime, peer, egress);
            let repair = self.core.retransmit_queued_routed_for_peer(
                state,
                alternate,
                request.sequence,
                request.requested_at,
                now,
            );
            if let Some(mut repair) = repair {
                match self.send_path_repair(peer, egress, &mut repair, 1, now) {
                    Ok(DatagramWrite::Sent) => {
                        self.retry_cadence.sent();
                        sent.record(peer, || repair);
                    }
                    Ok(DatagramWrite::Dropped) => self.core.retransmit_not_sent_wire_for_peer(
                        &mut self.peer_runtime[peer].sender,
                        repair.rtp_sequence,
                        repair.bytes.len(),
                    ),
                    Err(error) => {
                        self.core.retransmit_not_sent_wire_for_peer(
                            &mut self.peer_runtime[peer].sender,
                            repair.rtp_sequence,
                            repair.bytes.len(),
                        );
                        return Err(error);
                    }
                }
            }
        }
        Ok(sent)
    }

    /// Room left in the send queue, flushing it first when it is full; zero
    /// only when the socket would block with the queue full.
    fn pending_room(&mut self) -> io::Result<usize> {
        let capacity = self.pending_capacity();
        if self.pending.len() >= capacity {
            self.flush_pending()?;
        }
        Ok(capacity.saturating_sub(self.pending.len()))
    }

    /// The next repair due to an authenticated peer (the others get none
    /// until they authenticate again).
    fn next_repair_at(&self) -> Option<Instant> {
        self.peer_runtime
            .iter()
            .filter(|runtime| peer_authenticated(runtime))
            .filter_map(|runtime| runtime.sender.next_repair_at())
            .chain(self.retry_cadence.next_due())
            .min()
    }

    /// When the sender next has something to send on its own: an SR or
    /// echo request (while any peer is authenticated), a peer keepalive or
    /// a scheduled repair to an authenticated peer.
    pub fn next_timeout(&self) -> Option<Instant> {
        [
            self.next_rtcp_at(),
            self.next_repair_at(),
            self.next_keepalive_at(),
            self.inline.wake_at,
            self.next_srp_reauthentication_at(),
            self.next_srp_publication_at(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn poll_session(&mut self, now: Instant) -> MainSessionPoll {
        let mut poll = MainSessionPoll {
            keepalive_due: false,
            timed_out: false,
        };
        for runtime in &mut self.peer_runtime {
            let next = runtime.timers.poll(now);
            poll.keepalive_due |= next.keepalive_due;
            poll.timed_out |= next.timed_out;
        }
        poll
    }

    pub fn poll_peer_session(&mut self, peer: usize, now: Instant) -> Option<MainSessionPoll> {
        Some(self.peer_runtime.get_mut(peer)?.timers.poll(now))
    }

    pub fn set_session_config(&mut self, config: MainSessionConfig) {
        self.session_config = config;
        for runtime in &mut self.peer_runtime {
            runtime.timers.set_config(config);
            runtime.last_reauthentication = None;
        }
    }

    pub fn poll_session_and_send_keepalive(
        &mut self,
        now: Instant,
        keepalive: GreKeepalive<'_>,
    ) -> io::Result<MainMioSessionPoll> {
        let mut poll = MainSessionPoll {
            keepalive_due: false,
            timed_out: false,
        };
        let mut first_packet = None;
        for peer in 0..self.peers.len() {
            let runtime = &mut self.peer_runtime[peer];
            let first_advanced_probe =
                runtime.advanced.is_some() && runtime.timers.next_keepalive_at().is_none();
            let next = runtime.timers.poll(now);
            poll.timed_out |= next.timed_out;
            poll.keepalive_due |= next.keepalive_due || first_advanced_probe;
            if next.timed_out {
                if let Some(advanced) = &mut runtime.advanced {
                    advanced.reset_negotiation();
                }
            }
            if next.timed_out && multi_reauthentication_due(runtime, now) {
                self.start_srp_authentication(peer)?;
            }
            if next.keepalive_due || first_advanced_probe {
                let packet = self.send_path_keepalive(peer, keepalive)?;
                first_packet.get_or_insert(packet);
            }
        }
        self.flush_pending()?;
        Ok(MainMioSessionPoll {
            poll,
            keepalive: first_packet,
        })
    }

    pub fn send_keepalive_to_all(
        &mut self,
        keepalive: GreKeepalive<'_>,
    ) -> io::Result<MainControlPacket> {
        if self.peers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no remote peers configured",
            ));
        }
        self.ensure_pending_capacity_for(self.peers.len())?;
        let mut first_packet = None;
        for peer in 0..self.peers.len() {
            let packet = self.send_path_keepalive(peer, keepalive)?;
            first_packet.get_or_insert(packet);
        }
        self.flush_pending()?;
        Ok(first_packet.expect("at least one peer was checked"))
    }

    pub fn set_ports(&mut self, virt_src_port: u16, virt_dst_port: u16) {
        self.core.set_ports(virt_src_port, virt_dst_port);
        for runtime in &mut self.peer_runtime {
            if let Some(advanced) = &mut runtime.advanced {
                advanced.set_ports(self.core.ports_for_peer(&runtime.sender));
            }
        }
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        self.recovery_buffer = recovery.length_max;
        self.retry_cadence.update_inherited(&recovery);
        self.core.set_recovery_config(recovery, congestion_control);
        self.librist_buffer_offer.update_inherited(&self.core);
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        self.socket.librist_socket_retries = tuning.librist_socket_retries;
        for (_, socket) in &mut self.paths {
            socket.librist_socket_retries = tuning.librist_socket_retries;
        }
        self.retry_cadence.set_enabled(tuning.librist_retry_pacing);
        self.core.set_recovery_tuning(tuning);
    }

    pub fn set_next_rtp_sequence(&mut self, sequence: u32) {
        self.core.set_next_rtp_sequence(sequence);
    }

    pub fn enable_null_packet_suppression(&mut self) {
        self.core.enable_null_packet_suppression();
    }

    pub fn disable_null_packet_suppression(&mut self) {
        self.core.disable_null_packet_suppression();
    }

    /// Every peer gets its own copy of the key with a fresh nonce: peers'
    /// GRE sequences run separately, so a shared nonce would reuse the
    /// AES-CTR keystream across peers.
    pub fn set_tx_key(&mut self, key: PskKey) {
        for runtime in &mut self.peer_runtime {
            if !runtime.own_psk {
                runtime.sender.set_tx_key(key.fresh_sender_copy());
                runtime.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
                if let Some(advanced) = &mut runtime.advanced {
                    advanced.set_tx_key(runtime.sender.fresh_tx_key());
                }
            }
        }
        self.core.set_tx_key(key);
    }

    pub fn set_rx_key(&mut self, key: PskKey) {
        for runtime in &mut self.peer_runtime {
            if !runtime.own_psk {
                runtime.sender.set_rx_key(key.clone());
                if let Some(advanced) = runtime
                    .advanced
                    .as_mut()
                    .filter(|advanced| !advanced.has_tx_key())
                {
                    advanced.set_tx_key(runtime.sender.fresh_tx_key());
                }
                runtime.multicast_feedback_keys.clear();
            }
        }
        for listener in self.listeners.values_mut() {
            listener.reset_default_key_candidates();
        }
        self.core.set_rx_key(key);
    }

    pub fn enable_srp_client(&mut self, username: impl Into<String>, password: impl AsRef<[u8]>) {
        self.set_srp_client_session(
            EapSrpClientSession::new(username, password).with_session_key_passphrase(false),
        );
    }

    pub fn set_srp_client_session(&mut self, session: EapSrpClientSession) {
        self.srp = Some(session.clone());
        for runtime in &mut self.peer_runtime {
            if !runtime
                .path
                .is_some_and(|path| self.listeners.contains_key(&path))
            {
                runtime.srp = Some(session.clone());
                runtime.srp_tx_publication = SrpPassphraseRetry::default();
                runtime.last_reauthentication = None;
            }
        }
        self.next_path_check = None;
    }

    pub fn update_srp_client_password(&mut self, password: impl AsRef<[u8]>) -> io::Result<()> {
        if self.srp.is_none()
            && self
                .peer_runtime
                .iter()
                .all(|runtime| runtime.srp.is_none())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP client session is not configured",
            ));
        }
        if let Some(session) = &mut self.srp {
            session.set_password(password.as_ref());
        }
        for runtime in &mut self.peer_runtime {
            if let Some(session) = &mut runtime.srp {
                session.set_password(password.as_ref());
                runtime.srp_tx_publication = SrpPassphraseRetry::default();
                runtime.last_reauthentication = None;
            }
        }
        self.next_path_check = None;
        Ok(())
    }

    pub fn peer_srp_authenticated(&self, peer: usize) -> Option<bool> {
        Some(peer_authenticated(self.peer_runtime.get(peer)?))
    }

    pub fn srp_authenticated(&self) -> bool {
        self.peer_runtime.iter().all(peer_authenticated)
    }

    pub fn start_srp_authentication(&mut self, peer: usize) -> io::Result<MainControlPacket> {
        let Some(runtime) = self.peer_runtime.get_mut(peer) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIST peer index is not configured",
            ));
        };
        let Some(session) = &mut runtime.srp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP client session is not configured",
            ));
        };
        let frame = session.start();
        runtime.srp_tx_publication = SrpPassphraseRetry::default();
        runtime.last_reauthentication = Some(Instant::now());
        runtime.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
        self.next_path_check = None;
        self.send_eapol_frame_to(peer, &frame)
    }

    pub fn start_srp_authentication_all(&mut self) -> io::Result<Vec<MainMioPeerControlPacket>> {
        if self.peers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no remote peers configured",
            ));
        }
        let count = self
            .peer_runtime
            .iter()
            .filter(|runtime| runtime.srp.is_some())
            .count();
        if count == 0 {
            return Err(srp_client_not_configured_error());
        }
        self.ensure_pending_capacity_for(count)?;
        let mut packets = Vec::with_capacity(count);
        self.next_path_check = None;
        for peer in 0..self.peers.len() {
            let Some(session) = &mut self.peer_runtime[peer].srp else {
                continue;
            };
            let frame = session.start();
            self.peer_runtime[peer].srp_tx_publication = SrpPassphraseRetry::default();
            self.peer_runtime[peer].last_reauthentication = Some(Instant::now());
            self.peer_runtime[peer].buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
            let packet = self
                .core
                .build_eapol_for_peer(&mut self.peer_runtime[peer].sender, &frame)
                .map_err(core_to_io_error)?;
            self.enqueue_datagram(&packet.bytes, peer)?;
            packets.push(MainMioPeerControlPacket { peer, packet });
        }
        self.flush_pending()?;
        Ok(packets)
    }

    pub fn send_eapol_frame_to(
        &mut self,
        peer: usize,
        frame: &EapolFrame,
    ) -> io::Result<MainControlPacket> {
        self.ensure_pending_capacity()?;
        let Some(runtime) = self.peer_runtime.get_mut(peer) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RIST peer index is not configured",
            ));
        };
        let packet = self
            .core
            .build_eapol_for_peer(&mut runtime.sender, frame)
            .map_err(core_to_io_error)?;
        self.enqueue_datagram(&packet.bytes, peer)?;
        self.flush_pending()?;
        Ok(packet)
    }

    /// Reads one datagram and handles it. When the socket is drained, sends
    /// the repairs due on the sender's own schedule (see
    /// [`Self::poll_repairs_and_send`]) and returns `None`.
    pub fn try_recv_event(&mut self, buf: &mut [u8]) -> io::Result<Option<MainSenderEvent>> {
        if let Some(event) = self.inline_events.pop_front() {
            return Ok(Some(event));
        }
        let Some((path, from, datagram)) = self.recv_from_path(buf)? else {
            self.inline.wake_at = None;
            self.poll_srp_publications(Instant::now())?;
            if self.next_repair_at().is_some() {
                self.poll_repairs_and_send(Instant::now())?;
            }
            return Ok(None);
        };
        self.handle_datagram(path, from, datagram, false)
    }

    /// Handles one datagram read from the socket; `None` when it came from
    /// no configured peer (ignored).
    fn handle_datagram(
        &mut self,
        path: Option<usize>,
        from: SocketAddr,
        datagram: &[u8],
        type8: bool,
    ) -> io::Result<Option<MainSenderEvent>> {
        let exact = self.peer_index.get(&(path, from)).copied();
        if self.advanced_compression.is_some() && AdvancedPacket::looks_like(datagram) {
            return match exact {
                Some(peer) => self.handle_path_advanced(peer, from, datagram),
                None => Ok(None),
            };
        }
        let (peer, packet) = if let Some(peer) = exact {
            (
                peer,
                self.core
                    .decode_datagram_for_peer(&mut self.peer_runtime[peer].sender, datagram)
                    .map_err(core_to_io_error)?,
            )
        } else if let Some(path) = path.filter(|path| self.listeners.contains_key(path)) {
            if self.listeners[&path].requires_srp() {
                return self.handle_listener_eapol(path, from, datagram);
            }
            let Some(accepted) = self.accept_listener_peer(path, from, datagram)? else {
                return Ok(None);
            };
            accepted
        } else {
            let Some(peer) = self.multicast_feedback_peer(path) else {
                return Ok(None);
            };
            let (header, _) = GreHeader::decode(datagram).map_err(core_to_io_error)?;
            if !matches!(
                header.protocol_type,
                GRE_PROTOCOL_TYPE_REDUCED | GRE_PROTOCOL_TYPE_VSF
            ) {
                return Ok(None);
            }
            let packet = self.peer_runtime[peer]
                .decode_multicast_feedback(&self.core, from, datagram)
                .map_err(core_to_io_error)?;
            if !matches!(&packet, MainPacket::Reduced(packet) if looks_like_rtcp(&packet.payload)) {
                return Ok(None);
            }
            (peer, packet)
        };
        let session_offer = self.core.librist_session_buffer_offers()
            && peer_authenticated(&self.peer_runtime[peer])
            && !self.peer_runtime[peer].buffer_offer_gre_v2_seen
            && confirms_buffer_offer_upgrade(&packet);
        let event = match packet {
            MainPacket::Eapol(eapol) => {
                let runtime = &mut self.peer_runtime[peer];
                let was_authenticated = peer_authenticated(runtime);
                let now = Instant::now();
                let advanced = runtime.advanced.is_some();
                let configured_tx = runtime
                    .advanced
                    .as_ref()
                    .and_then(|_| runtime.sender.transmit_passphrase());
                let (was_proved, accepted, response) = if let Some(session) = &mut runtime.srp {
                    let was_proved = session.authenticated();
                    let (response, accepted) =
                        match session.handle_frame_with_passphrase(&eapol.frame, configured_tx) {
                            Ok(response) => (response, true),
                            Err(rist_core::Error::InvalidEapPacket) if was_proved => (None, false),
                            Err(error) => return Err(core_to_io_error(error)),
                        };
                    runtime.srp_tx_publication.observe_client(
                        session,
                        advanced && accepted && !was_proved,
                        now,
                    )?;
                    (was_proved, accepted, response)
                } else if let Some(session) = &mut runtime.srp_authenticator {
                    let was_proved = session.proof_complete();
                    let response = session
                        .handle_frame_with_passphrase(&eapol.frame, configured_tx)
                        .map_err(core_to_io_error)?;
                    (was_proved, true, response)
                } else {
                    (false, false, None)
                };
                let authenticated = peer_authenticated(runtime);
                let proved = runtime
                    .srp
                    .as_ref()
                    .map_or(authenticated, EapSrpClientSession::authenticated);
                let request = if accepted && proved {
                    runtime.install_advanced_srp_keys(!was_proved)?
                } else {
                    None
                };
                if was_authenticated != authenticated {
                    runtime.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
                    self.next_path_check = None;
                }
                if !was_proved && proved {
                    self.next_timer_at = None;
                }
                if let Some(response) = response {
                    self.send_eapol_frame_to(peer, &response)?;
                }
                self.poll_peer_srp_publication(peer, now)?;
                if let Some(request) = request {
                    self.send_eapol_frame_to(peer, &request)?;
                }
                if accepted {
                    self.peer_runtime[peer]
                        .timers
                        .observe_peer_activity(Instant::now());
                }
                if peer_authenticated(&self.peer_runtime[peer]) {
                    self.peer_runtime[peer].last_reauthentication = None;
                }
                MainSenderEvent::Eapol {
                    from,
                    frame: eapol.frame,
                }
            }
            packet if !peer_authenticated(&self.peer_runtime[peer]) => {
                MainSenderEvent::Unhandled { from, packet }
            }
            MainPacket::Reduced(packet) if looks_like_rtcp(&packet.payload) => {
                let now = Instant::now();
                let now_ntp = ntp_now();
                self.update_paths(now);
                let (responses, mut retries, egress) = if self.retry_cadence.enabled() {
                    let requests = self
                        .core
                        .decode_reduced_feedback_requests_for_peer(
                            &mut self.peer_runtime[peer].sender,
                            &packet.payload,
                            now_ntp,
                            now,
                        )
                        .map_err(core_to_io_error)?;
                    self.enqueue_paced_retries(peer, requests.sequences, now);
                    (requests.responses, Vec::new(), peer)
                } else {
                    let egress = self.repair_egress(peer, now);
                    let (state, alternate) =
                        split_sender_peer_states(&mut self.peer_runtime, peer, egress);
                    let outcome = self
                        .core
                        .handle_reduced_feedback_routed_for_peer(
                            state,
                            alternate,
                            &packet.payload,
                            now_ntp,
                            now,
                        )
                        .map_err(core_to_io_error)?;
                    (outcome.responses, outcome.retries, egress)
                };
                let destination = self.peers[peer].addr;
                if type8 {
                    self.peer_runtime[peer]
                        .advanced
                        .as_mut()
                        .expect("Type 8 sender")
                        .saw_native_control();
                }
                for mut response in responses {
                    let runtime = &mut self.peer_runtime[peer];
                    if runtime.advanced_media(destination) {
                        if let Some(advanced) = &mut runtime.advanced {
                            response = advanced.wrap_control(response, now_ntp)?;
                        }
                    }
                    match self.write_datagram_to(&response.bytes, peer, from) {
                        Ok(DatagramWrite::Sent) => self.core.record_primary_bandwidth_for_peer(
                            &mut self.peer_runtime[peer].sender,
                            now,
                            response.bytes.len(),
                        ),
                        Ok(DatagramWrite::Dropped) => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) => return Err(error),
                    }
                }
                if self.retry_cadence.enabled() {
                    retries = self.poll_paced_retries(now, Some(peer))?.packets;
                } else {
                    self.send_path_retries(peer, egress, &mut retries, now)?;
                }
                self.flush_pending()?;
                self.peer_runtime[peer].timers.observe_peer_activity(now);
                MainSenderEvent::Feedback { from, retries }
            }
            MainPacket::Keepalive(packet) => {
                let runtime = &mut self.peer_runtime[peer];
                if runtime.advanced_established(self.peers[peer].addr) {
                    if let Some(advanced) = &mut runtime.advanced {
                        advanced.observe_main(&packet.keepalive.json);
                    }
                }
                runtime.timers.observe_peer_activity(Instant::now());
                MainSenderEvent::Keepalive { from, packet }
            }
            MainPacket::BufferNegotiation(packet) => {
                self.peer_runtime[peer]
                    .timers
                    .observe_peer_activity(Instant::now());
                MainSenderEvent::BufferNegotiation { from, packet }
            }
            MainPacket::Oob(packet) => {
                self.peer_runtime[peer]
                    .timers
                    .observe_peer_activity(Instant::now());
                MainSenderEvent::Oob { from, packet }
            }
            packet => MainSenderEvent::Unhandled { from, packet },
        };
        if session_offer {
            let runtime = &mut self.peer_runtime[peer];
            runtime.buffer_offer_gre_v2_seen = true;
            runtime.buffer_offers_remaining = INITIAL_BUFFER_OFFER_COPIES;
            self.send_initial_buffer_offers(peer);
            self.flush_pending()?;
        }
        Ok(Some(event))
    }

    fn multicast_feedback_peer(&self, path: Option<usize>) -> Option<usize> {
        let mut groups = self
            .peers
            .iter()
            .zip(&self.peer_runtime)
            .enumerate()
            .filter_map(|(index, (peer, runtime))| {
                (runtime.path == path && peer.addr.ip().is_multicast())
                    .then_some((index, peer.addr))
            });
        let (index, group) = groups.next()?;
        // The remote source tuple cannot identify which group a receiver
        // joined. Distinct groups must use distinct source sockets.
        if self.peer_runtime[index].srp.is_some() || groups.any(|(_, addr)| addr != group) {
            return None;
        }
        Some(index)
    }

    pub fn try_recv_and_dispatch(
        &mut self,
        buf: &mut [u8],
        queues: &mut MainSenderEventQueues,
    ) -> io::Result<Option<MainEventQueue>> {
        let Some(event) = self.try_recv_event(buf)? else {
            return Ok(None);
        };
        queues.push(event).map(Some).map_err(queue_full_to_io)
    }

    pub fn try_recv_feedback_and_retransmit(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<Vec<MainOutboundPacket>>> {
        match self.try_recv_event(buf)? {
            Some(MainSenderEvent::Feedback { retries, .. }) => Ok(Some(retries)),
            _ => Ok(None),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        if !self.paths.is_empty()
            && self
                .peer_runtime
                .iter()
                .all(|runtime| runtime.path.is_some())
        {
            return self.paths[0].1.local_addr();
        }
        self.socket.local_addr()
    }

    pub fn socket_buffer_sizes(&self) -> io::Result<SocketBufferSizes> {
        self.socket.socket_buffer_sizes()
    }

    pub fn set_socket_buffer_sizes(
        &self,
        receive: usize,
        send: usize,
    ) -> io::Result<SocketBufferSizes> {
        for (_, socket) in &self.paths {
            socket.set_socket_buffer_sizes(receive, send)?;
        }
        self.socket.set_socket_buffer_sizes(receive, send)
    }

    pub fn set_multicast_loop_v4(&self, on: bool) -> io::Result<()> {
        self.socket.set_multicast_loop_v4(on)
    }

    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> io::Result<()> {
        self.socket.set_multicast_ttl_v4(ttl)
    }

    pub fn set_multicast_if_v4(&self, interface: Ipv4Addr) -> io::Result<()> {
        self.socket.set_multicast_if_v4(interface)
    }

    pub fn configure_multicast(
        &self,
        interface: &NetworkInterface,
        ttl_or_hops: Option<u8>,
        loopback: bool,
    ) -> io::Result<()> {
        self.socket.set_multicast_interface(interface)?;
        if self.local_addr()?.is_ipv4() {
            self.socket.set_multicast_loop_v4(loopback)?;
            if let Some(ttl) = ttl_or_hops {
                self.socket.set_multicast_ttl_v4(u32::from(ttl))?;
            }
        } else {
            self.socket.set_multicast_loop_v6(loopback)?;
            if let Some(hops) = ttl_or_hops {
                self.socket.set_multicast_hops_v6(u32::from(hops))?;
            }
        }
        Ok(())
    }

    /// The sender's ingress statistics plus feedback, recovery, and PSK
    /// counters from each leg. Per-peer statistics track transmission copies.
    pub fn stats(&self) -> SenderStats {
        let mut stats = self.core.stats();
        for runtime in &self.peer_runtime {
            stats.add_peer_feedback(runtime.stats());
        }
        stats
    }

    pub fn peer_stats(&self, peer: usize) -> Option<SenderStats> {
        Some(self.peer_runtime.get(peer)?.stats())
    }

    pub fn socket_backpressure_stats(&self) -> SocketBackpressureStats {
        let mut stats = self.socket.backpressure_stats;
        for (_, socket) in &self.paths {
            stats.merge(socket.backpressure_stats);
        }
        stats
    }

    pub fn peer_last_activity(&self, peer: usize) -> Option<Instant> {
        self.peer_runtime.get(peer)?.timers.last_peer_activity()
    }

    fn update_paths(&mut self, now: Instant) {
        if self.next_path_check.is_some_and(|at| now < at) {
            return;
        }
        self.next_path_check = Some(now + Duration::from_millis(20));
        let candidates = self.peers.iter().zip(&self.peer_runtime);
        let mut bonded = 0;
        let mut mute_enabled = 0;
        let mut live = false;
        for (peer, runtime) in candidates {
            if peer.weight > 0 && peer_authenticated(runtime) {
                bonded += 1;
                mute_enabled += usize::from(!runtime.mute_config.drop.is_zero());
                live |= !peer_silent(runtime, now);
            }
        }
        let mut has_carrier = false;
        let mut challenger = None;
        let mut challenger_rtt = Duration::MAX;
        for (index, (peer, runtime)) in self.peers.iter().zip(&mut self.peer_runtime).enumerate() {
            let eligible = peer.weight > 0 && peer_authenticated(runtime);
            runtime.stalled = eligible && bonded > 1 && live && peer_silent(runtime, now);
            let rtt = peer_smoothed_rtt(runtime);
            if eligible && mute_enabled >= 2 {
                runtime.mute.observe(runtime.mute_config, rtt, now);
            }
            if eligible && !runtime.stalled && !peer_hard_dead(runtime, self.recovery_buffer, now) {
                if mute_enabled < 2 || !runtime.mute.wants_mute {
                    has_carrier = true;
                } else if let Some(rtt) = rtt {
                    if rtt < challenger_rtt {
                        challenger_rtt = rtt;
                        challenger = Some(index);
                    }
                }
            }
        }
        let keep = if has_carrier {
            None
        } else if let Some((index, since)) = self.sole_carrier.filter(|&(index, _)| {
            let runtime = &self.peer_runtime[index];
            self.peers[index].weight > 0
                && peer_authenticated(runtime)
                && !runtime.stalled
                && runtime.mute.wants_mute
                && !peer_hard_dead(runtime, self.recovery_buffer, now)
        }) {
            let runtime = &self.peer_runtime[index];
            let can_handover = now.saturating_duration_since(since) >= runtime.mute_config.settle
                && peer_smoothed_rtt(runtime)
                    .is_some_and(|rtt| challenger_rtt.saturating_mul(2) <= rtt);
            if can_handover {
                challenger.or(Some(index))
            } else {
                Some(index)
            }
        } else {
            challenger
        };
        if keep != self.sole_carrier.map(|(index, _)| index) {
            self.sole_carrier = keep.map(|index| (index, now));
        }
        for (index, (peer, runtime)) in self.peers.iter().zip(&mut self.peer_runtime).enumerate() {
            let mute = peer.weight > 0
                && mute_enabled >= 2
                && runtime.mute.wants_mute
                && keep != Some(index);
            runtime.mute.apply(mute, now);
        }
    }

    fn select_data_peers(&mut self, now: Instant) -> io::Result<()> {
        if self.peers.is_empty() {
            return Err(no_remote_peer_error());
        }
        if !self.listeners.is_empty() {
            self.refresh_listener_routes(now);
        }
        let buffer = self.recovery_buffer;
        let weighted = self.selector.select_weighted_by(|index, weight| {
            let runtime = &self.peer_runtime[index];
            let group = runtime.path.and_then(|path| self.listeners.get(&path));
            if group.is_some_and(|group| group.representative != Some(index))
                || !peer_authenticated(runtime)
                || runtime.stalled
                || runtime.mute.muted
                || peer_hard_dead(runtime, buffer, now)
            {
                0
            } else {
                runtime
                    .mute
                    .effective_weight(runtime.mute_config, weight, now)
            }
        });
        self.selected.clear();
        let mut fallback = None;
        let mut has_carrier = weighted.is_some();
        let mut any_authenticated = false;
        for (index, (peer, runtime)) in self.peers.iter().zip(&mut self.peer_runtime).enumerate() {
            if !peer_authenticated(runtime) {
                continue;
            }
            any_authenticated = true;
            if peer_hard_dead(runtime, buffer, now) {
                continue;
            }
            if peer.weight == 0 {
                self.selected.push(index);
                has_carrier = true;
            } else if runtime.stalled || runtime.mute.muted {
                let rtt = peer_smoothed_rtt(runtime).unwrap_or(Duration::MAX);
                let rank = (runtime.stalled, rtt, index);
                if fallback.map_or(true, |best| rank < best) {
                    fallback = Some(rank);
                }
                if !runtime.stalled
                    && !runtime.timers.is_timed_out(now)
                    && runtime.mute.should_trickle(
                        runtime.mute_config.trickle,
                        rtt,
                        runtime.recovery_buffer.unwrap_or(buffer),
                    )
                {
                    self.selected.push(index);
                }
            }
        }
        if let Some(index) = weighted {
            self.selected.push(index);
            if let Some(path) = self.peer_runtime[index]
                .path
                .filter(|path| self.listeners.contains_key(path))
            {
                for (sibling, runtime) in self.peer_runtime.iter().enumerate() {
                    if sibling != index
                        && runtime.path == Some(path)
                        && peer_authenticated(runtime)
                        && !runtime.stalled
                        && !runtime.mute.muted
                        && !peer_hard_dead(runtime, buffer, now)
                    {
                        self.selected.push(sibling);
                    }
                }
            }
        }
        if let Some((_, _, index)) = fallback.filter(|_| !has_carrier) {
            if !self.selected.contains(&index) {
                self.selected.push(index);
            }
        }
        if self.selected.is_empty() {
            if !any_authenticated {
                return Err(srp_not_authenticated_error());
            }
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "all RIST peer paths timed out",
            ));
        }
        Ok(())
    }

    fn repair_egress(&self, ingress: usize, now: Instant) -> usize {
        let runtime = &self.peer_runtime[ingress];
        if runtime
            .path
            .is_some_and(|path| self.listeners.contains_key(&path))
            || self.peers[ingress].addr.ip().is_multicast()
            || (!runtime.mute.muted && !runtime.stalled)
        {
            return ingress;
        }
        let advanced = runtime.advanced_media(self.peers[ingress].addr);
        self.peer_runtime
            .iter()
            .enumerate()
            .filter(|(index, runtime)| {
                *index != ingress
                    && !runtime.mute.muted
                    && !runtime.stalled
                    && !runtime
                        .path
                        .is_some_and(|path| self.listeners.contains_key(&path))
                    && peer_authenticated(runtime)
                    && runtime.advanced_media(self.peers[*index].addr) == advanced
                    && !peer_hard_dead(runtime, self.recovery_buffer, now)
            })
            .filter_map(|(index, runtime)| peer_smoothed_rtt(runtime).map(|rtt| (rtt, index)))
            .min()
            .map_or(ingress, |(_, index)| index)
    }

    pub fn flush_pending(&mut self) -> io::Result<usize> {
        let mut sent = 0;
        let capacity = self.pending_capacity();
        while let Some(front) = self.pending.front() {
            let path = front.path;
            let socket = match path {
                Some(index) => &mut self.paths[index].1,
                None => &mut self.socket,
            };
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "netbsd"
            ))]
            if let Some((batch_sent, would_block)) = self.send_batch.flush_pending(
                socket,
                path,
                &mut self.pending,
                &mut self.spare,
                capacity,
            ) {
                sent += batch_sent;
                if would_block {
                    break;
                }
                continue;
            }
            let pending = self.pending.front().expect("front was checked");
            match send_parts(socket, pending.datagram.peer, &pending.datagram.bytes, &[]) {
                Ok(write) => sent += usize::from(write == DatagramWrite::Sent),
                Err(error) if is_reported_icmp_error(&error) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
            let pending = self.pending.pop_front().expect("front was checked");
            if self.spare.len() < capacity {
                self.spare.push(pending.datagram.bytes);
            }
        }
        Ok(sent)
    }

    pub fn pending_send_len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn pending_capacity(&self) -> usize {
        PENDING_SEND_CAPACITY.max(self.peers.len().saturating_mul(4))
    }

    fn ensure_pending_capacity(&self) -> io::Result<()> {
        self.ensure_pending_capacity_for(1)
    }

    fn ensure_pending_capacity_for(&self, additional: usize) -> io::Result<()> {
        if self.pending.len().saturating_add(additional) > self.pending_capacity() {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "RIST pending-send queue is full",
            ))
        } else {
            Ok(())
        }
    }

    fn enqueue_datagram(&mut self, packet: &[u8], peer: usize) -> io::Result<()> {
        self.enqueue_datagram_to(packet, peer, self.peers[peer].addr)
    }

    fn enqueue_datagram_to(
        &mut self,
        packet: &[u8],
        peer: usize,
        destination: SocketAddr,
    ) -> io::Result<()> {
        self.write_datagram_to(packet, peer, destination)
            .map(|_| ())
    }

    fn write_datagram_to(
        &mut self,
        packet: &[u8],
        peer: usize,
        destination: SocketAddr,
    ) -> io::Result<DatagramWrite> {
        self.write_datagram_on_path(packet, self.peer_runtime[peer].path, destination)
    }

    fn enqueue_datagram_on_path(
        &mut self,
        packet: &[u8],
        path: Option<usize>,
        destination: SocketAddr,
    ) -> io::Result<()> {
        self.write_datagram_on_path(packet, path, destination)
            .map(|_| ())
    }

    fn write_datagram_on_path(
        &mut self,
        packet: &[u8],
        path: Option<usize>,
        destination: SocketAddr,
    ) -> io::Result<DatagramWrite> {
        let capacity = self.pending_capacity();
        let socket = match path {
            Some(index) => &mut self.paths[index].1,
            None => &mut self.socket,
        };
        write_multi_or_queue(
            socket,
            &mut self.pending,
            &mut self.spare,
            capacity,
            (path, destination),
            packet,
            &[],
        )
    }
}

fn send_multi_or_queue(
    socket: &mut RtpUdpSocket,
    pending: &mut VecDeque<PendingMultiDatagram>,
    spare: &mut Vec<Vec<u8>>,
    capacity: usize,
    (path, peer): (Option<usize>, SocketAddr),
    head: &[u8],
    body: &[u8],
) -> io::Result<()> {
    write_multi_or_queue(socket, pending, spare, capacity, (path, peer), head, body).map(|_| ())
}

fn write_multi_or_queue(
    socket: &mut RtpUdpSocket,
    pending: &mut VecDeque<PendingMultiDatagram>,
    spare: &mut Vec<Vec<u8>>,
    capacity: usize,
    (path, peer): (Option<usize>, SocketAddr),
    head: &[u8],
    body: &[u8],
) -> io::Result<DatagramWrite> {
    if !pending.iter().any(|packet| packet.path == path) {
        match send_parts(socket, peer, head, body) {
            Ok(write) => return Ok(write),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    if pending.len() >= capacity {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "RIST pending-send queue is full",
        ));
    }
    queue_multi_datagram(pending, spare, (path, peer), head, body);
    Ok(DatagramWrite::Sent)
}

fn queue_multi_datagram(
    pending: &mut VecDeque<PendingMultiDatagram>,
    spare: &mut Vec<Vec<u8>>,
    (path, peer): (Option<usize>, SocketAddr),
    head: &[u8],
    body: &[u8],
) {
    let mut bytes = spare.pop().unwrap_or_default();
    bytes.clear();
    bytes.extend_from_slice(head);
    bytes.extend_from_slice(body);
    pending.push_back(PendingMultiDatagram {
        path,
        datagram: PendingDatagram { bytes, peer },
    });
}

fn split_sender_peer_states(
    runtimes: &mut [MainMultiSenderPeerRuntime],
    ingress: usize,
    egress: usize,
) -> (&mut MainSenderPeerState, Option<&mut MainSenderPeerState>) {
    match ingress.cmp(&egress) {
        std::cmp::Ordering::Equal => (&mut runtimes[ingress].sender, None),
        std::cmp::Ordering::Less => {
            let (before, after) = runtimes.split_at_mut(egress);
            (&mut before[ingress].sender, Some(&mut after[0].sender))
        }
        std::cmp::Ordering::Greater => {
            let (before, after) = runtimes.split_at_mut(ingress);
            (&mut after[0].sender, Some(&mut before[egress].sender))
        }
    }
}

fn peer_smoothed_rtt(runtime: &MainMultiSenderPeerRuntime) -> Option<Duration> {
    runtime
        .sender
        .rtt()
        .srtt_micros()
        .map(Duration::from_micros)
}

fn reduced_payload_event(
    merge: &mut Option<ReceiverPairMerge>,
    source: PairSource,
    ports: VirtualPorts,
    rtp: &[u8],
    payload: ReceivedPayload,
    pair_split: bool,
    output: PairOutput<'_>,
) -> io::Result<Option<MainReceiverEvent>> {
    let Some(merge) = merge else {
        return Ok(Some(MainReceiverEvent::Payload {
            from: source.path.remote,
            payload,
        }));
    };
    Ok(merge
        .push(source, Some(ports), rtp, payload, pair_split, output)?
        .map(|(from, payload)| MainReceiverEvent::Payload { from, payload }))
}

fn peer_silent(runtime: &MainMultiSenderPeerRuntime, now: Instant) -> bool {
    runtime.timers.last_peer_activity().is_some_and(|last| {
        now.saturating_duration_since(last)
            > runtime.timers.config().keepalive_interval.saturating_mul(3)
    })
}

fn peer_hard_dead(runtime: &MainMultiSenderPeerRuntime, buffer: Duration, now: Instant) -> bool {
    runtime.timers.last_peer_activity().is_some_and(|last| {
        now.saturating_duration_since(last)
            > runtime
                .timers
                .config()
                .session_timeout
                .saturating_add(runtime.recovery_buffer.unwrap_or(buffer))
    })
}

fn peer_authenticated(runtime: &MainMultiSenderPeerRuntime) -> bool {
    runtime
        .srp
        .as_ref()
        .map(|session| {
            session.authenticated() && session.pending_tx_passphrase_publication().is_none()
        })
        .or_else(|| {
            runtime
                .srp_authenticator
                .as_ref()
                .map(EapSrpAuthenticatorSession::authenticated)
        })
        .unwrap_or(true)
}

fn multi_reauthentication_due(runtime: &MainMultiSenderPeerRuntime, now: Instant) -> bool {
    if runtime.srp.is_none() || runtime.srp_tx_publication.due.is_some() {
        return false;
    }
    let Some(last_activity) = runtime.timers.last_peer_activity() else {
        return false;
    };
    let config = runtime.timers.config();
    let minimum_silence = config
        .session_timeout
        .max(config.keepalive_interval.saturating_mul(4));
    if now.saturating_duration_since(last_activity) <= minimum_silence {
        return false;
    }
    runtime.last_reauthentication.map_or(true, |last| {
        now.saturating_duration_since(last) >= config.session_timeout
    })
}

pub struct MainMioReceiver {
    socket: RtpUdpSocket,
    bonded_listeners: Vec<(RtpUdpSocket, u32)>,
    bond_path_configuration: HashMap<usize, MainReceiverBondPathConfig>,
    bond_caller_peer_ids: HashMap<usize, u16>,
    configured_bond_windows: HashMap<MainReceiveCohort, Duration>,
    primary_bond_priority: Option<u32>,
    read_listener: usize,
    registration: Option<MultiSenderRegistration>,
    core: MainReceiverCore,
    pair_merge: Option<ReceiverPairMerge>,
    playout: Option<ReceiverPlayoutConfig>,
    path_playout_modes: HashMap<SocketAddr, rist_core::TimingMode>,
    mixed_bond_clocks: Option<main_receive_clock::MainBondClocks>,
    advanced: bool,
    advanced_virtual_destination_port: u16,
    advanced_listener_virtual_destination_ports: HashMap<usize, u16>,
    last_advanced_peer_id: u16,
    advanced_bond_clocks: AdvancedReceiveClocks,
    direct_bond_core: Option<Box<MainReceiverCore>>,
    receive_epochs: MainReceiveEpochs,
    recovery_rtt_multiplier: u32,
    adaptive_bond_flows: HashSet<MainReceiveCohort>,
    timers: MainSessionTimers,
    last_peer: Option<MainReceiverPath>,
    srp: Option<EapSrpAuthenticatorSession>,
    srp_client: Option<EapSrpClientSession>,
    configured_peer: Option<SocketAddr>,
    peer_runtime: HashMap<MainReceiverPath, MainReceiverPeerRuntime>,
    peer_configuration: HashMap<SocketAddr, MainReceiverPeerConfig>,
    bonded_peers: HashMap<SocketAddr, u32>,
    max_peers: usize,
    reflector: bool,
    decrypt_scratch: Vec<u8>,
}

#[derive(Default)]
struct MainReceiveEpochs {
    issued: u64,
    flows_by_epoch: HashMap<u64, MainReceiveIdentity>,
    bonded_flows: HashMap<MainReceiveCohort, u64>,
    next_expiry: Option<Instant>,
    timeouts: Option<VecDeque<MainMediaFlowTimedOut>>,
}

struct MainReceiveIdentity {
    flow_id: u32,
    bonded: bool,
    framing: MainReceiveFraming,
    provisional_advanced: Option<AdvancedProvisionalIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum MainReceiveFraming {
    Main,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct MainReceiveCohort {
    flow_id: u32,
    framing: MainReceiveFraming,
}

impl MainReceiveCohort {
    fn new(flow_id: u32, framing: MainReceiveFraming) -> Self {
        Self { flow_id, framing }
    }

    fn main(flow_id: u32) -> Self {
        Self::new(flow_id, MainReceiveFraming::Main)
    }

    fn direct(flow_id: u32) -> Self {
        Self::new(flow_id, MainReceiveFraming::Direct)
    }
}

struct MainReceivedMedia {
    flow_id: u32,
    payload: ReceivedPayload,
    epoch: u64,
    discontinuity: bool,
    new_leg: bool,
    switched_framing: bool,
}

/// Notification that an idle Main or Advanced media generation was retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainMediaFlowTimedOut {
    pub flow_id: u32,
    pub receive_epoch: u64,
    pub bonded: bool,
}

impl MainReceiveEpochs {
    fn next(issued: &mut u64) -> u64 {
        *issued = issued.wrapping_add(1).max(1);
        *issued
    }

    fn open_flow(&mut self, flow_id: u32, bonded: bool, framing: MainReceiveFraming) -> u64 {
        let cohort = MainReceiveCohort::new(flow_id, framing);
        if bonded {
            if let Some(&epoch) = self.bonded_flows.get(&cohort) {
                return epoch;
            }
        }
        let epoch = Self::next(&mut self.issued);
        self.flows_by_epoch.insert(
            epoch,
            MainReceiveIdentity {
                flow_id,
                bonded,
                framing,
                provisional_advanced: None,
            },
        );
        if bonded {
            self.bonded_flows.insert(cohort, epoch);
        }
        epoch
    }

    fn schedule(&mut self, deadline: Option<Instant>) {
        if let Some(deadline) = deadline {
            self.next_expiry = Some(self.next_expiry.map_or(deadline, |at| at.min(deadline)));
        }
    }

    fn notify_timeout(
        queue: &mut Option<VecDeque<MainMediaFlowTimedOut>>,
        flow_id: u32,
        receive_epoch: u64,
        bonded: bool,
    ) {
        if let Some(queue) = queue {
            if queue.len() == DEFAULT_MAIN_EVENT_QUEUE_CAPACITY {
                queue.pop_front();
            }
            queue.push_back(MainMediaFlowTimedOut {
                flow_id,
                receive_epoch,
                bonded,
            });
        }
    }

    fn is_active(&self, epoch: u64, flow_id: u32, bonded: bool) -> bool {
        self.flow_id_for_epoch(epoch, bonded) == Some(flow_id & !1)
    }

    fn flow_id_for_epoch(&self, epoch: u64, bonded: bool) -> Option<u32> {
        self.cohort_for_epoch(epoch, bonded)
            .map(|cohort| cohort.flow_id)
    }

    fn cohort_for_epoch(&self, epoch: u64, bonded: bool) -> Option<MainReceiveCohort> {
        let identity = self.flows_by_epoch.get(&epoch)?;
        (identity.bonded == bonded)
            .then_some(MainReceiveCohort::new(identity.flow_id, identity.framing))
    }

    fn contains_bonded_flow(&self, flow_id: u32) -> bool {
        self.bonded_flows
            .contains_key(&MainReceiveCohort::main(flow_id))
            || self
                .bonded_flows
                .contains_key(&MainReceiveCohort::direct(flow_id))
    }

    fn promote_flow(&mut self, epoch: u64, old_id: u32, new_id: u32, bonded: bool) {
        let identity = self
            .flows_by_epoch
            .get_mut(&epoch)
            .expect("a live receive flow owns its epoch");
        debug_assert_eq!(identity.flow_id, old_id);
        debug_assert_eq!(identity.bonded, bonded);
        identity.flow_id = new_id;
        identity.provisional_advanced = None;
        if bonded {
            let framing = identity.framing;
            self.bonded_flows
                .remove(&MainReceiveCohort::new(old_id, framing));
            self.bonded_flows
                .insert(MainReceiveCohort::new(new_id, framing), epoch);
        }
    }

    fn revoke_provisional_for_main_flow(
        &mut self,
        path: MainReceiverPath,
        flow_id: u32,
        bonded: bool,
    ) {
        for identity in self
            .flows_by_epoch
            .values_mut()
            .filter(|identity| identity.bonded == bonded)
        {
            if identity
                .provisional_advanced
                .as_ref()
                .is_some_and(|hint| hint.logical == flow_id && (bonded || hint.path == path))
            {
                identity.provisional_advanced = None;
            }
        }
    }
}

struct MainReceiveFlow {
    epoch: u64,
    bonded: bool,
    framing: MainReceiveFraming,
    last_activity: Instant,
    retention: Duration,
}

impl MainReceiveFlow {
    fn deadline(&self) -> Option<Instant> {
        self.last_activity.checked_add(self.retention)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MainReceiverPath {
    listener: usize,
    peer: SocketAddr,
}

impl MainReceiverPath {
    fn primary(peer: SocketAddr) -> Self {
        Self { listener: 0, peer }
    }
}

fn main_receiver_socket<'a>(
    primary: &'a mut RtpUdpSocket,
    additional: &'a mut [(RtpUdpSocket, u32)],
    listener: usize,
) -> &'a mut RtpUdpSocket {
    match listener.checked_sub(1) {
        Some(index) => &mut additional[index].0,
        None => primary,
    }
}

/// Overrides for one source on a native receiver. Bonded flows share the
/// receiver's stream recovery window. Each leg applies its own session
/// timers and control-plane limits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MainReceiverPeerConfig {
    pub recovery: Option<(RecoveryConfig, CongestionControlMode)>,
    pub session: Option<MainSessionConfig>,
    pub psk: Option<PskKey>,
    pub cname: Option<String>,
    /// Destination used by Advanced Direct packets without an explicit Flow ID.
    pub advanced_virtual_destination_port: Option<u16>,
}

impl Source for MainMioReceiver {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        let registered = registry.try_clone()?;
        self.socket.register(registry, token, interests)?;
        for index in 0..self.bonded_listeners.len() {
            if let Err(error) = self.bonded_listeners[index]
                .0
                .register(registry, token, interests)
            {
                let _ = self.socket.deregister(registry);
                for (socket, _) in &mut self.bonded_listeners[..index] {
                    let _ = socket.deregister(registry);
                }
                return Err(error);
            }
        }
        self.registration = Some(MultiSenderRegistration {
            registry: registered,
            token,
            interests,
        });
        Ok(())
    }

    fn reregister(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        self.socket.reregister(registry, token, interests)?;
        for (socket, _) in &mut self.bonded_listeners {
            socket.reregister(registry, token, interests)?;
        }
        if let Some(registration) = &mut self.registration {
            registration.token = token;
            registration.interests = interests;
        }
        Ok(())
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        self.registration = None;
        let mut result = self.socket.deregister(registry);
        for (socket, _) in &mut self.bonded_listeners {
            result = socket.deregister(registry).and(result);
        }
        result
    }
}

struct MainReceiverPeerRuntime {
    peer_id: ReceivePeerId,
    core: MainReceiverCore,
    implicit_advanced_ports: VirtualPorts,
    receive_flows: HashMap<u32, MainReceiveFlow>,
    pair_split_advertised: bool,
    pending_buffer_offer: Option<(u32, u16)>,
    advanced: AdvancedReceiverPeer,
    timers: MainSessionTimers,
    srp: Option<EapSrpAuthenticatorSession>,
    srp_client: Option<EapSrpClientSession>,
    caller_startup: Option<MainReceiverCallerStartup>,
    reflector_role: Option<ReflectorRole>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReflectorRole {
    Subscriber,
    Publisher { buffer_ms: u16 },
}

impl MainReceiverPeerRuntime {
    fn flow_retention(
        core: &MainReceiverCore,
        config: MainSessionConfig,
        flow_id: u32,
    ) -> Duration {
        let window = core.bonded_flow_buffer(flow_id).unwrap_or_default();
        rist_core::main_profile::DEFAULT_MAIN_SESSION_TIMEOUT
            .max(config.session_timeout)
            .max(window.saturating_mul(2))
    }

    fn prepare_media_framing(
        &mut self,
        epochs: &MainReceiveEpochs,
        flow_id: u32,
        framing: MainReceiveFraming,
        shared: Option<&MainReceiverCore>,
        retry: bool,
    ) -> io::Result<Option<bool>> {
        let previous = self.receive_flows.get(&flow_id);
        let changes_width = previous.is_some_and(|flow| flow.framing != framing);
        let starts_cohort = shared.is_some()
            && previous.is_none()
            && epochs.contains_bonded_flow(flow_id)
            && !epochs
                .bonded_flows
                .contains_key(&MainReceiveCohort::new(flow_id, framing));
        // A repair can fill a hole in its own framing only. It cannot
        // establish the new numbering or retire an admitted generation.
        if retry && (changes_width || starts_cohort) {
            return Ok(None);
        }
        if changes_width {
            if let Some(core) = shared {
                if core.stats_for_flow(flow_id).is_none() && core.flow_count() >= core.max_flows() {
                    return Err(core_to_io_error(
                        rist_core::Error::MainFlowCapacityExceeded {
                            maximum: core.max_flows(),
                        },
                    ));
                }
            }
            self.core.reset_receive_framing(flow_id);
        }
        Ok(Some(changes_width))
    }

    fn observe_media_flow(
        &mut self,
        epochs: &mut MainReceiveEpochs,
        flow_id: u32,
        shared: Option<&MainReceiverCore>,
        framing: MainReceiveFraming,
        switched_framing: bool,
        now: Instant,
    ) -> u64 {
        if switched_framing {
            if let Some(previous) = self.receive_flows.remove(&flow_id) {
                if !previous.bonded {
                    epochs.flows_by_epoch.remove(&previous.epoch);
                }
            }
        }
        let retention =
            Self::flow_retention(shared.unwrap_or(&self.core), self.timers.config(), flow_id);
        let flow = self
            .receive_flows
            .entry(flow_id)
            .or_insert_with(|| MainReceiveFlow {
                epoch: epochs.open_flow(flow_id, shared.is_some(), framing),
                bonded: shared.is_some(),
                framing,
                last_activity: now,
                retention,
            });
        flow.last_activity = flow.last_activity.max(now);
        flow.retention = flow.retention.max(retention);
        epochs.schedule(flow.deadline());
        flow.epoch
    }

    fn observe_flow_report(
        &mut self,
        epochs: &mut MainReceiveEpochs,
        media_ssrc: u32,
        outer: Option<AdvancedHeader>,
        now: Instant,
    ) {
        let media_ssrc = media_ssrc & !1;
        let flow_id = if let Some(outer) = outer {
            match self.advanced.direct_flow_for_wire(outer.ssrc) {
                Some(logical) => logical,
                None if self.advanced.is_direct_flow(media_ssrc) => return,
                None => media_ssrc,
            }
        } else {
            media_ssrc
        };
        if let Some(flow) = self.receive_flows.get_mut(&flow_id) {
            flow.last_activity = flow.last_activity.max(now);
            epochs.schedule(flow.deadline());
        }
    }

    fn accept_main_media(
        &mut self,
        reduced: ReducedHeader,
        rtp: &[u8],
        now: Instant,
        mut shared: Option<&mut MainReceiverCore>,
        epochs: &mut MainReceiveEpochs,
        advanced_profile: bool,
    ) -> io::Result<Option<MainReceivedMedia>> {
        let switched_framing = if advanced_profile {
            let packet =
                rist_core::packet::rtp::RtpPacket::decode(rtp).map_err(core_to_io_error)?;
            if packet.header.payload_type != rist_core::packet::rtp::RTP_PAYLOAD_TYPE_MPEGTS {
                return Err(core_to_io_error(
                    rist_core::Error::UnsupportedRtpPayloadType(packet.header.payload_type),
                ));
            }
            let ssrc = packet.header.ssrc;
            let Some(switched_framing) = self.prepare_media_framing(
                epochs,
                ssrc & !1,
                MainReceiveFraming::Main,
                shared.as_deref(),
                ssrc & 1 != 0,
            )?
            else {
                return Ok(None);
            };
            switched_framing
        } else {
            false
        };
        let (flow_id, payload, discontinuity) = match shared.as_deref_mut() {
            Some(shared) => shared.accept_reduced_with_leg_and_discontinuity(
                reduced,
                rtp,
                now,
                Some(&mut self.core),
            ),
            _ => self
                .core
                .accept_reduced_with_leg_and_discontinuity(reduced, rtp, now, None),
        }
        .map_err(core_to_io_error)?;
        let new_leg = switched_framing || !self.receive_flows.contains_key(&flow_id);
        let epoch = self.observe_media_flow(
            epochs,
            flow_id,
            shared.as_deref(),
            MainReceiveFraming::Main,
            switched_framing,
            now,
        );
        Ok(Some(MainReceivedMedia {
            flow_id,
            payload,
            epoch,
            discontinuity,
            new_leg,
            switched_framing,
        }))
    }

    fn accept_buffer_offer(&mut self, max_ms: u16, now: Instant) -> bool {
        self.pending_buffer_offer = None;
        let was_negotiating = self.core.next_buffer_adjustment().is_some();
        self.core.accept_sender_buffer_offer(max_ms, now);
        was_negotiating && self.core.next_buffer_adjustment().is_none()
    }

    fn activate_pending_buffer_offer(&mut self, now: Instant) -> bool {
        if let Some((nonce, max_ms)) = self.pending_buffer_offer {
            if self.core.buffer_offer_proven(Some(nonce)) {
                return self.accept_buffer_offer(max_ms, now);
            }
        }
        false
    }

    fn new(
        template: &MainReceiverCore,
        session: MainSessionConfig,
        srp: Option<EapSrpAuthenticatorSession>,
        srp_client: Option<EapSrpClientSession>,
        configuration: Option<&MainReceiverPeerConfig>,
    ) -> Self {
        let mut core = template.fresh_session();
        let mut timers = MainSessionTimers::with_config(session);
        if let Some(config) = configuration {
            if let Some((recovery, congestion)) = config.recovery.as_ref() {
                core.set_recovery_config(recovery.clone(), *congestion);
            }
            if let Some(session) = config.session {
                timers.set_config(session);
            }
            if let Some(key) = &config.psk {
                core.set_tx_key(key.fresh_sender_copy());
                core.set_rx_key(key.receiver_for());
            }
            if let Some(cname) = &config.cname {
                core.set_cname(cname.as_str());
            }
        }
        Self {
            peer_id: ReceivePeerId::allocate(),
            core,
            implicit_advanced_ports: VirtualPorts::default(),
            receive_flows: HashMap::new(),
            pair_split_advertised: false,
            pending_buffer_offer: None,
            advanced: AdvancedReceiverPeer::default(),
            timers,
            srp,
            srp_client,
            caller_startup: None,
            reflector_role: None,
        }
    }

    fn with_implicit_advanced_ports(mut self, ports: VirtualPorts) -> Self {
        self.implicit_advanced_ports = ports;
        self
    }
}

fn allocate_implicit_advanced_ports(
    counter: &mut u16,
    connected: bool,
    destination: u16,
) -> VirtualPorts {
    let peer_id = if connected {
        1
    } else {
        *counter = counter.wrapping_add(1);
        *counter
    };
    VirtualPorts {
        src: 32_768u16.wrapping_add(peer_id),
        dst: destination,
    }
}

fn advanced_destination_port(default: u16, listener: Option<&u16>, source: Option<u16>) -> u16 {
    source.or(listener.copied()).unwrap_or(default)
}

impl MainMioReceiver {
    pub fn bind(
        local: SocketAddr,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
    ) -> io::Result<Self> {
        Ok(Self {
            socket: RtpUdpSocket::bind(local, flow_id)?,
            bonded_listeners: Vec::new(),
            bond_path_configuration: HashMap::new(),
            bond_caller_peer_ids: HashMap::new(),
            configured_bond_windows: HashMap::new(),
            primary_bond_priority: None,
            read_listener: 0,
            registration: None,
            core: MainReceiverCore::new(flow_id, cname, nack_mode),
            pair_merge: None,
            playout: None,
            path_playout_modes: HashMap::new(),
            advanced: false,
            mixed_bond_clocks: None,
            advanced_virtual_destination_port: rist_core::main_profile::DEFAULT_VIRT_DST_PORT,
            advanced_listener_virtual_destination_ports: HashMap::new(),
            last_advanced_peer_id: 1,
            advanced_bond_clocks: AdvancedReceiveClocks::default(),
            direct_bond_core: None,
            receive_epochs: MainReceiveEpochs::default(),
            recovery_rtt_multiplier: 7,
            adaptive_bond_flows: HashSet::new(),
            timers: MainSessionTimers::new(),
            last_peer: None,
            srp: None,
            srp_client: None,
            configured_peer: None,
            peer_runtime: HashMap::new(),
            peer_configuration: HashMap::new(),
            bonded_peers: HashMap::new(),
            max_peers: DEFAULT_MAIN_PEER_CAPACITY,
            reflector: false,
            decrypt_scratch: Vec::new(),
        })
    }

    pub fn bind_reuse(
        local: SocketAddr,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
    ) -> io::Result<Self> {
        Ok(Self {
            socket: RtpUdpSocket::bind_reuse(local, flow_id)?,
            bonded_listeners: Vec::new(),
            bond_path_configuration: HashMap::new(),
            bond_caller_peer_ids: HashMap::new(),
            configured_bond_windows: HashMap::new(),
            primary_bond_priority: None,
            read_listener: 0,
            registration: None,
            core: MainReceiverCore::new(flow_id, cname, nack_mode),
            pair_merge: None,
            playout: None,
            path_playout_modes: HashMap::new(),
            advanced: false,
            mixed_bond_clocks: None,
            advanced_virtual_destination_port: rist_core::main_profile::DEFAULT_VIRT_DST_PORT,
            advanced_listener_virtual_destination_ports: HashMap::new(),
            last_advanced_peer_id: 1,
            advanced_bond_clocks: AdvancedReceiveClocks::default(),
            direct_bond_core: None,
            receive_epochs: MainReceiveEpochs::default(),
            recovery_rtt_multiplier: 7,
            adaptive_bond_flows: HashSet::new(),
            timers: MainSessionTimers::new(),
            last_peer: None,
            srp: None,
            srp_client: None,
            configured_peer: None,
            peer_runtime: HashMap::new(),
            peer_configuration: HashMap::new(),
            bonded_peers: HashMap::new(),
            max_peers: DEFAULT_MAIN_PEER_CAPACITY,
            reflector: false,
            decrypt_scratch: Vec::new(),
        })
    }

    pub fn connect(
        local: SocketAddr,
        peer: SocketAddr,
        flow_id: u32,
        cname: impl Into<String>,
        nack_mode: NackMode,
    ) -> io::Result<Self> {
        ensure_same_address_family(local, peer)?;
        Ok(Self {
            socket: RtpUdpSocket::bind(local, flow_id)?,
            bonded_listeners: Vec::new(),
            bond_path_configuration: HashMap::new(),
            bond_caller_peer_ids: HashMap::new(),
            configured_bond_windows: HashMap::new(),
            primary_bond_priority: None,
            read_listener: 0,
            registration: None,
            core: MainReceiverCore::new(flow_id, cname, nack_mode),
            pair_merge: None,
            playout: None,
            path_playout_modes: HashMap::new(),
            advanced: false,
            mixed_bond_clocks: None,
            advanced_virtual_destination_port: rist_core::main_profile::DEFAULT_VIRT_DST_PORT,
            advanced_listener_virtual_destination_ports: HashMap::new(),
            last_advanced_peer_id: 1,
            advanced_bond_clocks: AdvancedReceiveClocks::default(),
            direct_bond_core: None,
            receive_epochs: MainReceiveEpochs::default(),
            recovery_rtt_multiplier: 7,
            adaptive_bond_flows: HashSet::new(),
            timers: MainSessionTimers::new(),
            last_peer: Some(MainReceiverPath::primary(peer)),
            srp: None,
            srp_client: None,
            configured_peer: Some(peer),
            peer_runtime: HashMap::new(),
            peer_configuration: HashMap::new(),
            bonded_peers: HashMap::new(),
            max_peers: 1,
            reflector: false,
            decrypt_scratch: Vec::new(),
        })
    }

    /// Add a local socket to the shared receive bond. The primary socket
    /// participates at priority zero unless assigned its own priority.
    /// Passing a bound local address updates that socket's priority.
    pub fn add_bonded_listener(
        &mut self,
        local: SocketAddr,
        recovery_priority: u32,
    ) -> io::Result<SocketAddr> {
        if self.configured_peer.is_some() || self.reflector || self.srp_client.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "bonded sockets require a receiver listener",
            ));
        }
        if self.primary_bond_priority.is_none()
            && self.peer_runtime.iter().any(|(path, runtime)| {
                !self.bonded_peers.contains_key(&path.peer)
                    && runtime.timers.last_peer_activity().is_some()
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "configure listener bonding before receiving independent flows",
            ));
        }
        if self.socket.local_addr()? == local {
            self.primary_bond_priority = Some(recovery_priority);
            return Ok(local);
        }
        for (socket, priority) in &mut self.bonded_listeners {
            if socket.local_addr()? == local {
                *priority = recovery_priority;
                return Ok(local);
            }
        }
        if self.bonded_listeners.len() + 1 >= self.max_peers {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receiver listener limit reached",
            ));
        }
        let mut socket = RtpUdpSocket::bind(local, self.socket.ssrc)?;
        let bound = socket.local_addr()?;
        if let Some(registration) = &self.registration {
            socket.register(
                &registration.registry,
                registration.token,
                registration.interests,
            )?;
        }
        if self.socket.recv_batching_enabled() {
            socket.set_recv_batching(true);
        }
        self.bonded_listeners.push((socket, recovery_priority));
        // A registered librist listener occupies a peer ID before its children.
        self.last_advanced_peer_id = self.last_advanced_peer_id.wrapping_add(1);
        self.primary_bond_priority.get_or_insert(0);
        Ok(bound)
    }

    /// Enables or disables batched UDP reads (`recvmmsg(2)` on Linux/BSD) on
    /// all receive sockets owned by this receiver.
    pub fn set_recv_batching(&mut self, enabled: bool) {
        self.socket.set_recv_batching(enabled);
        for (socket, _) in &mut self.bonded_listeners {
            socket.set_recv_batching(enabled);
        }
    }

    /// Returns whether any receive socket holds datagrams already read by a
    /// `recvmmsg(2)` batch.
    pub fn has_buffered_datagrams(&self) -> bool {
        self.socket.has_buffered_datagrams()
            || self
                .bonded_listeners
                .iter()
                .any(|(socket, _)| socket.has_buffered_datagrams())
    }

    pub fn listener_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        std::iter::once(&self.socket)
            .chain(self.bonded_listeners.iter().map(|(socket, _)| socket))
            .map(RtpUdpSocket::local_addr)
            .collect()
    }

    fn receive_bond_priority(&self, path: MainReceiverPath) -> Option<u32> {
        match path.listener.checked_sub(1) {
            Some(index) => Some(self.bonded_listeners[index].1),
            None => self
                .bonded_peers
                .get(&path.peer)
                .copied()
                .or(self.primary_bond_priority),
        }
    }

    /// Sets the RTT multiplier used in calculating negotiated recovery windows.
    pub fn set_recovery_rtt_multiplier(&mut self, multiplier: std::num::NonZeroU32) {
        self.recovery_rtt_multiplier = multiplier.get();
    }

    /// Sets the default virtual destination for Advanced Direct packets with
    /// no Flow ID extension. Per-source overrides are retained.
    pub fn set_advanced_virtual_destination_port(&mut self, port: u16) {
        self.advanced_virtual_destination_port = port;
        for (path, runtime) in &mut self.peer_runtime {
            runtime.implicit_advanced_ports.dst = advanced_destination_port(
                port,
                self.advanced_listener_virtual_destination_ports
                    .get(&path.listener),
                either_path_configuration(
                    &self.bond_path_configuration,
                    &self.peer_configuration,
                    *path,
                )
                .find_map(|config| config.advanced_virtual_destination_port),
            );
        }
    }

    /// Overrides the implicit Advanced Direct destination for a bound
    /// listener. A configured source's port takes priority over this value.
    pub fn set_advanced_listener_virtual_destination_port(
        &mut self,
        local: SocketAddr,
        port: u16,
    ) -> io::Result<()> {
        let listener = self
            .listener_addrs()?
            .iter()
            .position(|&addr| addr == local)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "receiver listener is not configured",
                )
            })?;
        self.advanced_listener_virtual_destination_ports
            .insert(listener, port);
        for (path, runtime) in &mut self.peer_runtime {
            if path.listener == listener {
                runtime.implicit_advanced_ports.dst = advanced_destination_port(
                    self.advanced_virtual_destination_port,
                    Some(&port),
                    either_path_configuration(
                        &self.bond_path_configuration,
                        &self.peer_configuration,
                        *path,
                    )
                    .find_map(|config| config.advanced_virtual_destination_port),
                );
            }
        }
        Ok(())
    }

    /// The active negotiated playout window for this packet's source and flow.
    pub fn negotiated_playout_buffer(&self, input: &WireOrderInput) -> Option<Duration> {
        let path = self.receive_path_key(input.path)?;
        let cohort = self
            .receive_epochs
            .cohort_for_epoch(input.receive_epoch, input.path.bonded)?;
        if input.path.bonded {
            return self.negotiated_buffer_for_cohort(path, cohort);
        }
        self.runtime_for_receive_epoch(path, cohort.flow_id, input.receive_epoch)?
            .core
            .adaptive_flow_buffer(cohort.flow_id)
    }

    /// The live playout window for a stream, even when no packet is arriving.
    pub fn negotiated_playout_buffer_state(
        &self,
        path: WireReceivePath,
        epoch: u64,
        now: Instant,
    ) -> Option<ReceiveBufferState> {
        let cohort = self.receive_epochs.cohort_for_epoch(epoch, path.bonded)?;
        let flow_id = cohort.flow_id;
        if path.bonded
            && (self.adaptive_bond_flows.contains(&cohort)
                || self.configured_bond_windows.contains_key(&cohort))
        {
            return self
                .bonded_core_for_framing(cohort.framing)?
                .playout_buffer_state(flow_id, now);
        }
        let key = self.receive_path_key(path)?;
        let core = if path.bonded {
            &self.peer_runtime.get(&key)?.core
        } else {
            &self.runtime_for_receive_epoch(key, flow_id, epoch)?.core
        };
        core.adaptive_flow_buffer(flow_id)?;
        core.playout_buffer_state(flow_id, now)
    }

    fn receive_path_key(&self, path: WireReceivePath) -> Option<MainReceiverPath> {
        let listener = std::iter::once(&self.socket)
            .chain(self.bonded_listeners.iter().map(|(socket, _)| socket))
            .position(|socket| socket.bound_local == path.local)?;
        Some(MainReceiverPath {
            listener,
            peer: path.remote,
        })
    }

    /// Whether this logical ID currently owns the receive generation.
    pub fn receive_epoch_active(&self, epoch: u64, flow_id: u32, bonded: bool) -> bool {
        self.receive_epochs.is_active(epoch, flow_id, bonded)
    }

    /// The current logical ID of a live receive generation. A validated
    /// Direct Type 8 report can promote its provisional wire SSRC.
    pub fn receive_flow_id_for_epoch(&self, epoch: u64, bonded: bool) -> Option<u32> {
        self.receive_epochs.flow_id_for_epoch(epoch, bonded)
    }

    fn runtime_for_receive_epoch(
        &self,
        path: MainReceiverPath,
        flow_id: u32,
        epoch: u64,
    ) -> Option<&MainReceiverPeerRuntime> {
        let owns_epoch = |runtime: &&MainReceiverPeerRuntime| {
            runtime
                .receive_flows
                .get(&flow_id)
                .is_some_and(|flow| flow.epoch == epoch)
        };
        if let Some(runtime) = self.peer_runtime.get(&path).filter(owns_epoch) {
            return Some(runtime);
        }
        if !self.receive_epoch_active(epoch, flow_id, false) {
            return None;
        }
        // Authenticated SRP reassociation can move the runtime while a
        // queued packet still records its original physical path.
        self.peer_runtime.values().find(owns_epoch)
    }

    /// Current negotiated recovery window for a peer's flow.
    pub fn negotiated_peer_flow_buffer(&self, peer: SocketAddr, flow_id: u32) -> Option<Duration> {
        self.negotiated_buffer_for_path(self.path_for_peer(peer), flow_id)
    }

    fn negotiated_buffer_for_path(&self, path: MainReceiverPath, flow_id: u32) -> Option<Duration> {
        let framing = self
            .peer_runtime
            .get(&path)?
            .receive_flows
            .get(&flow_id)
            .map_or(MainReceiveFraming::Main, |flow| flow.framing);
        self.negotiated_buffer_for_cohort(path, MainReceiveCohort::new(flow_id, framing))
    }

    fn negotiated_buffer_for_cohort(
        &self,
        path: MainReceiverPath,
        cohort: MainReceiveCohort,
    ) -> Option<Duration> {
        if (self.adaptive_bond_flows.contains(&cohort)
            || self.configured_bond_windows.contains_key(&cohort))
            && self.receive_bond_priority(path).is_some()
        {
            return self
                .bonded_core_for_framing(cohort.framing)?
                .bonded_flow_buffer(cohort.flow_id);
        }
        self.peer_runtime
            .get(&path)?
            .core
            .adaptive_flow_buffer(cohort.flow_id)
    }

    fn bonded_core_for_framing(&self, framing: MainReceiveFraming) -> Option<&MainReceiverCore> {
        match framing {
            MainReceiveFraming::Main => Some(&self.core),
            MainReceiveFraming::Direct => self.direct_bond_core.as_deref(),
        }
    }

    fn bonded_core_mut_for_framing(
        &mut self,
        framing: MainReceiveFraming,
    ) -> &mut MainReceiverCore {
        match framing {
            MainReceiveFraming::Main => &mut self.core,
            MainReceiveFraming::Direct => self
                .direct_bond_core
                .get_or_insert_with(|| Box::new(self.core.fresh_session())),
        }
    }

    fn refresh_bonded_buffer(&mut self, now: Instant) {
        let cohorts = self
            .receive_epochs
            .bonded_flows
            .keys()
            .copied()
            .collect::<Vec<_>>();
        for cohort in cohorts {
            let flow_id = cohort.flow_id;
            let configured = self.configured_bond_windows.get(&cohort).copied();
            let mut adaptive = None;
            let mut attached = None;
            for (&path, runtime) in &self.peer_runtime {
                if self.receive_bond_priority(path).is_none()
                    || runtime.timers.is_timed_out(now)
                    || !receiver_runtime_authenticated(runtime)
                    || !receiver_runtime_proven(runtime, false)
                    || runtime
                        .receive_flows
                        .get(&flow_id)
                        .is_some_and(|flow| flow.framing != cohort.framing)
                {
                    continue;
                }
                adaptive = adaptive.max(runtime.core.adaptive_flow_buffer(flow_id));
                if configured.is_some() && runtime.core.path_rtt_for_flow(flow_id).is_some() {
                    let buffer = runtime.core.bonded_flow_buffer(flow_id);
                    let recovery = runtime.core.recovery_config().0;
                    attached = attached.max(buffer);
                    if recovery.length_min < recovery.length_max {
                        adaptive = adaptive.max(buffer);
                    }
                }
            }
            let window = adaptive.and(attached.max(adaptive));
            if let Some(window) = window {
                self.adaptive_bond_flows.insert(cohort);
                self.bonded_core_mut_for_framing(cohort.framing)
                    .adjust_bonded_flow_buffer(flow_id, window, now);
            } else if self.adaptive_bond_flows.remove(&cohort) {
                self.bonded_core_mut_for_framing(cohort.framing)
                    .set_bonded_flow_buffer(flow_id, configured, now);
            }
        }
    }

    fn path_for_peer(&self, peer: SocketAddr) -> MainReceiverPath {
        if let Some(path) = self.last_peer.filter(|path| path.peer == peer) {
            return path;
        }
        let primary = MainReceiverPath::primary(peer);
        if self.bonded_listeners.is_empty() || self.peer_runtime.contains_key(&primary) {
            return primary;
        }
        self.peer_runtime
            .keys()
            .copied()
            .filter(|path| path.peer == peer)
            .min()
            .unwrap_or(primary)
    }

    fn recv_from_listener(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<(MainReceiverPath, usize)>> {
        let count = self.bonded_listeners.len() + 1;
        for _ in 0..count {
            let listener = self.read_listener;
            self.read_listener = (listener + 1) % count;
            let socket =
                main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, listener);
            match socket.recv_datagram_len(buf) {
                Ok(Some((peer, len))) => {
                    return Ok(Some((MainReceiverPath { listener, peer }, len)))
                }
                Ok(None) => {}
                Err(error) => {
                    // A rejected source is consumed without parsing even when
                    // the socket reported its datagram as too large.
                    let size_error_peer = error.get_ref().and_then(|error| {
                        error
                            .downcast_ref::<OversizedDatagram>()
                            .and_then(|err| err.peer)
                            .or_else(|| {
                                error
                                    .downcast_ref::<TruncatedDatagram>()
                                    .map(|err| err.peer)
                            })
                    });
                    if let Some(peer) = size_error_peer.filter(|&peer| {
                        receiver_caller_remote(
                            &self.bond_path_configuration,
                            self.configured_peer,
                            listener,
                        )
                        .is_some_and(|configured| peer != configured)
                    }) {
                        return Ok(Some((MainReceiverPath { listener, peer }, 0)));
                    }
                    return Err(error);
                }
            }
        }
        Ok(None)
    }

    /// Apply overrides to one source tuple. Set its passphrase before the
    /// source becomes active. Other settings fall back to receiver defaults.
    pub fn configure_peer(
        &mut self,
        peer: SocketAddr,
        config: MainReceiverPeerConfig,
    ) -> io::Result<()> {
        if !self
            .listener_addrs()?
            .iter()
            .any(|local| local.is_ipv4() == peer.is_ipv4())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no listener in the peer's address family",
            ));
        }
        if self
            .configured_peer
            .is_some_and(|configured| configured != peer)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receiver is connected to a different peer",
            ));
        }
        let previous = self.peer_configuration.get(&peer);
        let has_key_change =
            previous.and_then(|configuration| configuration.psk.as_ref()) != config.psk.as_ref();
        if previous.is_none()
            && config != MainReceiverPeerConfig::default()
            && self.peer_configuration.len() >= self.max_peers
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "receiver peer configuration limit reached",
            ));
        }
        if has_key_change {
            let affected = |path: &MainReceiverPath| {
                path.peer == peer
                    && !self
                        .bond_path_configuration
                        .get(&path.listener)
                        .is_some_and(|scoped| scoped.peer.psk.is_some())
            };
            if self.peer_runtime.iter().any(|(path, runtime)| {
                affected(path) && runtime.timers.last_peer_activity().is_some()
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot replace an active receiver peer's passphrase",
                ));
            }
            self.peer_runtime.retain(|path, _| !affected(path));
        }
        for (path, runtime) in &mut self.peer_runtime {
            if path.peer != peer {
                continue;
            }
            let scoped = self
                .bond_path_configuration
                .get(&path.listener)
                .map(|scoped| &scoped.peer);
            let (recovery, congestion) = self.core.recovery_config();
            let (recovery, congestion) = scoped
                .and_then(|scoped| scoped.recovery.as_ref())
                .or(config.recovery.as_ref())
                .map_or((recovery, congestion), |(recovery, congestion)| {
                    (recovery, *congestion)
                });
            runtime
                .core
                .set_recovery_config(recovery.clone(), congestion);
            runtime.timers.set_config(
                scoped
                    .and_then(|scoped| scoped.session)
                    .or(config.session)
                    .unwrap_or(self.timers.config()),
            );
            runtime.core.set_cname(
                scoped
                    .and_then(|scoped| scoped.cname.as_deref())
                    .or(config.cname.as_deref())
                    .unwrap_or(self.core.cname()),
            );
            runtime.implicit_advanced_ports.dst = advanced_destination_port(
                self.advanced_virtual_destination_port,
                self.advanced_listener_virtual_destination_ports
                    .get(&path.listener),
                scoped
                    .and_then(|scoped| scoped.advanced_virtual_destination_port)
                    .or(config.advanced_virtual_destination_port),
            );
        }
        if config == MainReceiverPeerConfig::default() {
            self.peer_configuration.remove(&peer);
        } else {
            self.peer_configuration.insert(peer, config);
        }
        if has_key_change {
            self.restore_bond_callers(Instant::now());
        }
        if !self.adaptive_bond_flows.is_empty() {
            self.refresh_bonded_buffer(Instant::now());
        }
        Ok(())
    }

    pub fn peer_configuration(&self, peer: SocketAddr) -> Option<&MainReceiverPeerConfig> {
        self.peer_configuration.get(&peer)
    }

    fn open_configured_keyed_peer(&mut self, path: MainReceiverPath) -> io::Result<()> {
        if self.peer_runtime.contains_key(&path) {
            return Ok(());
        }
        let Some(configuration) = receiver_runtime_configuration(
            &self.bond_path_configuration,
            &self.peer_configuration,
            path,
        )
        .filter(|configuration| configuration.psk.is_some()) else {
            return Ok(());
        };
        if self.peer_runtime.len() >= self.max_peers {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "receiver peer runtime limit reached",
            ));
        }
        let ports = allocate_implicit_advanced_ports(
            &mut self.last_advanced_peer_id,
            receiver_caller_matches(&self.bond_path_configuration, self.configured_peer, path),
            advanced_destination_port(
                self.advanced_virtual_destination_port,
                self.advanced_listener_virtual_destination_ports
                    .get(&path.listener),
                configuration.advanced_virtual_destination_port,
            ),
        );
        let scoped = self.bond_path_configuration.get(&path.listener);
        let runtime = MainReceiverPeerRuntime::new(
            &self.core,
            self.timers.config(),
            scoped
                .and_then(|scoped| scoped.srp_authenticator.as_ref())
                .or_else(|| {
                    main_receive_paths::inherits_authenticator(&self.bond_path_configuration, path)
                        .then_some(self.srp.as_ref())
                        .flatten()
                })
                .cloned(),
            scoped.is_none().then(|| self.srp_client.clone()).flatten(),
            Some(&configuration),
        )
        .with_implicit_advanced_ports(ports);
        self.peer_runtime.insert(path, runtime);
        Ok(())
    }

    /// Declares a remote Main or Advanced path whose flows share recovery with the other
    /// declared paths. Configure membership before the first packet from
    /// that address. Higher priority wins NACKs, then the lowest measured RTT.
    pub fn add_bonded_peer(&mut self, peer: SocketAddr, recovery_priority: u32) -> io::Result<()> {
        ensure_same_address_family(self.local_addr()?, peer)?;
        if self.configured_peer.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "bonding requires a receiver listener",
            ));
        }
        if let Some(priority) = self.bonded_peers.get_mut(&peer) {
            *priority = recovery_priority;
        } else {
            if self
                .peer_runtime
                .contains_key(&MainReceiverPath::primary(peer))
                || self.bonded_peers.len() >= self.max_peers
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot add this peer to the receiver bond",
                ));
            }
            self.bonded_peers.insert(peer, recovery_priority);
        }
        Ok(())
    }

    pub fn try_recv_payload(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<(SocketAddr, ReceivedPayload)>> {
        match self.try_recv_event(buf)? {
            Some(MainReceiverEvent::Payload { from, payload }) => Ok(Some((from, payload))),
            _ => Ok(None),
        }
    }

    /// Whether this receiver can merge pairs in the ordered output path.
    pub fn merges_pairs(&self) -> bool {
        self.pair_merge.is_some()
    }

    pub fn set_playout_config(&mut self, playout: Option<ReceiverPlayoutConfig>) {
        self.playout = playout;
    }

    pub fn playout_config(&self) -> Option<ReceiverPlayoutConfig> {
        self.playout
    }

    /// Configure timing for an existing bound media socket. A typed Main or
    /// Advanced bond can share a realtime clock established on an RTC path.
    pub fn set_path_playout_mode(
        &mut self,
        local: SocketAddr,
        mode: rist_core::TimingMode,
    ) -> io::Result<()> {
        let listeners = self.listener_addrs()?;
        if mode == rist_core::TimingMode::Rtc
            && listeners
                .iter()
                .position(|&address| address == local)
                .is_some_and(|listener| self.bond_path_configuration.contains_key(&listener))
        {
            self.mixed_bond_clocks.get_or_insert_with(Default::default);
            self.path_playout_modes.insert(local, mode);
            return Ok(());
        }
        set_path_playout_mode(&mut self.path_playout_modes, &listeners, local, mode)
    }

    /// Timing explicitly selected for a bound media socket.
    pub fn path_playout_mode(&self, local: SocketAddr) -> Option<rist_core::TimingMode> {
        self.path_playout_modes.get(&local).copied()
    }

    /// The effective mode for a packet under a Main or Advanced bond's
    /// shared RTC policy.
    pub fn mixed_bond_playout_mode(&self, input: &WireOrderInput) -> Option<rist_core::TimingMode> {
        use rist_core::TimingMode;
        let clocks = self
            .mixed_bond_clocks
            .as_ref()
            .filter(|_| input.path.bonded)?;
        let path = self.path_playout_mode(input.path.local).unwrap_or_default();
        let flow = if input.advanced_media.is_some() {
            self.receive_flow_id_for_epoch(input.receive_epoch, true)?
        } else {
            input.ssrc
        };
        Some(if path == TimingMode::Arrival {
            TimingMode::Arrival
        } else if clocks.realtime(flow, path) {
            TimingMode::Rtc
        } else {
            TimingMode::Source
        })
    }

    /// Receives one accepted media packet before any pair is merged.
    pub fn try_recv_payload_for_ordering(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<WireOrderInput>> {
        Ok(self.recv_ordering_input(buf, false)?.0)
    }

    /// Process one datagram, including controls and ignored packets.
    /// The boolean reports whether an input was processed.
    pub fn try_recv_payload_for_ordering_with_progress(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<(Option<WireOrderInput>, bool)> {
        self.recv_ordering_input(buf, true)
    }

    fn recv_ordering_input(
        &mut self,
        buf: &mut [u8],
        one_datagram: bool,
    ) -> io::Result<(Option<WireOrderInput>, bool)> {
        self.expire_receive_flows(Instant::now());
        let use_rtc = self
            .playout
            .is_some_and(|config| config.mode == rist_core::TimingMode::Rtc);
        if let Some(mut pending) = self
            .pair_merge
            .as_mut()
            .and_then(ReceiverPairMerge::take_pending_wire)
        {
            let flow_id = if pending.advanced_media.is_some() {
                self.reported_receive_flow_id_for_epoch(pending.receive_epoch, pending.path.bonded)
            } else {
                self.receive_flow_id_for_epoch(pending.receive_epoch, pending.path.bonded)
            };
            if let Some(flow_id) = flow_id {
                pending.logical_flow_id = flow_id;
            }
            if pending.advanced_media.is_some() {
                return Ok((Some(pending), true));
            }
            if let Some(mode) = self.mixed_bond_playout_mode(&pending) {
                pending.sender_report = self
                    .mixed_bond_clocks
                    .as_ref()
                    .and_then(|clocks| clocks.report(pending.ssrc));
                if mode != rist_core::TimingMode::Rtc || pending.sender_report.is_some() {
                    return Ok((Some(pending), true));
                }
            } else {
                if !use_rtc {
                    return Ok((Some(pending), true));
                }
                pending.sender_report = pending.rtp_media.and_then(|media| {
                    let path = pending.pair_merge.map_or_else(
                        || self.path_for_peer(pending.from),
                        |pair| {
                            let source = pair.source();
                            MainReceiverPath {
                                listener: source.listener,
                                peer: source.path.remote,
                            }
                        },
                    );
                    let runtime = if pending.path.bonded {
                        self.peer_runtime.get(&path)
                    } else {
                        self.runtime_for_receive_epoch(path, pending.ssrc, pending.receive_epoch)
                    }?;
                    runtime.core.sender_report_for_flow(media.flow_id)
                });
                if pending.sender_report.is_some() {
                    return Ok((Some(pending), true));
                }
            }
        }
        let mut metadata = WireOrderMetadata::new(use_rtc);
        let (event, progressed) =
            self.try_recv_event_for_output(buf, Some(&mut metadata), one_datagram)?;
        let input = match event {
            Some(MainReceiverEvent::Payload { payload, .. }) => {
                let mut input = metadata.into_input(payload);
                if input.advanced_media.is_some() {
                    if let Some(flow_id) = self
                        .reported_receive_flow_id_for_epoch(input.receive_epoch, input.path.bonded)
                    {
                        input.logical_flow_id = flow_id;
                    }
                }
                Some(input)
            }
            _ => None,
        };
        Ok((input, progressed))
    }

    /// Enable transparent datagram forwarding between Main publishers and
    /// subscribers. Each connection authenticates separately when SRP is
    /// configured. Encrypted media uses a PSK shared by the endpoints.
    pub fn set_reflector(&mut self, enabled: bool) -> io::Result<()> {
        if enabled
            && (self.configured_peer.is_some()
                || self.advanced
                || self.pair_merge.is_some()
                || self.primary_bond_priority.is_some()
                || self.srp_client.is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "reflector requires a Main listener without pair merge",
            ));
        }
        self.reflector = enabled;
        Ok(())
    }

    pub fn set_merge_mode(&mut self, mode: MergeMode, hold: Duration) -> io::Result<()> {
        if mode != MergeMode::Off && self.reflector {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "merge mode requires a receiver without reflection",
            ));
        }
        self.pair_merge = ReceiverPairMerge::new(mode, hold);
        Ok(())
    }

    pub fn try_recv_event(&mut self, buf: &mut [u8]) -> io::Result<Option<MainReceiverEvent>> {
        Ok(self.try_recv_event_for_output(buf, None, false)?.0)
    }

    fn try_recv_event_for_output(
        &mut self,
        buf: &mut [u8],
        mut wire_pair: Option<&mut WireOrderMetadata>,
        one_datagram: bool,
    ) -> io::Result<(Option<MainReceiverEvent>, bool)> {
        self.expire_receive_flows(Instant::now());
        let ordered = wire_pair.is_some();
        while let Some((path, len)) = self.recv_from_listener(buf)? {
            let datagram = &buf[..len];
            let output = wire_pair
                .as_deref_mut()
                .map_or(PairOutput::Arrival, PairOutput::Wire);
            let event = self.handle_datagram_for_output(path, datagram, output)?;
            if self.reflector && !self.advanced && self.srp_client.is_none() {
                if let Some(event) = event.as_ref() {
                    self.reflect_datagram(path.peer, datagram, event)?;
                }
            }
            let deliver = if ordered {
                matches!(event, Some(MainReceiverEvent::Payload { .. }))
            } else {
                event.is_some()
            };
            if deliver {
                return Ok((event, true));
            }
            if one_datagram {
                return Ok((None, true));
            }
        }
        if ordered {
            return Ok((None, false));
        }
        let event = self
            .pair_merge
            .as_mut()
            .and_then(|merge| merge.release_expired(Instant::now()))
            .map(|(from, payload)| MainReceiverEvent::Payload { from, payload });
        let progressed = event.is_some();
        Ok((event, progressed))
    }

    #[cfg(test)]
    fn handle_receiver_datagram(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
    ) -> io::Result<Option<MainReceiverEvent>> {
        self.handle_datagram_for_output(
            MainReceiverPath::primary(from),
            datagram,
            PairOutput::Arrival,
        )
    }

    fn handle_datagram_for_output(
        &mut self,
        path: MainReceiverPath,
        datagram: &[u8],
        output: PairOutput<'_>,
    ) -> io::Result<Option<MainReceiverEvent>> {
        if receiver_caller_remote(
            &self.bond_path_configuration,
            self.configured_peer,
            path.listener,
        )
        .is_some_and(|peer| peer != path.peer)
        {
            return Ok(None);
        }
        if self.advanced && AdvancedPacket::looks_like(datagram) {
            let packet = AdvancedPacket::decode(datagram).map_err(core_to_io_error)?;
            return self.handle_advanced_receiver(path, packet, output);
        }
        self.handle_main_datagram_for_output(path, datagram, output, None)
    }

    fn handle_main_datagram_for_output(
        &mut self,
        path: MainReceiverPath,
        datagram: &[u8],
        output: PairOutput<'_>,
        advanced_outer: Option<AdvancedHeader>,
    ) -> io::Result<Option<MainReceiverEvent>> {
        let mut decrypt_scratch = std::mem::take(&mut self.decrypt_scratch);
        let result = self.handle_main_datagram_with_scratch(
            path,
            datagram,
            output,
            advanced_outer,
            &mut decrypt_scratch,
        );
        self.decrypt_scratch = decrypt_scratch;
        result
    }

    fn handle_main_datagram_with_scratch(
        &mut self,
        path: MainReceiverPath,
        datagram: &[u8],
        mut output: PairOutput<'_>,
        advanced_outer: Option<AdvancedHeader>,
        decrypt_scratch: &mut Vec<u8>,
    ) -> io::Result<Option<MainReceiverEvent>> {
        let from = path.peer;
        let configured =
            receiver_caller_matches(&self.bond_path_configuration, self.configured_peer, path);
        // With a key, a clear packet (other than EAPOL) is dropped and
        // counted before any session is made for its source.
        if self.bond_path_configuration.contains_key(&path.listener)
            && self.peer_runtime.contains_key(&path)
        {
            self.peer_runtime
                .get_mut(&path)
                .expect("runtime exists")
                .core
                .screen_clear_datagram(datagram)
                .map_err(core_to_io_error)?;
        } else if let Some(key) = self
            .bond_path_configuration
            .get_mut(&path.listener)
            .and_then(|configuration| configuration.peer.psk.as_mut())
            .or_else(|| {
                self.peer_configuration
                    .get_mut(&from)
                    .and_then(|config| config.psk.as_mut())
            })
        {
            rist_core::packet::gre::screen_clear_datagram(datagram, key)
                .map_err(core_to_io_error)?;
        } else {
            self.core
                .screen_clear_datagram(datagram)
                .map_err(core_to_io_error)?;
        }
        let bonded = self.receive_bond_priority(path).is_some();
        let peers = self.peer_runtime.len();
        let socket =
            main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener);
        let mut source = PairSource {
            path: WireReceivePath {
                local: socket.bound_local,
                remote: from,
                bonded,
            },
            listener: path.listener,
            receive_epoch: 0,
            peer_id: None,
        };
        let path_mode = self
            .path_playout_modes
            .get(&source.path.local)
            .copied()
            .unwrap_or_default();
        let timing_capacity = self.max_peers.saturating_mul(self.core.max_flows());
        let runtime = match self.peer_runtime.entry(path) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                if peers >= self.max_peers {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        format!("RIST Main receiver peer capacity is {}", self.max_peers),
                    ));
                }
                let configuration = receiver_runtime_configuration(
                    &self.bond_path_configuration,
                    &self.peer_configuration,
                    path,
                );
                let scoped = self.bond_path_configuration.get(&path.listener);
                let authenticator = scoped
                    .and_then(|configuration| configuration.srp_authenticator.as_ref())
                    .or_else(|| {
                        main_receive_paths::inherits_authenticator(
                            &self.bond_path_configuration,
                            path,
                        )
                        .then_some(self.srp.as_ref())
                        .flatten()
                    })
                    .cloned();
                let ports = allocate_implicit_advanced_ports(
                    &mut self.last_advanced_peer_id,
                    configured,
                    advanced_destination_port(
                        self.advanced_virtual_destination_port,
                        self.advanced_listener_virtual_destination_ports
                            .get(&path.listener),
                        configuration
                            .as_ref()
                            .and_then(|config| config.advanced_virtual_destination_port),
                    ),
                );
                entry.insert(
                    MainReceiverPeerRuntime::new(
                        &self.core,
                        self.timers.config(),
                        authenticator,
                        scoped.is_none().then(|| self.srp_client.clone()).flatten(),
                        configuration.as_ref(),
                    )
                    .with_implicit_advanced_ports(ports),
                )
            }
        };
        source.peer_id = Some(runtime.peer_id);
        // Data path: a clear reduced data packet is parsed in place, so its
        // payload is copied once, into the `ReceivedPayload`. Never with a
        // key: then every packet is decrypted and checked below.
        if let Some(packet) = (!runtime.core.has_rx_key())
            .then(|| ReducedPacket::decode(datagram).ok())
            .flatten()
        {
            if !looks_like_rtcp(packet.payload) && receiver_runtime_authenticated(runtime) {
                let ports = VirtualPorts {
                    src: packet.reduced.src_port,
                    dst: packet.reduced.dst_port,
                };
                if !output.capture_rtp_with_clock(
                    source,
                    Some(ports),
                    packet.payload,
                    |flow, rtc| {
                        main_receive_clock::packet_report(
                            self.mixed_bond_clocks.as_ref().filter(|_| bonded),
                            path_mode,
                            flow,
                            rtc,
                            &runtime.core,
                        )
                    },
                )? {
                    return Ok(None);
                }
                let now = Instant::now();
                let Some(MainReceivedMedia {
                    flow_id,
                    payload,
                    epoch,
                    discontinuity,
                    new_leg,
                    switched_framing,
                }) = runtime.accept_main_media(
                    packet.reduced,
                    packet.payload,
                    now,
                    bonded.then_some(&mut self.core),
                    &mut self.receive_epochs,
                    self.advanced,
                )?
                else {
                    return Ok(None);
                };
                source.receive_epoch = epoch;
                output.set_receive_source(source);
                self.last_peer = Some(path);
                runtime.timers.observe_peer_activity(now);
                let pair_split_advertised = runtime.pair_split_advertised;
                if switched_framing {
                    self.retire_unused_receive_epochs(now, false);
                }
                if bonded && new_leg {
                    if let Some(clocks) = self
                        .mixed_bond_clocks
                        .as_mut()
                        .filter(|_| path_mode != rist_core::TimingMode::Rtc)
                    {
                        clocks.observe_source_media(flow_id, now, timing_capacity);
                    }
                    self.note_configured_bond_window(path, flow_id, now);
                }
                if self.advanced && new_leg {
                    self.receive_epochs
                        .revoke_provisional_for_main_flow(path, flow_id, bonded);
                }
                if discontinuity {
                    self.retained_main_discontinuity(path, flow_id, epoch, bonded);
                    output.set_sequence_discontinuity();
                }
                return reduced_payload_event(
                    &mut self.pair_merge,
                    source,
                    ports,
                    packet.payload,
                    payload,
                    pair_split_advertised,
                    output,
                );
            }
        }
        let decoded = runtime
            .core
            .decode_datagram_into(datagram, decrypt_scratch)
            .map_err(core_to_io_error)?;
        let now = Instant::now();
        let packet = match decoded {
            DecodedMainPacket::Reduced(packet) => {
                if !receiver_runtime_authenticated(runtime) {
                    return Ok(Some(MainReceiverEvent::Unhandled {
                        from,
                        packet: MainPacket::Reduced(packet.into_owned()),
                    }));
                }
                if looks_like_rtcp(packet.payload) {
                    return self.handle_receiver_rtcp(
                        path,
                        packet.reduced,
                        packet.payload,
                        advanced_outer,
                        now,
                    );
                }
                let ports = VirtualPorts {
                    src: packet.reduced.src_port,
                    dst: packet.reduced.dst_port,
                };
                if !output.capture_rtp_with_clock(
                    source,
                    Some(ports),
                    packet.payload,
                    |flow, rtc| {
                        main_receive_clock::packet_report(
                            self.mixed_bond_clocks.as_ref().filter(|_| bonded),
                            path_mode,
                            flow,
                            rtc,
                            &runtime.core,
                        )
                    },
                )? {
                    return Ok(None);
                }
                let Some(MainReceivedMedia {
                    flow_id,
                    payload,
                    epoch,
                    discontinuity,
                    new_leg,
                    switched_framing,
                }) = runtime.accept_main_media(
                    packet.reduced,
                    packet.payload,
                    now,
                    bonded.then_some(&mut self.core),
                    &mut self.receive_epochs,
                    self.advanced,
                )?
                else {
                    return Ok(None);
                };
                source.receive_epoch = epoch;
                output.set_receive_source(source);
                self.last_peer = Some(path);
                runtime.timers.observe_peer_activity(now);
                let refresh_buffer = runtime.activate_pending_buffer_offer(now) && bonded;
                let pair_split_advertised = runtime.pair_split_advertised;
                if switched_framing {
                    self.retire_unused_receive_epochs(now, false);
                }
                if bonded && new_leg {
                    if let Some(clocks) = self
                        .mixed_bond_clocks
                        .as_mut()
                        .filter(|_| path_mode != rist_core::TimingMode::Rtc)
                    {
                        clocks.observe_source_media(flow_id, now, timing_capacity);
                    }
                    self.note_configured_bond_window(path, flow_id, now);
                }
                if self.advanced && new_leg {
                    self.receive_epochs
                        .revoke_provisional_for_main_flow(path, flow_id, bonded);
                }
                if discontinuity {
                    self.retained_main_discontinuity(path, flow_id, epoch, bonded);
                    output.set_sequence_discontinuity();
                }
                if refresh_buffer {
                    self.refresh_bonded_buffer(now);
                }
                return reduced_payload_event(
                    &mut self.pair_merge,
                    source,
                    ports,
                    packet.payload,
                    payload,
                    pair_split_advertised,
                    output,
                );
            }
            DecodedMainPacket::Other(packet) => packet,
        };
        let mut completed_authentication = false;
        let mut refresh_buffer = false;
        let event = match packet {
            MainPacket::Eapol(eapol) => {
                let authenticated_before = receiver_runtime_authenticated(runtime);
                let proved_before = runtime.srp.as_ref().map_or(
                    authenticated_before,
                    EapSrpAuthenticatorSession::proof_complete,
                );
                let (response, accepted) =
                    handle_receiver_runtime_eapol(runtime, &eapol.frame, self.advanced)?;
                let authenticated_after = receiver_runtime_authenticated(runtime);
                let proved_after = runtime.srp.as_ref().map_or(
                    authenticated_after,
                    EapSrpAuthenticatorSession::proof_complete,
                );
                completed_authentication = !authenticated_before && authenticated_after;
                if completed_authentication {
                    if let Some(startup) = &mut runtime.caller_startup {
                        startup.authenticated(now);
                    }
                }
                if self.reflector && !(authenticated_before && authenticated_after) {
                    runtime.reflector_role = None;
                }
                if self.advanced && accepted {
                    runtime.install_advanced_srp_keys()?;
                }
                let request = if self.advanced && !proved_before && proved_after {
                    runtime.request_advanced_srp_passphrase()?
                } else {
                    None
                };
                for response in response.into_iter().chain(request) {
                    let packet = runtime
                        .core
                        .build_eapol(&response)
                        .map_err(core_to_io_error)?;
                    socket.send_packet_to(from, &packet.bytes)?;
                }
                if accepted {
                    runtime.timers.observe_peer_activity(now);
                    // EAPOL is clear, so with a key any host can send it:
                    // it makes its source the peer only once the source
                    // completed SRP or its data or RTCP passed the checks.
                    if configured
                        || !runtime.core.has_rx_key()
                        || receiver_runtime_authenticated(runtime)
                        || runtime.core.rx_peer_proven()
                    {
                        self.last_peer = Some(path);
                    }
                }
                MainReceiverEvent::Eapol {
                    from,
                    frame: eapol.frame,
                }
            }
            packet if !receiver_runtime_authenticated(runtime) => {
                return Ok(Some(MainReceiverEvent::Unhandled { from, packet }));
            }
            MainPacket::Reduced(_) => {
                unreachable!("reduced packets return via DecodedMainPacket::Reduced")
            }
            // With a key, these pass with a weak verdict that a host with
            // no key gets every time: they make a source the peer (the one
            // feedback and keepalives go to) and count as its activity only
            // once its data or RTCP has proven it holds the passphrase. A
            // configured peer's address is fixed already.
            MainPacket::Keepalive(packet) => {
                if configured
                    || runtime.core.rx_peer_proven()
                    || (self.advanced && advanced_receiver_peer_established(runtime))
                {
                    runtime.pair_split_advertised = packet.keepalive.pair_split_enabled();
                    self.last_peer = Some(path);
                    runtime.timers.observe_peer_activity(now);
                    if self.advanced && runtime.advanced.observe_main(&packet.keepalive.json) {
                        let reply = runtime.core.build_keepalive(advanced_main_keepalive(
                            GreKeepalive::librist_default([0; 6]),
                        ));
                        socket.send_packet_to(from, &reply.bytes)?;
                    }
                }
                MainReceiverEvent::Keepalive { from, packet }
            }
            MainPacket::BufferNegotiation(packet) => {
                if receiver_runtime_proven(runtime, configured) {
                    self.last_peer = Some(path);
                    runtime.timers.observe_peer_activity(now);
                }
                let max_ms = packet.negotiation.sender_max_buffer_ms;
                if packet.negotiation.protocol_type == 0 && max_ms > 0 && !self.reflector {
                    if runtime.core.buffer_offer_proven(packet.gre.key) {
                        refresh_buffer = runtime.accept_buffer_offer(max_ms, now) && bonded;
                    } else if let Some(nonce) = packet.gre.key {
                        runtime.pending_buffer_offer = Some((nonce, max_ms));
                    }
                }
                MainReceiverEvent::BufferNegotiation { from, packet }
            }
            MainPacket::Oob(packet) => {
                if configured || runtime.core.rx_peer_proven() {
                    self.last_peer = Some(path);
                    runtime.timers.observe_peer_activity(now);
                }
                MainReceiverEvent::Oob { from, packet }
            }
            packet => MainReceiverEvent::Unhandled { from, packet },
        };
        if completed_authentication
            && self.reassociate_authenticated_peer(path, now)
            && self.advanced
        {
            if let Some(runtime) = self.peer_runtime.get_mut(&path) {
                runtime.install_advanced_srp_keys()?;
            }
        }
        if refresh_buffer {
            self.refresh_bonded_buffer(now);
        }
        Ok(Some(event))
    }

    fn handle_receiver_rtcp(
        &mut self,
        path: MainReceiverPath,
        reduced: ReducedHeader,
        rtcp: &[u8],
        advanced_outer: Option<AdvancedHeader>,
        now: Instant,
    ) -> io::Result<Option<MainReceiverEvent>> {
        let bonded = self.receive_bond_priority(path).is_some();
        let live_outer = advanced_outer.filter(|header| !header.retransmit);
        let runtime = self
            .peer_runtime
            .get_mut(&path)
            .expect("RTCP comes from a decoded peer");
        let mut declared_type8 = None;
        if let Some(outer) = live_outer.filter(|_| advanced_receiver_peer_established(runtime)) {
            if let Some(logical) = type8_logical_flow(rtcp) {
                let wire = outer.ssrc & !1;
                if runtime.advanced.observe_type8_binding(
                    wire,
                    logical,
                    now,
                    runtime.core.max_flows(),
                ) {
                    // Authenticate and parse the compound before relabeling,
                    // but do so before RTCP needs a destination tracker slot.
                    self.promote_type8_flow(path, wire, logical, bonded, now);
                    declared_type8 = Some((outer, logical));
                }
            }
        }

        let now_ntp = ntp_now();
        let runtime = self
            .peer_runtime
            .get_mut(&path)
            .expect("a Type 8 promotion retains its peer");
        let (responses, report) = runtime
            .core
            .handle_reduced_rtcp_with_report(reduced, rtcp, now_ntp)
            .map_err(core_to_io_error)?;
        if let Some(report) = report.filter(|_| {
            (advanced_outer.is_none() || live_outer.is_some())
                && receiver_runtime_proven(
                    runtime,
                    receiver_caller_matches(
                        &self.bond_path_configuration,
                        self.configured_peer,
                        path,
                    ),
                )
        }) {
            runtime.observe_flow_report(&mut self.receive_epochs, report.ssrc, live_outer, now);
            if self.advanced
                && advanced_outer.is_none()
                && advanced_receiver_peer_established(runtime)
            {
                runtime.advanced.observe_bare_report_for_direct(rtcp, now);
            }
        }
        if let (Some(outer), Some(report)) = (live_outer, report) {
            if advanced_receiver_peer_established(runtime) {
                runtime.advanced.observe_capture_report(
                    outer,
                    report,
                    now,
                    now_ntp,
                    runtime.core.recovery_config().0.length_max,
                    runtime.core.max_flows(),
                );
            }
        }
        let socket =
            main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener);
        if let Some(clocks) = self.mixed_bond_clocks.as_mut().filter(|_| bonded) {
            if receiver_runtime_proven(
                runtime,
                receiver_caller_matches(&self.bond_path_configuration, self.configured_peer, path),
            ) {
                let mode = self
                    .path_playout_modes
                    .get(&socket.bound_local)
                    .copied()
                    .unwrap_or_default();
                let capacity = self.max_peers.saturating_mul(self.core.max_flows());
                let wrapped = declared_type8.map(|(outer, logical_flow_id)| {
                    main_receive_clock::AdvancedBondReport {
                        outer,
                        logical_flow_id,
                        arrived_ntp: now_ntp,
                        buffer: runtime.core.recovery_config().0.length_max,
                    }
                });
                clocks.observe_control(
                    path,
                    mode,
                    rtcp,
                    (capacity, self.timers.config().session_timeout),
                    |flow| self.receive_epochs.contains_bonded_flow(flow),
                    (now, wrapped),
                );
            }
        }
        for response in &responses {
            socket.send_packet_to(path.peer, &response.bytes)?;
        }
        self.last_peer = Some(path);
        runtime.timers.observe_peer_activity(now);
        if runtime.activate_pending_buffer_offer(now) && bonded {
            self.refresh_bonded_buffer(now);
        }
        Ok(Some(MainReceiverEvent::Rtcp {
            from: path.peer,
            responses,
        }))
    }

    fn retained_main_discontinuity(
        &mut self,
        path: MainReceiverPath,
        flow_id: u32,
        epoch: u64,
        bonded: bool,
    ) {
        if let Some(merge) = &mut self.pair_merge {
            merge.discard_rtp_flow(epoch);
        }
        if bonded {
            for (&other, runtime) in &mut self.peer_runtime {
                if other != path
                    && runtime
                        .receive_flows
                        .get(&flow_id)
                        .is_some_and(|flow| flow.bonded && flow.epoch == epoch)
                {
                    runtime.core.reset_retained_main_sequence(flow_id);
                }
            }
        }
    }

    fn reflect_datagram(
        &mut self,
        from: SocketAddr,
        datagram: &[u8],
        event: &MainReceiverEvent,
    ) -> io::Result<()> {
        let path = MainReceiverPath::primary(from);
        let Some(runtime) = self.peer_runtime.get_mut(&path) else {
            return Ok(());
        };
        if !reflector_peer_ready(runtime) {
            return Ok(());
        }
        let previous = runtime.reflector_role;
        // A new SRP session or migrated address must present protected
        // data or RTCP before a keepalive can register it for forwarding.
        if previous.is_none()
            && runtime.core.has_rx_key()
            && !matches!(
                event,
                MainReceiverEvent::Payload { .. } | MainReceiverEvent::Rtcp { .. }
            )
        {
            return Ok(());
        }
        let (role, send_raw) = match event {
            MainReceiverEvent::BufferNegotiation { packet, .. } => {
                let buffer_ms = packet.negotiation.sender_max_buffer_ms;
                let role = if buffer_ms == 0 {
                    ReflectorRole::Subscriber
                } else {
                    ReflectorRole::Publisher { buffer_ms }
                };
                (role, false)
            }
            MainReceiverEvent::Payload { .. } => {
                let role = match previous {
                    Some(role @ ReflectorRole::Publisher { .. }) => role,
                    _ => ReflectorRole::Publisher { buffer_ms: 0 },
                };
                (role, true)
            }
            MainReceiverEvent::Keepalive { .. } | MainReceiverEvent::Rtcp { .. } => {
                (previous.unwrap_or(ReflectorRole::Subscriber), true)
            }
            _ => return Ok(()),
        };
        runtime.reflector_role = Some(role);
        let now = Instant::now();
        runtime.timers.observe_peer_activity(now);
        if previous.is_none() {
            let keepalive = runtime
                .core
                .build_keepalive(GreKeepalive::librist_default([0; 6]));
            Self::send_reflected(&mut self.socket, from, &keepalive.bytes)?;
        }
        let mut publisher_buffer = 0;
        for (&destination_path, destination) in &mut self.peer_runtime {
            let address = destination_path.peer;
            if destination_path == path
                || destination.timers.is_timed_out(now)
                || !reflector_peer_ready(destination)
            {
                continue;
            }
            let Some(destination_role) = destination.reflector_role else {
                continue;
            };
            match (role, destination_role) {
                (ReflectorRole::Publisher { buffer_ms }, ReflectorRole::Subscriber) => {
                    if buffer_ms != 0 && previous != Some(role) {
                        let advertisement = destination
                            .core
                            .build_buffer_negotiation(BufferNegotiation::session(buffer_ms, 0));
                        Self::send_reflected(&mut self.socket, address, &advertisement.bytes)?;
                    }
                }
                (ReflectorRole::Subscriber, ReflectorRole::Publisher { buffer_ms }) => {
                    publisher_buffer = publisher_buffer.max(buffer_ms);
                }
                _ => continue,
            }
            if send_raw {
                Self::send_reflected(&mut self.socket, address, datagram)?;
            }
        }
        if role == ReflectorRole::Subscriber && previous != Some(role) && publisher_buffer != 0 {
            let runtime = self
                .peer_runtime
                .get_mut(&path)
                .expect("source was checked");
            let advertisement = runtime
                .core
                .build_buffer_negotiation(BufferNegotiation::session(publisher_buffer, 0));
            Self::send_reflected(&mut self.socket, from, &advertisement.bytes)?;
        }
        Ok(())
    }

    fn send_reflected(socket: &mut RtpUdpSocket, peer: SocketAddr, bytes: &[u8]) -> io::Result<()> {
        match socket.send_packet_to(peer, bytes) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub fn try_recv_and_dispatch(
        &mut self,
        buf: &mut [u8],
        queues: &mut MainReceiverEventQueues,
    ) -> io::Result<Option<MainEventQueue>> {
        let Some(event) = self.try_recv_event(buf)? else {
            return Ok(None);
        };
        queues.push(event).map(Some).map_err(queue_full_to_io)
    }

    pub fn set_recovery_config(
        &mut self,
        recovery: RecoveryConfig,
        congestion_control: CongestionControlMode,
    ) {
        self.core
            .set_recovery_config(recovery.clone(), congestion_control);
        if let Some(core) = &mut self.direct_bond_core {
            core.set_recovery_config(recovery.clone(), congestion_control);
        }
        let now = Instant::now();
        for (&cohort, &window) in &self.configured_bond_windows {
            let core = match cohort.framing {
                MainReceiveFraming::Main => &mut self.core,
                MainReceiveFraming::Direct => self
                    .direct_bond_core
                    .as_mut()
                    .expect("Direct bond has recovery state"),
            };
            core.set_bonded_flow_buffer(cohort.flow_id, Some(window), now);
        }
        for (&path, runtime) in &mut self.peer_runtime {
            if !either_path_configuration(
                &self.bond_path_configuration,
                &self.peer_configuration,
                path,
            )
            .any(|config| config.recovery.is_some())
            {
                runtime
                    .core
                    .set_recovery_config(recovery.clone(), congestion_control);
            }
        }
        if !self.adaptive_bond_flows.is_empty() {
            self.refresh_bonded_buffer(now);
        }
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        self.core.set_recovery_tuning(tuning);
        if let Some(core) = &mut self.direct_bond_core {
            core.set_recovery_tuning(tuning);
        }
        for runtime in self.peer_runtime.values_mut() {
            runtime.core.set_recovery_tuning(tuning);
        }
    }

    /// Current receive feedback and startup recovery policy.
    pub fn recovery_tuning(&self) -> RecoveryTuning {
        self.core.recovery_tuning()
    }

    /// The earliest instant at which [`Self::poll_all_rtcp_and_send`] (or,
    /// for the last peer, [`Self::poll_rtcp_and_send`]) or a peer's
    /// keepalive has something to send, or a media flow may expire.
    /// `None`: nothing scheduled; wait for data. It can be early, never late.
    pub fn next_timeout(&self) -> Option<Instant> {
        if self.peer_runtime.is_empty() {
            return [self.core.next_poll_at(), self.timers.next_keepalive_at()]
                .into_iter()
                .flatten()
                .min();
        }
        let bonded_nack = self.core.next_bonded_nack_at().into_iter().chain(
            self.direct_bond_core
                .as_deref()
                .and_then(MainReceiverCore::next_bonded_nack_at),
        );
        self.peer_runtime
            .iter()
            .flat_map(|(&path, runtime)| {
                // A session that is not a peer is sent no RTCP, so its
                // report timer would stay due.
                let authenticated = receiver_runtime_authenticated(runtime);
                let rtcp = (authenticated
                    && receiver_runtime_proven(
                        runtime,
                        receiver_caller_matches(
                            &self.bond_path_configuration,
                            self.configured_peer,
                            path,
                        ),
                    ))
                .then(|| runtime.core.next_poll_at())
                .flatten();
                let keepalive = authenticated
                    .then(|| runtime.timers.next_keepalive_at())
                    .flatten();
                let caller = runtime
                    .caller_startup
                    .as_ref()
                    .map(|startup| startup.next_probe);
                let reauth = runtime
                    .srp
                    .as_ref()
                    .and_then(EapSrpAuthenticatorSession::next_reauthentication_at);
                [rtcp, keepalive, caller, reauth]
            })
            .flatten()
            .chain(bonded_nack)
            .chain(self.next_receive_flow_expiry())
            .chain(
                self.pair_merge
                    .as_ref()
                    .and_then(ReceiverPairMerge::next_timeout),
            )
            .min()
    }

    /// Poll application verifiers on their exact receive paths.
    pub fn poll_srp_reauthentication(&mut self, now: Instant) -> io::Result<usize> {
        let mut sent = 0;
        for (&path, runtime) in &mut self.peer_runtime {
            let Some(session) = &mut runtime.srp else {
                continue;
            };
            let Some(frame) = session
                .poll_reauthentication(now)
                .map_err(core_to_io_error)?
            else {
                continue;
            };
            let packet = runtime.core.build_eapol(&frame).map_err(core_to_io_error)?;
            main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener)
                .send_packet_to(path.peer, &packet.bytes)?;
            sent += 1;
        }
        Ok(sent)
    }

    /// [`Self::poll_rtcp_and_send`] for every authenticated peer, not only
    /// the last one heard from, so two contributors on one port both get
    /// NACKs. With a receive key, a session whose data or RTCP never passed
    /// the checks is not a peer and is sent nothing. Returns the number of
    /// RTCP packets sent. On a send error the rest of that peer's batch
    /// stays due; the error is returned when nothing went out.
    pub fn poll_all_rtcp_and_send(&mut self, now: Instant, now_ntp: u64) -> io::Result<usize> {
        self.poll_all_rtcp(now, now_ntp, |_, _| {})
    }

    fn poll_all_rtcp(
        &mut self,
        now: Instant,
        now_ntp: u64,
        mut observe: impl FnMut(SocketAddr, MainReceiverFeedback),
    ) -> io::Result<usize> {
        self.expire_receive_flows(now);
        self.poll_srp_reauthentication(now)?;
        let configured_peer = self.configured_peer;
        let (mut sent, mut error) = match self.poll_bond_callers(now) {
            Ok(sent) => (sent, None),
            Err(error) => (0, Some(error)),
        };
        let mut adapt = false;
        for (&path, runtime) in self.peer_runtime.iter_mut() {
            let peer = path.peer;
            if !receiver_runtime_authenticated(runtime)
                || !receiver_runtime_proven(
                    runtime,
                    receiver_caller_matches(&self.bond_path_configuration, configured_peer, path),
                )
            {
                continue;
            }
            let socket =
                main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener);
            let advanced = &mut runtime.advanced;
            sent += advanced.poll_feedback(
                &mut runtime.core,
                Some(&runtime.receive_flows),
                now,
                now_ntp,
                socket.ssrc,
                |packet| match socket.send_packet_to(peer, &packet.bytes) {
                    Ok(_) => {
                        observe(peer, packet);
                        true
                    }
                    Err(err) => {
                        error = Some(err);
                        false
                    }
                },
            );
            let bonded = path.listener != 0
                || self.primary_bond_priority.is_some()
                || self.bonded_peers.contains_key(&peer);
            adapt |= bonded
                && runtime
                    .core
                    .next_buffer_adjustment()
                    .is_some_and(|at| at <= now);
            let admitted_flows = &runtime.receive_flows;
            runtime.core.poll_buffer_negotiation_for_flows(
                now,
                self.recovery_rtt_multiplier,
                |flow_id| {
                    if !bonded {
                        return None;
                    }
                    match admitted_flows.get(&flow_id).map(|flow| flow.framing) {
                        Some(MainReceiveFraming::Direct) => {
                            self.direct_bond_core.as_deref()?.stats_for_flow(flow_id)
                        }
                        _ => self.core.stats_for_flow(flow_id),
                    }
                },
                |packet| match socket.send_packet_to(peer, &packet.bytes) {
                    Ok(_) => true,
                    Err(err) => {
                        error = Some(err);
                        false
                    }
                },
            );
        }
        if adapt {
            self.refresh_bonded_buffer(now);
        }
        sent += self.send_bonded_nacks(now, now_ntp, observe, &mut error);
        match error {
            Some(error) if sent == 0 => Err(error),
            _ => Ok(sent),
        }
    }

    fn bonded_recovery_peer(&self, flow_id: u32, now: Instant) -> Option<MainReceiverPath> {
        let main = MainReceiveCohort::main(flow_id);
        let direct = MainReceiveCohort::direct(flow_id);
        let cohorts = &self.receive_epochs.bonded_flows;
        let cohort = match (cohorts.get(&main), cohorts.get(&direct)) {
            (None, Some(_)) => direct,
            (Some(first), Some(second)) if second < first => direct,
            _ => main,
        };
        self.bonded_recovery_peer_for(cohort, now)
    }

    fn bonded_recovery_peer_for(
        &self,
        cohort: MainReceiveCohort,
        now: Instant,
    ) -> Option<MainReceiverPath> {
        struct Candidate {
            path: MainReceiverPath,
            priority: u32,
            rtt: rist_core::RttEstimator,
            activity: Option<Instant>,
            media_interval: Option<Duration>,
            timed_out: bool,
        }

        let flow_id = cohort.flow_id;
        let direct_wire = match cohort.framing {
            MainReceiveFraming::Main => None,
            MainReceiveFraming::Direct => Some(self.advanced_bond_clocks.direct_wire(flow_id)?),
        };
        let candidates = self.peer_runtime.iter().filter_map(|(&path, runtime)| {
            let priority = self.receive_bond_priority(path)?;
            if !receiver_runtime_authenticated(runtime) || !receiver_runtime_proven(runtime, false)
            {
                return None;
            }
            if runtime
                .receive_flows
                .get(&flow_id)
                .is_some_and(|flow| flow.framing != cohort.framing)
            {
                return None;
            }
            if direct_wire.is_some_and(|wire| runtime.advanced.direct_wire(flow_id) != Some(wire)) {
                return None;
            }
            Some(Candidate {
                path,
                priority,
                rtt: runtime.core.path_rtt_for_flow(flow_id)?,
                activity: runtime.timers.last_peer_activity(),
                media_interval: runtime.core.bonded_path_media_interval(flow_id),
                timed_out: runtime.timers.is_timed_out(now),
            })
        });
        let rank = |leg: &Candidate| {
            (
                leg.timed_out,
                std::cmp::Reverse(leg.priority),
                leg.rtt.last_micros().unwrap_or(u64::MAX),
                leg.path,
            )
        };
        let preferred = candidates.clone().min_by_key(rank)?;
        if preferred.timed_out {
            return Some(preferred.path);
        }
        let (Some(activity), Some(rtt), Some(media_interval)) = (
            preferred.activity,
            preferred.rtt.for_renack(),
            preferred.media_interval,
        ) else {
            return Some(preferred.path);
        };

        // A second path has to make progress past the preferred leg by
        // both a measured RTT margin and more than its normal media gap.
        // This leaves sparse or unmeasured paths on configured priority.
        let silence = (rtt.saturating_mul(7) / 4)
            .max(media_interval.saturating_mul(2))
            .max(Duration::from_millis(2));
        if now.saturating_duration_since(activity) <= silence {
            return Some(preferred.path);
        }
        let budget = self
            .bonded_core_for_framing(cohort.framing)?
            .bonded_nack_time_left(flow_id, now)
            .unwrap_or_default();
        candidates
            .filter(|leg| {
                let (Some(progress), Some(rtt)) = (leg.activity, leg.rtt.for_renack()) else {
                    return false;
                };
                !leg.timed_out
                    && rtt <= budget
                    && progress.saturating_duration_since(activity) > silence
                    && now.saturating_duration_since(progress) <= rtt.max(Duration::from_millis(2))
            })
            .min_by_key(rank)
            .map_or(Some(preferred.path), |leg| Some(leg.path))
    }

    fn send_bonded_nacks(
        &mut self,
        now: Instant,
        now_ntp: u64,
        mut observe: impl FnMut(SocketAddr, MainReceiverFeedback),
        error: &mut Option<io::Error>,
    ) -> usize {
        let mut sent = 0;
        for framing in [MainReceiveFraming::Main, MainReceiveFraming::Direct] {
            let Some(flow_count) = self.bonded_core_for_framing(framing).and_then(|core| {
                core.next_bonded_nack_at()
                    .filter(|&at| at <= now)
                    .map(|_| core.flow_count())
            }) else {
                continue;
            };
            for index in 0..flow_count {
                let Some(flow_id) = self
                    .bonded_core_for_framing(framing)
                    .and_then(|core| core.bonded_flow_id(index))
                else {
                    continue;
                };
                let cohort = MainReceiveCohort::new(flow_id, framing);
                let Some(path) = self.bonded_recovery_peer_for(cohort, now) else {
                    continue;
                };
                let runtime = self
                    .peer_runtime
                    .get_mut(&path)
                    .expect("selected peer exists");
                let socket = main_receiver_socket(
                    &mut self.socket,
                    &mut self.bonded_listeners,
                    path.listener,
                );
                let ssrc = socket.ssrc;
                let send = |packet: MainReceiverFeedback| match socket
                    .send_packet_to(path.peer, &packet.bytes)
                {
                    Ok(_) => {
                        observe(path.peer, packet);
                        true
                    }
                    Err(err) => {
                        *error = Some(err);
                        false
                    }
                };
                sent += match framing {
                    MainReceiveFraming::Main => self.core.poll_bonded_nacks_for_flow(
                        flow_id,
                        now,
                        now_ntp,
                        &mut runtime.core,
                        send,
                    ),
                    MainReceiveFraming::Direct => {
                        let wire = self
                            .advanced_bond_clocks
                            .direct_wire(flow_id)
                            .expect("selected Direct path has a wire SSRC");
                        self.direct_bond_core
                            .as_mut()
                            .expect("Direct bond has recovery state")
                            .poll_bonded_advanced_nacks_for_flow_with_media_ssrc(
                                flow_id,
                                now,
                                now_ntp,
                                &runtime.core,
                                (ssrc, wire, &mut runtime.advanced.control_sequence),
                                send,
                            )
                    }
                };
            }
        }
        sent
    }

    /// [`Self::poll_all_rtcp_and_send`] under the name the product uses:
    /// due NACKs and reports for every peer, not only the last one heard.
    pub fn poll_rtcp_and_send_all(&mut self, now: Instant, now_ntp: u64) -> io::Result<usize> {
        self.poll_all_rtcp_and_send(now, now_ntp)
    }

    /// Sends a keepalive to every authenticated peer whose keepalive timer
    /// is due (each peer keeps its own schedule). With a receive key, a
    /// session whose data or RTCP never passed the checks is not a peer: it
    /// is sent no keepalive, so it never derives a transmit key and a
    /// forged (or spoofed) source gets nothing back. Returns the keepalives
    /// sent. On a send error the other peers are still served; the error is
    /// returned when nothing went out.
    pub fn poll_keepalive_all(
        &mut self,
        now: Instant,
        keepalive: GreKeepalive<'_>,
    ) -> io::Result<usize> {
        self.poll_keepalives(now, keepalive, |_| {})
    }

    fn poll_keepalives(
        &mut self,
        now: Instant,
        keepalive: GreKeepalive<'_>,
        mut observe: impl FnMut(MainControlPacket),
    ) -> io::Result<usize> {
        self.expire_receive_flows(now);
        let configured_peer = self.configured_peer;
        let mut sent = 0;
        let mut error = None;
        for (&path, runtime) in self.peer_runtime.iter_mut() {
            let peer = path.peer;
            // The timer is polled (so kept moving) before the proof is
            // checked: a session that loses its proof (its nonce shut out)
            // must not leave a due timer behind for `next_timeout`.
            if !receiver_runtime_authenticated(runtime)
                || !runtime.timers.poll(now).keepalive_due
                || !receiver_runtime_proven(
                    runtime,
                    receiver_caller_matches(&self.bond_path_configuration, configured_peer, path),
                )
            {
                continue;
            }
            let packet = runtime.core.build_keepalive(if self.advanced {
                advanced_main_keepalive(keepalive)
            } else {
                keepalive
            });
            let socket =
                main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener);
            match socket.send_packet_to(peer, &packet.bytes) {
                Ok(_) => {
                    sent += 1;
                    observe(packet);
                }
                Err(err) => error = Some(err),
            }
        }
        match error {
            Some(error) if sent == 0 => Err(error),
            _ => Ok(sent),
        }
    }

    /// Earliest time at which an established media flow may be retired.
    pub fn next_receive_flow_expiry(&self) -> Option<Instant> {
        self.receive_epochs.next_expiry
    }

    /// Collect media-flow timeout events in a bounded queue. On overflow,
    /// the oldest notification is discarded.
    pub fn enable_media_flow_timeout_events(&mut self) {
        self.receive_epochs
            .timeouts
            .get_or_insert_with(VecDeque::new);
    }

    /// Read a notification from the queue enabled by
    /// [`Self::enable_media_flow_timeout_events`].
    pub fn try_recv_media_flow_timeout(&mut self) -> Option<MainMediaFlowTimedOut> {
        self.receive_epochs.timeouts.as_mut()?.pop_front()
    }

    /// Advance receive-flow timers without changing peer authentication or
    /// control liveness. Returns the logical media generations retired.
    pub fn expire_receive_flows(&mut self, now: Instant) -> usize {
        if !self.next_receive_flow_expiry().is_some_and(|at| now >= at) {
            return 0;
        }
        let epochs = &mut self.receive_epochs;
        epochs.next_expiry = None;
        let shared = &self.core;
        let direct = self.direct_bond_core.as_deref();
        let mut independent_retired = 0;
        let mut leg_retired = false;
        for runtime in self.peer_runtime.values_mut() {
            let config = runtime.timers.config();
            runtime.receive_flows.retain(|&flow_id, flow| {
                let core = match (flow.bonded, flow.framing) {
                    (false, _) => &runtime.core,
                    (true, MainReceiveFraming::Main) => shared,
                    (true, MainReceiveFraming::Direct) => {
                        direct.expect("Direct bond has recovery state")
                    }
                };
                flow.retention = flow.retention.max(MainReceiverPeerRuntime::flow_retention(
                    core, config, flow_id,
                ));
                let deadline = flow.deadline();
                if !deadline.is_some_and(|at| now >= at) {
                    epochs.schedule(deadline);
                    return true;
                }
                if flow.bonded {
                    leg_retired = true;
                } else {
                    epochs.flows_by_epoch.remove(&flow.epoch);
                    MainReceiveEpochs::notify_timeout(
                        &mut epochs.timeouts,
                        flow_id,
                        flow.epoch,
                        false,
                    );
                    independent_retired += 1;
                }
                runtime.core.retire_receive_flow(flow_id);
                runtime.advanced.retire_flow(flow_id);
                false
            });
        }
        if independent_retired == 0 && !leg_retired {
            return 0;
        }
        independent_retired + self.retire_unused_receive_epochs(now, true)
    }

    fn retire_unused_receive_epochs(&mut self, now: Instant, notify: bool) -> usize {
        let mut retired = Vec::new();
        self.receive_epochs.bonded_flows.retain(|&cohort, epoch| {
            let has_leg = self.peer_runtime.values().any(|runtime| {
                runtime
                    .receive_flows
                    .get(&cohort.flow_id)
                    .is_some_and(|flow| flow.bonded && flow.epoch == *epoch)
            });
            if !has_leg {
                retired.push((cohort, *epoch));
            }
            has_leg
        });
        for &(cohort, epoch) in &retired {
            let flow = cohort.flow_id;
            self.receive_epochs.flows_by_epoch.remove(&epoch);
            self.bonded_core_mut_for_framing(cohort.framing)
                .retire_bonded_flow(flow);
            if cohort.framing == MainReceiveFraming::Direct {
                self.advanced_bond_clocks.retire_flow(flow);
            }
            self.adaptive_bond_flows.remove(&cohort);
            self.configured_bond_windows.remove(&cohort);
            if !self.receive_epochs.contains_bonded_flow(flow) {
                if let Some(clocks) = &mut self.mixed_bond_clocks {
                    clocks.remove(flow);
                }
            }
            if notify {
                MainReceiveEpochs::notify_timeout(
                    &mut self.receive_epochs.timeouts,
                    flow,
                    epoch,
                    true,
                );
            }
        }
        if let Some(merge) = &mut self.pair_merge {
            let epochs = &self.receive_epochs;
            merge.retain_epochs(|epoch, bonded| epochs.flow_id_for_epoch(epoch, bonded).is_some());
        }
        if !self.adaptive_bond_flows.is_empty() {
            self.refresh_bonded_buffer(now);
        }
        retired.len()
    }

    /// Forgets every peer that has sent nothing accepted for `idle` (or
    /// nothing at all since its first datagram was refused), with its flows,
    /// NACK state and authentication. Returns the peers removed. The peer
    /// capacity ([`Self::max_peers`]) is then free for new senders.
    ///
    /// Returning peers start a fresh receive generation. A bonded flow
    /// keeps its generation until its final media path is retired.
    pub fn evict_idle_peers(&mut self, now: Instant, idle: Duration) -> usize {
        let before = self.peer_runtime.len();
        self.receive_epochs.next_expiry = None;
        self.peer_runtime.retain(|_, runtime| {
            let active = runtime
                .timers
                .last_peer_activity()
                .is_some_and(|last| now.saturating_duration_since(last) < idle);
            for flow in runtime.receive_flows.values() {
                if active {
                    self.receive_epochs.schedule(flow.deadline());
                } else if !flow.bonded {
                    self.receive_epochs.flows_by_epoch.remove(&flow.epoch);
                }
            }
            active
        });
        let retired = before - self.peer_runtime.len();
        if retired == 0 {
            return 0;
        }
        self.retire_unused_receive_epochs(now, false);
        if self
            .last_peer
            .is_some_and(|peer| !self.peer_runtime.contains_key(&peer))
            && self.configured_peer.is_none()
        {
            self.last_peer = None;
        }
        self.restore_bond_callers(now);
        retired
    }

    /// Every session gets its own copy of the key with a fresh nonce:
    /// sessions' GRE sequences run separately, so a shared nonce would
    /// reuse the AES-CTR keystream across sessions.
    pub fn set_tx_key(&mut self, key: PskKey) {
        for (&path, runtime) in &mut self.peer_runtime {
            if !either_path_configuration(
                &self.bond_path_configuration,
                &self.peer_configuration,
                path,
            )
            .any(|config| config.psk.is_some())
            {
                runtime.core.set_tx_key(key.fresh_sender_copy());
            }
        }
        self.core.set_tx_key(key);
    }

    pub fn set_rx_key(&mut self, key: PskKey) {
        self.core.set_rx_key(key.clone());
        for (&path, runtime) in &mut self.peer_runtime {
            if !either_path_configuration(
                &self.bond_path_configuration,
                &self.peer_configuration,
                path,
            )
            .any(|config| config.psk.is_some())
            {
                runtime.core.set_rx_key(key.clone());
                runtime.advanced.reset_key();
            }
        }
    }

    pub fn session_config(&self) -> MainSessionConfig {
        self.timers.config()
    }

    pub fn peer_count(&self) -> usize {
        self.peer_runtime.len()
    }

    pub fn max_peers(&self) -> usize {
        self.max_peers
    }

    pub fn set_runtime_limits(
        &mut self,
        max_peers: usize,
        max_flows_per_peer: usize,
    ) -> io::Result<()> {
        if max_peers == 0
            || self.peer_runtime.len() > max_peers
            || self.bonded_peers.len() > max_peers
            || self.bonded_listeners.len() + 1 > max_peers
            || self.peer_configuration.len() > max_peers
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Main receiver peer limit is smaller than the current runtime",
            ));
        }
        if max_flows_per_peer == 0
            || self.core.flow_count() > max_flows_per_peer
            || self
                .direct_bond_core
                .as_ref()
                .is_some_and(|core| core.flow_count() > max_flows_per_peer)
            || self
                .peer_runtime
                .values()
                .any(|runtime| runtime.core.flow_count() > max_flows_per_peer)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Main receiver flow limit is smaller than the current runtime",
            ));
        }
        self.core
            .set_max_flows(max_flows_per_peer)
            .map_err(core_to_io_error)?;
        if let Some(core) = &mut self.direct_bond_core {
            core.set_max_flows(max_flows_per_peer)
                .map_err(core_to_io_error)?;
        }
        for runtime in self.peer_runtime.values_mut() {
            runtime
                .core
                .set_max_flows(max_flows_per_peer)
                .map_err(core_to_io_error)?;
        }
        self.max_peers = max_peers;
        Ok(())
    }

    pub fn peer_flow_count(&self, peer: SocketAddr) -> Option<usize> {
        self.peer_runtime
            .get(&self.path_for_peer(peer))
            .map(|runtime| runtime.core.flow_count())
    }

    pub fn peer_flow_ids(&self, peer: SocketAddr) -> Option<Vec<u32>> {
        self.peer_runtime
            .get(&self.path_for_peer(peer))
            .map(|runtime| runtime.core.flow_ids())
    }

    pub fn peer_flow_stats(&self, peer: SocketAddr, flow_id: u32) -> Option<ReceiverStats> {
        self.peer_runtime
            .get(&self.path_for_peer(peer))?
            .core
            .stats_for_flow(flow_id)
    }

    /// Statistics for one physical receive path, even when the same peer
    /// is sending to several local addresses.
    pub fn path_flow_stats(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
        flow_id: u32,
    ) -> Option<ReceiverStats> {
        let listener = self
            .listener_addrs()
            .ok()?
            .iter()
            .position(|address| *address == local)?;
        self.peer_runtime
            .get(&MainReceiverPath { listener, peer })?
            .core
            .stats_for_flow(flow_id)
    }

    pub fn peer_missing_sequences(&self, peer: SocketAddr, flow_id: u32) -> Option<Vec<u32>> {
        self.peer_runtime
            .get(&self.path_for_peer(peer))?
            .core
            .missing_sequences_for_flow(flow_id)
    }

    pub fn peer_authenticated(&self, peer: SocketAddr) -> Option<bool> {
        self.peer_runtime
            .get(&self.path_for_peer(peer))
            .map(receiver_runtime_authenticated)
    }

    /// SRP state for one physical path, including callers that share a remote.
    pub fn path_authenticated(&self, local: SocketAddr, peer: SocketAddr) -> Option<bool> {
        let listener = self
            .listener_addrs()
            .ok()?
            .iter()
            .position(|&bound| bound == local)?;
        self.peer_runtime
            .get(&MainReceiverPath { listener, peer })
            .map(receiver_runtime_authenticated)
    }

    fn reassociate_authenticated_peer(&mut self, new_addr: MainReceiverPath, now: Instant) -> bool {
        if self.receive_bond_priority(new_addr).is_some()
            || self.peer_configuration.contains_key(&new_addr.peer)
        {
            return false;
        }
        let Some(identity) = self
            .peer_runtime
            .get(&new_addr)
            .and_then(|runtime| runtime.srp.as_ref())
            .and_then(EapSrpAuthenticatorSession::authenticated_username)
            .map(str::to_owned)
        else {
            return false;
        };

        let mut stale_candidate = None;
        let mut stale_candidates = 0usize;
        let mut live_duplicates = 0usize;
        for (&addr, runtime) in &self.peer_runtime {
            if addr == new_addr
                || self.receive_bond_priority(addr).is_some()
                || self.peer_configuration.contains_key(&addr.peer)
                || runtime
                    .srp
                    .as_ref()
                    .and_then(EapSrpAuthenticatorSession::authenticated_username)
                    != Some(identity.as_str())
            {
                continue;
            }
            if runtime.timers.is_timed_out(now) {
                stale_candidate = Some(addr);
                stale_candidates += 1;
            } else {
                live_duplicates += 1;
            }
        }
        if stale_candidates != 1 || live_duplicates != 0 {
            return false;
        }

        let old_addr = stale_candidate.expect("one stale peer was counted");
        let Some(new_runtime) = self.peer_runtime.remove(&new_addr) else {
            return false;
        };
        let Some(mut recovered_runtime) = self.peer_runtime.remove(&old_addr) else {
            self.peer_runtime.insert(new_addr, new_runtime);
            return false;
        };
        let had_displaced_media = !new_runtime.receive_flows.is_empty();
        for flow in new_runtime
            .receive_flows
            .values()
            .filter(|flow| !flow.bonded)
        {
            self.receive_epochs.flows_by_epoch.remove(&flow.epoch);
        }
        recovered_runtime.srp = new_runtime.srp;
        recovered_runtime.timers = new_runtime.timers;
        recovered_runtime.reflector_role = None;
        self.peer_runtime.insert(new_addr, recovered_runtime);
        if self.last_peer == Some(old_addr) {
            self.last_peer = Some(new_addr);
        }
        if had_displaced_media {
            self.retire_unused_receive_epochs(now, false);
        }
        true
    }

    pub fn poll_peer_session(&mut self, peer: SocketAddr, now: Instant) -> Option<MainSessionPoll> {
        self.expire_receive_flows(now);
        let path = self.path_for_peer(peer);
        self.peer_runtime
            .get_mut(&path)
            .map(|runtime| runtime.timers.poll(now))
    }

    pub fn poll_peer_rtcp_and_send(
        &mut self,
        peer: SocketAddr,
        now: Instant,
        now_ntp: u64,
    ) -> io::Result<Option<Vec<MainReceiverFeedback>>> {
        self.expire_receive_flows(now);
        let path = self.path_for_peer(peer);
        let Some(runtime) = self.peer_runtime.get_mut(&path) else {
            return Ok(None);
        };
        let socket =
            main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener);
        let mut sent = Vec::new();
        let mut error = None;
        runtime.advanced.poll_feedback(
            &mut runtime.core,
            Some(&runtime.receive_flows),
            now,
            now_ntp,
            socket.ssrc,
            |packet| match socket.send_packet_to(peer, &packet.bytes) {
                Ok(_) => {
                    sent.push(packet);
                    true
                }
                Err(err) => {
                    error = Some(err);
                    false
                }
            },
        );
        if receiver_runtime_authenticated(runtime)
            && receiver_runtime_proven(
                runtime,
                receiver_caller_matches(&self.bond_path_configuration, self.configured_peer, path),
            )
        {
            runtime.core.poll_buffer_negotiation(
                now,
                self.recovery_rtt_multiplier,
                None,
                |packet| match socket.send_packet_to(peer, &packet.bytes) {
                    Ok(_) => true,
                    Err(err) => {
                        error = Some(err);
                        false
                    }
                },
            );
        }
        match error {
            Some(error) if sent.is_empty() => Err(error),
            _ => Ok(Some(sent)),
        }
    }

    pub fn set_session_config(&mut self, config: MainSessionConfig) {
        self.timers.set_config(config);
        for (&path, runtime) in &mut self.peer_runtime {
            if !either_path_configuration(
                &self.bond_path_configuration,
                &self.peer_configuration,
                path,
            )
            .any(|config| config.session.is_some())
            {
                runtime.timers.set_config(config);
            }
        }
    }

    pub fn observe_peer_activity(&mut self, now: Instant) {
        self.timers.observe_peer_activity(now);
    }

    pub fn poll_session(&mut self, now: Instant) -> MainSessionPoll {
        self.expire_receive_flows(now);
        match self
            .last_peer
            .and_then(|peer| self.peer_runtime.get_mut(&peer))
        {
            Some(runtime) => runtime.timers.poll(now),
            None => self.timers.poll(now),
        }
    }

    pub fn poll_session_and_send_keepalive(
        &mut self,
        now: Instant,
        keepalive: GreKeepalive<'_>,
    ) -> io::Result<MainMioSessionPoll> {
        if self.primary_bond_priority.is_some() || !self.bonded_peers.is_empty() {
            let mut first = None;
            self.poll_keepalives(now, keepalive, |packet| {
                first.get_or_insert(packet);
            })?;
            let timed_out = self
                .last_peer
                .and_then(|path| self.peer_runtime.get(&path))
                .is_some_and(|runtime| runtime.timers.is_timed_out(now));
            return Ok(MainMioSessionPoll {
                poll: MainSessionPoll {
                    keepalive_due: first.is_some(),
                    timed_out,
                },
                keepalive: first,
            });
        }
        let poll = self.poll_session(now);
        let keepalive = if poll.keepalive_due {
            match self.last_peer {
                Some(path) => Some(self.send_keepalive_to(path.peer, keepalive)?),
                None => None,
            }
        } else {
            None
        };
        Ok(MainMioSessionPoll { poll, keepalive })
    }

    pub fn enable_srp_authenticator(&mut self, store: SrpCredentialStore) {
        let session = EapSrpAuthenticatorSession::new(store).with_session_key_passphrase(false);
        self.set_srp_authenticator_session(session);
    }

    pub fn enable_srp_client(&mut self, username: impl Into<String>, password: impl AsRef<[u8]>) {
        self.set_srp_client_session(
            EapSrpClientSession::new(username, password).with_session_key_passphrase(false),
        );
    }

    pub fn set_srp_client_session(&mut self, session: EapSrpClientSession) {
        self.srp = None;
        self.srp_client = Some(session.clone());
        for (&path, runtime) in &mut self.peer_runtime {
            if !self.bond_path_configuration.contains_key(&path.listener) {
                runtime.srp = None;
                runtime.srp_client = Some(session.clone());
            }
        }
    }

    pub fn update_srp_client_password(&mut self, password: impl AsRef<[u8]>) -> io::Result<()> {
        let Some(session) = &mut self.srp_client else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP client session is not configured",
            ));
        };
        session.set_password(password.as_ref());
        let template = self.srp_client.clone();
        for (&path, runtime) in &mut self.peer_runtime {
            if !self.bond_path_configuration.contains_key(&path.listener) {
                runtime.srp_client.clone_from(&template);
            }
        }
        Ok(())
    }

    pub fn start_srp_authentication(&mut self) -> io::Result<MainControlPacket> {
        let peer = self.configured_peer.ok_or_else(no_remote_peer_error)?;
        let path = MainReceiverPath::primary(peer);
        self.open_configured_keyed_peer(path)?;
        let frame = match self.peer_runtime.get_mut(&path) {
            Some(runtime) => runtime
                .srp_client
                .as_mut()
                .ok_or_else(srp_client_not_configured_error)?
                .start(),
            None => self
                .srp_client
                .as_mut()
                .ok_or_else(srp_client_not_configured_error)?
                .start(),
        };
        self.send_eapol_frame_to(peer, &frame)
    }

    pub fn stage_srp_password(
        &mut self,
        username: impl Into<String>,
        password: impl AsRef<[u8]>,
    ) -> io::Result<SrpUserRecord> {
        let Some(session) = &mut self.srp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP authenticator session is not configured",
            ));
        };
        let record = session
            .stage_password(username, password)
            .map_err(core_to_io_error)?;
        let template = self.srp.clone();
        for (&path, runtime) in &mut self.peer_runtime {
            if main_receive_paths::inherits_authenticator(&self.bond_path_configuration, path) {
                runtime.srp.clone_from(&template);
            }
        }
        Ok(record)
    }

    pub fn retire_srp_generations_before(
        &mut self,
        username: &str,
        generation: u64,
    ) -> io::Result<()> {
        let Some(session) = &mut self.srp else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRP authenticator session is not configured",
            ));
        };
        if session.has_verifier_provider() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                rist_core::Error::ExternalSrpVerifierProvider,
            ));
        }
        session.retire_generations_before(username, generation);
        let template = self.srp.clone();
        for (&path, runtime) in &mut self.peer_runtime {
            if main_receive_paths::inherits_authenticator(&self.bond_path_configuration, path) {
                runtime.srp.clone_from(&template);
            }
        }
        Ok(())
    }

    pub fn current_srp_generation(&self, username: &str) -> Option<u64> {
        self.srp
            .as_ref()
            .and_then(|session| session.current_generation(username))
    }

    pub fn set_srp_authenticator_session(&mut self, session: EapSrpAuthenticatorSession) {
        self.srp = Some(session.clone());
        self.srp_client = None;
        for (&path, runtime) in &mut self.peer_runtime {
            if main_receive_paths::inherits_authenticator(&self.bond_path_configuration, path) {
                runtime.srp = Some(session.clone());
                runtime.srp_client = None;
            }
        }
    }

    pub fn srp_authenticated(&self) -> bool {
        self.last_peer
            .and_then(|peer| self.peer_runtime.get(&peer))
            .map(receiver_runtime_authenticated)
            .unwrap_or_else(|| {
                if let Some(session) = &self.srp {
                    session.authenticated()
                } else if let Some(session) = &self.srp_client {
                    session.authenticated()
                } else {
                    true
                }
            })
    }

    pub fn send_feedback(&mut self) -> io::Result<Option<usize>> {
        let Some(path) = self.last_peer else {
            return Ok(None);
        };
        if self.receive_bond_priority(path).is_some() {
            let flow_id = self.default_bonded_core().primary_flow_id();
            let Some(path) = self.bonded_recovery_peer(flow_id, Instant::now()) else {
                return Ok(None);
            };
            return self.send_feedback_on(path).map(Some);
        }
        self.send_feedback_on(path).map(Some)
    }

    pub fn send_feedback_to(&mut self, peer: SocketAddr) -> io::Result<usize> {
        self.send_feedback_on(self.path_for_peer(peer))
    }

    fn send_feedback_on(&mut self, path: MainReceiverPath) -> io::Result<usize> {
        self.open_configured_keyed_peer(path)?;
        self.ensure_peer_authenticated(path)?;
        let bonded = self.receive_bond_priority(path).is_some();
        let flow_id = self.default_bonded_core().primary_flow_id();
        let direct = self
            .peer_runtime
            .get(&path)
            .and_then(|runtime| runtime.receive_flows.get(&flow_id))
            .is_some_and(|flow| flow.framing == MainReceiveFraming::Direct);
        let shared = if direct {
            self.direct_bond_core
                .as_deref_mut()
                .unwrap_or(&mut self.core)
        } else {
            &mut self.core
        };
        let feedback = match self.peer_runtime.get_mut(&path) {
            Some(runtime) if bonded => shared.build_bonded_feedback(&mut runtime.core),
            Some(runtime) => runtime.core.build_feedback(),
            None => shared.build_feedback(),
        };
        main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener)
            .send_packet_to(path.peer, &feedback.bytes)
    }

    pub fn poll_rtcp_and_send(
        &mut self,
        now: Instant,
        now_ntp: u64,
    ) -> io::Result<Option<MainReceiverFeedback>> {
        self.expire_receive_flows(now);
        if self.primary_bond_priority.is_some() || !self.bonded_peers.is_empty() {
            let mut first = None;
            self.poll_all_rtcp(now, now_ntp, |_, packet| {
                first.get_or_insert(packet);
            })?;
            return Ok(first);
        }
        self.poll_srp_reauthentication(now)?;
        let Some(path) = self.last_peer else {
            return Ok(None);
        };
        self.ensure_peer_authenticated(path)?;
        let mut unnegotiated = AdvancedReceiverPeer::default();
        let (core, advanced, flows) = match self.peer_runtime.get_mut(&path) {
            Some(runtime) => (
                &mut runtime.core,
                &mut runtime.advanced,
                Some(&runtime.receive_flows),
            ),
            None => (&mut self.core, &mut unnegotiated, None),
        };
        let socket =
            main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener);
        let mut first = None;
        let mut error = None;
        advanced.poll_feedback(
            core,
            flows,
            now,
            now_ntp,
            socket.ssrc,
            |packet| match socket.send_packet_to(path.peer, &packet.bytes) {
                Ok(_) => {
                    first.get_or_insert(packet);
                    true
                }
                Err(err) => {
                    error = Some(err);
                    false
                }
            },
        );
        core.poll_buffer_negotiation(
            now,
            self.recovery_rtt_multiplier,
            None,
            |packet| match socket.send_packet_to(path.peer, &packet.bytes) {
                Ok(_) => true,
                Err(err) => {
                    error = Some(err);
                    false
                }
            },
        );
        self.send_bonded_nacks(
            now,
            now_ntp,
            |_, packet| {
                first.get_or_insert(packet);
            },
            &mut error,
        );
        match error {
            Some(error) if first.is_none() => Err(error),
            _ => Ok(first),
        }
    }

    pub fn try_recv_rtcp_and_respond(
        &mut self,
        buf: &mut [u8],
        _now_ntp: u64,
    ) -> io::Result<Option<usize>> {
        match self.try_recv_event(buf)? {
            Some(MainReceiverEvent::Rtcp { responses, .. }) => Ok(Some(responses.len())),
            _ => Ok(None),
        }
    }

    pub fn send_keepalive_to(
        &mut self,
        peer: SocketAddr,
        keepalive: GreKeepalive<'_>,
    ) -> io::Result<MainControlPacket> {
        let path = self.path_for_peer(peer);
        self.open_configured_keyed_peer(path)?;
        let keepalive = if self.advanced {
            advanced_main_keepalive(keepalive)
        } else {
            keepalive
        };
        let packet = match self.peer_runtime.get_mut(&path) {
            Some(runtime) => runtime.core.build_keepalive(keepalive),
            None => self.core.build_keepalive(keepalive),
        };
        main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener)
            .send_packet_to(peer, &packet.bytes)?;
        Ok(packet)
    }

    pub fn send_buffer_negotiation_to(
        &mut self,
        peer: SocketAddr,
        negotiation: BufferNegotiation<'_>,
    ) -> io::Result<MainControlPacket> {
        let path = self.path_for_peer(peer);
        self.open_configured_keyed_peer(path)?;
        self.ensure_peer_authenticated(path)?;
        let packet = match self.peer_runtime.get_mut(&path) {
            Some(runtime) => runtime.core.build_buffer_negotiation(negotiation),
            None => self.core.build_buffer_negotiation(negotiation),
        };
        main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener)
            .send_packet_to(peer, &packet.bytes)?;
        Ok(packet)
    }

    pub fn send_eapol_frame_to(
        &mut self,
        peer: SocketAddr,
        frame: &EapolFrame,
    ) -> io::Result<MainControlPacket> {
        let path = self.path_for_peer(peer);
        let packet = match self.peer_runtime.get_mut(&path) {
            Some(runtime) => runtime.core.build_eapol(frame),
            None => self.core.build_eapol(frame),
        }
        .map_err(core_to_io_error)?;
        main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener)
            .send_packet_to(peer, &packet.bytes)?;
        Ok(packet)
    }

    pub fn send_oob_to(
        &mut self,
        peer: SocketAddr,
        payload: &[u8],
    ) -> io::Result<MainControlPacket> {
        let path = self.path_for_peer(peer);
        self.open_configured_keyed_peer(path)?;
        self.ensure_peer_authenticated(path)?;
        let packet = match self.peer_runtime.get_mut(&path) {
            Some(runtime) => runtime.core.build_oob(payload),
            None => self.core.build_oob(payload),
        };
        main_receiver_socket(&mut self.socket, &mut self.bonded_listeners, path.listener)
            .send_packet_to(peer, &packet.bytes)?;
        Ok(packet)
    }

    pub fn try_recv_eapol_and_respond(&mut self, buf: &mut [u8]) -> io::Result<Option<EapolFrame>> {
        match self.try_recv_event(buf)? {
            Some(MainReceiverEvent::Eapol { frame, .. }) => Ok(Some(frame)),
            _ => Ok(None),
        }
    }

    pub fn try_recv_keepalive(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<(SocketAddr, OwnedKeepalivePacket)>> {
        match self.try_recv_event(buf)? {
            Some(MainReceiverEvent::Keepalive { from, packet }) => Ok(Some((from, packet))),
            _ => Ok(None),
        }
    }

    pub fn try_recv_buffer_negotiation(
        &mut self,
        buf: &mut [u8],
    ) -> io::Result<Option<(SocketAddr, OwnedBufferNegotiationPacket)>> {
        match self.try_recv_event(buf)? {
            Some(MainReceiverEvent::BufferNegotiation { from, packet }) => Ok(Some((from, packet))),
            _ => Ok(None),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn socket_buffer_sizes(&self) -> io::Result<SocketBufferSizes> {
        self.socket.socket_buffer_sizes()
    }

    pub fn set_socket_buffer_sizes(
        &self,
        receive: usize,
        send: usize,
    ) -> io::Result<SocketBufferSizes> {
        self.socket.set_socket_buffer_sizes(receive, send)
    }

    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.configured_peer
            .or(self.last_peer.map(|path| path.peer))
    }

    pub fn join_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> io::Result<()> {
        self.socket.join_multicast_v4(multiaddr, interface)
    }

    pub fn leave_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> io::Result<()> {
        self.socket.leave_multicast_v4(multiaddr, interface)
    }

    pub fn join_multicast(
        &self,
        group: IpAddr,
        interface: &NetworkInterface,
        source: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        self.socket.join_multicast(group, interface, source)
    }

    pub fn set_multicast_hop_limit(&self, limit: u8) -> io::Result<()> {
        self.socket.set_multicast_hop_limit(limit)
    }

    pub fn leave_multicast(
        &self,
        group: IpAddr,
        interface: &NetworkInterface,
        source: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        self.socket.leave_multicast(group, interface, source)
    }

    pub fn missing_sequences(&self) -> Vec<u32> {
        self.last_peer
            .filter(|path| self.receive_bond_priority(*path).is_none())
            .and_then(|peer| self.peer_runtime.get(&peer))
            .map(|runtime| runtime.core.missing_sequences())
            .unwrap_or_else(|| self.default_bonded_core().missing_sequences())
    }

    /// The last peer's statistics. The PSK counters
    /// (`clear_packets_dropped`, `decrypt_rejected`, `decrypt_latched`,
    /// `nonce_latches`) are the receiver's: every source's, summed.
    pub fn stats(&self) -> ReceiverStats {
        let mut stats = self
            .last_peer
            .filter(|path| self.receive_bond_priority(*path).is_none())
            .and_then(|peer| self.peer_runtime.get(&peer))
            .map(|runtime| runtime.core.stats())
            .unwrap_or_else(|| self.default_bonded_core().stats());
        let counters = self.psk_receive_counters();
        stats.clear_packets_dropped = counters.clear_packets_dropped;
        stats.decrypt_rejected = counters.decrypt_rejected;
        stats.decrypt_latched = counters.decrypt_latched;
        stats.nonce_latches = counters.nonce_latches;
        stats
    }

    fn default_bonded_core(&self) -> &MainReceiverCore {
        let Some(direct) = self.direct_bond_core.as_deref() else {
            return &self.core;
        };
        let main_epoch = self
            .receive_epochs
            .bonded_flows
            .get(&MainReceiveCohort::main(self.core.primary_flow_id()));
        let direct_epoch = self
            .receive_epochs
            .bonded_flows
            .get(&MainReceiveCohort::direct(direct.primary_flow_id()));
        match (main_epoch, direct_epoch) {
            (None, Some(_)) => direct,
            (Some(main), Some(advanced)) if advanced < main => direct,
            _ => &self.core,
        }
    }

    /// What the receive key turned away, over every source.
    pub fn psk_receive_counters(&self) -> PskReceiveCounters {
        let mut counters = self.core.psk_receive_counters();
        for key in self
            .peer_configuration
            .values()
            .filter_map(|config| config.psk.as_ref())
            .chain(
                self.bond_path_configuration
                    .values()
                    .filter_map(|config| config.peer.psk.as_ref()),
            )
        {
            counters.add(key.receive_counters());
        }
        for runtime in self.peer_runtime.values() {
            counters.add(runtime.core.psk_receive_counters());
            counters.add(runtime.advanced.psk_receive_counters());
        }
        counters
    }

    fn ensure_peer_authenticated(&self, path: MainReceiverPath) -> io::Result<()> {
        let authenticated = self
            .peer_runtime
            .get(&path)
            .map(receiver_runtime_authenticated)
            .unwrap_or_else(|| self.srp_authenticated());
        if authenticated {
            Ok(())
        } else {
            Err(srp_not_authenticated_error())
        }
    }
}

/// Whether a receiver session counts as a peer under the receive key: a
/// configured peer has a fixed address. Other sessions prove their key with
/// Main data/RTCP or establish an authenticated Advanced Direct flow.
fn receiver_runtime_proven(runtime: &MainReceiverPeerRuntime, configured: bool) -> bool {
    configured
        || runtime.core.rx_peer_proven()
        || (runtime.advanced.has_direct_media() && advanced_receiver_peer_established(runtime))
}

fn receiver_runtime_authenticated(runtime: &MainReceiverPeerRuntime) -> bool {
    if let Some(session) = &runtime.srp {
        session.authenticated()
    } else if let Some(session) = &runtime.srp_client {
        session.authenticated()
    } else {
        true
    }
}

fn reflector_peer_ready(runtime: &MainReceiverPeerRuntime) -> bool {
    receiver_runtime_authenticated(runtime) && runtime.core.rx_peer_proven()
}

fn handle_receiver_runtime_eapol(
    runtime: &mut MainReceiverPeerRuntime,
    frame: &EapolFrame,
    advanced: bool,
) -> io::Result<(Option<EapolFrame>, bool)> {
    let configured_tx = advanced
        .then(|| runtime.core.transmit_passphrase())
        .flatten();
    if let Some(session) = &mut runtime.srp {
        let authenticated = session.authenticated();
        return match session.handle_frame_with_passphrase(frame, configured_tx) {
            Ok(response) => Ok((response, true)),
            Err(rist_core::Error::InvalidEapPacket) if authenticated => Ok((None, false)),
            Err(error) => Err(core_to_io_error(error)),
        };
    }
    if let Some(session) = &mut runtime.srp_client {
        let authenticated = session.authenticated();
        return match session.handle_frame_with_passphrase(frame, configured_tx) {
            Ok(response) => Ok((response, true)),
            Err(rist_core::Error::InvalidEapPacket) if authenticated => Ok((None, false)),
            Err(error) => Err(core_to_io_error(error)),
        };
    }
    Ok((None, false))
}

fn srp_client_not_configured_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "SRP client session is not configured",
    )
}

fn core_to_io_error(err: rist_core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

fn queue_full_to_io<E>(error: MainEventQueueFull<E>) -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        format!(
            "RIST {:?} event queue is full at {} packets",
            error.queue, error.capacity
        ),
    )
}

fn looks_like_rtcp(payload: &[u8]) -> bool {
    payload.len() >= 2 && (72..=77).contains(&(payload[1] & 0x7f))
}

fn srp_not_authenticated_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "SRP authentication has not completed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rist_core::mpegts::{TS_NULL_PID, TS_PACKET_SIZE, TS_SYNC_BYTE};
    use rist_core::packet::gre::{GreHeader, ReducedPacket};
    use rist_core::packet::rtp::RtpPacket;
    use rist_core::time::ntp_from_unix_duration;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6, UdpSocket as StdUdpSocket};
    use std::sync::{Mutex, MutexGuard};
    use std::thread;
    use std::time::Duration;

    const SRP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
    // Debug-mode 2048-bit SRP exchanges can each consume several seconds.
    // Serialize them so CPU contention does not cause test-only timeouts.
    static SRP_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn lock_srp_test() -> MutexGuard<'static, ()> {
        SRP_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// No echo requests, no extras: polls carry only NACKs and reports.
    fn static_tuning() -> RecoveryTuning {
        RecoveryTuning {
            measure_rtt: false,
            ..RecoveryTuning::librist_like()
        }
    }

    #[test]
    fn simple_ordered_wire_epoch_tracks_each_independent_source_flow() {
        let peer: SocketAddr = ([127, 0, 0, 1], 40_000).into();
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), 42, "receiver", NackMode::Range).unwrap();
        let start = Instant::now();
        let input = |receiver: &mut SimpleMioReceiver, at, ssrc, sequence| {
            let from = SimpleBondAddr {
                listener: 0,
                remote: peer,
            };
            let packet = encode_packet(RtpHeader::new_mpegts(sequence, 0, ssrc), b"flow");
            let mut metadata = WireOrderMetadata::new(false);
            let (_, payload) = receiver
                .accept_rtp_datagram(from, &packet, at, PairOutput::Wire(&mut metadata))
                .unwrap()
                .unwrap();
            metadata.into_input(payload)
        };
        let original = input(&mut receiver, start, 42, 60_000);
        let confirmed = input(&mut receiver, start + Duration::from_secs(1), 42, 60_001);
        assert_eq!(confirmed.receive_epoch, original.receive_epoch);
        let other = input(&mut receiver, start + Duration::from_secs(3), 84, 123);
        assert_ne!(original.receive_epoch, other.receive_epoch);

        let after_idle = start + Duration::from_secs(5);
        let restarted = input(&mut receiver, after_idle, 42, 0);
        assert_ne!(restarted.receive_epoch, original.receive_epoch);
        assert_eq!(restarted.payload.sequence, 0);
        assert!(restarted.payload.newly_missing.is_empty());
        let other_continues = input(&mut receiver, after_idle, 84, 124);
        assert_eq!(other_continues.receive_epoch, other.receive_epoch);

        let mut configured =
            SimpleMioReceiver::connect(loopback_any(), peer, 42, "receiver", NackMode::Range)
                .unwrap();
        let first = input(&mut configured, start, 42, 10);
        let after_idle = input(&mut configured, after_idle, 42, 11);
        assert_eq!(after_idle.receive_epoch, first.receive_epoch);
        assert_eq!(after_idle.payload.sequence, 11);
    }

    #[test]
    fn simple_receiver_counts_only_nacks_that_were_sent() {
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), 2, "receiver", NackMode::Range).unwrap();
        receiver.set_recovery_tuning(static_tuning());
        let start = Instant::now();
        for n in 0..=250_u16 {
            let packet = encode_packet(RtpHeader::new_mpegts(2 * n, 0, 2), b"ts");
            receiver.core.accept_packet_at(&packet, start).unwrap();
        }
        // An IPv6 destination on an IPv4 socket: every send fails.
        receiver.last_rtcp_peer = Some(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            9,
            0,
            0,
        )));
        assert_eq!(receiver.poll_rtcp_and_send(start, 0).unwrap(), None);
        let first = start + Duration::from_millis(20);
        assert!(receiver.poll_rtcp_and_send(first, 0).is_err());
        let stats = receiver.stats();
        assert_eq!(stats.nack_packets, 0);
        assert_eq!(stats.nack_entries_sent, 0);
        assert_eq!(stats.feedback_packets, 0);
        assert_eq!(stats.nack_entries_deferred, 250);

        // Once sends succeed, every hole is requested at the next poll.
        let peer = StdUdpSocket::bind(loopback_any()).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        receiver.last_rtcp_peer = Some(peer.local_addr().unwrap());
        let second = first + Duration::from_millis(20);
        let bytes = receiver.poll_rtcp_and_send(second, 0).unwrap().unwrap();
        let mut requested = Vec::new();
        let mut received = 0;
        let mut buf = [0_u8; 2048];
        while received < bytes {
            let len = peer.recv(&mut buf).unwrap();
            received += len;
            requested
                .extend(rist_core::packet::rtcp::decode_nacks_from_compound(&buf[..len]).unwrap());
        }
        assert_eq!(requested, (0..250).map(|n| 2 * n + 1).collect::<Vec<_>>());
        let stats = receiver.stats();
        assert_eq!(stats.nack_packets, 2);
        assert_eq!(stats.nack_entries_sent, 250);
    }

    /// P9: a bound Simple receiver driven like the product (payload reads
    /// and `poll_rtcp_and_send` only) learns the sender's RTCP port from
    /// its RTP source and NACKs a lost packet, which the sender repairs.
    #[test]
    fn bound_simple_receiver_nacks_from_payload_reads_alone() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        receiver.set_recovery_tuning(static_tuning());
        assert_eq!(receiver.next_timeout(), None);
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver.local_addr().unwrap(), flow_id, 64)
                .unwrap();
        sender.set_recovery_tuning(static_tuning());
        let ntp = ntp_now();
        let start = Instant::now();
        sender.send_payload(b"zero", ntp, start).unwrap();
        // Sequence 1 is lost: built (so it is in the history), never sent.
        sender.build_payload(b"one", ntp, start);
        sender.send_payload(b"two", ntp, start).unwrap();

        let mut buf = [0_u8; 2048];
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while received.len() < 3 {
            while let Some((_from, payload)) = receiver.try_recv_payload(&mut buf).unwrap() {
                received.push((payload.sequence, payload.recovered));
            }
            receiver
                .poll_rtcp_and_send(Instant::now(), ntp_now())
                .unwrap();
            while sender
                .try_recv_feedback_and_retransmit(&mut buf)
                .unwrap()
                .is_some()
            {}
            assert!(
                Instant::now() < deadline,
                "no repair: received {received:?}, receiver {:?}, sender {:?}",
                receiver.stats(),
                sender.stats()
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            receiver.peer_addr(),
            Some(sender.local_addr().unwrap()),
            "the RTP peer"
        );
        assert_eq!(
            receiver.sessions.latest_control(),
            Some(sender.rtcp_local_addr().unwrap())
        );
        assert_eq!(received, vec![(0, false), (2, false), (1, true)]);
        assert!(receiver.stats().nack_packets >= 1);
        assert_eq!(sender.stats().retransmitted_packets, 1);
    }

    /// P9: one mio registration wakes for RTCP as well as RTP, and
    /// `try_recv_event` serves both sockets until both are drained.
    #[test]
    fn simple_receiver_source_wakes_for_rtcp_and_try_recv_event_reads_both() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        let mut poll = mio::Poll::new().unwrap();
        let mut events = mio::Events::with_capacity(8);
        poll.registry()
            .register(&mut receiver, Token(7), Interest::READABLE)
            .unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver.local_addr().unwrap(), flow_id, 64)
                .unwrap();
        // An echo request alone, on the RTCP port.
        sender.send_echo_request_at(ntp_now()).unwrap();
        poll.poll(&mut events, Some(Duration::from_secs(2)))
            .unwrap();
        assert!(events.iter().any(|event| event.token() == Token(7)));

        let mut buf = [0_u8; 2048];
        let event = receiver.try_recv_event(&mut buf).unwrap();
        let Some(SimpleReceiverEvent::Rtcp { from, responses }) = event else {
            panic!("expected RTCP, got {event:?}");
        };
        assert_eq!(from, sender.rtcp_local_addr().unwrap());
        assert_eq!(responses, 1, "the echo request is answered");
        assert_eq!(receiver.try_recv_event(&mut buf).unwrap(), None);

        sender
            .send_payload(b"payload", ntp_now(), Instant::now())
            .unwrap();
        poll.poll(&mut events, Some(Duration::from_secs(2)))
            .unwrap();
        let event = receiver.try_recv_event(&mut buf).unwrap();
        assert!(
            matches!(event, Some(SimpleReceiverEvent::Payload { ref payload, .. }) if payload.sequence == 0),
            "{event:?}"
        );
        assert_eq!(receiver.try_recv_event(&mut buf).unwrap(), None);
        poll.registry().deregister(&mut receiver).unwrap();
    }

    /// Two contributors on one Main port: each gets its keepalive on its
    /// own schedule, both are NACKed, and both are evicted once idle.
    #[test]
    fn main_receiver_serves_and_evicts_every_peer() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_recovery_tuning(static_tuning());
        let receiver_addr = receiver.local_addr().unwrap();
        let mut senders = [
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap(),
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap(),
        ];
        let ntp = ntp_now();
        let start = Instant::now();
        for sender in &mut senders {
            sender.send_payload(b"zero", ntp, start).unwrap();
            sender.build_payload(b"lost", ntp, start);
            sender.send_payload(b"two", ntp, start).unwrap();
        }
        let mut buf = [0_u8; 2048];
        let mut payloads = 0;
        let deadline = Instant::now() + Duration::from_secs(2);
        while payloads < 4 {
            while receiver.try_recv_payload(&mut buf).unwrap().is_some() {
                payloads += 1;
            }
            assert!(Instant::now() < deadline, "payloads: {payloads}");
        }
        assert_eq!(receiver.peer_count(), 2);
        let now = Instant::now();

        // One NACK per peer once the hole is due.
        let nack_at = now + Duration::from_millis(100);
        assert_eq!(receiver.poll_rtcp_and_send_all(nack_at, ntp).unwrap(), 2);
        for sender in &mut senders {
            let retries = loop {
                match sender.try_recv_feedback_and_retransmit(&mut buf).unwrap() {
                    Some(retries) => break retries,
                    None => {
                        assert!(Instant::now() < deadline, "no NACK");
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            };
            assert_eq!(retries.len(), 1);
            assert_eq!(retries[0].rtp_sequence, 1);
        }

        // The first poll arms each peer's timer; a keepalive interval later
        // both are due.
        let keepalive = GreKeepalive::librist_default([0; 6]);
        assert_eq!(receiver.poll_keepalive_all(now, keepalive).unwrap(), 0);
        let later = now + MainSessionConfig::default().keepalive_interval;
        assert_eq!(receiver.poll_keepalive_all(later, keepalive).unwrap(), 2);
        assert_eq!(receiver.poll_keepalive_all(later, keepalive).unwrap(), 0);
        for sender in &mut senders {
            let event = loop {
                match sender.try_recv_event(&mut buf).unwrap() {
                    Some(event) => break event,
                    None => {
                        assert!(Instant::now() < deadline, "no keepalive");
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            };
            assert!(
                matches!(event, MainSenderEvent::Keepalive { .. }),
                "{event:?}"
            );
        }

        assert_eq!(
            receiver.evict_idle_peers(now + Duration::from_millis(500), Duration::from_secs(1)),
            0
        );
        assert_eq!(
            receiver.evict_idle_peers(now + Duration::from_secs(2), Duration::from_secs(1)),
            2
        );
        assert_eq!(receiver.peer_count(), 0);
        assert_eq!(receiver.peer_addr(), None);
    }

    /// What a raw sink saw from a Main sender: data packets, SR, echo
    /// requests and keepalives.
    #[derive(Debug, Default)]
    struct SinkCounts {
        data: u64,
        sender_reports: u64,
        echo_requests: u64,
        keepalives: u64,
    }

    fn drain_sink(sink: &StdUdpSocket, counts: &mut SinkCounts) {
        let mut buf = [0u8; 2_048];
        while let Ok((len, _)) = sink.recv_from(&mut buf) {
            let datagram = &buf[..len];
            let Ok(reduced) = ReducedPacket::decode(datagram) else {
                if rist_core::packet::gre::KeepalivePacket::decode(datagram).is_ok() {
                    counts.keepalives += 1;
                }
                continue;
            };
            if !looks_like_rtcp(reduced.payload) {
                counts.data += 1;
                continue;
            }
            for packet in rist_core::packet::rtcp::decode_compound(reduced.payload).unwrap() {
                match packet {
                    rist_core::packet::rtcp::RtcpPacket::SenderReport(_) => {
                        counts.sender_reports += 1
                    }
                    rist_core::packet::rtcp::RtcpPacket::Echo(echo)
                        if echo.kind == rist_core::packet::rtcp::EchoKind::Request =>
                    {
                        counts.echo_requests += 1
                    }
                    _ => {}
                }
            }
        }
    }

    /// Every datagram waiting on a raw socket.
    fn drain_raw(socket: &StdUdpSocket) -> Vec<Vec<u8>> {
        let mut buf = [0u8; 2_048];
        let mut datagrams = Vec::new();
        while let Ok((len, _)) = socket.recv_from(&mut buf) {
            datagrams.push(buf[..len].to_vec());
        }
        datagrams
    }

    /// Asserts that every datagram is GRE with the key (nonce) and
    /// sequence fields: encrypted, never clear.
    fn assert_all_encrypted(datagrams: &[Vec<u8>]) {
        for datagram in datagrams {
            let (gre, _) = GreHeader::decode(datagram).unwrap();
            assert!(
                gre.key.is_some() && gre.sequence.is_some(),
                "clear datagram from a keyed endpoint: {:02x?}",
                &datagram[..datagram.len().min(16)]
            );
        }
    }

    /// A keyed Main receiver drops every clear packet a peer without the
    /// key sends (data, SR, keepalive, buffer negotiation, out-of-band),
    /// on the mio fast path too, counts them, delivers nothing, and makes
    /// no session for the source.
    #[test]
    fn keyed_main_receiver_drops_clear_datagrams_before_making_a_session() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_now();
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.set_recovery_tuning(RecoveryTuning::librist_like());
        let start = Instant::now();
        sender.poll_rtcp_and_send(start, ntp).unwrap();
        for index in 0..3u8 {
            sender.send_payload(&[index; 188], ntp, start).unwrap();
        }
        sender
            .poll_rtcp_and_send(start + Duration::from_secs(1), ntp)
            .unwrap();
        sender
            .send_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]))
            .unwrap();
        sender
            .send_buffer_negotiation(BufferNegotiation::session(1000, 0))
            .unwrap();
        sender.send_oob(b"out of band").unwrap();

        let mut buf = [0u8; 2_048];
        let mut dropped = 0;
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            match receiver.try_recv_event(&mut buf) {
                Ok(Some(event)) => panic!("keyed receiver took a clear packet: {event:?}"),
                Ok(None) => thread::sleep(Duration::from_millis(1)),
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                    dropped += 1;
                }
            }
        }
        assert!(dropped >= 7, "{dropped} clear datagrams dropped");
        let stats = receiver.stats();
        assert_eq!(stats.clear_packets_dropped, dropped);
        assert_eq!(stats.received_packets, 0);
        assert_eq!(receiver.peer_count(), 0);
        assert_eq!(
            receiver.psk_receive_counters().clear_packets_dropped,
            dropped
        );
    }

    fn wire_nonce(datagram: &[u8]) -> ([u8; 4], u32) {
        let (gre, _) = GreHeader::decode(datagram).unwrap();
        (
            gre.key.expect("encrypted").to_be_bytes(),
            gre.sequence.expect("encrypted"),
        )
    }

    /// A keyed multi-peer sender encrypts for each peer with its own nonce,
    /// for peers added before and after the key: with weights each peer
    /// gets different packets at the same GRE sequence, which a shared
    /// nonce would put under one AES-CTR keystream.
    #[test]
    fn keyed_multi_sender_gives_every_peer_its_own_nonce() {
        let ntp = ntp_now();
        let sinks = [raw_sink(), raw_sink(), raw_sink()];
        for weighted in [false, true] {
            let weight = u32::from(weighted);
            let mut sender = MainMioMultiSender::bind(loopback_any(), 0x1122_3344, 64).unwrap();
            sender
                .add_peer(sinks[0].local_addr().unwrap(), weight)
                .unwrap();
            sender.set_tx_key(PskKey::new(128, b"secret").unwrap());
            sender.set_rx_key(PskKey::receiver(128, b"secret").unwrap());
            sender
                .add_peer(sinks[1].local_addr().unwrap(), weight)
                .unwrap();
            sender
                .add_peer(sinks[2].local_addr().unwrap(), weight)
                .unwrap();
            let mut by_peer: HashMap<usize, ([u8; 4], u32)> = HashMap::new();
            for index in 0..6u8 {
                let sent = sender
                    .send_payload(&[index; 188], ntp, Instant::now())
                    .unwrap();
                for packet in sent.peer_packets {
                    by_peer
                        .entry(packet.peer)
                        .or_insert_with(|| wire_nonce(&packet.packet.bytes));
                }
            }
            assert_eq!(by_peer.len(), 3, "weighted={weighted}: {by_peer:?}");
            let nonces: std::collections::HashSet<[u8; 4]> =
                by_peer.values().map(|(nonce, _)| *nonce).collect();
            assert_eq!(nonces.len(), 3, "weighted={weighted}: peers share a nonce");
            // Every peer's first packet carried GRE sequence 0.
            assert!(by_peer.values().all(|(_, sequence)| *sequence == 0));
            for sink in &sinks {
                drain_raw(sink);
            }
        }
    }

    /// A keyed Main receiver answers each sender's session with its own
    /// nonce, also after the key is set again while the sessions exist.
    #[test]
    fn keyed_main_receiver_gives_every_session_its_own_nonce() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_now();
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let receiver_addr = receiver.local_addr().unwrap();
        let peers = [raw_sink(), raw_sink()];
        for peer in &peers {
            let mut core =
                MainSenderCore::new(flow_id, 64).with_tx_key(PskKey::new(128, b"secret").unwrap());
            let packet = core.send_payload(&[0x47; 188], ntp, Instant::now());
            peer.send_to(&packet.bytes, receiver_addr).unwrap();
        }
        let mut buf = [0u8; 2_048];
        let deadline = Instant::now() + Duration::from_secs(2);
        while receiver.peer_count() < 2 {
            let _ = receiver.try_recv_event(&mut buf);
            assert!(Instant::now() < deadline, "sessions not made");
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(receiver.psk_receive_counters().decrypt_rejected, 0);
        let read_feedback_nonces = |receiver: &mut MainMioReceiver| {
            peers
                .iter()
                .map(|peer| {
                    receiver
                        .send_feedback_to(peer.local_addr().unwrap())
                        .unwrap();
                    let mut buf = [0u8; 2_048];
                    let (len, _) = peer.recv_from(&mut buf).unwrap();
                    wire_nonce(&buf[..len])
                })
                .collect::<Vec<_>>()
        };
        let first = read_feedback_nonces(&mut receiver);
        assert_ne!(first[0].0, first[1].0, "sessions share a nonce: {first:?}");
        receiver.set_tx_key(PskKey::new(128, b"secret").unwrap());
        let second = read_feedback_nonces(&mut receiver);
        assert_ne!(
            second[0].0, second[1].0,
            "sessions share a nonce: {second:?}"
        );
        assert_eq!(second[0].1, second[1].1);
    }

    /// A keyed Main sender puts nothing clear on the wire on any send path:
    /// data, the startup copies of the first packet, SR and echo requests,
    /// keepalives, buffer negotiation, out-of-band data, retransmissions,
    /// duplicate repairs, echo responses and tail probes. Its peer is a
    /// keyed receiver core on a raw socket, which reads every datagram
    /// through the PSK checks.
    #[test]
    fn keyed_main_sender_sends_nothing_clear_on_any_path() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_now();
        let sink = raw_sink();
        sink.set_read_timeout(Some(Duration::from_millis(30)))
            .unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let mut sender = MainMioSender::connect(loopback_any(), sink_addr, flow_id, 64).unwrap();
        sender.set_tx_key(PskKey::new(128, b"secret").unwrap());
        sender.set_rx_key(PskKey::receiver(128, b"secret").unwrap());
        sender.set_recovery_tuning(RecoveryTuning {
            tail_probe: rist_core::TailProbe::On,
            // Six data packets would allow no probe at the default cap.
            tail_probe_max_per_mille: 1_000,
            ..RecoveryTuning::default()
        });
        let sender_addr = sender.local_addr().unwrap();
        let mut peer = MainReceiverCore::new(flow_id, "peer", NackMode::Range)
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let mut seen = Vec::new();
        let mut buf = [0u8; 2_048];
        // Reads what the sender sent; the peer takes everything but RTP
        // sequence 2 (a hole to NACK).
        let absorb = |peer: &mut MainReceiverCore, seen: &mut Vec<Vec<u8>>| {
            for datagram in drain_raw(&sink) {
                match peer.decode_datagram(&datagram).unwrap() {
                    MainPacket::Reduced(packet) if looks_like_rtcp(&packet.payload) => {
                        peer.handle_reduced_rtcp(packet.reduced, &packet.payload, ntp_now())
                            .unwrap();
                    }
                    MainPacket::Reduced(packet) => {
                        let rtp = RtpPacket::decode(&packet.payload).unwrap();
                        if rtp.header.sequence_number != 2 {
                            peer.accept_reduced_at(packet.reduced, &packet.payload, Instant::now())
                                .unwrap();
                        }
                    }
                    _ => {}
                }
                seen.push(datagram);
            }
        };
        let mut serve = |sender: &mut MainMioSender, for_ms: u64| {
            let until = Instant::now() + Duration::from_millis(for_ms);
            while Instant::now() < until {
                let _ = sender.try_recv_event(&mut buf);
                thread::sleep(Duration::from_millis(1));
            }
        };

        let start = Instant::now();
        sender.poll_rtcp_and_send(start, ntp).unwrap();
        sender
            .send_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]))
            .unwrap();
        sender
            .send_buffer_negotiation(BufferNegotiation::session(1000, 0))
            .unwrap();
        sender.send_oob(b"out of band").unwrap();
        for index in 0..6u8 {
            sender
                .send_payload(&[index; 188], ntp, Instant::now())
                .unwrap();
        }
        thread::sleep(Duration::from_millis(15));
        // The startup copies of the first packet.
        sender.poll_repairs_and_send(Instant::now()).unwrap();
        sender
            .poll_rtcp_and_send(Instant::now() + Duration::from_secs(1), ntp)
            .unwrap();
        absorb(&mut peer, &mut seen);

        // The peer's NACK for the hole, twice beyond the sender's spacing
        // (retransmission, then a duplicate repair), and its echo request.
        for _ in 0..2 {
            let feedback = peer.build_feedback();
            sink.send_to(&feedback.bytes, sender_addr).unwrap();
            serve(&mut sender, 12);
        }
        if let Some(report) = peer.poll_rtcp(Instant::now() + Duration::from_secs(1), ntp_now()) {
            sink.send_to(&report.bytes, sender_addr).unwrap();
        }
        serve(&mut sender, 10);
        // Idle after the burst: tail probes.
        for _ in 0..4 {
            thread::sleep(Duration::from_millis(20));
            sender.poll_repairs_and_send(Instant::now()).unwrap();
        }
        absorb(&mut peer, &mut seen);

        let stats = sender.stats();
        assert!(stats.retransmitted_packets >= 1, "{stats:?}");
        assert!(stats.duplicate_repairs >= 1, "{stats:?}");
        assert!(stats.echo_responses >= 1, "{stats:?}");
        assert!(stats.tail_probes >= 1, "{stats:?}");
        assert_eq!(stats.clear_packets_dropped, 0);
        assert_eq!(stats.decrypt_rejected, 0);
        assert!(seen.len() >= 12, "{} datagrams", seen.len());
        assert_all_encrypted(&seen);
        let peer_stats = peer.stats();
        assert_eq!(peer_stats.decrypt_rejected, 0);
        assert_eq!(peer_stats.decrypt_latched, 0);
        assert!(peer_stats.retry_packets_received >= 3, "{peer_stats:?}");
    }

    /// A Main receiver given only a receive key sends its NACKs, reports,
    /// echo requests and responses, keepalives, buffer negotiation and
    /// out-of-band data encrypted.
    #[test]
    fn main_receiver_with_only_a_receive_key_sends_nothing_clear() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_now();
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let receiver_addr = receiver.local_addr().unwrap();
        let peer_socket = raw_sink();
        peer_socket
            .set_read_timeout(Some(Duration::from_millis(30)))
            .unwrap();
        let peer_addr = peer_socket.local_addr().unwrap();
        let mut sender = MainSenderCore::new(flow_id, 64)
            .with_tx_key(PskKey::new(128, b"secret").unwrap())
            .with_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let now = Instant::now();
        assert_eq!(sender.poll_rtcp(now, ntp), None);
        let report = sender.poll_rtcp(now + Duration::from_secs(1), ntp).unwrap();
        peer_socket.send_to(&report.bytes, receiver_addr).unwrap();
        for index in 0..5u8 {
            let packet = sender.send_payload(&[index; 188], ntp, now);
            if index != 2 {
                peer_socket.send_to(&packet.bytes, receiver_addr).unwrap();
            }
        }
        let mut buf = [0u8; 2_048];
        let mut payloads = 0;
        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline {
            match receiver.try_recv_event(&mut buf).unwrap() {
                Some(MainReceiverEvent::Payload { .. }) => payloads += 1,
                Some(_) => {}
                None => thread::sleep(Duration::from_millis(1)),
            }
        }
        assert_eq!(payloads, 4);
        receiver
            .poll_all_rtcp_and_send(Instant::now() + Duration::from_secs(1), ntp_now())
            .unwrap();
        receiver
            .send_keepalive_to(peer_addr, GreKeepalive::librist_default([6, 5, 4, 3, 2, 1]))
            .unwrap();
        receiver
            .send_buffer_negotiation_to(peer_addr, BufferNegotiation::session(0, 500))
            .unwrap();
        receiver.send_oob_to(peer_addr, b"out of band").unwrap();
        thread::sleep(Duration::from_millis(10));
        let datagrams = drain_raw(&peer_socket);
        assert!(datagrams.len() >= 4, "{} datagrams", datagrams.len());
        assert_all_encrypted(&datagrams);
        for datagram in &datagrams {
            sender.decode_datagram(datagram).unwrap();
        }
        let stats = receiver.stats();
        assert_eq!(stats.clear_packets_dropped, 0);
        assert_eq!(stats.decrypt_rejected, 0);
        assert_eq!(sender.stats().decrypt_rejected, 0);
    }

    fn raw_sink() -> StdUdpSocket {
        let sink = StdUdpSocket::bind(loopback_any()).unwrap();
        sink.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        sink
    }

    /// A sender that is only ever handed data (the product's pattern) still
    /// sends its SR, echo request and (opted in) keepalive once they are
    /// due.
    #[test]
    fn main_sender_that_only_sends_still_reports_echoes_and_keeps_alive() {
        let sink = raw_sink();
        let mut sender =
            MainMioSender::connect(loopback_any(), sink.local_addr().unwrap(), 0x1122_3344, 64)
                .unwrap();
        sender.set_keepalive_mac([0; 6]);
        let ntp = ntp_now();
        let start = Instant::now();
        // The first send arms the timers; nothing else goes out. Echo
        // requests go every 100 ms (as librist), SR and keepalive every
        // second.
        sender.send_payload_meta(b"zero", ntp, start).unwrap();
        sender
            .send_payload_meta(b"one", ntp, start + Duration::from_millis(500))
            .unwrap();
        let mut counts = SinkCounts::default();
        thread::sleep(Duration::from_millis(20));
        sink.set_nonblocking(true).unwrap();
        drain_sink(&sink, &mut counts);
        assert_eq!(
            (
                counts.data,
                counts.sender_reports,
                counts.echo_requests,
                counts.keepalives
            ),
            (2, 0, 1, 0),
            "{counts:?}"
        );
        // A second later all three are due at the next send.
        sender
            .send_payload(b"two", ntp, start + Duration::from_millis(1_001))
            .unwrap();
        sender
            .send_payload_meta(b"three", ntp, start + Duration::from_millis(1_002))
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        drain_sink(&sink, &mut counts);
        assert_eq!(counts.data, 4, "{counts:?}");
        assert_eq!(counts.sender_reports, 1, "{counts:?}");
        assert_eq!(counts.echo_requests, 2, "{counts:?}");
        assert_eq!(counts.keepalives, 1, "{counts:?}");
        assert_eq!(sender.stats().sent_packets, 4);
    }

    /// An idle sender driven by `service` wakes about ten times a second
    /// (echo request every 100 ms; SR and keepalive every second), not every
    /// few hundred microseconds, and sends what is due at each wakeup.
    #[test]
    fn main_sender_service_sleeps_until_its_next_deadline() {
        let sink = raw_sink();
        sink.set_nonblocking(true).unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), sink.local_addr().unwrap(), 0x1122_3344, 64)
                .unwrap();
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let start = Instant::now();
        let mut now = start;
        let mut wakeups = 0;
        while now < start + Duration::from_secs(10) {
            let next = sender
                .service(now, ntp_now(), &mut buf)
                .unwrap()
                .expect("timers are armed");
            assert!(next > now, "deadline {next:?} not after {now:?}");
            assert!(next <= now + Duration::from_millis(100));
            wakeups += 1;
            now = next;
        }
        let mut counts = SinkCounts::default();
        thread::sleep(Duration::from_millis(20));
        drain_sink(&sink, &mut counts);
        assert!((100..=101).contains(&wakeups), "{wakeups} wakeups in 10 s");
        assert!((9..=10).contains(&counts.sender_reports), "{counts:?}");
        assert!((99..=100).contains(&counts.echo_requests), "{counts:?}");
        assert!((9..=10).contains(&counts.keepalives), "{counts:?}");
        assert_eq!(counts.data, 0);
    }

    /// Connected Main sender: a peer that is not listening (ICMP port
    /// unreachable) does not fail later sends or reads.
    #[test]
    fn connected_main_sender_ignores_a_refusing_peer() {
        let closed = StdUdpSocket::bind(loopback_any()).unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let mut sender = MainMioSender::connect(loopback_any(), closed_addr, 2, 64).unwrap();
        assert_eq!(sender.socket.connected_peer(), Some(closed_addr));
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        for n in 0..20u32 {
            sender
                .send_payload_meta(b"nobody", 0, Instant::now())
                .unwrap();
            thread::sleep(Duration::from_millis(1));
            assert!(sender.try_recv_event(&mut buf).unwrap().is_none(), "{n}");
        }
        assert_eq!(sender.stats().sent_packets, 20);
        assert_eq!(sender.pending_send_len(), 0);
    }

    /// End to end through mio: a registered sender wakes on the receiver's
    /// NACK and `service` repairs the lost packet; between events it sleeps
    /// until `service`'s deadline.
    #[test]
    fn registered_main_sender_wakes_for_a_nack_and_repairs() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_recovery_tuning(static_tuning());
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver.local_addr().unwrap(), flow_id, 64)
                .unwrap();
        sender.set_recovery_tuning(static_tuning());
        let mut poll = mio::Poll::new().unwrap();
        let mut events = mio::Events::with_capacity(8);
        poll.registry()
            .register(&mut sender, Token(1), Interest::READABLE)
            .unwrap();
        let ntp = ntp_now();
        let start = Instant::now();
        sender.send_payload_meta(b"zero", ntp, start).unwrap();
        sender.build_payload(b"lost", ntp, start);
        sender.send_payload_meta(b"two", ntp, start).unwrap();

        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let mut sender_buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while received.len() < 3 {
            while let Some((_from, payload)) = receiver.try_recv_payload(&mut buf).unwrap() {
                received.push((payload.sequence, payload.recovered));
            }
            receiver
                .poll_rtcp_and_send(Instant::now(), ntp_now())
                .unwrap();
            let next = sender
                .service(Instant::now(), ntp_now(), &mut sender_buf)
                .unwrap();
            let timeout = next
                .map(|at| at.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_secs(1))
                .min(Duration::from_millis(5));
            poll.poll(&mut events, Some(timeout)).unwrap();
            assert!(Instant::now() < deadline, "received {received:?}");
        }
        assert_eq!(received, vec![(0, false), (2, false), (1, true)]);
        assert_eq!(sender.stats().retransmitted_packets, 1);
        poll.registry().deregister(&mut sender).unwrap();
    }

    /// Counts the RTCP a Simple sink pair's RTCP socket received.
    fn drain_simple_rtcp(socket: &mut RtpUdpSocket, counts: &mut SinkCounts) {
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        while let Some((_, datagram)) = socket.recv_datagram(&mut buf).unwrap() {
            for packet in rist_core::packet::rtcp::decode_compound(datagram).unwrap() {
                match packet {
                    rist_core::packet::rtcp::RtcpPacket::SenderReport(_) => {
                        counts.sender_reports += 1
                    }
                    rist_core::packet::rtcp::RtcpPacket::Echo(echo)
                        if echo.kind == rist_core::packet::rtcp::EchoKind::Request =>
                    {
                        counts.echo_requests += 1
                    }
                    _ => {}
                }
            }
        }
    }

    /// Simple sender: `send_payload` sends the SR/echo request once due, and
    /// an idle sender driven by `service` wakes about ten times a second.
    #[test]
    fn simple_sender_drives_its_rtcp_from_sends_and_from_service() {
        let (mut sink_rtp, mut sink_rtcp) = bind_simple_pair(loopback_any(), 2, false).unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), sink_rtp.local_addr().unwrap(), 2, 64)
                .unwrap();
        assert_eq!(
            sender.rtp_socket.connected_peer(),
            Some(sink_rtp.local_addr().unwrap())
        );
        let ntp = ntp_now();
        let start = Instant::now();
        assert_eq!(sender.send_payload_meta(b"zero", ntp, start).unwrap(), 0);
        let owned = sender
            .send_payload(b"one", ntp, start + Duration::from_millis(1_001))
            .unwrap();
        assert_eq!((owned.sequence, &owned.bytes[12..]), (1, &b"one"[..]));
        thread::sleep(Duration::from_millis(20));
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let mut data = Vec::new();
        while let Some((_, datagram)) = sink_rtp.recv_datagram(&mut buf).unwrap() {
            data.push(datagram.to_vec());
        }
        assert_eq!(data.len(), 2);
        assert_eq!(data[1], owned.bytes);
        let mut counts = SinkCounts::default();
        drain_simple_rtcp(&mut sink_rtcp, &mut counts);
        assert_eq!(
            (counts.sender_reports, counts.echo_requests),
            (1, 1),
            "{counts:?}"
        );

        let mut now = start + Duration::from_millis(1_001);
        let end = now + Duration::from_secs(5);
        let mut wakeups = 0;
        while now < end {
            let next = sender.service(now, ntp, &mut buf).unwrap().unwrap();
            assert!(next > now && next <= now + Duration::from_millis(100));
            wakeups += 1;
            now = next;
        }
        assert!((50..=51).contains(&wakeups), "{wakeups}");
        thread::sleep(Duration::from_millis(20));
        drain_simple_rtcp(&mut sink_rtcp, &mut counts);
        assert!((5..=6).contains(&counts.sender_reports), "{counts:?}");
        assert!((50..=51).contains(&counts.echo_requests), "{counts:?}");
    }

    /// A registered Simple sender wakes for a NACK on its RTCP port and
    /// `service` repairs.
    #[test]
    fn registered_simple_sender_wakes_for_a_nack_and_repairs() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        receiver.set_recovery_tuning(static_tuning());
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver.local_addr().unwrap(), flow_id, 64)
                .unwrap();
        sender.set_recovery_tuning(static_tuning());
        let mut poll = mio::Poll::new().unwrap();
        let mut events = mio::Events::with_capacity(8);
        poll.registry()
            .register(&mut sender, Token(3), Interest::READABLE)
            .unwrap();
        let ntp = ntp_now();
        let start = Instant::now();
        sender.send_payload_meta(b"zero", ntp, start).unwrap();
        sender.build_payload(b"one", ntp, start);
        sender.send_payload_meta(b"two", ntp, start).unwrap();
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let mut sender_buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while received.len() < 3 {
            while let Some(event) = receiver.try_recv_event(&mut buf).unwrap() {
                if let SimpleReceiverEvent::Payload { payload, .. } = event {
                    received.push((payload.sequence, payload.recovered));
                }
            }
            receiver
                .poll_rtcp_and_send(Instant::now(), ntp_now())
                .unwrap();
            let next = sender
                .service(Instant::now(), ntp_now(), &mut sender_buf)
                .unwrap();
            let timeout = next
                .map(|at| at.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_secs(1))
                .min(Duration::from_millis(5));
            poll.poll(&mut events, Some(timeout)).unwrap();
            assert!(Instant::now() < deadline, "received {received:?}");
        }
        assert_eq!(received, vec![(0, false), (2, false), (1, true)]);
        assert_eq!(sender.stats().retransmitted_packets, 1);
    }

    /// Multi-peer sender: data alone drives the SR/echo and every peer's
    /// keepalive; `service` returns the next deadline.
    #[test]
    fn multi_sender_drives_its_timers_from_sends_and_service() {
        let sinks = [raw_sink(), raw_sink()];
        let mut sender = MainMioMultiSender::bind(loopback_any(), 2, 64).unwrap();
        sender.set_keepalive_mac([0; 6]);
        for sink in &sinks {
            sink.set_nonblocking(true).unwrap();
            sender.add_peer(sink.local_addr().unwrap(), 1).unwrap();
        }
        let ntp = ntp_now();
        let start = Instant::now();
        sender.send_payload(b"zero", ntp, start).unwrap();
        sender
            .send_payload(b"one", ntp, start + Duration::from_millis(1_001))
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        let mut total = SinkCounts::default();
        for sink in &sinks {
            let mut counts = SinkCounts::default();
            drain_sink(sink, &mut counts);
            assert_eq!(counts.keepalives, 1, "{counts:?}");
            total.data += counts.data;
            total.sender_reports += counts.sender_reports;
            total.echo_requests += counts.echo_requests;
        }
        assert!(total.data >= 2, "{total:?}");
        assert!(total.sender_reports >= 1, "{total:?}");
        assert!(total.echo_requests >= 1, "{total:?}");

        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let now = start + Duration::from_millis(1_050);
        let next = sender.service(now, ntp, &mut buf).unwrap().unwrap();
        assert!(next > now && next <= now + Duration::from_millis(100));
        assert_eq!(sender.next_timeout(), Some(next));
    }

    /// The MACs of the keepalives a raw sink received.
    fn sink_keepalive_macs(sink: &StdUdpSocket) -> Vec<[u8; 6]> {
        let mut buf = [0u8; 2_048];
        let mut macs = Vec::new();
        while let Ok((len, _)) = sink.recv_from(&mut buf) {
            if let Ok(packet) = rist_core::packet::gre::KeepalivePacket::decode(&buf[..len]) {
                macs.push(packet.keepalive.mac);
            }
        }
        macs
    }

    /// Without opting in, `send_payload` sends no keepalive and leaves the
    /// due one to the caller's own `poll_session_and_send_keepalive`; with
    /// `set_auto_keepalive` it sends the caller's keepalive itself.
    #[test]
    fn main_sender_keepalives_from_sends_are_opt_in() {
        let sink = raw_sink();
        sink.set_nonblocking(true).unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), sink.local_addr().unwrap(), 0x1122_3344, 64)
                .unwrap();
        let custom = GreKeepalive {
            mac: [1, 2, 3, 4, 5, 6],
            capabilities1: 0,
            capabilities2: 0,
            json: b"{}",
        };
        let ntp = ntp_now();
        let start = Instant::now();
        assert!(sender
            .poll_session_and_send_keepalive(start, custom)
            .unwrap()
            .keepalive
            .is_none());
        sender.send_payload_meta(b"zero", ntp, start).unwrap();
        sender
            .send_payload_meta(b"one", ntp, start + Duration::from_millis(1_001))
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        assert!(sink_keepalive_macs(&sink).is_empty());
        let poll = sender
            .poll_session_and_send_keepalive(start + Duration::from_millis(1_002), custom)
            .unwrap();
        assert!(poll.poll.keepalive_due);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(sink_keepalive_macs(&sink), vec![[1, 2, 3, 4, 5, 6]]);

        sender.set_auto_keepalive(custom);
        sender
            .send_payload_meta(b"two", ntp, start + Duration::from_millis(2_002))
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(sink_keepalive_macs(&sink), vec![[1, 2, 3, 4, 5, 6]]);
        sender.set_keepalive_mac([9; 6]);
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        sender
            .service(start + Duration::from_millis(3_002), ntp, &mut buf)
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(sink_keepalive_macs(&sink), vec![[9; 6]]);
        assert_eq!(
            sender.auto_keepalive.as_ref().map(|k| k.json.as_slice()),
            Some(&b"{}"[..])
        );
    }

    /// While SRP is not authenticated (a peer that went quiet is being
    /// re-authenticated) the SR/echo and repair timers stand still, so
    /// `service` must not return their past deadlines: it sleeps until the
    /// keepalive instead of spinning.
    #[test]
    fn main_sender_service_does_not_spin_while_reauthenticating() {
        let sink = raw_sink();
        sink.set_nonblocking(true).unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), sink.local_addr().unwrap(), 0x1122_3344, 64)
                .unwrap();
        let ntp = ntp_now();
        let start = Instant::now();
        sender.send_payload_meta(b"zero", ntp, start).unwrap();
        assert!(sender.next_timeout().is_some());
        // The peer was last heard at `start`; SRP is configured but the
        // session is not (yet, again) authenticated.
        sender.enable_srp_client("user", "password");
        sender.observe_peer_activity(start);
        assert!(!sender.srp_authenticated());
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let mut now = start + Duration::from_millis(500);
        let end = start + Duration::from_secs(10);
        let mut wakeups = 0;
        while now < end {
            let next = sender
                .service(now, ntp, &mut buf)
                .unwrap()
                .expect("keepalive timer is armed");
            assert!(next > now, "deadline {next:?} not after {now:?}");
            assert!(sender.next_timeout().is_some_and(|at| at > now));
            wakeups += 1;
            now = next;
        }
        assert!((9..=11).contains(&wakeups), "{wakeups} wakeups");
        // It did start re-authenticating after the session timeout.
        assert!(sender.last_reauthentication.is_some());
    }

    /// A bonded peer that re-authenticates holds up neither the SR/echo to
    /// the others nor `service`'s deadline.
    #[test]
    fn multi_sender_reports_to_authenticated_peers_while_one_reauthenticates() {
        let sinks = [raw_sink(), raw_sink()];
        let mut sender = MainMioMultiSender::bind(loopback_any(), 2, 64).unwrap();
        for sink in &sinks {
            sink.set_nonblocking(true).unwrap();
            sender.add_peer(sink.local_addr().unwrap(), 1).unwrap();
        }
        let ntp = ntp_now();
        let start = Instant::now();
        sender.send_payload(b"zero", ntp, start).unwrap();
        thread::sleep(Duration::from_millis(20));
        for sink in &sinks {
            drain_sink(sink, &mut SinkCounts::default());
        }
        // Peer 1 restarts SRP (as after a timeout); peer 0 stays up.
        sender.peer_runtime[1].srp = Some(EapSrpClientSession::new("user", "password"));
        assert_eq!(sender.peer_srp_authenticated(0), Some(true));
        assert_eq!(sender.peer_srp_authenticated(1), Some(false));

        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let mut now = start + Duration::from_millis(150);
        let end = start + Duration::from_millis(2_150);
        let mut wakeups = 0;
        while now < end {
            let next = sender.service(now, ntp, &mut buf).unwrap().unwrap();
            assert!(next > now, "deadline {next:?} not after {now:?}");
            wakeups += 1;
            now = next;
        }
        assert!((19..=22).contains(&wakeups), "{wakeups} wakeups");
        thread::sleep(Duration::from_millis(20));
        let mut up = SinkCounts::default();
        drain_sink(&sinks[0], &mut up);
        let mut down = SinkCounts::default();
        drain_sink(&sinks[1], &mut down);
        assert!(up.echo_requests >= 19, "{up:?}");
        assert!(up.sender_reports >= 1, "{up:?}");
        assert_eq!(
            (down.echo_requests, down.sender_reports),
            (0, 0),
            "{down:?}"
        );
        // Data to the healthy peer does not run the timers on every send.
        sender.set_peer_weight(1, 0);
        sender.send_payload(b"one", ntp, now).unwrap();
        assert!(sender.next_timer_at.is_some_and(|at| at > now));
    }

    /// `service` reads past datagrams it ignores (an unknown source), so
    /// what is queued behind them is served now, not at the next wakeup.
    #[test]
    fn multi_sender_service_reads_past_an_ignored_datagram() {
        let peer = StdUdpSocket::bind(loopback_any()).unwrap();
        let stray = StdUdpSocket::bind(loopback_any()).unwrap();
        let mut sender = MainMioMultiSender::bind(loopback_any(), 2, 64).unwrap();
        sender.add_peer(peer.local_addr().unwrap(), 1).unwrap();
        let to = sender.local_addr().unwrap();
        let keepalive = MainSenderCore::new(7, 8)
            .build_keepalive(GreKeepalive::librist_default([0; 6]))
            .bytes;
        stray.send_to(&keepalive, to).unwrap();
        peer.send_to(&keepalive, to).unwrap();
        thread::sleep(Duration::from_millis(20));
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        sender.service(Instant::now(), ntp_now(), &mut buf).unwrap();
        assert!(sender.peer_last_activity(0).is_some());
        assert!(sender.socket.recv_datagram(&mut buf).unwrap().is_none());
    }

    /// The Simple sender reads past feedback from an address that is not
    /// its peer.
    #[test]
    fn simple_sender_service_reads_past_feedback_from_another_address() {
        let (sink_rtp, _sink_rtcp) = bind_simple_pair(loopback_any(), 2, false).unwrap();
        let (_stray_rtp, stray_rtcp) = bind_simple_pair(loopback_any(), 4, false).unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), sink_rtp.local_addr().unwrap(), 2, 64)
                .unwrap();
        let to = sender.rtcp_socket.local_addr().unwrap();
        let mut stray = stray_rtcp;
        stray
            .send_packet_to(to, b"\x80\xc9\x00\x01\0\0\0\x04")
            .unwrap();
        stray
            .send_packet_to(to, b"\x80\xc9\x00\x01\0\0\0\x04")
            .unwrap();
        thread::sleep(Duration::from_millis(20));
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        sender.service(Instant::now(), ntp_now(), &mut buf).unwrap();
        assert!(sender
            .rtcp_socket
            .recv_datagram(&mut buf)
            .unwrap()
            .is_none());
    }

    /// Stopped at the read limit with datagrams left, `service` asks to be
    /// called again at once: an edge-triggered source would not wake it.
    #[test]
    fn service_asks_to_run_again_when_it_stops_at_the_read_limit() {
        let mut sender = MainMioSender::listen(loopback_any(), 2, 64).unwrap();
        let to = sender.local_addr().unwrap();
        let flood = StdUdpSocket::bind(loopback_any()).unwrap();
        for _ in 0..SERVICE_READ_LIMIT + 50 {
            flood.send_to(b"not rist", to).unwrap();
        }
        thread::sleep(Duration::from_millis(20));
        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let now = Instant::now();
        assert_eq!(sender.service(now, ntp_now(), &mut buf).unwrap(), Some(now));
        let later = Instant::now();
        assert_eq!(sender.service(later, ntp_now(), &mut buf).unwrap(), None);
        assert!(sender.socket.recv_datagram(&mut buf).unwrap().is_none());
    }

    fn loopback_any() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    }

    fn ipv6_loopback_any() -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
    }

    fn loopback_interface() -> NetworkInterface {
        #[cfg(target_os = "macos")]
        {
            NetworkInterface::Name("lo0".to_string())
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            NetworkInterface::Name("lo".to_string())
        }
        #[cfg(not(unix))]
        {
            NetworkInterface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
    }

    #[cfg(unix)]
    #[test]
    fn normalizes_enobufs_to_would_block() {
        let error = normalize_udp_send_error(io::Error::from_raw_os_error(libc::ENOBUFS));

        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        let source = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<io::Error>())
            .expect("normalized error must retain the operating-system error");
        assert_eq!(source.raw_os_error(), Some(libc::ENOBUFS));
    }

    #[cfg(unix)]
    #[test]
    fn icmp_errors_reported_for_earlier_datagrams_are_recognised() {
        for errno in [
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::EHOSTDOWN,
            libc::ENOPROTOOPT,
            libc::EOPNOTSUPP,
        ] {
            assert!(
                is_reported_icmp_error(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
        assert!(is_reported_icmp_error(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        for errno in [libc::EMSGSIZE, libc::ENOBUFS, libc::EAGAIN, libc::EBADF] {
            assert!(
                !is_reported_icmp_error(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
    }

    #[test]
    fn preserves_non_enobufs_send_errors() {
        let error = normalize_udp_send_error(io::Error::from(io::ErrorKind::ConnectionRefused));

        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(error.get_ref().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn librist_socket_pressure_keeps_encoded_bytes_and_bounds_attempts() {
        use rist_core::advanced::AdvancedControl;

        let sink = raw_sink();
        let peer = sink.local_addr().unwrap();
        let mut socket = RtpUdpSocket::bind(loopback_any(), 2).unwrap();
        socket.librist_socket_retries = true;
        let mut pending = VecDeque::new();
        let mut spare = Vec::new();

        socket.test_send_errors.extend([libc::EAGAIN; 2]);
        send_or_queue(
            &mut socket,
            &mut pending,
            &mut spare,
            peer,
            b"head",
            b"body",
        )
        .unwrap();
        let mut wire = [0; 128];
        assert_eq!(sink.recv(&mut wire).unwrap(), 8);
        assert_eq!(&wire[..8], b"headbody");
        assert_eq!(
            socket.backpressure_stats,
            SocketBackpressureStats {
                retries: 2,
                drops: 0
            }
        );

        socket.test_send_errors.extend([libc::EAGAIN; 10]);
        send_or_queue(&mut socket, &mut pending, &mut spare, peer, b"dropped", &[]).unwrap();
        assert!(socket.test_send_errors.is_empty());
        assert_eq!(
            socket.backpressure_stats,
            SocketBackpressureStats {
                retries: 11,
                drops: 1
            }
        );
        socket.test_send_errors.push_back(libc::ENOBUFS);
        send_or_queue(
            &mut socket,
            &mut pending,
            &mut spare,
            peer,
            b"also dropped",
            &[],
        )
        .unwrap();
        assert_eq!(
            socket.backpressure_stats,
            SocketBackpressureStats {
                retries: 11,
                drops: 2
            }
        );

        let mut control = Vec::new();
        AdvancedControl::Keepalive {
            mac: [0; 6],
            capabilities: 0,
            json: &[],
        }
        .encode_packet(1, 0, 2, &mut control)
        .unwrap();
        socket.test_send_errors.push_back(libc::EAGAIN);
        send_or_queue(&mut socket, &mut pending, &mut spare, peer, &control, &[]).unwrap();
        assert_eq!(
            socket.backpressure_stats,
            SocketBackpressureStats {
                retries: 11,
                drops: 3
            }
        );
        assert!(pending.is_empty());
        sink.set_nonblocking(true).unwrap();
        let err = sink.recv(&mut wire).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        socket.librist_socket_retries = false;
        socket.test_send_errors.push_back(libc::ENOBUFS);
        send_or_queue(
            &mut socket,
            &mut pending,
            &mut spare,
            peer,
            b"deferred",
            &[],
        )
        .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            flush_queue(&mut socket, &mut pending, &mut spare).unwrap(),
            1
        );
        sink.set_nonblocking(false).unwrap();
        let size = sink.recv(&mut wire).unwrap();
        assert_eq!(&wire[..size], b"deferred");
    }

    #[cfg(unix)]
    #[test]
    fn librist_socket_pressure_clears_a_previous_connected_icmp_error() {
        let sink = raw_sink();
        let peer = sink.local_addr().unwrap();
        let mut socket = RtpUdpSocket::connect(loopback_any(), peer, 2).unwrap();
        socket.librist_socket_retries = true;
        socket
            .test_send_errors
            .extend([libc::ECONNREFUSED, libc::EAGAIN]);
        assert_eq!(
            send_parts(&mut socket, peer, b"next", b" media").unwrap(),
            DatagramWrite::Sent
        );
        let mut wire = [0; 64];
        let size = sink.recv(&mut wire).unwrap();
        assert_eq!(&wire[..size], b"next media");

        socket.test_send_errors.extend([libc::ECONNREFUSED; 2]);
        assert_eq!(
            send_parts(&mut socket, peer, b"not sent", &[]).unwrap(),
            DatagramWrite::Dropped
        );
        assert_eq!(
            socket.backpressure_stats,
            SocketBackpressureStats {
                retries: 1,
                drops: 0,
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn librist_pressure_drops_the_original_and_a_nack_uses_the_stored_source_clock() {
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), 2, "sink", NackMode::Range).unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver.local_addr().unwrap(), 2, 32)
                .unwrap();
        sender.set_arrival_clock(Some(|| 456 << 32));
        sender.set_recovery_tuning(RecoveryTuning::librist_like());
        sender.set_recovery_config(RecoveryConfig::default(), CongestionControlMode::Off);
        let started = Instant::now();
        let source_ntp = 123 << 32;
        sender
            .rtp_socket
            .test_send_errors
            .extend([libc::EAGAIN; 10]);
        let original = sender.send_payload(b"media", source_ntp, started).unwrap();
        let header = RtpPacket::decode(&original.bytes).unwrap().header;
        assert_eq!(
            header.timestamp,
            rist_core::time::mpegts_rtp_timestamp(456 << 32)
        );
        assert_eq!(header.sequence_number, 0);
        assert_eq!(sender.pending_send_len(), 0);
        let mut wire = [0; 1500];
        assert!(receiver
            .rtp_socket
            .recv_packet(&mut wire)
            .unwrap()
            .is_none());

        let nack = rist_core::packet::rtcp::encode_nack_compound(NackMode::Range, 2, "sink", &[0]);
        let feedback_peer = sender.rtcp_local_addr().unwrap();
        sender.rtp_socket.test_send_errors.push_back(libc::ENOBUFS);
        receiver
            .rtcp_socket
            .send_packet_to(feedback_peer, &nack)
            .unwrap();
        let deadline = started + Duration::from_secs(1);
        while sender.socket_backpressure_stats().drops < 2 {
            let now = Instant::now();
            assert!(now < deadline, "waiting for the refused repair");
            sender.service(now, ntp_now(), &mut wire).unwrap();
        }
        assert_eq!(sender.stats().retransmitted_packets, 0);
        receiver
            .rtcp_socket
            .send_packet_to(feedback_peer, &nack)
            .unwrap();
        loop {
            let now = Instant::now();
            sender.service(now, ntp_now(), &mut wire).unwrap();
            if let Some((_, repair)) = receiver.rtp_socket.recv_packet(&mut wire).unwrap() {
                assert_eq!(repair.header.sequence_number, 0);
                assert_eq!(repair.header.ssrc, 3);
                assert_eq!(
                    repair.header.timestamp,
                    rist_core::time::mpegts_rtp_timestamp(source_ntp)
                );
                assert_eq!(repair.payload, b"media");
                break;
            }
            assert!(now < deadline, "waiting for the NACK repair");
            thread::yield_now();
        }
        assert_eq!(
            sender.socket_backpressure_stats(),
            SocketBackpressureStats {
                retries: 9,
                drops: 2
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn librist_socket_pressure_on_one_sender_leg_leaves_the_other_leg_carrying_media() {
        let congested = raw_sink();
        let healthy = raw_sink();
        let mut sender = MainMioMultiSender::bind(loopback_any(), 2, 32).unwrap();
        sender.add_peer(congested.local_addr().unwrap(), 0).unwrap();
        sender.set_recovery_tuning(RecoveryTuning::librist_like());
        sender
            .add_peer_with_network(
                healthy.local_addr().unwrap(),
                0,
                MainMioPeerNetwork {
                    local: loopback_any(),
                    interface: NetworkInterface::Default,
                    multicast_hop_limit: None,
                },
            )
            .unwrap();
        assert!(sender.paths[0].1.librist_socket_retries);
        sender.socket.test_send_errors.extend([libc::EAGAIN; 10]);
        let admitted = sender
            .send_payload(b"media", ntp_now(), Instant::now())
            .unwrap();
        assert_eq!(admitted.peers, [0, 1]);
        assert_eq!(sender.stats().sent_packets, 1);
        assert_eq!(sender.peer_stats(0).unwrap().sent_packets, 0);
        assert_eq!(sender.peer_stats(1).unwrap().sent_packets, 1);
        assert_eq!(sender.pending_send_len(), 0);
        assert_eq!(
            sender.socket_backpressure_stats(),
            SocketBackpressureStats {
                retries: 9,
                drops: 1
            }
        );
        let mut actual = [0; 1500];
        let size = healthy.recv(&mut actual).unwrap();
        assert_eq!(&actual[..size], admitted.peer_packets[1].packet.bytes);
    }

    #[cfg(unix)]
    #[test]
    fn librist_dropped_main_originals_leave_bandwidth_for_a_nack() {
        let flow = 0x1122_3344;
        let sink = raw_sink();
        let mut sender =
            MainMioSender::connect(loopback_any(), sink.local_addr().unwrap(), flow, 64).unwrap();
        sender.set_recovery_config(
            RecoveryConfig {
                length_min: Duration::from_secs(5),
                length_max: Duration::from_secs(5),
                max_bitrate: 1,
                ..RecoveryConfig::default()
            },
            CongestionControlMode::Aggressive,
        );
        sender.set_recovery_tuning(RecoveryTuning {
            duplicate_late_repairs: false,
            history_by_time: false,
            librist_retry_pacing: false,
            ..RecoveryTuning::librist_like()
        });
        let now = Instant::now();
        let start = now - Duration::from_millis(180);
        let ntp = ntp_now();
        sender.core.record_primary_bandwidth(start, 0);
        sender.socket.test_send_errors.extend([libc::ENOBUFS; 40]);
        let mut requested = 0;
        for i in 0..32 {
            requested = sender
                .send_payload(&[b'x'; 64], ntp, start + Duration::from_millis(i))
                .unwrap()
                .rtp_sequence;
        }
        assert!(sender.socket_backpressure_stats().drops >= 32);
        assert_eq!(sender.pending_send_len(), 0);
        sender.socket.test_send_errors.clear();

        let rtcp = rist_core::packet::rtcp::encode_nack_compound(
            NackMode::Range,
            flow,
            "sink",
            &[requested],
        );
        let mut nack = rist_core::packet::gre::reduced_header(
            1,
            0,
            ReducedHeader {
                src_port: 0,
                dst_port: 0,
            },
        )
        .as_slice()
        .to_vec();
        nack.extend_from_slice(&rtcp);
        sink.send_to(&nack, sender.local_addr().unwrap()).unwrap();
        let mut wire = [0; MAX_RIST_DATAGRAM_SIZE];
        let deadline = now + Duration::from_secs(1);
        loop {
            if let Some(MainSenderEvent::Feedback { retries, .. }) =
                sender.try_recv_event(&mut wire).unwrap()
            {
                assert_eq!(retries.len(), 1);
                assert_eq!(retries[0].rtp_sequence, requested);
                break;
            }
            assert!(Instant::now() < deadline, "waiting for the NACK repair");
            thread::yield_now();
        }
        assert_eq!(sender.stats().retransmit_refused_bitrate, 0);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_simple_startup_copy_does_not_refund_the_nack_retry_slot() {
        let receiver = SimpleMioReceiver::bind(loopback_any(), 2, "sink", NackMode::Range).unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver.local_addr().unwrap(), 2, 32)
                .unwrap();
        sender.set_recovery_tuning(RecoveryTuning {
            first_packet_late_copy: Duration::ZERO,
            tail_probe: rist_core::TailProbe::Off,
            librist_socket_retries: true,
            ..RecoveryTuning::default()
        });
        sender.set_recovery_config(
            RecoveryConfig {
                max_retries: 1,
                ..RecoveryConfig::default()
            },
            CongestionControlMode::Off,
        );
        let now = Instant::now();
        sender.build_payload(b"original", ntp_now(), now);
        let retry = sender.core.retransmit_at(&[0], now).pop().unwrap();
        assert_eq!(sender.send_outbound(&retry).unwrap(), retry.bytes.len());
        let before = sender.stats();

        sender
            .rtp_socket
            .test_send_errors
            .extend([libc::EAGAIN; 10]);
        let due = now + Duration::from_millis(1);
        assert_eq!(sender.poll_repairs_and_send(due).unwrap(), 0);
        let after = sender.stats();
        assert_eq!(after.retransmitted_packets, before.retransmitted_packets);
        assert_eq!(after.retransmitted_bytes, before.retransmitted_bytes);
        assert_eq!(after.duplicate_repairs, before.duplicate_repairs);
        assert_eq!(
            after.repairs_dropped_queue_full,
            before.repairs_dropped_queue_full + 1
        );
        assert!(sender.core.retransmit_at(&[0], due).is_empty());
        assert_eq!(sender.stats().retransmit_refused_max_retries, 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_scheduled_send_error_refunds_the_failed_packet_and_the_unattempted_suffix() {
        let sink = SimpleMioReceiver::bind(loopback_any(), 2, "sink", NackMode::Range).unwrap();
        for bounded in [false, true] {
            let mut sender =
                SimpleMioSender::connect(loopback_any(), sink.local_addr().unwrap(), 2, 32)
                    .unwrap();
            sender.set_recovery_tuning(RecoveryTuning {
                tail_probe: rist_core::TailProbe::Off,
                librist_socket_retries: bounded,
                ..RecoveryTuning::default()
            });
            let now = Instant::now();
            sender.build_payload(b"original", ntp_now(), now);
            let original_retry = sender.core.retransmit_at(&[0], now).pop().unwrap();
            assert_eq!(
                sender.send_outbound(&original_retry).unwrap(),
                original_retry.bytes.len()
            );
            let before = sender.stats();

            sender.rtp_socket.test_send_errors.push_back(libc::EMSGSIZE);
            let error = sender
                .poll_repairs_and_send(now + Duration::from_millis(12))
                .unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EMSGSIZE));
            let after = sender.stats();
            assert_eq!(after.retransmitted_packets, before.retransmitted_packets);
            assert_eq!(after.retransmitted_bytes, before.retransmitted_bytes);
            assert_eq!(after.duplicate_repairs, before.duplicate_repairs);
            assert_eq!(
                after.repairs_dropped_queue_full,
                before.repairs_dropped_queue_full + 2
            );
            assert_eq!(sender.core.next_repair_at(), None);
            assert_eq!(
                sender.socket_backpressure_stats(),
                SocketBackpressureStats::default()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn bounded_simple_tail_probe_keeps_backoff_and_refunds_the_unsent_probe() {
        let sink = SimpleMioReceiver::bind(loopback_any(), 2, "sink", NackMode::Range).unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), sink.local_addr().unwrap(), 2, 32).unwrap();
        sender.set_recovery_tuning(RecoveryTuning {
            duplicate_late_repairs: false,
            tail_probe: rist_core::TailProbe::On,
            tail_probe_max_per_mille: 500,
            librist_socket_retries: true,
            ..RecoveryTuning::default()
        });
        let now = Instant::now();
        sender.build_payload(b"first", ntp_now(), now);
        sender.build_payload(b"tail", ntp_now(), now + Duration::from_micros(1));
        let due = sender.core.next_repair_at().unwrap();

        sender.rtp_socket.test_send_errors.push_back(libc::ENOBUFS);
        assert_eq!(sender.poll_repairs_and_send(due).unwrap(), 0);
        assert_eq!(sender.stats().tail_probes, 0);
        assert_eq!(sender.stats().retransmitted_packets, 0);
        assert_eq!(sender.stats().repairs_dropped_queue_full, 1);
        let next = sender.core.next_repair_at().unwrap();
        assert!(next > due);
        assert_eq!(sender.poll_repairs_and_send(next).unwrap(), 1);
        assert_eq!(sender.stats().tail_probes, 1);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_single_main_and_direct_scheduled_writes_report_only_accepted_packets() {
        for (direct, bounded) in [(false, false), (false, true), (true, false), (true, true)] {
            let sink = raw_sink();
            let remote = sink.local_addr().unwrap();
            let mut sender = MainMioSender::connect(loopback_any(), remote, 2, 32).unwrap();
            sender.set_recovery_tuning(RecoveryTuning {
                first_packet_late_copy: Duration::ZERO,
                tail_probe: rist_core::TailProbe::Off,
                librist_socket_retries: bounded,
                ..RecoveryTuning::default()
            });
            if direct {
                sender.enable_advanced(rist_core::VirtualPorts::default());
                let mut peer = MainSenderCore::new(2, 4);
                let keepalive = peer.build_keepalive(advanced_main_keepalive(
                    GreKeepalive::librist_default([1; 6]),
                ));
                sender
                    .handle_datagram(remote, &keepalive.bytes, false)
                    .unwrap();
                assert!(sender.sends_direct_media());
            }
            let now = Instant::now();
            sender.send_payload(b"original", ntp_now(), now).unwrap();
            sender.socket.test_send_errors.push_back(libc::ENOBUFS);
            let copied = u64::from(!bounded);
            assert_eq!(
                sender
                    .poll_repairs_and_send(now + Duration::from_millis(1))
                    .unwrap(),
                copied as usize,
            );
            let stats = sender.stats();
            assert_eq!(stats.retransmitted_packets, copied);
            assert_eq!(stats.duplicate_repairs, copied);
            assert_eq!(stats.repairs_dropped_queue_full, u64::from(bounded));
            assert_eq!(sender.socket_backpressure_stats().drops, u64::from(bounded));
            assert_eq!(sender.pending_send_len(), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn bounded_multi_main_and_direct_scheduled_writes_refund_the_requesting_peer() {
        for direct in [false, true] {
            let sink = raw_sink();
            let remote = sink.local_addr().unwrap();
            let mut sender = MainMioMultiSender::bind(loopback_any(), 2, 32).unwrap();
            let peer = sender.add_peer(remote, 0).unwrap();
            sender.set_recovery_tuning(RecoveryTuning {
                librist_socket_retries: true,
                ..RecoveryTuning::default()
            });
            sender.set_recovery_config(RecoveryConfig::default(), CongestionControlMode::Off);
            if direct {
                sender.enable_advanced();
                let mut remote_core = MainSenderCore::new(2, 4);
                let keepalive = remote_core.build_keepalive(advanced_main_keepalive(
                    GreKeepalive::librist_default([1; 6]),
                ));
                sender
                    .handle_datagram(None, remote, &keepalive.bytes, false)
                    .unwrap();
                assert!(sender.peer_runtime[peer].advanced_media(remote));
            }
            let now = Instant::now();
            sender.send_payload(b"original", ntp_now(), now).unwrap();
            for elapsed in [0, 1] {
                let at = now + Duration::from_millis(elapsed);
                let mut retries = sender.core.retransmit_advanced_routed_for_peer(
                    &mut sender.peer_runtime[peer].sender,
                    None,
                    &[0],
                    at,
                );
                assert_eq!(retries.len(), 1);
                sender
                    .send_path_retries(peer, peer, &mut retries, at)
                    .unwrap();
                assert_eq!(retries.len(), 1);
            }
            let before = sender.peer_stats(peer).unwrap();

            sender.socket.test_send_errors.push_back(libc::ENOBUFS);
            assert_eq!(
                sender
                    .poll_repairs_and_send(now + Duration::from_millis(2))
                    .unwrap(),
                0
            );
            let after = sender.peer_stats(peer).unwrap();
            assert_eq!(after.retransmitted_packets, before.retransmitted_packets);
            assert_eq!(after.retransmitted_bytes, before.retransmitted_bytes);
            assert_eq!(after.duplicate_repairs, before.duplicate_repairs);
            assert_eq!(
                after.repairs_dropped_queue_full,
                before.repairs_dropped_queue_full + 1
            );
            assert_eq!(sender.socket_backpressure_stats().drops, 1);
        }
    }

    #[test]
    fn full_pending_queue_rejects_before_sequence_and_history_commit() {
        let receiver =
            SimpleMioReceiver::bind(loopback_any(), 0x1122_3344, "receiver", NackMode::Range)
                .unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let now = Instant::now();
        let ntp = ntp_now();

        let mut simple = SimpleMioSender::connect(local, receiver_addr, 0x1122_3344, 64).unwrap();
        simple
            .pending
            .resize_with(PENDING_SEND_CAPACITY, || PendingDatagram {
                bytes: vec![0u8; 1],
                peer: receiver_addr,
            });
        let error = simple.send_payload(b"not-accepted", ntp, now).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(simple.core.next_sequence(), 0);

        let mut main = MainMioSender::connect(local, receiver_addr, 0x5566_7788, 64).unwrap();
        main.pending
            .resize_with(PENDING_SEND_CAPACITY, || PendingDatagram {
                bytes: vec![0u8; 1],
                peer: receiver_addr,
            });
        let error = main.send_payload(b"not-accepted", ntp, now).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        main.pending.clear();
        assert_eq!(
            main.build_payload(b"first-accepted", ntp, now).rtp_sequence,
            0
        );
    }

    #[test]
    fn simple_profile_receiver_caller_discovers_sender_listener() {
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = SimpleMioSender::listen(loopback_any(), flow_id, 64).unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let mut receiver = SimpleMioReceiver::connect(
            loopback_any(),
            sender_addr,
            flow_id,
            "caller",
            NackMode::Range,
        )
        .unwrap();
        let receiver_addr = receiver.local_addr().unwrap();

        let error = sender.send_payload(b"too-early", ntp, now).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert_eq!(sender.core.next_sequence(), 0);

        receiver.send_feedback().unwrap().unwrap();
        let mut feedback_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while sender.peer_addr().is_none() {
            sender
                .try_recv_feedback_and_retransmit(&mut feedback_buf)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for Simple caller discovery"
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.peer_addr(), Some(receiver_addr));

        sender.send_payload(b"reverse-simple", ntp, now).unwrap();
        let mut payload_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match receiver.try_recv_payload(&mut payload_buf).unwrap() {
                Some((from, payload)) => {
                    assert_eq!(from, sender_addr);
                    assert_eq!(payload.payload, b"reverse-simple");
                    break;
                }
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for reverse Simple payload"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    #[test]
    fn main_profile_receiver_caller_discovers_sender_listener() {
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainMioSender::listen(loopback_any(), flow_id, 64).unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let mut receiver = MainMioReceiver::connect(
            loopback_any(),
            sender_addr,
            flow_id,
            "caller",
            NackMode::Range,
        )
        .unwrap();
        let receiver_addr = receiver.local_addr().unwrap();

        let error = sender.send_payload(b"too-early", ntp, now).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        receiver
            .send_keepalive_to(
                sender_addr,
                GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]),
            )
            .unwrap();

        let mut sender_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match sender.try_recv_event(&mut sender_buf).unwrap() {
                Some(MainSenderEvent::Keepalive { from, .. }) => {
                    assert_eq!(from, receiver_addr);
                    break;
                }
                Some(event) => panic!("unexpected Main sender event: {event:?}"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for Main caller discovery"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert_eq!(sender.peer_addr(), Some(receiver_addr));

        sender.send_payload(b"reverse-main", ntp, now).unwrap();
        let mut receiver_buf = [0u8; 1500];
        let payload = recv_main_payload_eventually(&mut receiver, &mut receiver_buf);
        assert_eq!(payload.payload, b"reverse-main");
    }

    #[test]
    fn main_profile_reverse_roles_use_caller_and_listener_srp_roles() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut sender = MainMioSender::listen(loopback_any(), flow_id, 64).unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"reverse-roles").unwrap();
        sender.enable_srp_authenticator(store);

        let mut receiver = MainMioReceiver::connect(
            loopback_any(),
            sender_addr,
            flow_id,
            "caller",
            NackMode::Range,
        )
        .unwrap();
        receiver.enable_srp_client("rist", b"reverse-roles");
        receiver
            .send_keepalive_to(
                sender_addr,
                GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]),
            )
            .unwrap();
        receiver.start_srp_authentication().unwrap();

        let mut sender_buf = [0u8; 2048];
        let mut receiver_buf = [0u8; 2048];
        let deadline = Instant::now() + SRP_HANDSHAKE_TIMEOUT;
        while !sender.srp_authenticated() || !receiver.srp_authenticated() {
            sender.try_recv_event(&mut sender_buf).unwrap();
            receiver.try_recv_event(&mut receiver_buf).unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out authenticating reverse Main roles"
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sender.peer_addr(), Some(receiver.local_addr().unwrap()));
        assert_eq!(receiver.peer_addr(), Some(sender_addr));

        sender
            .send_payload(b"authenticated-reverse-main", ntp, Instant::now())
            .unwrap();
        let payload = recv_main_payload_eventually(&mut receiver, &mut receiver_buf);
        assert_eq!(payload.payload, b"authenticated-reverse-main");
    }

    #[test]
    fn main_profile_dispatches_udp_traffic_into_isolated_bounded_queues() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let now = Instant::now();
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.set_recovery_tuning(without_startup_copy());

        sender.send_payload(b"first", ntp, now).unwrap();
        sender.send_payload(b"second", ntp, now).unwrap();
        assert!(sender.poll_rtcp_and_send(now, ntp).unwrap().is_none());
        sender
            .poll_rtcp_and_send(now + Duration::from_secs(1), ntp)
            .unwrap()
            .unwrap();
        sender.send_eapol_frame(&EapolFrame::start(3)).unwrap();
        sender
            .send_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]))
            .unwrap();
        sender
            .send_buffer_negotiation(BufferNegotiation::session(1000, 250))
            .unwrap();
        sender.send_oob(b"tunnel packet").unwrap();

        let unknown_socket = StdUdpSocket::bind(loopback_any()).unwrap();
        let mut unknown = Vec::new();
        GreHeader {
            protocol_type: 0x1234,
            version: 1,
            key: None,
            sequence: Some(99),
        }
        .encode(&mut unknown);
        unknown.extend_from_slice(b"opaque control");
        unknown_socket.send_to(&unknown, receiver_addr).unwrap();

        let mut queues = MainReceiverEventQueues::new(1);
        let mut buf = [0u8; 1500];
        let mut consumed = 0;
        let mut full = 0;
        let deadline = Instant::now() + Duration::from_secs(1);
        while consumed < 8 + INITIAL_BUFFER_OFFER_COPIES {
            match receiver.try_recv_and_dispatch(&mut buf, &mut queues) {
                Ok(Some(_)) => consumed += 1,
                Ok(None) => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for dispatched traffic"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    consumed += 1;
                    full += 1;
                }
                Err(error) => panic!("dispatch failed: {error}"),
            }
        }

        assert_eq!(full, 1 + INITIAL_BUFFER_OFFER_COPIES);
        for queue in [
            MainEventQueue::Data,
            MainEventQueue::Rtcp,
            MainEventQueue::Eapol,
            MainEventQueue::Keepalive,
            MainEventQueue::BufferNegotiation,
            MainEventQueue::Oob,
            MainEventQueue::Unknown,
        ] {
            assert_eq!(queues.len(queue), 1, "{queue:?} queue");
            assert_eq!(queues.capacity(queue), 1, "{queue:?} capacity");
        }
        assert_eq!(queues.dropped(MainEventQueue::Data), 1);
        assert_eq!(queues.dropped(MainEventQueue::Oob), 0);

        assert!(matches!(
            queues.pop(MainEventQueue::Data),
            Some(MainReceiverEvent::Payload { payload, .. }) if payload.payload == b"first"
        ));
        assert!(matches!(
            queues.pop(MainEventQueue::Oob),
            Some(MainReceiverEvent::Oob { packet, .. }) if packet.payload == b"tunnel packet"
        ));
        assert!(matches!(
            queues.pop(MainEventQueue::Unknown),
            Some(MainReceiverEvent::Unhandled {
                packet: MainPacket::Unknown { payload, .. },
                ..
            }) if payload == b"opaque control"
        ));
    }

    #[test]
    fn main_profile_isolates_recovery_state_by_peer_and_flow() {
        let flow_a = 0x2000;
        let flow_b = 0x3000;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let now = Instant::now();
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_a, "rust", NackMode::Range).unwrap();
        // About NACK isolation: no echo requests in the polls.
        receiver.set_recovery_tuning(static_tuning());
        let receiver_addr = receiver.local_addr().unwrap();
        let peer_a = StdUdpSocket::bind(loopback_any()).unwrap();
        let peer_b = StdUdpSocket::bind(loopback_any()).unwrap();
        let peer_a_addr = peer_a.local_addr().unwrap();
        let peer_b_addr = peer_b.local_addr().unwrap();

        let mut peer_a_flow_a = MainSenderCore::new(flow_a, 64);
        let mut peer_a_flow_b = MainSenderCore::new(flow_b, 64);
        let mut peer_b_flow_a = MainSenderCore::new(flow_a, 64);

        let peer_a_first = peer_a_flow_a.send_payload(b"peer-a-flow-a-0", ntp, now);
        let _peer_a_lost = peer_a_flow_a.send_payload(b"peer-a-flow-a-1", ntp, now);
        let peer_a_third = peer_a_flow_a.send_payload(b"peer-a-flow-a-2", ntp, now);
        let peer_a_other_flow = peer_a_flow_b.send_payload(b"peer-a-flow-b-0", ntp, now);
        let peer_b_first = peer_b_flow_a.send_payload(b"peer-b-flow-a-0", ntp, now);
        let peer_b_second = peer_b_flow_a.send_payload(b"peer-b-flow-a-1", ntp, now);

        for packet in [&peer_a_first, &peer_a_third, &peer_a_other_flow] {
            peer_a.send_to(&packet.bytes, receiver_addr).unwrap();
        }
        for packet in [&peer_b_first, &peer_b_second] {
            peer_b.send_to(&packet.bytes, receiver_addr).unwrap();
        }

        let mut received = Vec::new();
        let mut buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while received.len() < 5 {
            match receiver.try_recv_event(&mut buf).unwrap() {
                Some(MainReceiverEvent::Payload { from, payload }) => {
                    assert!(!payload.duplicate);
                    received.push((from, payload));
                }
                Some(event) => panic!("unexpected Main receiver event: {event:?}"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for peer/flow traffic"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }

        assert_eq!(receiver.peer_count(), 2);
        assert_eq!(receiver.peer_flow_count(peer_a_addr), Some(2));
        assert_eq!(
            receiver.peer_flow_ids(peer_a_addr),
            Some(vec![flow_a, flow_b])
        );
        assert_eq!(receiver.peer_flow_count(peer_b_addr), Some(1));

        let peer_a_stats = receiver.peer_flow_stats(peer_a_addr, flow_a).unwrap();
        assert_eq!(peer_a_stats.received_packets, 2);
        assert_eq!(peer_a_stats.currently_missing_packets, 1);
        assert_eq!(
            receiver.peer_missing_sequences(peer_a_addr, flow_a),
            Some(vec![1])
        );

        let peer_a_other_stats = receiver.peer_flow_stats(peer_a_addr, flow_b).unwrap();
        assert_eq!(peer_a_other_stats.received_packets, 1);
        assert_eq!(peer_a_other_stats.currently_missing_packets, 0);

        let peer_b_stats = receiver.peer_flow_stats(peer_b_addr, flow_a).unwrap();
        assert_eq!(peer_b_stats.received_packets, 2);
        assert_eq!(peer_b_stats.currently_missing_packets, 0);
        assert_eq!(peer_b_stats.duplicate_packets, 0);
        assert_eq!(receiver.peer_authenticated(peer_a_addr), Some(true));
        assert_eq!(receiver.peer_authenticated(peer_b_addr), Some(true));

        assert!(receiver
            .poll_peer_rtcp_and_send(peer_a_addr, now, ntp)
            .unwrap()
            .unwrap()
            .is_empty());
        let feedback = receiver
            .poll_peer_rtcp_and_send(peer_a_addr, now + Duration::from_millis(80), ntp)
            .unwrap()
            .unwrap();
        assert_eq!(feedback.len(), 1);
        assert_eq!(
            receiver
                .peer_flow_stats(peer_a_addr, flow_a)
                .unwrap()
                .feedback_packets,
            1
        );
        assert_eq!(
            receiver
                .peer_flow_stats(peer_a_addr, flow_b)
                .unwrap()
                .feedback_packets,
            0
        );
        assert_eq!(
            receiver
                .peer_flow_stats(peer_b_addr, flow_a)
                .unwrap()
                .feedback_packets,
            0
        );
    }

    #[test]
    fn main_profile_isolates_authentication_and_liveness_by_peer() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x2000;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let now = Instant::now();
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_session_config(MainSessionConfig {
            keepalive_interval: Duration::from_secs(1),
            session_timeout: Duration::ZERO,
        });
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"per-peer").unwrap();
        receiver.enable_srp_authenticator(store);
        let receiver_addr = receiver.local_addr().unwrap();

        let mut authenticated_sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        authenticated_sender.enable_srp_client("rist", b"per-peer");
        let authenticated_addr = authenticated_sender.local_addr().unwrap();
        let mut unauthenticated_sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        let unauthenticated_addr = unauthenticated_sender.local_addr().unwrap();

        authenticated_sender.start_srp_authentication().unwrap();
        let mut receiver_buf = [0u8; 1500];
        let mut sender_buf = [0u8; 1500];
        let deadline = Instant::now() + SRP_HANDSHAKE_TIMEOUT;
        while !authenticated_sender.srp_authenticated()
            || receiver.peer_authenticated(authenticated_addr) != Some(true)
        {
            receiver.try_recv_event(&mut receiver_buf).unwrap();
            authenticated_sender
                .try_recv_event(&mut sender_buf)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for per-peer SRP authentication"
            );
            thread::sleep(Duration::from_millis(1));
        }

        authenticated_sender
            .send_payload(b"authenticated", ntp, now)
            .unwrap();
        let accepted = loop {
            match receiver.try_recv_event(&mut receiver_buf).unwrap() {
                Some(event) => break event,
                None => thread::sleep(Duration::from_millis(1)),
            }
        };
        assert!(matches!(
            accepted,
            MainReceiverEvent::Payload { from, payload }
                if from == authenticated_addr && payload.payload == b"authenticated"
        ));

        unauthenticated_sender
            .send_payload(b"must-not-pass", ntp, now)
            .unwrap();
        let rejected = loop {
            match receiver.try_recv_event(&mut receiver_buf).unwrap() {
                Some(event) => break event,
                None => thread::sleep(Duration::from_millis(1)),
            }
        };
        assert!(matches!(
            rejected,
            MainReceiverEvent::Unhandled {
                from,
                packet: MainPacket::Reduced(_),
            } if from == unauthenticated_addr
        ));

        assert_eq!(receiver.peer_authenticated(authenticated_addr), Some(true));
        assert_eq!(
            receiver.peer_authenticated(unauthenticated_addr),
            Some(false)
        );
        assert!(
            receiver
                .poll_peer_session(authenticated_addr, Instant::now())
                .unwrap()
                .timed_out
        );
        assert!(
            !receiver
                .poll_peer_session(unauthenticated_addr, Instant::now())
                .unwrap()
                .timed_out
        );
    }

    #[test]
    fn main_profile_bounds_peer_and_flow_runtime_state() {
        let flow_a = 0x2000;
        let flow_b = 0x3000;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let now = Instant::now();
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_a, "rust", NackMode::Range).unwrap();
        receiver.set_runtime_limits(1, 1).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let peer_a = StdUdpSocket::bind(loopback_any()).unwrap();
        let peer_b = StdUdpSocket::bind(loopback_any()).unwrap();
        let peer_a_addr = peer_a.local_addr().unwrap();
        let mut peer_a_flow_a = MainSenderCore::new(flow_a, 8);
        let mut peer_a_flow_b = MainSenderCore::new(flow_b, 8);
        let mut peer_b_flow_a = MainSenderCore::new(flow_a, 8);
        let mut buf = [0u8; 1500];

        let accepted = peer_a_flow_a.send_payload(b"accepted", ntp, now);
        peer_a.send_to(&accepted.bytes, receiver_addr).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if receiver.try_recv_event(&mut buf).unwrap().is_some() {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for peer");
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(receiver.peer_count(), 1);
        assert_eq!(receiver.peer_flow_count(peer_a_addr), Some(1));

        let excess_flow = peer_a_flow_b.send_payload(b"excess-flow", ntp, now);
        peer_a.send_to(&excess_flow.bytes, receiver_addr).unwrap();
        let flow_error = loop {
            match receiver.try_recv_event(&mut buf) {
                Err(error) => break error,
                Ok(None) => {
                    assert!(Instant::now() < deadline, "timed out waiting for flow");
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(Some(event)) => panic!("unexpected event beyond flow limit: {event:?}"),
            }
        };
        assert_eq!(flow_error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(receiver.peer_flow_count(peer_a_addr), Some(1));

        let excess_peer = peer_b_flow_a.send_payload(b"excess-peer", ntp, now);
        peer_b.send_to(&excess_peer.bytes, receiver_addr).unwrap();
        let peer_error = loop {
            match receiver.try_recv_event(&mut buf) {
                Err(error) => break error,
                Ok(None) => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for excess peer"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(Some(event)) => panic!("unexpected event beyond peer limit: {event:?}"),
            }
        };
        assert_eq!(peer_error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(receiver.peer_count(), 1);
    }

    #[test]
    fn main_profile_rtcp_dispatch_matches_librist_payload_type_rules() {
        assert!(looks_like_rtcp(&[0x80, 72]));
        assert!(looks_like_rtcp(&[0x80, 200]));
        assert!(looks_like_rtcp(&[0x80, 77]));
        assert!(looks_like_rtcp(&[0x80, 205]));
        assert!(!looks_like_rtcp(&[0x80, 71]));
        assert!(!looks_like_rtcp(&[0x80, 78]));
        assert!(!looks_like_rtcp(&[0x80, 223]));
    }

    #[test]
    fn sends_and_receives_rtp_payload() {
        let mut rx = RtpUdpSocket::bind(loopback_any(), 1).unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let mut tx = RtpUdpSocket::connect(loopback_any(), rx_addr, 0x1234).unwrap();

        tx.send_mpegts_payload(90_000, b"payload").unwrap();

        let mut buf = [0u8; 1500];
        let (_from, packet) = loop {
            if let Some(packet) = rx.recv_packet(&mut buf).unwrap() {
                break packet;
            }
        };
        assert_eq!(packet.header.ssrc, 0x1234);
        assert_eq!(packet.header.sequence_number, 0);
        assert_eq!(packet.payload, b"payload");
    }

    #[test]
    fn simple_and_main_profiles_send_over_ipv6() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));

        let mut simple_receiver =
            SimpleMioReceiver::bind(ipv6_loopback_any(), flow_id, "ipv6", NackMode::Range).unwrap();
        let mut simple_sender = SimpleMioSender::connect(
            ipv6_loopback_any(),
            simple_receiver.local_addr().unwrap(),
            flow_id,
            64,
        )
        .unwrap();
        simple_sender
            .send_payload(b"simple-ipv6", ntp, Instant::now())
            .unwrap();
        let mut simple_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some((from, payload)) =
                simple_receiver.try_recv_payload(&mut simple_buf).unwrap()
            {
                assert!(from.is_ipv6());
                assert_eq!(payload.payload, b"simple-ipv6");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the Simple IPv6 payload"
            );
            thread::sleep(Duration::from_millis(1));
        }

        let mut main_receiver =
            MainMioReceiver::bind(ipv6_loopback_any(), flow_id, "ipv6", NackMode::Range).unwrap();
        let mut main_sender = MainMioSender::connect(
            ipv6_loopback_any(),
            main_receiver.local_addr().unwrap(),
            flow_id,
            64,
        )
        .unwrap();
        main_sender
            .send_payload(b"main-ipv6", ntp, Instant::now())
            .unwrap();
        let mut main_buf = [0u8; 1500];
        let payload = recv_main_payload_eventually(&mut main_receiver, &mut main_buf);
        assert_eq!(payload.payload, b"main-ipv6");
    }

    #[test]
    fn receivers_expose_mio_payload_readiness() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));

        let mut simple_receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "ready", NackMode::Range).unwrap();
        let mut simple_poll = mio::Poll::new().unwrap();
        simple_poll
            .registry()
            .register(&mut simple_receiver, Token(7), Interest::READABLE)
            .unwrap();
        let mut simple_sender = SimpleMioSender::connect(
            loopback_any(),
            simple_receiver.local_addr().unwrap(),
            flow_id,
            64,
        )
        .unwrap();
        simple_sender
            .send_payload(b"simple-ready", ntp, Instant::now())
            .unwrap();
        let mut simple_events = mio::Events::with_capacity(4);
        simple_poll
            .poll(&mut simple_events, Some(Duration::from_secs(1)))
            .unwrap();
        assert!(simple_events
            .iter()
            .any(|event| event.token() == Token(7) && event.is_readable()));

        let mut main_receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "ready", NackMode::Range).unwrap();
        let mut main_poll = mio::Poll::new().unwrap();
        main_poll
            .registry()
            .register(&mut main_receiver, Token(9), Interest::READABLE)
            .unwrap();
        let mut main_sender = MainMioSender::connect(
            loopback_any(),
            main_receiver.local_addr().unwrap(),
            flow_id,
            64,
        )
        .unwrap();
        main_sender
            .send_payload(b"main-ready", ntp, Instant::now())
            .unwrap();
        let mut main_events = mio::Events::with_capacity(4);
        main_poll
            .poll(&mut main_events, Some(Duration::from_secs(1)))
            .unwrap();
        assert!(main_events
            .iter()
            .any(|event| event.token() == Token(9) && event.is_readable()));
    }

    #[test]
    fn receiver_callers_discover_sender_listeners_over_ipv6() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));

        let mut simple_sender = SimpleMioSender::listen(ipv6_loopback_any(), flow_id, 64).unwrap();
        let simple_sender_addr = simple_sender.local_addr().unwrap();
        let mut simple_receiver = SimpleMioReceiver::connect(
            ipv6_loopback_any(),
            simple_sender_addr,
            flow_id,
            "ipv6-caller",
            NackMode::Range,
        )
        .unwrap();
        simple_receiver.send_feedback().unwrap().unwrap();
        let mut simple_control_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while simple_sender.peer_addr().is_none() {
            simple_sender
                .try_recv_feedback_and_retransmit(&mut simple_control_buf)
                .unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out discovering the Simple IPv6 caller"
            );
            thread::sleep(Duration::from_millis(1));
        }
        simple_sender
            .send_payload(b"simple-ipv6-reverse", ntp, Instant::now())
            .unwrap();
        let mut simple_payload_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some((_from, payload)) = simple_receiver
                .try_recv_payload(&mut simple_payload_buf)
                .unwrap()
            {
                assert_eq!(payload.payload, b"simple-ipv6-reverse");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the reverse Simple IPv6 payload"
            );
            thread::sleep(Duration::from_millis(1));
        }

        let mut main_sender = MainMioSender::listen(ipv6_loopback_any(), flow_id, 64).unwrap();
        let main_sender_addr = main_sender.local_addr().unwrap();
        let mut main_receiver = MainMioReceiver::connect(
            ipv6_loopback_any(),
            main_sender_addr,
            flow_id,
            "ipv6-caller",
            NackMode::Range,
        )
        .unwrap();
        main_receiver
            .send_keepalive_to(
                main_sender_addr,
                GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]),
            )
            .unwrap();
        let mut main_control_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while main_sender.peer_addr().is_none() {
            main_sender.try_recv_event(&mut main_control_buf).unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out discovering the Main IPv6 caller"
            );
            thread::sleep(Duration::from_millis(1));
        }
        main_sender
            .send_payload(b"main-ipv6-reverse", ntp, Instant::now())
            .unwrap();
        let mut main_payload_buf = [0u8; 1500];
        let payload = recv_main_payload_eventually(&mut main_receiver, &mut main_payload_buf);
        assert_eq!(payload.payload, b"main-ipv6-reverse");
    }

    #[test]
    fn constructors_reject_mixed_ip_address_families() {
        let ipv4 = loopback_any();
        let ipv6 = ipv6_loopback_any();

        let error = match SimpleMioSender::connect(ipv4, ipv6, 2, 64) {
            Ok(_) => panic!("mixed-family Simple sender unexpectedly connected"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let error = match SimpleMioReceiver::connect(ipv4, ipv6, 1, "mixed-family", NackMode::Range)
        {
            Ok(_) => panic!("mixed-family Simple receiver unexpectedly connected"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let error = match MainMioSender::connect(ipv4, ipv6, 2, 64) {
            Ok(_) => panic!("mixed-family Main sender unexpectedly connected"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let error = match MainMioReceiver::connect(ipv4, ipv6, 1, "mixed-family", NackMode::Range) {
            Ok(_) => panic!("mixed-family Main receiver unexpectedly connected"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let mut sender = MainMioMultiSender::bind(ipv4, 1, 64).unwrap();
        let error = sender.add_peer(ipv6, 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(sender.peers().is_empty());
    }

    #[test]
    fn rtp_udp_socket_supports_reuse_bind_and_multicast_interface() {
        let first = RtpUdpSocket::bind_reuse(loopback_any(), 1).unwrap();
        let first_addr = first.local_addr().unwrap();
        let second = RtpUdpSocket::bind_reuse(first_addr, 2).unwrap();

        first.set_multicast_if_v4(Ipv4Addr::UNSPECIFIED).unwrap();
        second.set_multicast_if_v4(Ipv4Addr::UNSPECIFIED).unwrap();
    }

    #[test]
    fn rtp_udp_socket_configures_the_librist_buffer_floor() {
        let socket = RtpUdpSocket::bind(loopback_any(), 1).unwrap();
        let sizes = socket.socket_buffer_sizes().unwrap();

        assert!(sizes.receive >= MINIMUM_SOCKET_BUFFER_SIZE);
        assert!(sizes.send >= MINIMUM_SOCKET_BUFFER_SIZE);
        assert_eq!(
            socket
                .set_socket_buffer_sizes(MINIMUM_SOCKET_BUFFER_SIZE - 1, i32::MAX as usize)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn rtp_udp_socket_reports_and_discards_truncated_datagrams() {
        let mut receiver = RtpUdpSocket::bind(loopback_any(), 1).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let sender = StdUdpSocket::bind(loopback_any()).unwrap();
        sender.send_to(&[0x5a; 128], receiver_addr).unwrap();

        let mut small = [0u8; 32];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match receiver.recv_datagram(&mut small) {
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                    let truncated = error
                        .get_ref()
                        .and_then(|source| source.downcast_ref::<TruncatedDatagram>())
                        .expect("truncation must use the typed error");
                    assert_eq!(truncated.peer, sender.local_addr().unwrap());
                    assert_eq!(truncated.datagram_size, 128);
                    assert_eq!(truncated.buffer_capacity, small.len());
                    break;
                }
                Ok(None) => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for the oversized datagram"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(Some(_)) => panic!("oversized datagram was accepted"),
            }
        }

        sender.send_to(b"complete", receiver_addr).unwrap();
        let mut complete = [0u8; 32];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match receiver.recv_datagram(&mut complete).unwrap() {
                Some((from, payload)) => {
                    assert_eq!(from, sender.local_addr().unwrap());
                    assert_eq!(payload, b"complete");
                    break;
                }
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for the complete datagram"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rtp_udp_socket_rejects_datagrams_above_the_librist_limit() {
        let mut receiver = RtpUdpSocket::bind(loopback_any(), 1).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let sender = StdUdpSocket::bind(loopback_any()).unwrap();
        sender
            .send_to(&vec![0x5a; MAX_RIST_DATAGRAM_SIZE + 512], receiver_addr)
            .unwrap();

        let mut buf = vec![0u8; SAFE_RECEIVE_CAPACITY];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match receiver.recv_datagram(&mut buf) {
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                    let oversized = error
                        .get_ref()
                        .and_then(|source| source.downcast_ref::<OversizedDatagram>())
                        .expect("oversized input must use the typed error");
                    if let Some(peer) = oversized.peer {
                        assert_eq!(peer, sender.local_addr().unwrap());
                    }
                    if let Some(size) = oversized.observed_size {
                        assert!(size > MAX_RIST_DATAGRAM_SIZE);
                    }
                    break;
                }
                Ok(None) => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for the oversized datagram"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
                Ok(Some(_)) => panic!("oversized datagram was accepted"),
            }
        }
    }

    #[test]
    fn simple_profile_recovers_dropped_udp_payload() {
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let receiver_rtcp_addr = receiver.rtcp_local_addr().unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let sender_rtcp_addr = sender.rtcp_local_addr().unwrap();
        assert_eq!(receiver_addr.port() % 2, 0);
        assert_eq!(receiver_rtcp_addr.port(), receiver_addr.port() + 1);
        assert_eq!(sender_addr.port() % 2, 0);
        assert_eq!(sender_rtcp_addr.port(), sender_addr.port() + 1);

        let first = sender.build_payload(b"first", ntp, now);
        let _lost = sender.build_payload(b"lost", ntp, now);
        let third = sender.build_payload(b"third", ntp, now);
        sender.send_outbound(&first).unwrap();
        sender.send_outbound(&third).unwrap();

        let mut rx_buf = [0u8; 1500];
        let received_first = recv_payload_eventually(&mut receiver, &mut rx_buf);
        let received_third = recv_payload_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(received_first.payload, b"first");
        assert_eq!(received_third.payload, b"third");
        assert_eq!(received_third.newly_missing, vec![1]);

        receiver.send_feedback_to(sender_addr).unwrap();

        let mut feedback_buf = [0u8; 1500];
        let retries = recv_feedback_eventually(&mut sender, &mut feedback_buf);
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].sequence, 1);
        assert!(retries[0].retry);

        let recovered =
            recv_nondeduplicated_payload(|| recv_payload_eventually(&mut receiver, &mut rx_buf));
        assert!(recovered.recovered);
        assert_eq!(recovered.payload, b"lost");
    }

    #[test]
    fn simple_profile_poll_sends_every_due_nack_packet() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_recovery_tuning(static_tuning());
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver_addr, flow_id, 2048).unwrap();

        // The receiver learns its RTCP peer from the sender's echo request.
        sender.send_echo_request_at(ntp).unwrap();
        let mut rx_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while receiver
            .try_recv_rtcp_and_respond(&mut rx_buf)
            .unwrap()
            .is_none()
        {
            assert!(Instant::now() < deadline, "timed out waiting for the echo");
            thread::sleep(Duration::from_millis(1));
        }

        let now = Instant::now();
        for index in 0..=1_000_u32 {
            let packet = sender.build_payload(&index.to_be_bytes(), ntp, now);
            if index % 2 == 0 {
                sender.send_outbound(&packet).unwrap();
                recv_payload_eventually(&mut receiver, &mut rx_buf);
            }
        }
        assert_eq!(receiver.missing_sequences().len(), 500);

        // Loss observations span real UDP receives, so older holes may
        // already be due. Poll once when the newest is also due.
        let polled = Instant::now() + Duration::from_millis(20);
        let sent = receiver.poll_rtcp_and_send(polled, ntp).unwrap().unwrap();
        // 200 + 200 + 100 single-hole records, each packet with RR + SDES.
        assert!(sent > 2_000, "{sent} bytes");
        assert_eq!(receiver.stats().nack_packets, 3);

        let mut feedback_buf = [0u8; 1500];
        let mut retries = Vec::new();
        while retries.len() < 500 {
            retries.extend(recv_feedback_eventually(&mut sender, &mut feedback_buf));
        }
        assert_eq!(
            retries
                .iter()
                .map(|retry| retry.sequence)
                .collect::<Vec<_>>(),
            (0..500).map(|n| 2 * n + 1).collect::<Vec<_>>()
        );
    }

    #[test]
    fn simple_profile_suppresses_and_expands_npd_payload() {
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.enable_null_packet_suppression();

        let payload = npd_payload();
        let sent = sender.send_payload(&payload, ntp, now).unwrap();
        assert!(sent.bytes.len() < payload.len() + 12);

        let mut rx_buf = [0u8; 1500];
        let received = recv_payload_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(received.payload, payload);
    }

    #[test]
    fn simple_profile_receives_ipv4_asm_payload_on_named_interface() {
        let flow_id = 0x1122_3344;
        let interface = loopback_interface();
        let mut receiver = SimpleMioReceiver::bind_reuse(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            flow_id,
            "rust",
            NackMode::Range,
        )
        .unwrap();
        let port = receiver.local_addr().unwrap().port();
        let group = Ipv4Addr::new(239, 255, (port >> 8) as u8, port as u8);
        let multicast_addr = SocketAddr::V4(SocketAddrV4::new(group, port));
        receiver
            .join_multicast(IpAddr::V4(group), &interface, None)
            .unwrap();

        let mut sender =
            SimpleMioSender::connect(loopback_any(), multicast_addr, flow_id, 64).unwrap();
        sender
            .configure_multicast(&interface, Some(1), true)
            .unwrap();

        for _ in 0..5 {
            sender
                .send_payload(
                    b"multicast",
                    ntp_from_unix_duration(Duration::from_secs(1)),
                    Instant::now(),
                )
                .unwrap();
            thread::sleep(Duration::from_millis(10));
        }

        let mut rx_buf = [0u8; 1500];
        let received = recv_payload_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(received.payload, b"multicast");

        receiver
            .leave_multicast(IpAddr::V4(group), &interface, None)
            .unwrap();
    }

    #[test]
    fn ipv4_ssm_accepts_the_configured_source() {
        let interface = NetworkInterface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let other_source = Ipv4Addr::new(192, 0, 2, 1);
        let mut receiver = RtpUdpSocket::bind_reuse(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            1,
        )
        .unwrap();
        let port = receiver.local_addr().unwrap().port();
        let group = Ipv4Addr::new(232, 255, (port >> 8) as u8, port as u8);
        let destination = SocketAddr::V4(SocketAddrV4::new(group, port));
        receiver
            .join_multicast(IpAddr::V4(group), &interface, Some(other_source))
            .unwrap();
        let mut accepted = RtpUdpSocket::bind(loopback_any(), 3).unwrap();
        accepted.set_multicast_interface(&interface).unwrap();
        accepted.send_packet_to(destination, b"rejected").unwrap();
        thread::sleep(Duration::from_millis(10));
        let mut buf = [0u8; 64];
        assert!(receiver.recv_datagram(&mut buf).unwrap().is_none());
        receiver
            .leave_multicast(IpAddr::V4(group), &interface, Some(other_source))
            .unwrap();

        receiver
            .join_multicast(IpAddr::V4(group), &interface, Some(Ipv4Addr::LOCALHOST))
            .unwrap();
        accepted.send_packet_to(destination, b"accepted").unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some((from, payload)) = receiver.recv_datagram(&mut buf).unwrap() {
                assert_eq!(from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert_eq!(payload, b"accepted");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the accepted SSM source"
            );
            thread::sleep(Duration::from_millis(1));
        }

        receiver
            .leave_multicast(IpAddr::V4(group), &interface, Some(Ipv4Addr::LOCALHOST))
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wildcard_multicast_sockets_only_receive_their_own_memberships() {
        let mut first = RtpUdpSocket::bind_reuse(SocketAddr::from(([0, 0, 0, 0], 0)), 1).unwrap();
        let mut second = RtpUdpSocket::bind_reuse(first.local_addr().unwrap(), 1).unwrap();
        let port = first.local_addr().unwrap().port();
        let first_group = Ipv4Addr::new(239, 251, (port >> 8) as u8, port as u8);
        let second_group = Ipv4Addr::new(239, 250, (port >> 8) as u8, port as u8);
        let interface = Ipv4Addr::LOCALHOST;
        first.join_multicast_v4(first_group, interface).unwrap();
        second.join_multicast_v4(second_group, interface).unwrap();

        let mut sender = RtpUdpSocket::bind(loopback_any(), 2).unwrap();
        sender.set_multicast_if_v4(interface).unwrap();
        sender
            .send_packet_to(SocketAddr::from((first_group, port)), b"first")
            .unwrap();
        sender
            .send_packet_to(SocketAddr::from((second_group, port)), b"second")
            .unwrap();
        let mut buf = [0u8; 64];
        for (receiver, expected) in [(&mut first, &b"first"[..]), (&mut second, &b"second"[..])] {
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                if let Some((_, payload)) = receiver.recv_datagram(&mut buf).unwrap() {
                    assert_eq!(payload, expected);
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "multicast membership received no datagram"
                );
                thread::sleep(Duration::from_millis(1));
            }
            assert!(receiver.recv_datagram(&mut buf).unwrap().is_none());
        }
    }

    #[test]
    fn simple_multicast_sender_repairs_a_receiver_nack_on_the_group() {
        let flow_id = 0x1122_3344;
        let interface = NetworkInterface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mut receiver = SimpleMioReceiver::bind_reuse(
            SocketAddr::from(([0, 0, 0, 0], 0)),
            flow_id,
            "receiver",
            NackMode::Range,
        )
        .unwrap();
        let port = receiver.local_addr().unwrap().port();
        let group = Ipv4Addr::new(239, 254, (port >> 8) as u8, port as u8);
        receiver
            .join_multicast(group.into(), &interface, None)
            .unwrap();
        receiver.set_recovery_tuning(static_tuning());
        let destination = SocketAddr::from((group, port));
        let mut sender =
            SimpleMioSender::connect(loopback_any(), destination, flow_id, 64).unwrap();
        sender
            .configure_multicast(&interface, Some(1), true)
            .unwrap();
        sender.set_recovery_tuning(static_tuning());

        let start = Instant::now();
        let ntp = ntp_now();
        sender.send_payload_meta(b"zero", ntp, start).unwrap();
        sender.build_payload(b"one", ntp, start);
        sender.send_payload_meta(b"two", ntp, start).unwrap();

        let mut buf = [0u8; SAFE_RECEIVE_CAPACITY];
        let deadline = start + Duration::from_secs(2);
        let mut received = Vec::new();
        while received.len() < 3 {
            while let Some(event) = receiver.try_recv_event(&mut buf).unwrap() {
                if let SimpleReceiverEvent::Payload { payload, .. } = event {
                    received.push((payload.sequence, payload.recovered));
                }
            }
            receiver
                .poll_rtcp_and_send(Instant::now(), ntp_now())
                .unwrap();
            sender.service(Instant::now(), ntp_now(), &mut buf).unwrap();
            assert!(Instant::now() < deadline, "received {received:?}");
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(received, [(0, false), (2, false), (1, true)]);
        assert_eq!(sender.peer, Some(destination));
    }

    #[test]
    fn main_multicast_sender_repairs_a_receiver_nack_on_the_group() {
        for keyed in [false, true] {
            let flow_id = 0x1122_3344;
            let interface = NetworkInterface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let mut receiver = MainMioReceiver::bind_reuse(
                SocketAddr::from(([0, 0, 0, 0], 0)),
                flow_id,
                "receiver",
                NackMode::Range,
            )
            .unwrap();
            let port = receiver.local_addr().unwrap().port();
            let group = Ipv4Addr::new(239, 253, (port >> 8) as u8, port as u8);
            receiver
                .join_multicast(group.into(), &interface, None)
                .unwrap();
            receiver.set_recovery_tuning(static_tuning());
            let destination = SocketAddr::from((group, port));
            let mut sender =
                MainMioSender::connect(loopback_any(), destination, flow_id, 64).unwrap();
            sender
                .configure_multicast(&interface, Some(1), true)
                .unwrap();
            sender.set_recovery_tuning(static_tuning());
            if keyed {
                const SECRET: &[u8] = b"multicast recovery test key";
                sender.set_tx_key(PskKey::new(128, SECRET).unwrap());
                sender.set_rx_key(PskKey::receiver(128, SECRET).unwrap());
                receiver.set_tx_key(PskKey::new(128, SECRET).unwrap());
                receiver.set_rx_key(PskKey::receiver(128, SECRET).unwrap());
            }

            let start = Instant::now();
            let ntp = ntp_now();
            sender.send_payload_meta(b"zero", ntp, start).unwrap();
            sender.build_payload(b"one", ntp, start);
            sender.send_payload_meta(b"two", ntp, start).unwrap();

            let mut buf = [0u8; SAFE_RECEIVE_CAPACITY];
            let deadline = start + Duration::from_secs(2);
            let mut received = Vec::new();
            while received.len() < 3 {
                while let Some((_, payload)) = receiver.try_recv_payload(&mut buf).unwrap() {
                    received.push((payload.sequence, payload.recovered));
                }
                receiver
                    .poll_rtcp_and_send(Instant::now(), ntp_now())
                    .unwrap();
                sender.service(Instant::now(), ntp_now(), &mut buf).unwrap();
                assert!(
                    Instant::now() < deadline,
                    "keyed {keyed}, received {received:?}"
                );
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(received, [(0, false), (2, false), (1, true)]);
            assert_eq!(sender.peer_addr(), Some(destination));
        }
    }

    #[test]
    fn main_multi_sender_routes_multicast_feedback_and_repairs() {
        for keyed in [false, true] {
            let flow_id = 0x1122_3344;
            let interface = NetworkInterface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let mut receiver = MainMioReceiver::bind_reuse(
                SocketAddr::from(([0, 0, 0, 0], 0)),
                flow_id,
                "group",
                NackMode::Range,
            )
            .unwrap();
            let port = receiver.local_addr().unwrap().port();
            let group = Ipv4Addr::new(239, 252, (port >> 8) as u8, port as u8);
            receiver
                .join_multicast(group.into(), &interface, None)
                .unwrap();
            let destination = SocketAddr::from((group, port));
            let mut sender = MainMioMultiSender::bind(loopback_any(), flow_id, 64).unwrap();
            sender.set_recovery_tuning(static_tuning());
            let network = MainMioPeerNetwork {
                local: loopback_any(),
                interface,
                multicast_hop_limit: None,
            };
            let group_peer = sender
                .add_peer_with_network(destination, 0, network.clone())
                .unwrap();
            let unicast = raw_sink();
            let unicast_peer = sender
                .add_peer_with_network(unicast.local_addr().unwrap(), 0, network)
                .unwrap();
            let source = sender.peer_local_addr(group_peer).unwrap().unwrap();
            assert_eq!(sender.peer_local_addr(unicast_peer).unwrap(), Some(source));
            const SECRET: &[u8] = b"multi sender multicast test";
            if keyed {
                sender.set_peer_psk(
                    group_peer,
                    PskKey::new(128, SECRET).unwrap(),
                    PskKey::receiver(128, SECRET).unwrap(),
                );
                receiver.set_rx_key(PskKey::receiver(128, SECRET).unwrap());
            }
            let now = Instant::now();
            let ntp = ntp_now();
            sender
                .send_payload_with(b"zero", ntp, now, |_, _, _, _| {})
                .unwrap();
            sender.build_payload(b"missing", ntp, now);
            sender
                .send_payload_with(b"two", ntp, now, |_, _, _, _| {})
                .unwrap();
            let mut buf = [0u8; SAFE_RECEIVE_CAPACITY];
            assert_eq!(
                recv_main_payload_eventually(&mut receiver, &mut buf).sequence,
                0
            );
            assert_eq!(
                recv_main_payload_eventually(&mut receiver, &mut buf).sequence,
                2
            );

            let unicast_keepalive = MainSenderCore::new(flow_id, 8)
                .build_keepalive(GreKeepalive::librist_default([0; 6]));
            unicast.send_to(&unicast_keepalive.bytes, source).unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            while sender.peer_last_activity(unicast_peer).is_none() {
                assert!(
                    Instant::now() < deadline,
                    "unicast route did not receive its keepalive"
                );
                sender.service(Instant::now(), ntp_now(), &mut buf).unwrap();
                thread::sleep(Duration::from_millis(1));
            }
            assert!(sender.peer_last_activity(group_peer).is_none());

            // This socket is distinct from the multicast listener. Sending a
            // repair to the feedback source would leave the stream unrepaired.
            let feedback = raw_sink();
            feedback
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut rtcp = rist_core::packet::rtcp::encode_nack_compound(
                NackMode::Range,
                flow_id,
                "feedback",
                &[1],
            );
            rist_core::packet::rtcp::encode_echo(
                rist_core::packet::rtcp::Echo {
                    ssrc: flow_id,
                    ntp_timestamp: ntp,
                    kind: rist_core::packet::rtcp::EchoKind::Request,
                },
                &mut rtcp,
            );
            let ports = rist_core::packet::gre::ReducedHeader {
                src_port: 1968,
                dst_port: 1971,
            };
            let clear = rist_core::packet::gre::encode_reduced_payload(1, 0, ports, &rtcp);
            if keyed {
                feedback.send_to(&clear, source).unwrap();
                let deadline = Instant::now() + Duration::from_secs(1);
                while sender.peer_stats(group_peer).unwrap().clear_packets_dropped == 0 {
                    assert!(Instant::now() < deadline, "clear feedback was not screened");
                    sender.service(Instant::now(), ntp_now(), &mut buf).unwrap();
                    thread::sleep(Duration::from_millis(1));
                }
                assert_eq!(
                    sender.peer_stats(group_peer).unwrap().clear_packets_dropped,
                    1
                );
                assert_eq!(
                    sender.peer_stats(group_peer).unwrap().retransmitted_packets,
                    0
                );
                assert!(sender.peer_last_activity(group_peer).is_none());
            }
            let wire = if keyed {
                rist_core::packet::gre::encode_encrypted_reduced_payload(
                    1,
                    0,
                    ports,
                    &rtcp,
                    &mut PskKey::new(128, SECRET).unwrap(),
                )
            } else {
                clear
            };
            feedback.send_to(&wire, source).unwrap();
            let feedback_deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let event = sender.try_recv_event(&mut buf).unwrap();
                if let Some(MainSenderEvent::Feedback { from, .. }) = event {
                    assert_eq!(from, feedback.local_addr().unwrap());
                    break;
                }
                assert!(
                    Instant::now() < feedback_deadline,
                    "keyed {keyed}, {:?}",
                    sender.peer_stats(group_peer)
                );
                thread::sleep(Duration::from_millis(1));
            }
            while sender.peer_stats(group_peer).unwrap().retransmitted_packets == 0 {
                let now = Instant::now();
                assert!(now < feedback_deadline, "multicast repair did not drain");
                sender.poll_repairs_and_send(now).unwrap();
                thread::sleep(Duration::from_millis(1));
            }
            let (size, echo_from) = feedback.recv_from(&mut buf).unwrap();
            assert_eq!(echo_from, source);
            let mut parser = MainReceiverCore::new(flow_id, "echo", NackMode::Range);
            if keyed {
                parser.set_rx_key(PskKey::receiver(128, SECRET).unwrap());
            }
            let MainPacket::Reduced(echo) = parser.decode_datagram(&buf[..size]).unwrap() else {
                panic!("expected reduced RTCP")
            };
            assert!(rist_core::packet::rtcp::decode_compound(&echo.payload)
                .unwrap()
                .iter()
                .any(|packet| matches!(
                    packet,
                    rist_core::packet::rtcp::RtcpPacket::Echo(rist_core::packet::rtcp::Echo {
                        kind: rist_core::packet::rtcp::EchoKind::Response { .. },
                        ..
                    })
                )));
            let repaired = recv_main_payload_eventually(&mut receiver, &mut buf);
            assert!(repaired.recovered);
            assert_eq!(repaired.payload, b"missing");
            assert_eq!(
                sender.peer_stats(group_peer).unwrap().retransmitted_packets,
                1
            );
            assert_eq!(
                sender
                    .peer_stats(unicast_peer)
                    .unwrap()
                    .retransmitted_packets,
                0
            );
        }
    }

    #[test]
    fn main_profile_receives_ipv6_asm_payload_on_named_interface() {
        let flow_id = 0x1122_3344;
        let interface = loopback_interface();
        let resolved = resolve_network_interface(&interface).unwrap();
        let mut receiver = MainMioReceiver::bind_reuse(
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
            flow_id,
            "rust",
            NackMode::Range,
        )
        .unwrap();
        let port = receiver.local_addr().unwrap().port();
        let group = "ff02::114".parse::<Ipv6Addr>().unwrap();
        let destination = SocketAddr::V6(SocketAddrV6::new(group, port, 0, resolved.index));
        let probe = StdUdpSocket::bind(ipv6_loopback_any()).unwrap();
        if let Err(error) = probe.send_to(b"", destination) {
            eprintln!("IPv6 multicast route is unavailable on the loopback interface: {error}");
            return;
        }
        receiver
            .join_multicast(IpAddr::V6(group), &interface, None)
            .unwrap();

        let mut sender =
            MainMioSender::connect(ipv6_loopback_any(), destination, flow_id, 64).unwrap();
        sender
            .configure_multicast(&interface, Some(1), true)
            .unwrap();
        for _ in 0..5 {
            sender
                .send_payload(
                    b"ipv6-multicast",
                    ntp_from_unix_duration(Duration::from_secs(1)),
                    Instant::now(),
                )
                .unwrap();
            thread::sleep(Duration::from_millis(10));
        }

        let mut buf = [0u8; 1500];
        let received = recv_main_payload_eventually(&mut receiver, &mut buf);
        assert_eq!(received.payload, b"ipv6-multicast");
        receiver
            .leave_multicast(IpAddr::V6(group), &interface, None)
            .unwrap();
    }

    #[test]
    fn simple_profile_echo_updates_sender_rtt_over_udp() {
        let flow_id = 0x1122_3344;
        let request_ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let response_ntp =
            ntp_from_unix_duration(Duration::from_secs(1) + Duration::from_millis(7));
        let mut receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            SimpleMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();

        sender.send_echo_request_at(request_ntp).unwrap();
        let mut rx_buf = [0u8; 1500];
        recv_rtcp_response_eventually(&mut receiver, &mut rx_buf);

        let mut feedback_buf = [0u8; 1500];
        let retries = recv_feedback_eventually_at(&mut sender, &mut feedback_buf, response_ntp);
        assert!(retries.is_empty());
        assert_eq!(sender.stats().rtt_micros, Some(7_000));
    }

    #[test]
    fn main_profile_recovers_dropped_udp_payload() {
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        let sender_addr = sender.local_addr().unwrap();

        let first = sender.build_payload(b"first", ntp, now);
        let _lost = sender.build_payload(b"lost", ntp, now);
        let third = sender.build_payload(b"third", ntp, now);
        sender.send_outbound(&first).unwrap();
        sender.send_outbound(&third).unwrap();

        let mut rx_buf = [0u8; 1500];
        let received_first = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        let received_third = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(received_first.payload, b"first");
        assert_eq!(received_third.payload, b"third");
        assert_eq!(received_third.newly_missing, vec![1]);

        receiver.send_feedback_to(sender_addr).unwrap();

        let mut feedback_buf = [0u8; 1500];
        let retries = recv_main_feedback_eventually(&mut sender, &mut feedback_buf);
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].rtp_sequence, 1);
        assert!(retries[0].retry);

        let recovered = recv_nondeduplicated_payload(|| {
            recv_main_payload_eventually(&mut receiver, &mut rx_buf)
        });
        assert!(recovered.recovered, "{recovered:?}");
        assert_eq!(recovered.payload, b"lost");
    }

    #[test]
    fn main_profile_receiver_measures_rtt_through_sender_echo_responses() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        assert_eq!(receiver.next_timeout(), None, "idle before any data");

        let first = sender.build_payload(b"first", ntp, Instant::now());
        sender.send_outbound(&first).unwrap();
        let mut rx_buf = [0u8; 1500];
        recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        // The first echo request is due at once.
        assert!(receiver.next_timeout().unwrap() <= Instant::now());
        assert_eq!(
            receiver
                .poll_all_rtcp_and_send(Instant::now(), ntp_now())
                .unwrap(),
            1
        );

        // The sender answers inside its feedback handling.
        let mut tx_buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        while sender.stats().echo_responses == 0 {
            sender.try_recv_event(&mut tx_buf).unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the echo request"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            receiver.try_recv_event(&mut rx_buf).unwrap();
            let stats = receiver
                .peer_flow_stats(sender.local_addr().unwrap(), flow_id)
                .unwrap();
            if stats.rtt_samples_echo == 1 {
                assert!(stats.rtt_micros.unwrap() < 1_000_000);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for the echo response"
            );
            thread::sleep(Duration::from_millis(1));
        }
        // Idle: nothing due before the next echo request (100 ms).
        let next = receiver.next_timeout().unwrap();
        assert!(next > Instant::now() + Duration::from_millis(50));
    }

    #[test]
    fn main_sender_serves_feedback_from_its_send_path() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 1_024).unwrap();
        sender.set_recovery_tuning(without_startup_copy());
        let sender_addr = sender.local_addr().unwrap();
        let now = Instant::now();
        let first = sender.build_payload(b"first", ntp, now);
        let _lost = sender.build_payload(b"lost", ntp, now);
        let third = sender.build_payload(b"third", ntp, now);
        sender.send_outbound(&first).unwrap();
        sender.send_outbound(&third).unwrap();
        let mut rx_buf = [0u8; 1500];
        recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        // The NACK and an OOB packet reach the sender while it is in the
        // middle of a long burst and never calls service().
        receiver.send_feedback_to(sender_addr).unwrap();
        receiver.send_oob_to(sender_addr, b"side channel").unwrap();
        thread::sleep(Duration::from_millis(5));
        for _ in 0..INLINE_SERVICE_EVERY {
            sender
                .send_payload_meta(b"burst", ntp, Instant::now())
                .unwrap();
        }
        assert_eq!(sender.stats().retransmitted_packets, 1, "repaired inline");
        // The OOB event waits for try_recv_event, and the sender asks to be
        // called for it.
        assert!(sender.next_timeout().unwrap() <= Instant::now());
        let mut tx_buf = [0u8; 1500];
        match sender.try_recv_event(&mut tx_buf).unwrap() {
            Some(MainSenderEvent::Oob { packet, .. }) => {
                assert_eq!(packet.payload, b"side channel")
            }
            other => panic!("expected the OOB event, got {other:?}"),
        }
        assert!(sender.try_recv_event(&mut tx_buf).unwrap().is_none());
        let mut recovered = false;
        for _ in 0..=INLINE_SERVICE_EVERY {
            let payload = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
            if payload.recovered {
                assert_eq!(payload.payload, b"lost");
                recovered = true;
                break;
            }
        }
        assert!(recovered);
    }

    #[test]
    fn main_sender_sends_duplicate_repairs_when_drained_and_reports_its_deadline() {
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        // Only the first copy of the first packet: the late one (12 ms)
        // would fall due among the repairs below, on the wall clock.
        sender.set_recovery_tuning(RecoveryTuning {
            first_packet_late_copy: Duration::ZERO,
            ..RecoveryTuning::default()
        });
        let sender_addr = sender.local_addr().unwrap();
        assert_eq!(sender.next_timeout(), None, "nothing armed yet");
        sender.poll_rtcp_and_send(now, ntp).unwrap();
        let idle = sender.next_timeout().unwrap();
        assert!(idle > now && idle <= now + Duration::from_millis(100));

        let first = sender.build_payload(b"first", ntp, now);
        let _lost = sender.build_payload(b"lost", ntp, now);
        let third = sender.build_payload(b"third", ntp, now);
        sender.send_outbound(&first).unwrap();
        sender.send_outbound(&third).unwrap();
        let mut rx_buf = [0u8; 1500];
        recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        // The first packet goes out a second time 1 ms later; the receiver
        // has it already.
        assert!(sender.next_timeout().unwrap() <= now + Duration::from_millis(1));
        thread::sleep(Duration::from_millis(2));
        assert_eq!(sender.poll_repairs_and_send(Instant::now()).unwrap(), 1);
        assert!(recv_main_payload_eventually(&mut receiver, &mut rx_buf).duplicate);

        // Two requests for the same hole, beyond the sender's spacing: the
        // second repair is sent twice.
        let mut tx_buf = [0u8; 1500];
        receiver.send_feedback_to(sender_addr).unwrap();
        assert_eq!(
            recv_main_feedback_eventually(&mut sender, &mut tx_buf).len(),
            1
        );
        thread::sleep(Duration::from_millis(10));
        receiver.send_feedback_to(sender_addr).unwrap();
        assert_eq!(
            recv_main_feedback_eventually(&mut sender, &mut tx_buf).len(),
            1
        );
        let due = sender.next_timeout().unwrap();
        assert!(due <= Instant::now() + Duration::from_millis(1));
        thread::sleep(Duration::from_millis(2));
        // A drained receive sends it.
        assert!(sender.try_recv_event(&mut tx_buf).unwrap().is_none());
        assert_eq!(sender.stats().duplicate_repairs, 2);

        let mut copies = Vec::new();
        while copies.len() < 3 {
            let payload = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
            copies.push((payload.recovered, payload.duplicate));
        }
        assert_eq!(copies, vec![(true, false), (false, true), (false, true)]);
    }

    #[test]
    fn main_profile_streams_needletail_mpegts_with_full_receive_headroom() {
        const PACKETS: u64 = 64;

        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut payload = Vec::with_capacity(7 * TS_PACKET_SIZE);
        for pid in 0x0100..0x0107 {
            payload.extend_from_slice(&ts_packet(pid, b"needletail"));
        }
        assert_eq!(payload.len(), 1_316);

        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "needletail", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 8_192).unwrap();
        let mut receive = vec![0u8; 65_536];

        for _ in 0..PACKETS {
            sender.send_payload(&payload, ntp, Instant::now()).unwrap();
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut received_packets = 0;
        while received_packets < PACKETS {
            match receiver.try_recv_payload(&mut receive).unwrap() {
                Some((_from, received)) => {
                    assert_eq!(received.payload, payload);
                    received_packets += 1;
                }
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for the Needletail payload burst"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }

        let stats = receiver.stats();
        assert_eq!(stats.received_packets, PACKETS);
        assert_eq!(stats.received_bytes, PACKETS * 1_316);
        assert!(receiver
            .socket
            .receive_scratch
            .iter()
            .all(|byte| *byte == 0));
    }

    #[test]
    fn main_profile_sender_sustains_needletail_mpegts_to_a_raw_udp_sink() {
        const PACKETS: u64 = 8_448;
        const PACKETS_PER_BURST: u64 = 8;

        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut payload = Vec::with_capacity(7 * TS_PACKET_SIZE);
        for pid in 0x0100..0x0107 {
            payload.extend_from_slice(&ts_packet(pid, b"needletail-raw-sink"));
        }

        let receiver = StdUdpSocket::bind(loopback_any()).unwrap();
        SockRef::from(&receiver)
            .set_recv_buffer_size(16 * 1024 * 1024)
            .unwrap();
        receiver.set_nonblocking(true).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let receiver_thread = thread::spawn(move || {
            let mut buf = [0u8; 2_048];
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut received_packets = 0;
            while received_packets < PACKETS {
                match receiver.recv_from(&mut buf) {
                    Ok((len, _)) => {
                        // A sender that only sends still sends its
                        // keepalives and SR/echo requests: skip them.
                        let Ok(reduced) = ReducedPacket::decode(&buf[..len]) else {
                            continue;
                        };
                        if looks_like_rtcp(reduced.payload) {
                            continue;
                        }
                        let rtp = RtpPacket::decode(reduced.payload).unwrap();
                        assert_eq!(u64::from(rtp.header.sequence_number), received_packets);
                        received_packets += 1;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "raw sink timed out after {received_packets} of {PACKETS} packets"
                        );
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("raw sink receive failed: {error}"),
                }
            }
        });

        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 16_384).unwrap();
        sender.set_recovery_tuning(without_startup_copy());
        for index in 0..PACKETS {
            sender.send_payload(&payload, ntp, Instant::now()).unwrap();
            if index % PACKETS_PER_BURST == PACKETS_PER_BURST - 1 {
                thread::sleep(Duration::from_millis(4));
            }
        }

        receiver_thread.join().unwrap();
        assert_eq!(sender.pending_send_len(), 0);
        assert_eq!(sender.stats().sent_packets, PACKETS);
    }

    #[test]
    fn main_profile_sustains_needletail_mpegts_while_receiving_concurrently() {
        const PACKETS: u64 = 8_448;
        const PACKETS_PER_BURST: u64 = 8;

        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut payload = Vec::with_capacity(7 * TS_PACKET_SIZE);
        for pid in 0x0100..0x0107 {
            payload.extend_from_slice(&ts_packet(pid, b"needletail-sustained"));
        }
        assert_eq!(payload.len(), 1_316);

        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "needletail", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let expected_payload = payload.clone();
        let receiver_thread = thread::spawn(move || {
            let mut receive = vec![0u8; 65_536];
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut last_rtcp = Instant::now();
            let mut received_packets = 0;

            while received_packets < PACKETS {
                let mut drained = 0;
                while drained < 128 {
                    match receiver.try_recv_payload(&mut receive).unwrap() {
                        Some((_from, received)) => {
                            assert_eq!(received.sequence as u64, received_packets);
                            assert_eq!(received.payload, expected_payload);
                            received_packets += 1;
                            drained += 1;
                        }
                        None => break,
                    }
                }

                let now = Instant::now();
                if now.duration_since(last_rtcp) >= Duration::from_millis(20) {
                    receiver.poll_rtcp_and_send(now, ntp_now()).unwrap();
                    last_rtcp = now;
                }
                assert!(
                    now < deadline,
                    "timed out after receiving {received_packets} of {PACKETS} sustained packets; stats={:?}",
                    receiver.stats()
                );
                if drained == 0 {
                    thread::sleep(Duration::from_millis(1));
                } else if drained == 128 {
                    thread::yield_now();
                }
            }

            receiver.stats()
        });

        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 16_384).unwrap();
        sender.set_recovery_tuning(without_startup_copy());
        let mut feedback = vec![0u8; 65_536];
        for index in 0..PACKETS {
            sender.send_payload(&payload, ntp, Instant::now()).unwrap();
            if index % PACKETS_PER_BURST == PACKETS_PER_BURST - 1 {
                while sender
                    .try_recv_feedback_and_retransmit(&mut feedback)
                    .unwrap()
                    .is_some()
                {}
                thread::sleep(Duration::from_millis(4));
            }
        }

        let sender_stats = sender.stats();
        let receiver_stats = receiver_thread.join().unwrap();
        assert_eq!(sender.pending_send_len(), 0);
        assert_eq!(sender_stats.sent_packets, PACKETS);
        assert_eq!(sender_stats.retransmitted_packets, 0);
        assert_eq!(receiver_stats.received_packets, PACKETS);
        assert_eq!(receiver_stats.total_missing_packets, 0);
        assert_eq!(receiver_stats.currently_missing_packets, 0);
    }

    #[test]
    fn main_profile_recovers_encrypted_udp_payload() {
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_tx_key(PskKey::new(256, b"secret").unwrap());
        receiver.set_rx_key(PskKey::receiver(256, b"secret").unwrap());
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.set_tx_key(PskKey::new(256, b"secret").unwrap());
        sender.set_rx_key(PskKey::receiver(256, b"secret").unwrap());
        let sender_addr = sender.local_addr().unwrap();

        let first = sender.build_payload(b"first", ntp, now);
        let _lost = sender.build_payload(b"lost", ntp, now);
        let third = sender.build_payload(b"third", ntp, now);
        assert_eq!(&first.bytes[..4], &[0x30, 0x48, 0x88, 0xb6]);
        sender.send_outbound(&first).unwrap();
        sender.send_outbound(&third).unwrap();

        let mut rx_buf = [0u8; 1500];
        let received_first = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        let received_third = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(received_first.payload, b"first");
        assert_eq!(received_third.payload, b"third");
        assert_eq!(received_third.newly_missing, vec![1]);

        receiver.send_feedback_to(sender_addr).unwrap();

        let mut feedback_buf = [0u8; 1500];
        let retries = recv_main_feedback_eventually(&mut sender, &mut feedback_buf);
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].rtp_sequence, 1);

        let recovered = recv_nondeduplicated_payload(|| {
            recv_main_payload_eventually(&mut receiver, &mut rx_buf)
        });
        assert!(recovered.recovered, "{recovered:?}");
        assert_eq!(recovered.payload, b"lost");
    }

    #[test]
    fn main_profile_multi_sender_duplicates_zero_weight_peers() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let rx_a = StdUdpSocket::bind(loopback_any()).unwrap();
        let rx_b = StdUdpSocket::bind(loopback_any()).unwrap();
        rx_a.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        rx_b.set_read_timeout(Some(Duration::from_secs(1))).unwrap();

        let mut sender = MainMioMultiSender::bind(loopback_any(), flow_id, 64).unwrap();
        sender.add_peer(rx_a.local_addr().unwrap(), 0).unwrap();
        sender.add_peer(rx_b.local_addr().unwrap(), 0).unwrap();

        let sent = sender
            .send_payload(b"duplicate", ntp, Instant::now())
            .unwrap();
        assert_eq!(sent.peers, vec![0, 1]);

        let mut buf_a = [0u8; 1500];
        let mut buf_b = [0u8; 1500];
        assert_eq!(recv_raw_main_payload(&rx_a, &mut buf_a), b"duplicate");
        assert_eq!(recv_raw_main_payload(&rx_b, &mut buf_b), b"duplicate");
    }

    #[test]
    fn main_profile_receiver_flags_bonded_duplicate_payload() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender = MainMioMultiSender::bind(loopback_any(), flow_id, 64).unwrap();
        sender.add_peer(receiver_addr, 0).unwrap();
        sender.add_peer(receiver_addr, 0).unwrap();

        let sent = sender
            .send_payload(b"bonded-duplicate", ntp, Instant::now())
            .unwrap();
        assert_eq!(sent.peers, vec![0, 1]);

        let mut rx_buf = [0u8; 1500];
        let first = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        let duplicate = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        assert!(!first.duplicate);
        assert!(duplicate.duplicate);
        assert_eq!(first.sequence, duplicate.sequence);
        assert_eq!(duplicate.payload, b"bonded-duplicate");
        assert_eq!(receiver.stats().duplicate_packets, 1);
        assert_eq!(receiver.stats().unique_received_packets(), 1);
    }

    #[test]
    fn main_profile_multi_sender_load_balances_positive_weights() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let rx_a = StdUdpSocket::bind(loopback_any()).unwrap();
        let rx_b = StdUdpSocket::bind(loopback_any()).unwrap();

        let mut sender = MainMioMultiSender::bind(loopback_any(), flow_id, 64).unwrap();
        sender.add_peer(rx_a.local_addr().unwrap(), 2).unwrap();
        sender.add_peer(rx_b.local_addr().unwrap(), 1).unwrap();

        let mut counts = [0usize; 2];
        for payload in [b"one".as_slice(), b"two".as_slice(), b"three".as_slice()] {
            let sent = sender.send_payload(payload, ntp, Instant::now()).unwrap();
            assert_eq!(sent.peers.len(), 1);
            counts[sent.peers[0]] += 1;
        }

        assert_eq!(counts, [2, 1]);
    }

    #[test]
    fn main_multi_sender_preserves_source_socket_and_feedback_for_each_path() {
        let mut sender = MainMioMultiSender::bind(loopback_any(), 2, 32).unwrap();
        let sink = raw_sink();
        sink.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let remote = sink.local_addr().unwrap();
        sender.add_peer(remote, 0).unwrap();
        let mut poll = mio::Poll::new().unwrap();
        poll.registry()
            .register(&mut sender, Token(3), Interest::READABLE)
            .unwrap();
        let network = MainMioPeerNetwork {
            local: loopback_any(),
            interface: loopback_interface(),
            multicast_hop_limit: None,
        };
        sender
            .add_peer_with_network(remote, 0, network.clone())
            .unwrap();
        let other = raw_sink();
        sender
            .add_peer_with_network(other.local_addr().unwrap(), 0, network)
            .unwrap();

        let shared = sender.peer_local_addr(0).unwrap().unwrap();
        let dedicated = sender.peer_local_addr(1).unwrap().unwrap();
        assert_ne!(shared, dedicated);
        assert_eq!(sender.peer_local_addr(2).unwrap(), Some(dedicated));
        let now = Instant::now();
        let ntp = ntp_now();
        assert_eq!(
            sender
                .send_payload_with(b"media", ntp, now, |_, _, _, _| {})
                .unwrap(),
            3
        );
        let mut buf = [0u8; 1500];
        let mut sources = [
            sink.recv_from(&mut buf).unwrap().1,
            sink.recv_from(&mut buf).unwrap().1,
        ];
        sources.sort_unstable();
        let mut expected = [shared, dedicated];
        expected.sort_unstable();
        assert_eq!(sources, expected);

        let packet =
            MainSenderCore::new(2, 8).build_keepalive(GreKeepalive::librist_default([0; 6]));
        let mut events = mio::Events::with_capacity(4);
        let deadline = Instant::now() + Duration::from_secs(1);
        for destination in [shared, dedicated] {
            sink.send_to(&packet.bytes, destination).unwrap();
        }
        while sender.peer_last_activity(0).is_none() || sender.peer_last_activity(1).is_none() {
            assert!(Instant::now() < deadline, "feedback must reach both paths");
            poll.poll(&mut events, Some(Duration::from_millis(10)))
                .unwrap();
            assert!(events.iter().all(|event| event.token() == Token(3)));
            sender.service(Instant::now(), ntp, &mut buf).unwrap();
        }
        assert!(sender.peer_last_activity(2).is_none());
        poll.registry().deregister(&mut sender).unwrap();
    }

    #[test]
    fn main_bonded_receiver_merges_sequences_and_selects_recovery_path() {
        let flow_id = 2;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        let legs = [(); 2].map(|_| UdpSocket::bind(loopback_any()).unwrap());
        let first = legs[0].local_addr().unwrap();
        let second = legs[1].local_addr().unwrap();
        receiver.add_bonded_peer(first, 0).unwrap();
        receiver.add_bonded_peer(second, 4).unwrap();
        receiver.set_recovery_tuning(RecoveryTuning::librist_like());
        let ntp = ntp_now();
        let now = Instant::now();
        let mut sender = MainSenderCore::new(flow_id, 8);
        for (addr, sequence) in [(first, 0), (second, 1), (first, 3), (second, 3)] {
            sender.set_next_rtp_sequence(sequence);
            let packet = sender.send_payload(&[sequence as u8], ntp, now);
            let event = receiver
                .handle_receiver_datagram(addr, &packet.bytes)
                .unwrap()
                .unwrap();
            let MainReceiverEvent::Payload { payload, .. } = event else {
                panic!("unexpected event")
            };
            assert_eq!(payload.duplicate, addr == second && sequence == 3);
        }
        assert_eq!(receiver.missing_sequences(), vec![2]);
        assert_eq!(
            receiver.bonded_recovery_peer(flow_id, now),
            Some(MainReceiverPath::primary(second))
        );
        let mut routes = Vec::new();
        let mut error = None;
        let poll_at = now + Duration::from_millis(20);
        receiver.send_bonded_nacks(poll_at, ntp, |addr, _| routes.push(addr), &mut error);
        assert!(error.is_none());
        assert_eq!(routes, vec![second]);

        receiver.add_bonded_peer(second, 0).unwrap();
        for (addr, micros) in [(first, 10_000), (second, 30_000)] {
            let runtime = receiver
                .peer_runtime
                .get_mut(&MainReceiverPath::primary(addr))
                .unwrap();
            let mut echo = Vec::new();
            rist_core::packet::rtcp::encode_echo(
                rist_core::packet::rtcp::Echo {
                    ssrc: flow_id,
                    ntp_timestamp: ntp - ((micros << 32) / 1_000_000),
                    kind: rist_core::packet::rtcp::EchoKind::Response { delay: 0 },
                },
                &mut echo,
            );
            runtime
                .core
                .handle_reduced_rtcp(
                    rist_core::packet::gre::ReducedHeader {
                        src_port: 1971,
                        dst_port: 1968,
                    },
                    &echo,
                    ntp,
                )
                .unwrap();
        }
        assert_eq!(
            receiver.bonded_recovery_peer(flow_id, now),
            Some(MainReceiverPath::primary(first))
        );
        receiver
            .peer_runtime
            .get_mut(&MainReceiverPath::primary(first))
            .unwrap()
            .timers
            .set_config(MainSessionConfig {
                session_timeout: Duration::from_millis(1),
                ..MainSessionConfig::default()
            });
        assert_eq!(
            receiver.bonded_recovery_peer(flow_id, poll_at),
            Some(MainReceiverPath::primary(second))
        );
    }

    #[test]
    fn bonded_nacks_move_only_to_a_fresh_leg_with_time_to_repair() {
        fn receive_original(
            receiver: &mut MainMioReceiver,
            sender: &mut MainSenderCore,
            path: MainReceiverPath,
            sequence: u32,
            now: Instant,
        ) {
            sender.set_next_rtp_sequence(sequence);
            let wire = sender.send_payload(b"original", ntp_now(), now);
            let packet = ReducedPacket::decode(&wire.bytes).unwrap();
            let leg = receiver.peer_runtime.get_mut(&path).unwrap();
            receiver
                .core
                .accept_reduced_with_leg(packet.reduced, packet.payload, now, Some(&mut leg.core))
                .unwrap();
            leg.timers.observe_peer_activity(now);
        }

        for (interval_ms, failover) in [(5, true), (100, false)] {
            let flow = 2;
            let mut receiver =
                MainMioReceiver::bind(loopback_any(), flow, "receiver", NackMode::Range).unwrap();
            receiver.set_recovery_tuning(RecoveryTuning::librist_like());
            receiver.set_recovery_config(
                RecoveryConfig {
                    length_min: Duration::from_millis(120),
                    length_max: Duration::from_millis(120),
                    ..RecoveryConfig::default()
                },
                CongestionControlMode::Normal,
            );
            let sockets = [(); 2].map(|_| UdpSocket::bind(loopback_any()).unwrap());
            let [primary, sibling] = std::array::from_fn(|index| {
                MainReceiverPath::primary(sockets[index].local_addr().unwrap())
            });
            for (path, priority) in [(primary, 9), (sibling, 1)] {
                receiver.add_bonded_peer(path.peer, priority).unwrap();
                receiver.peer_runtime.insert(
                    path,
                    MainReceiverPeerRuntime::new(
                        &receiver.core,
                        MainSessionConfig::default(),
                        None,
                        None,
                        None,
                    ),
                );
            }
            let start = Instant::now();
            let interval = Duration::from_millis(interval_ms);
            let last_primary = start + interval * 2;
            let mut sender = MainSenderCore::new(flow, 16);
            for sequence in 0..3 {
                receive_original(
                    &mut receiver,
                    &mut sender,
                    primary,
                    sequence,
                    start + interval * sequence,
                );
            }
            let gap = last_primary + Duration::from_millis(15);
            receive_original(&mut receiver, &mut sender, sibling, 4, gap);
            let ntp = ntp_now();
            for (path, micros) in [(primary, 30_000u64), (sibling, 20_000)] {
                let mut echo = Vec::new();
                rist_core::packet::rtcp::encode_echo(
                    rist_core::packet::rtcp::Echo {
                        ssrc: flow,
                        ntp_timestamp: ntp - ((micros << 32) / 1_000_000),
                        kind: rist_core::packet::rtcp::EchoKind::Response { delay: 0 },
                    },
                    &mut echo,
                );
                receiver
                    .peer_runtime
                    .get_mut(&path)
                    .unwrap()
                    .core
                    .handle_reduced_rtcp(
                        rist_core::packet::gre::ReducedHeader {
                            src_port: 1971,
                            dst_port: 1968,
                        },
                        &echo,
                        ntp,
                    )
                    .unwrap();
            }
            assert_eq!(receiver.bonded_recovery_peer(flow, gap), Some(primary));

            let poll = last_primary + Duration::from_millis(80);
            // Silence alone is insufficient. An authenticated sibling must
            // still be receiving the flow and have time for the repair.
            assert_eq!(receiver.bonded_recovery_peer(flow, poll), Some(primary));
            receive_original(
                &mut receiver,
                &mut sender,
                sibling,
                5,
                poll - Duration::from_millis(1),
            );
            let expected = if failover { sibling } else { primary };
            let mut emitted = Vec::new();
            let mut error = None;
            receiver.send_bonded_nacks(poll, ntp, |peer, _| emitted.push(peer), &mut error);
            assert!(error.is_none());
            assert_eq!(emitted, [expected.peer]);

            let near_expiry = gap + Duration::from_millis(119);
            receiver
                .peer_runtime
                .get_mut(&sibling)
                .unwrap()
                .timers
                .observe_peer_activity(near_expiry);
            assert_eq!(
                receiver.bonded_recovery_peer(flow, near_expiry),
                Some(primary)
            );
            receiver
                .peer_runtime
                .get_mut(&primary)
                .unwrap()
                .timers
                .observe_peer_activity(poll);
            assert_eq!(receiver.bonded_recovery_peer(flow, poll), Some(primary));
        }
    }

    #[test]
    fn main_multi_sender_routes_around_stall_and_rtt_mute() {
        let mut sender = MainMioMultiSender::bind(loopback_any(), 2, 32).unwrap();
        let sinks = [raw_sink(), raw_sink()];
        let now = Instant::now();
        let ntp = ntp_now();
        let config = RttMuteConfig {
            drop: Duration::from_millis(70),
            restore: Duration::from_millis(50),
            settle: Duration::from_millis(20),
            trickle: 2,
        };
        for sink in &sinks {
            let index = sender.add_peer(sink.local_addr().unwrap(), 6).unwrap();
            sender.set_peer_rtt_mute(index, config);
            sender.set_peer_session_config(
                index,
                MainSessionConfig {
                    keepalive_interval: Duration::from_millis(50),
                    session_timeout: Duration::from_secs(1),
                },
            );
        }
        for (index, micros) in [(0, 10_000), (1, 100_000)] {
            let mut echo = Vec::new();
            rist_core::packet::rtcp::encode_echo(
                rist_core::packet::rtcp::Echo {
                    ssrc: 2,
                    ntp_timestamp: ntp - ((micros << 32) / 1_000_000),
                    kind: rist_core::packet::rtcp::EchoKind::Response { delay: 0 },
                },
                &mut echo,
            );
            sender
                .core
                .handle_reduced_feedback_outcome_for_peer(
                    &mut sender.peer_runtime[index].sender,
                    &echo,
                    ntp,
                    now,
                )
                .unwrap();
        }
        sender.update_paths(now);
        let settled = now + config.settle;
        sender.update_paths(settled);
        assert!(sender.peer_path(1).unwrap().rtt_muted);
        assert_eq!(sender.peer_path(1).unwrap().rtt_mute_events, 1);
        assert_eq!(sender.repair_egress(1, settled), 0);
        sender.select_data_peers(settled).unwrap();
        assert_eq!(sender.selected, [0]);
        sender.select_data_peers(settled).unwrap();
        assert_eq!(sender.selected, [1, 0]);

        sender.peer_runtime[0].timers.observe_peer_activity(now);
        let stalled = now + Duration::from_millis(160);
        sender.peer_runtime[1].timers.observe_peer_activity(stalled);
        sender.update_paths(stalled);
        assert!(sender.peer_path(0).unwrap().stalled);
        assert!(!sender.peer_path(1).unwrap().rtt_muted);
        assert_eq!(
            sender.peer_runtime[1]
                .mute
                .effective_weight(config, 6, stalled),
            1
        );
        sender.select_data_peers(stalled).unwrap();
        assert_eq!(sender.selected, [1]);
    }

    #[test]
    fn main_profile_multi_sender_isolates_recovery_by_peer() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let start = Instant::now();
        let rx_a = StdUdpSocket::bind(loopback_any()).unwrap();
        let rx_b = StdUdpSocket::bind(loopback_any()).unwrap();
        rx_a.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        rx_b.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();

        let mut sender = MainMioMultiSender::bind(loopback_any(), flow_id, 64).unwrap();
        let peer_a = sender.add_peer(rx_a.local_addr().unwrap(), 0).unwrap();
        let peer_b = sender.add_peer(rx_b.local_addr().unwrap(), 0).unwrap();
        sender.set_recovery_config(
            RecoveryConfig {
                length_min: Duration::from_secs(1),
                length_max: Duration::from_secs(1),
                max_retries: 1,
                max_bitrate: 100_000,
                ..RecoveryConfig::default()
            },
            CongestionControlMode::Off,
        );
        let sender_addr = sender.local_addr().unwrap();

        for payload in [b"zero".as_slice(), b"lost", b"two"] {
            sender.send_payload(payload, ntp, start).unwrap();
        }

        let packets_a = (0..3).map(|_| recv_raw_datagram(&rx_a)).collect::<Vec<_>>();
        let packets_b = (0..3).map(|_| recv_raw_datagram(&rx_b)).collect::<Vec<_>>();
        let mut receiver_a = MainReceiverCore::new(flow_id, "peer-a", NackMode::Range);
        let mut receiver_b = MainReceiverCore::new(flow_id, "peer-b", NackMode::Range);
        for (receiver, packets) in [(&mut receiver_a, &packets_a), (&mut receiver_b, &packets_b)] {
            receiver.accept_packet(&packets[0]).unwrap();
            let third = receiver.accept_packet(&packets[2]).unwrap();
            assert_eq!(third.newly_missing, vec![1]);
        }
        let feedback_a = receiver_a.build_feedback();
        let feedback_b = receiver_b.build_feedback();
        let mut feedback_buf = [0u8; 1500];

        rx_a.send_to(&feedback_a.bytes, sender_addr).unwrap();
        let retry_a = recv_multi_feedback_eventually(&mut sender, &mut feedback_buf);
        assert_eq!(retry_a.len(), 1);
        assert_eq!(retry_a[0].rtp_sequence, 1);
        assert_eq!(recv_raw_main_payload(&rx_a, &mut feedback_buf), b"lost");
        assert!(matches!(
            rx_b.recv_from(&mut feedback_buf),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                )
        ));

        rx_b.send_to(&feedback_b.bytes, sender_addr).unwrap();
        let retry_b = recv_multi_feedback_eventually(&mut sender, &mut feedback_buf);
        assert_eq!(retry_b.len(), 1);
        assert_eq!(retry_b[0].rtp_sequence, 1);
        assert_eq!(recv_raw_main_payload(&rx_b, &mut feedback_buf), b"lost");

        rx_a.send_to(&feedback_a.bytes, sender_addr).unwrap();
        assert!(recv_multi_feedback_eventually(&mut sender, &mut feedback_buf).is_empty());

        let stats_a = sender.peer_stats(peer_a).unwrap();
        let stats_b = sender.peer_stats(peer_b).unwrap();
        assert_eq!(stats_a.sent_packets, 3);
        assert_eq!(stats_b.sent_packets, 3);
        assert_eq!(stats_a.retransmitted_packets, 1);
        assert_eq!(stats_b.retransmitted_packets, 1);
        assert_eq!(stats_a.feedback_packets, 2);
        assert_eq!(stats_b.feedback_packets, 1);
        assert!(sender.peer_last_activity(peer_a).is_some());
        assert!(sender.peer_last_activity(peer_b).is_some());
    }

    /// Sends 402 payloads from a Main sender to `rx` (with `send`) and
    /// feeds a receiver core every data packet except 1 to 400 (lost), so
    /// its feedback NACKs those 400.
    fn main_feedback_for_400_lost(
        rx: &StdUdpSocket,
        flow_id: u32,
        mut send: impl FnMut(u32),
    ) -> MainReceiverFeedback {
        let mut receiver = MainReceiverCore::new(flow_id, "rx", NackMode::Range);
        let mut seen_last = false;
        let mut index = 0;
        while !seen_last {
            if index < 402 {
                send(index);
                index += 1;
            }
            let datagram = recv_raw_datagram(rx);
            let MainPacket::Reduced(reduced) = receiver.decode_datagram(&datagram).unwrap() else {
                continue;
            };
            if looks_like_rtcp(&reduced.payload) {
                continue;
            }
            let sequence = RtpPacket::decode(&reduced.payload)
                .unwrap()
                .header
                .sequence_number;
            if !(1..=400).contains(&sequence) {
                receiver.accept_packet(&datagram).unwrap();
            }
            seen_last |= sequence == 401;
        }
        receiver.build_feedback()
    }

    #[test]
    fn simple_sender_sends_every_due_repair_beyond_the_queue_capacity() {
        let flow_id = 0x1122_3344;
        let t = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let receiver =
            SimpleMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        let mut sender = SimpleMioSender::connect(
            loopback_any(),
            receiver.local_addr().unwrap(),
            flow_id,
            1_024,
        )
        .unwrap();
        for index in 0..600_u32 {
            sender.build_payload(&index.to_be_bytes(), ntp, t);
        }
        // Every packet asked for twice: the second repairs are sent twice,
        // so 600 copies (and the first packet's own copy) come due at once,
        // more than the send queue holds.
        let sequences = (0..600).collect::<Vec<u32>>();
        assert_eq!(sender.core.retransmit_at(&sequences, t).len(), 600);
        assert_eq!(
            sender
                .core
                .retransmit_at(&sequences, t + Duration::from_millis(10))
                .len(),
            600
        );
        let queued = sender
            .poll_repairs_and_send(t + Duration::from_millis(11))
            .unwrap();
        let stats = sender.stats();
        assert_eq!(queued, 601);
        assert_eq!(stats.duplicate_repairs, 601);
        assert_eq!(stats.retransmitted_packets, 1_801);
        assert_eq!(stats.repairs_dropped_queue_full, 0);
        // The late copy of the first packet is all that is left.
        assert_eq!(
            sender.core.next_repair_at(),
            Some(t + Duration::from_millis(12))
        );
        assert_eq!(
            sender
                .poll_repairs_and_send(t + Duration::from_millis(12))
                .unwrap(),
            1
        );
        assert_eq!(sender.core.next_repair_at(), None);
    }

    #[test]
    fn main_sender_sends_every_due_repair_beyond_the_queue_capacity() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let rx = StdUdpSocket::bind(loopback_any()).unwrap();
        rx.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), rx.local_addr().unwrap(), flow_id, 1_024)
                .unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let feedback = main_feedback_for_400_lost(&rx, flow_id, |index| {
            sender
                .send_payload(&index.to_be_bytes(), ntp, Instant::now())
                .unwrap();
        });
        let mut buf = [0u8; 1500];
        rx.send_to(&feedback.bytes, sender_addr).unwrap();
        assert_eq!(
            recv_main_feedback_eventually(&mut sender, &mut buf).len(),
            400
        );
        // Asked again after the spacing: each second repair is sent twice.
        thread::sleep(Duration::from_millis(15));
        rx.send_to(&feedback.bytes, sender_addr).unwrap();
        assert_eq!(
            recv_main_feedback_eventually(&mut sender, &mut buf).len(),
            400
        );
        thread::sleep(Duration::from_millis(3));
        let before = sender.stats();
        let now = Instant::now();
        let queued = sender.poll_repairs_and_send(now).unwrap();
        let stats = sender.stats();
        // The copies (and a tail probe, on since the NACK) all go out.
        assert!(queued >= 400, "{queued}");
        assert_eq!(
            stats.duplicate_repairs + stats.tail_probes,
            before.duplicate_repairs + before.tail_probes + queued as u64
        );
        assert_eq!(
            stats.retransmitted_packets,
            before.retransmitted_packets + queued as u64
        );
        assert_eq!(stats.repairs_dropped_queue_full, 0);
        assert!(sender.core.next_repair_at().map_or(true, |at| at > now));
    }

    #[test]
    fn main_profile_multi_sender_serves_a_nack_larger_than_its_queue() {
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let rx = StdUdpSocket::bind(loopback_any()).unwrap();
        rx.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut sender = MainMioMultiSender::bind(loopback_any(), flow_id, 1_024).unwrap();
        let peer = sender.add_peer(rx.local_addr().unwrap(), 0).unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let feedback = main_feedback_for_400_lost(&rx, flow_id, |index| {
            sender
                .send_payload(&index.to_be_bytes(), ntp, Instant::now())
                .unwrap();
        });
        let mut buf = [0u8; 1500];
        rx.send_to(&feedback.bytes, sender_addr).unwrap();
        // 400 retransmissions for one NACK: the queue (256) is flushed as
        // it fills instead of failing the rest.
        assert_eq!(
            recv_multi_feedback_eventually(&mut sender, &mut buf).len(),
            400
        );
        let stats = sender.peer_stats(peer).unwrap();
        assert_eq!(stats.retransmitted_packets, 400);
        assert_eq!(stats.repairs_dropped_queue_full, 0);
        assert_eq!(sender.pending_send_len(), 0);

        // Asked again: the copies of the second repairs, 400 at once.
        thread::sleep(Duration::from_millis(15));
        rx.send_to(&feedback.bytes, sender_addr).unwrap();
        assert_eq!(
            recv_multi_feedback_eventually(&mut sender, &mut buf).len(),
            400
        );
        thread::sleep(Duration::from_millis(3));
        let before = sender.peer_stats(peer).unwrap();
        let queued = sender.poll_repairs_and_send(Instant::now()).unwrap();
        let stats = sender.peer_stats(peer).unwrap();
        assert!(queued >= 400, "{queued}");
        assert_eq!(
            stats.duplicate_repairs,
            before.duplicate_repairs + queued as u64
        );
        assert_eq!(
            stats.retransmitted_packets,
            before.retransmitted_packets + queued as u64
        );
        assert_eq!(stats.repairs_dropped_queue_full, 0);
    }

    #[test]
    fn main_profile_multi_sender_authenticates_each_peer_independently() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver_a =
            MainMioReceiver::bind(loopback_any(), flow_id, "peer-a", NackMode::Range).unwrap();
        let mut receiver_b =
            MainMioReceiver::bind(loopback_any(), flow_id, "peer-b", NackMode::Range).unwrap();
        for receiver in [&mut receiver_a, &mut receiver_b] {
            let mut store = SrpCredentialStore::new();
            store.stage_password("rist", b"multipath").unwrap();
            receiver.enable_srp_authenticator(store);
        }

        let mut sender = MainMioMultiSender::bind(loopback_any(), flow_id, 64).unwrap();
        let peer_a = sender
            .add_peer(receiver_a.local_addr().unwrap(), 0)
            .unwrap();
        let peer_b = sender
            .add_peer(receiver_b.local_addr().unwrap(), 0)
            .unwrap();
        sender.enable_srp_client("rist", b"multipath");
        let sender_addr = sender.local_addr().unwrap();
        let starts = sender.start_srp_authentication_all().unwrap();
        assert_eq!(
            starts.iter().map(|packet| packet.peer).collect::<Vec<_>>(),
            vec![peer_a, peer_b]
        );

        let mut sender_buf = [0u8; 2048];
        let mut receiver_buf = [0u8; 2048];
        drive_multi_srp_peer(
            &mut sender,
            &mut receiver_a,
            peer_a,
            sender_addr,
            &mut sender_buf,
            &mut receiver_buf,
        );
        assert_eq!(sender.peer_srp_authenticated(peer_a), Some(true));
        assert_eq!(sender.peer_srp_authenticated(peer_b), Some(false));
        assert!(!sender.srp_authenticated());

        let sent = sender
            .send_payload(b"healthy-path", ntp, Instant::now())
            .unwrap();
        assert_eq!(sent.peers, vec![peer_a]);
        assert_eq!(sender.stats().sent_packets, 1);
        let first = recv_main_payload_eventually(&mut receiver_a, &mut receiver_buf);
        assert_eq!(first.payload, b"healthy-path");

        drive_multi_srp_peer(
            &mut sender,
            &mut receiver_b,
            peer_b,
            sender_addr,
            &mut sender_buf,
            &mut receiver_buf,
        );
        assert!(sender.srp_authenticated());

        let sent = sender
            .send_payload(b"authenticated-multipath", ntp, Instant::now())
            .unwrap();
        assert_eq!(sent.peers, vec![peer_a, peer_b]);
        for receiver in [&mut receiver_a, &mut receiver_b] {
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                match receiver.try_recv_event(&mut receiver_buf).unwrap() {
                    Some(MainReceiverEvent::Payload { payload, .. }) => {
                        assert_eq!(payload.payload, b"authenticated-multipath");
                        break;
                    }
                    Some(MainReceiverEvent::Rtcp { .. }) => {}
                    Some(event) => panic!("unexpected Main receiver event: {event:?}"),
                    None => {
                        assert!(
                            Instant::now() < deadline,
                            "timed out waiting for authenticated multipath payload"
                        );
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        }
    }

    #[test]
    fn main_profile_refreshes_sender_activity_only_for_accepted_traffic() {
        let flow_id = 0x1122_3344;
        let peer = StdUdpSocket::bind(loopback_any()).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let mut sender = MainMioSender::connect(loopback_any(), peer_addr, flow_id, 64).unwrap();
        sender.set_session_config(MainSessionConfig {
            keepalive_interval: Duration::from_secs(1),
            session_timeout: Duration::ZERO,
        });
        let sender_addr = sender.local_addr().unwrap();
        let mut unknown = Vec::new();
        GreHeader {
            protocol_type: 0x1234,
            version: 1,
            key: None,
            sequence: Some(1),
        }
        .encode(&mut unknown);
        unknown.extend_from_slice(b"not accepted");
        peer.send_to(&unknown, sender_addr).unwrap();

        let mut buf = [0u8; 1500];
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match sender.try_recv_event(&mut buf).unwrap() {
                Some(MainSenderEvent::Unhandled { .. }) => break,
                Some(event) => panic!("unexpected Main sender event: {event:?}"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for unknown control packet"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert!(!sender.poll_session(Instant::now()).timed_out);

        let mut peer_core = MainReceiverCore::new(flow_id, "peer", NackMode::Range);
        let keepalive =
            peer_core.build_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]));
        peer.send_to(&keepalive.bytes, sender_addr).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match sender.try_recv_event(&mut buf).unwrap() {
                Some(MainSenderEvent::Keepalive { .. }) => break,
                Some(event) => panic!("unexpected Main sender event: {event:?}"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for valid keepalive"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert!(sender.poll_session(Instant::now()).timed_out);
    }

    #[test]
    fn main_profile_rebinds_only_after_fresh_peer_authentication() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let now = Instant::now();
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        receiver.set_session_config(MainSessionConfig {
            keepalive_interval: Duration::from_secs(1),
            session_timeout: Duration::ZERO,
        });
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"rebind").unwrap();
        receiver.enable_srp_authenticator(store);
        let receiver_addr = receiver.local_addr().unwrap();

        let mut old_sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        old_sender.enable_srp_client("rist", b"rebind");
        let old_addr = old_sender.local_addr().unwrap();
        let mut sender_buf = [0u8; 2048];
        let mut receiver_buf = [0u8; 2048];
        old_sender.start_srp_authentication().unwrap();
        drive_main_srp_authentication(
            &mut old_sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );
        let negotiate = |runtime: &mut MainReceiverPeerRuntime, min, max| {
            runtime.core.set_recovery_config(
                RecoveryConfig {
                    length_min: Duration::from_millis(min),
                    length_max: Duration::from_millis(max),
                    ..RecoveryConfig::default()
                },
                CongestionControlMode::Normal,
            );
            runtime
                .core
                .accept_sender_buffer_offer(u16::try_from(max).unwrap(), Instant::now());
            runtime.core.adaptive_flow_buffer(flow_id).unwrap()
        };
        let original_window = negotiate(
            receiver
                .peer_runtime
                .get_mut(&MainReceiverPath::primary(old_addr))
                .unwrap(),
            20_000,
            21_000,
        );
        let original_advanced_ports =
            receiver.peer_runtime[&MainReceiverPath::primary(old_addr)].implicit_advanced_ports;
        assert_eq!(original_advanced_ports.src, 32_770);

        let first = old_sender.build_payload(b"zero", ntp, now);
        let _lost = old_sender.build_payload(b"lost", ntp, now);
        let third = old_sender.build_payload(b"two", ntp, now);
        old_sender.send_outbound(&first).unwrap();
        old_sender.send_outbound(&third).unwrap();
        let read_wire = |receiver: &mut MainMioReceiver, buffer: &mut [u8]| {
            let until = Instant::now() + Duration::from_secs(1);
            loop {
                if let Some(packet) = receiver.try_recv_payload_for_ordering(buffer).unwrap() {
                    break packet;
                }
                assert!(Instant::now() < until, "timed out reading wire media");
                thread::yield_now();
            }
        };
        let initial = read_wire(&mut receiver, &mut receiver_buf);
        assert_ne!(initial.receive_epoch, 0);
        let peer_id = initial.peer_id.expect("authenticated receive peer");
        assert_eq!(receiver.receive_peer_path(peer_id), Some(initial.path));
        assert!(receiver.receive_epoch_active(initial.receive_epoch, flow_id, false));
        assert_eq!(
            receiver.negotiated_playout_buffer(&initial),
            Some(original_window)
        );
        recv_main_payload_eventually(&mut receiver, &mut receiver_buf);
        assert_eq!(
            receiver.peer_missing_sequences(old_addr, flow_id),
            Some(vec![1])
        );

        let mut new_sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        new_sender.enable_srp_client("rist", b"rebind");
        let new_addr = new_sender.local_addr().unwrap();
        new_sender.start_srp_authentication().unwrap();
        drive_main_srp_authentication(
            &mut new_sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );

        assert_eq!(receiver.peer_count(), 1);
        assert_eq!(receiver.peer_authenticated(old_addr), None);
        assert_eq!(receiver.peer_authenticated(new_addr), Some(true));
        assert_eq!(
            receiver.peer_runtime[&MainReceiverPath::primary(new_addr)].implicit_advanced_ports,
            original_advanced_ports,
        );
        assert_eq!(
            receiver.negotiated_playout_buffer(&initial),
            Some(original_window)
        );
        assert_eq!(
            receiver.peer_missing_sequences(new_addr, flow_id),
            Some(vec![1])
        );
        assert!(receiver.receive_epoch_active(initial.receive_epoch, flow_id, false));
        new_sender.set_next_rtp_sequence(3);
        new_sender.send_payload(b"resumed", ntp, now).unwrap();
        let resumed = read_wire(&mut receiver, &mut receiver_buf);
        assert_eq!(resumed.path.remote, new_addr);
        assert_eq!(resumed.peer_id, Some(peer_id));
        assert_eq!(receiver.receive_peer_path(peer_id), Some(resumed.path));
        assert_eq!(resumed.receive_epoch, initial.receive_epoch);
        assert_eq!(resumed.payload.sequence, 3);

        let stale = old_sender
            .send_payload(b"stale-session", ntp, Instant::now())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match receiver.try_recv_event(&mut receiver_buf).unwrap() {
                Some(MainReceiverEvent::Unhandled { from, .. }) if from == old_addr => break,
                Some(event) => panic!("unexpected Main receiver event: {event:?}"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for stale-session rejection"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert_eq!(stale.rtp_sequence, 3);
        let replacement_window = negotiate(
            receiver
                .peer_runtime
                .get_mut(&MainReceiverPath::primary(old_addr))
                .unwrap(),
            700,
            900,
        );
        assert_ne!(replacement_window, original_window);
        assert_eq!(
            receiver.negotiated_playout_buffer(&initial),
            Some(original_window)
        );
        assert_eq!(
            receiver.peer_missing_sequences(new_addr, flow_id),
            Some(vec![1])
        );
        receiver.evict_idle_peers(Instant::now(), Duration::ZERO);
        assert_eq!(receiver.negotiated_playout_buffer(&initial), None);
    }

    #[test]
    fn main_profile_reauthenticates_a_restarted_peer_on_the_same_tuple() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x1122_3344;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"restart").unwrap();
        receiver.enable_srp_authenticator(store);
        let receiver_addr = receiver.local_addr().unwrap();

        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.enable_srp_client("rist", b"restart");
        let sender_addr = sender.local_addr().unwrap();
        let mut sender_buf = [0u8; 2048];
        let mut receiver_buf = [0u8; 2048];
        sender.start_srp_authentication().unwrap();
        drive_main_srp_authentication(
            &mut sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );
        assert_eq!(receiver.peer_authenticated(sender_addr), Some(true));
        drop(sender);

        let mut restarted =
            MainMioSender::connect(sender_addr, receiver_addr, flow_id, 64).unwrap();
        restarted.enable_srp_client("rist", b"restart");
        restarted.start_srp_authentication().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match receiver.try_recv_event(&mut receiver_buf).unwrap() {
                Some(MainReceiverEvent::Eapol { from, .. }) if from == sender_addr => break,
                Some(event) => panic!("unexpected Main receiver event: {event:?}"),
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for restarted peer"
                    );
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert_eq!(receiver.peer_authenticated(sender_addr), Some(false));

        drive_main_srp_authentication(
            &mut restarted,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );
        assert_eq!(receiver.peer_count(), 1);
        assert_eq!(receiver.peer_authenticated(sender_addr), Some(true));
    }

    #[test]
    fn main_profile_caller_reauthenticates_after_listener_restart() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x1122_3344;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"listener-restart").unwrap();
        receiver.enable_srp_authenticator(store);

        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.enable_srp_client("rist", b"listener-restart");
        sender.set_session_config(MainSessionConfig {
            keepalive_interval: Duration::from_millis(1),
            session_timeout: Duration::from_millis(5),
        });
        let mut sender_buf = [0u8; 2048];
        let mut receiver_buf = [0u8; 2048];
        sender.start_srp_authentication().unwrap();
        drive_main_srp_authentication(
            &mut sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );
        assert!(sender.srp_authenticated());
        drop(receiver);

        let mut restarted =
            MainMioReceiver::bind(receiver_addr, flow_id, "receiver", NackMode::Range).unwrap();
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"listener-restart").unwrap();
        restarted.enable_srp_authenticator(store);
        thread::sleep(Duration::from_millis(10));
        sender
            .poll_session_and_send_keepalive(
                Instant::now(),
                GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]),
            )
            .unwrap();
        assert!(!sender.srp_authenticated());

        drive_main_srp_authentication(
            &mut sender,
            &mut restarted,
            &mut sender_buf,
            &mut receiver_buf,
        );
        assert!(sender.srp_authenticated());
        assert_eq!(restarted.peer_count(), 1);
    }

    #[test]
    fn main_profile_srp_authenticates_before_payload() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"mainprofile").unwrap();
        receiver.enable_srp_authenticator(store);
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.enable_srp_client("rist", b"mainprofile");

        let err = sender.send_payload(b"too-early", ntp, now).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        sender.start_srp_authentication().unwrap();
        let mut sender_buf = [0u8; 1500];
        let mut receiver_buf = [0u8; 1500];
        drive_main_srp_authentication(
            &mut sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );

        sender.send_payload(b"payload", ntp, now).unwrap();
        let received = recv_main_payload_eventually(&mut receiver, &mut receiver_buf);
        assert_eq!(received.payload, b"payload");
    }

    #[test]
    fn main_profile_srp_reauthenticates_after_password_rollover() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"old-password").unwrap();
        receiver.enable_srp_authenticator(store);
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.enable_srp_client("rist", b"old-password");
        sender.set_recovery_tuning(without_startup_copy());

        sender.start_srp_authentication().unwrap();
        let mut sender_buf = [0u8; 1500];
        let mut receiver_buf = [0u8; 1500];
        drive_main_srp_authentication(
            &mut sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );
        sender.send_payload(b"before-rollover", ntp, now).unwrap();
        let received = recv_main_payload_eventually(&mut receiver, &mut receiver_buf);
        assert_eq!(received.payload, b"before-rollover");

        let generation = receiver
            .stage_srp_password("rist", b"new-password")
            .unwrap()
            .generation;
        receiver
            .retire_srp_generations_before("rist", generation)
            .unwrap();
        assert_eq!(receiver.current_srp_generation("rist"), Some(generation));
        sender.update_srp_client_password(b"new-password").unwrap();

        sender.start_srp_authentication().unwrap();
        drive_main_srp_authentication(
            &mut sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );
        sender.send_payload(b"after-rollover", ntp, now).unwrap();
        let received = recv_main_payload_eventually(&mut receiver, &mut receiver_buf);
        assert_eq!(received.payload, b"after-rollover");
    }

    /// EAPOL is clear, so with a key any host can send it: a keyed SRP
    /// receiver takes a source as its peer from EAPOL only once that source
    /// completed SRP. A host that only starts a handshake does not become
    /// the peer feedback and keepalives go to.
    #[test]
    fn keyed_srp_receiver_does_not_take_a_handshake_starter_as_its_peer() {
        let _srp_test = lock_srp_test();
        let flow_id = 0x1122_3344;
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "receiver", NackMode::Range).unwrap();
        receiver.set_rx_key(PskKey::receiver(128, b"secret").unwrap());
        let mut store = SrpCredentialStore::new();
        store.stage_password("rist", b"right").unwrap();
        receiver.enable_srp_authenticator(store);
        let receiver_addr = receiver.local_addr().unwrap();

        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.set_tx_key(PskKey::new(128, b"secret").unwrap());
        sender.enable_srp_client("rist", b"right");
        let sender_addr = sender.local_addr().unwrap();
        let mut sender_buf = [0u8; 2048];
        let mut receiver_buf = [0u8; 2048];
        sender.start_srp_authentication().unwrap();
        drive_main_srp_authentication(
            &mut sender,
            &mut receiver,
            &mut sender_buf,
            &mut receiver_buf,
        );
        assert_eq!(receiver.peer_addr(), Some(sender_addr));
        sender.send_payload(b"proven", ntp, Instant::now()).unwrap();
        let received = recv_main_payload_eventually(&mut receiver, &mut receiver_buf);
        assert_eq!(received.payload, b"proven");

        // A host with neither the passphrase nor the SRP password starts
        // handshakes; the receiver answers them, but its peer stays put.
        let mut intruder =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        intruder.enable_srp_client("rist", b"wrong");
        let intruder_addr = intruder.local_addr().unwrap();
        let mut eapol_seen = 0;
        for _ in 0..4 {
            intruder.start_srp_authentication().unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                match receiver.try_recv_event(&mut receiver_buf) {
                    Ok(Some(MainReceiverEvent::Eapol { from, .. })) if from == intruder_addr => {
                        eapol_seen += 1;
                        break;
                    }
                    Ok(Some(_)) | Err(_) => {}
                    Ok(None) => {
                        assert!(
                            Instant::now() < deadline,
                            "the intruder's EAPOL never arrived"
                        );
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
            let _ = intruder.try_recv_eapol_and_respond(&mut sender_buf);
        }
        assert_eq!(eapol_seen, 4);
        assert_eq!(receiver.peer_addr(), Some(sender_addr));
        assert!(receiver.srp_authenticated());
    }

    #[test]
    fn main_profile_suppresses_and_expands_npd_payload() {
        let flow_id = 0x1122_3344;
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.enable_null_packet_suppression();

        let payload = npd_payload();
        let sent = sender.send_payload(&payload, ntp, now).unwrap();
        assert!(sent.bytes.len() < payload.len() + 12);

        let mut rx_buf = [0u8; 1500];
        let received = recv_main_payload_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(received.payload, payload);
    }

    #[test]
    fn main_profile_sends_keepalive_over_udp() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();

        let sent = sender
            .send_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]))
            .unwrap();
        assert_eq!(sent.gre_sequence, 0);

        let mut rx_buf = [0u8; 1500];
        let keepalive = recv_keepalive_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(keepalive.sequence, Some(0));
        assert_eq!(keepalive.mac, [1, 2, 3, 4, 5, 6]);
        assert!(keepalive.supports_null_packet_deletion);
        assert!(keepalive.supports_reduced_overhead);
    }

    #[test]
    fn main_profile_session_timer_sends_due_keepalive_over_udp() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.set_session_config(MainSessionConfig {
            keepalive_interval: Duration::ZERO,
            session_timeout: Duration::from_millis(50),
        });

        let sent = sender
            .poll_session_and_send_keepalive(
                Instant::now(),
                GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]),
            )
            .unwrap();
        assert!(sent.poll.keepalive_due);
        assert_eq!(sent.keepalive.unwrap().gre_sequence, 0);

        let mut rx_buf = [0u8; 1500];
        let keepalive = recv_keepalive_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(keepalive.sequence, Some(0));
        assert_eq!(keepalive.mac, [1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn main_profile_sends_buffer_negotiation_over_udp() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();

        let sent = sender
            .send_buffer_negotiation(BufferNegotiation::session(1000, 250))
            .unwrap();
        assert_eq!(sent.gre_sequence, 0);

        let mut rx_buf = [0u8; 1500];
        let negotiation = recv_buffer_negotiation_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(negotiation.sequence, Some(0));
        assert_eq!(negotiation.sender_max_buffer_ms, 1000);
        assert_eq!(negotiation.receiver_current_buffer_ms, 250);
    }

    #[test]
    fn main_profile_sends_encrypted_control_packets_over_udp() {
        let flow_id = 0x1122_3344;
        let mut receiver =
            MainMioReceiver::bind(loopback_any(), flow_id, "rust", NackMode::Range).unwrap();
        receiver.set_rx_key(PskKey::receiver(256, b"secret").unwrap());
        let receiver_addr = receiver.local_addr().unwrap();
        let mut sender =
            MainMioSender::connect(loopback_any(), receiver_addr, flow_id, 64).unwrap();
        sender.set_tx_key(PskKey::new(256, b"secret").unwrap());

        let sent = sender
            .send_keepalive(GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]))
            .unwrap();
        assert_eq!(&sent.bytes[..4], &[0x30, 0x48, 0x88, 0xb5]);

        let mut rx_buf = [0u8; 1500];
        let keepalive = recv_keepalive_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(keepalive.sequence, Some(0));
        assert_eq!(keepalive.mac, [1, 2, 3, 4, 5, 6]);

        let sent = sender
            .send_buffer_negotiation(BufferNegotiation::session(1000, 250))
            .unwrap();
        assert_eq!(&sent.bytes[..4], &[0x30, 0x50, 0xcc, 0xe0]);

        let negotiation = recv_buffer_negotiation_eventually(&mut receiver, &mut rx_buf);
        assert_eq!(negotiation.sequence, Some(1));
        assert_eq!(negotiation.sender_max_buffer_ms, 1000);
        assert_eq!(negotiation.receiver_current_buffer_ms, 250);
    }

    #[test]
    fn main_profile_sender_restart_keeps_send_loop_usable() {
        let sink = StdUdpSocket::bind(loopback_any()).unwrap();
        sink.set_nonblocking(true).unwrap();
        let peer = sink.local_addr().unwrap();
        let payload = ts_packet(0x0100, b"restart");
        let ntp = ntp_from_unix_duration(Duration::from_secs(1));

        for iteration in 0..5 {
            let mut sender =
                MainMioSender::connect(loopback_any(), peer, 0x1122_3344 + iteration, 64).unwrap();

            for i in 0..1000 {
                sender.send_payload(&payload, ntp, Instant::now()).unwrap();
                if i % 50 == 0 {
                    drain_udp_sink(&sink);
                }
            }

            drop(sender);
            drain_udp_sink(&sink);
        }
    }

    fn npd_payload() -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&ts_packet(0x0100, b"first"));
        payload.extend_from_slice(&ts_packet(TS_NULL_PID, b""));
        payload.extend_from_slice(&ts_packet(0x0101, b"third"));
        payload
    }

    fn ts_packet(pid: u16, label: &[u8]) -> Vec<u8> {
        let mut packet = vec![0xff; TS_PACKET_SIZE];
        packet[0] = TS_SYNC_BYTE;
        packet[1..3].copy_from_slice(&pid.to_be_bytes());
        packet[3] = 0x10;
        packet[4..4 + label.len()].copy_from_slice(label);
        packet
    }

    fn drain_udp_sink(socket: &StdUdpSocket) {
        let mut buf = [0u8; 2048];
        loop {
            match socket.recv_from(&mut buf) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return,
                Err(err) => panic!("failed to drain UDP sink: {err}"),
            }
        }
    }

    fn recv_raw_main_payload(socket: &StdUdpSocket, buf: &mut [u8]) -> Vec<u8> {
        let (len, _) = socket.recv_from(buf).unwrap();
        let reduced = ReducedPacket::decode(&buf[..len]).unwrap();
        let rtp = RtpPacket::decode(reduced.payload).unwrap();
        rtp.payload.to_vec()
    }

    fn recv_raw_datagram(socket: &StdUdpSocket) -> Vec<u8> {
        let mut buf = [0u8; 2048];
        let (len, _) = socket.recv_from(&mut buf).unwrap();
        buf[..len].to_vec()
    }

    fn recv_nondeduplicated_payload(mut recv: impl FnMut() -> ReceivedPayload) -> ReceivedPayload {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let payload = recv();
            if !payload.duplicate {
                return payload;
            }
            assert!(
                Instant::now() < deadline,
                "received only duplicate payloads"
            );
        }
    }

    fn recv_payload_eventually(
        receiver: &mut SimpleMioReceiver,
        buf: &mut [u8],
    ) -> ReceivedPayload {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some((_from, payload)) = receiver.try_recv_payload(buf).unwrap() {
                return payload;
            }
            assert!(Instant::now() < deadline, "timed out waiting for payload");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn recv_feedback_eventually(
        sender: &mut SimpleMioSender,
        buf: &mut [u8],
    ) -> Vec<OutboundPacket> {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(retries) = sender.try_recv_feedback_and_retransmit(buf).unwrap() {
                return retries;
            }
            assert!(Instant::now() < deadline, "timed out waiting for feedback");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn recv_feedback_eventually_at(
        sender: &mut SimpleMioSender,
        buf: &mut [u8],
        now_ntp: u64,
    ) -> Vec<OutboundPacket> {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(retries) = sender
                .try_recv_feedback_and_retransmit_at(buf, now_ntp)
                .unwrap()
            {
                return retries;
            }
            assert!(Instant::now() < deadline, "timed out waiting for feedback");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn recv_rtcp_response_eventually(receiver: &mut SimpleMioReceiver, buf: &mut [u8]) {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(response_count) = receiver.try_recv_rtcp_and_respond(buf).unwrap() {
                assert_eq!(response_count, 1);
                return;
            }
            assert!(Instant::now() < deadline, "timed out waiting for RTCP");
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Tuning without the startup copy of the first packet (nor B3
    /// duplicates): for tests that count packets on a clean path.
    fn without_startup_copy() -> RecoveryTuning {
        RecoveryTuning {
            duplicate_late_repairs: false,
            ..RecoveryTuning::default()
        }
    }

    fn recv_main_payload_eventually(
        receiver: &mut MainMioReceiver,
        buf: &mut [u8],
    ) -> ReceivedPayload {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some((_from, payload)) = receiver.try_recv_payload(buf).unwrap() {
                return payload;
            }
            assert!(Instant::now() < deadline, "timed out waiting for payload");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn recv_main_feedback_eventually(
        sender: &mut MainMioSender,
        buf: &mut [u8],
    ) -> Vec<MainOutboundPacket> {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(retries) = sender.try_recv_feedback_and_retransmit(buf).unwrap() {
                return retries;
            }
            assert!(Instant::now() < deadline, "timed out waiting for feedback");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn recv_multi_feedback_eventually(
        sender: &mut MainMioMultiSender,
        buf: &mut [u8],
    ) -> Vec<MainOutboundPacket> {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some(retries) = sender.try_recv_feedback_and_retransmit(buf).unwrap() {
                return retries;
            }
            assert!(Instant::now() < deadline, "timed out waiting for feedback");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn drive_multi_srp_peer(
        sender: &mut MainMioMultiSender,
        receiver: &mut MainMioReceiver,
        peer: usize,
        sender_addr: SocketAddr,
        sender_buf: &mut [u8],
        receiver_buf: &mut [u8],
    ) {
        let deadline = Instant::now() + SRP_HANDSHAKE_TIMEOUT;
        while sender.peer_srp_authenticated(peer) != Some(true)
            || receiver.peer_authenticated(sender_addr) != Some(true)
        {
            receiver.try_recv_event(receiver_buf).unwrap();
            sender.try_recv_event(sender_buf).unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for multipath peer SRP authentication"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn drive_main_srp_authentication(
        sender: &mut MainMioSender,
        receiver: &mut MainMioReceiver,
        sender_buf: &mut [u8],
        receiver_buf: &mut [u8],
    ) {
        let deadline = Instant::now() + SRP_HANDSHAKE_TIMEOUT;
        while !sender.srp_authenticated() || !receiver.srp_authenticated() {
            receiver.try_recv_eapol_and_respond(receiver_buf).unwrap();
            sender.try_recv_eapol_and_respond(sender_buf).unwrap();
            assert!(
                Instant::now() < deadline,
                "timed out waiting for SRP authentication"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    struct KeepaliveSummary {
        sequence: Option<u32>,
        mac: [u8; 6],
        supports_null_packet_deletion: bool,
        supports_reduced_overhead: bool,
    }

    struct BufferNegotiationSummary {
        sequence: Option<u32>,
        sender_max_buffer_ms: u16,
        receiver_current_buffer_ms: u16,
    }

    fn recv_keepalive_eventually(
        receiver: &mut MainMioReceiver,
        buf: &mut [u8],
    ) -> KeepaliveSummary {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some((_from, packet)) = receiver.try_recv_keepalive(buf).unwrap() {
                return KeepaliveSummary {
                    sequence: packet.gre.sequence,
                    mac: packet.keepalive.mac,
                    supports_null_packet_deletion: packet.keepalive.supports_null_packet_deletion(),
                    supports_reduced_overhead: packet.keepalive.supports_reduced_overhead(),
                };
            }
            assert!(Instant::now() < deadline, "timed out waiting for keepalive");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn recv_buffer_negotiation_eventually(
        receiver: &mut MainMioReceiver,
        buf: &mut [u8],
    ) -> BufferNegotiationSummary {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Some((_from, packet)) = receiver.try_recv_buffer_negotiation(buf).unwrap() {
                return BufferNegotiationSummary {
                    sequence: packet.gre.sequence,
                    sender_max_buffer_ms: packet.negotiation.sender_max_buffer_ms,
                    receiver_current_buffer_ms: packet.negotiation.receiver_current_buffer_ms,
                };
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for buffer negotiation"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
}
