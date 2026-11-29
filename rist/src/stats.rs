//! Statistics for RIST connections.

use crate::{Error, Result};
use std::ffi::{c_char, c_void};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::Duration;

/// Re-export raw stats types for direct access.
pub use rist_sys::{
    rist_stats, rist_stats_receiver_flow, rist_stats_receiver_peer, rist_stats_sender_peer,
};

/// Per-peer details of a receiver flow.
#[derive(Debug, Clone, Default)]
pub struct ReceiverPeerStats {
    pub peer_id: u32,
    pub received_data: u64,
    pub received_rtcp: u32,
    pub sent_rtcp: u32,
    pub rtt: u64,
    pub avg_rtt: f64,
    pub bandwidth: usize,
    pub avg_bandwidth: usize,
    pub received_bytes: u64,
}

impl From<&rist_stats_receiver_peer> for ReceiverPeerStats {
    fn from(raw: &rist_stats_receiver_peer) -> Self {
        Self {
            peer_id: raw.peer_id,
            received_data: raw.received_data,
            received_rtcp: raw.received_rtcp,
            sent_rtcp: raw.sent_rtcp,
            rtt: raw.rtt,
            avg_rtt: raw.avg_rtt,
            bandwidth: raw.bandwidth,
            avg_bandwidth: raw.avg_bandwidth,
            received_bytes: raw.received_bytes,
        }
    }
}

/// Statistics for a receiver flow.
#[derive(Debug, Clone, Default)]
pub struct ReceiverStats {
    /// Number of connected peers.
    pub peer_count: u32,
    /// Flow ID.
    pub flow_id: u32,
    /// Current bandwidth in bps.
    pub bandwidth: usize,
    /// Retry bandwidth in bps.
    pub retry_bandwidth: usize,
    /// Total packets sent (NACKs).
    pub sent: u64,
    /// Total packets received.
    pub received: u64,
    /// Missing packets.
    pub missing: u32,
    /// Reordered packets.
    pub reordered: u32,
    /// Recovered packets.
    pub recovered: u32,
    /// Lost packets (unrecoverable).
    pub lost: u32,
    /// Quality percentage (0-100).
    pub quality: f64,
    /// Round-trip time in ms.
    pub rtt: u32,
    pub cname: String,
    pub status: i32,
    pub recovered_one_retry: u32,
    pub min_inter_packet_spacing: u64,
    pub cur_inter_packet_spacing: u64,
    pub max_inter_packet_spacing: u64,
    pub avg_buffer_time: u64,
    pub received_bytes: u64,
    pub profile: u8,
    pub seq_bits: u8,
    pub advanced_active: bool,
    /// Owned copies of the peer records when obtained from a librist callback.
    pub peers: Vec<ReceiverPeerStats>,
}

impl From<&rist_sys::rist_stats_receiver_flow> for ReceiverStats {
    fn from(raw: &rist_sys::rist_stats_receiver_flow) -> Self {
        Self {
            peer_count: raw.peer_count,
            flow_id: raw.flow_id,
            bandwidth: raw.bandwidth,
            retry_bandwidth: raw.retry_bandwidth,
            sent: raw.sent,
            received: raw.received,
            missing: raw.missing,
            reordered: raw.reordered,
            recovered: raw.recovered,
            lost: raw.lost,
            quality: raw.quality,
            rtt: raw.rtt,
            cname: cname(&raw.cname),
            status: raw.status,
            recovered_one_retry: raw.recovered_one_retry,
            min_inter_packet_spacing: raw.min_inter_packet_spacing,
            cur_inter_packet_spacing: raw.cur_inter_packet_spacing,
            max_inter_packet_spacing: raw.max_inter_packet_spacing,
            avg_buffer_time: raw.avg_buffer_time,
            received_bytes: raw.received_bytes,
            profile: raw.profile,
            seq_bits: raw.seq_bits,
            advanced_active: raw.advanced_active != 0,
            peers: Vec::new(),
        }
    }
}

impl ReceiverStats {
    /// The caller must guarantee `raw.peers` is readable for `raw.peer_count`
    /// entries when non-null, as it is during a librist statistics callback.
    pub(crate) unsafe fn from_callback(raw: &rist_stats_receiver_flow) -> Self {
        let mut flow = Self::from(raw);
        if raw.peer_count > 0 && !raw.peers.is_null() {
            let peers = unsafe { std::slice::from_raw_parts(raw.peers, raw.peer_count as usize) };
            flow.peers = peers.iter().map(ReceiverPeerStats::from).collect();
        }
        flow
    }
}

/// Statistics for a sender peer.
#[derive(Debug, Clone, Default)]
pub struct SenderStats {
    /// Peer ID.
    pub peer_id: u32,
    /// Current bandwidth in bps.
    pub bandwidth: usize,
    /// Retry bandwidth in bps.
    pub retry_bandwidth: usize,
    /// Total packets sent.
    pub sent: u64,
    /// Total packets received (ACKs).
    pub received: u64,
    /// Retransmitted packets.
    pub retransmitted: u64,
    /// Quality percentage (0-100).
    pub quality: f64,
    /// Round-trip time in ms.
    pub rtt: u32,
    pub cname: String,
    pub sent_bytes: u64,
    pub retransmitted_bytes: u64,
    pub profile: u8,
    pub advanced_active: bool,
    pub rtt_muted: bool,
    pub rtt_mute_events: u32,
}

impl From<&rist_sys::rist_stats_sender_peer> for SenderStats {
    fn from(raw: &rist_sys::rist_stats_sender_peer) -> Self {
        Self {
            peer_id: raw.peer_id,
            bandwidth: raw.bandwidth,
            retry_bandwidth: raw.retry_bandwidth,
            sent: raw.sent,
            received: raw.received,
            retransmitted: raw.retransmitted,
            quality: raw.quality,
            rtt: raw.rtt,
            cname: cname(&raw.cname),
            sent_bytes: raw.sent_bytes,
            retransmitted_bytes: raw.retransmitted_bytes,
            profile: raw.profile,
            advanced_active: raw.advanced_active != 0,
            rtt_muted: raw.rtt_muted != 0,
            rtt_mute_events: raw.rtt_mute_events,
        }
    }
}

fn cname(raw: &[c_char]) -> String {
    let length = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    let bytes = unsafe { std::slice::from_raw_parts(raw.as_ptr().cast::<u8>(), length) };
    String::from_utf8_lossy(bytes).into_owned()
}

/// The structured contents of a librist statistics report.
#[derive(Debug, Clone)]
pub enum StatsSnapshot {
    SenderPeer(SenderStats),
    ReceiverFlow(ReceiverStats),
}

/// A librist report with both its typed fields and its original JSON bytes.
#[derive(Debug, Clone)]
pub struct StatsReport {
    pub version: u16,
    pub snapshot: StatsSnapshot,
    pub json: Vec<u8>,
}

pub(crate) type StatsCallback = Box<SyncSender<StatsReport>>;

/// Librist's aggregate sender JSON report, including queue and peer statistics.
#[derive(Debug, Clone)]
pub struct SenderFlowStats {
    pub version: u16,
    pub json: Vec<u8>,
}

pub(crate) type SenderFlowStatsCallback = Box<SyncSender<SenderFlowStats>>;

pub(crate) fn subscribe_sender_flow(
    ctx: *mut rist_sys::rist_ctx,
    interval: Duration,
    queue_capacity: usize,
) -> Result<(SenderFlowStatsCallback, Receiver<SenderFlowStats>)> {
    let millis = stats_interval(interval)?;
    let (sender, receiver) = mpsc::sync_channel(queue_capacity);
    let mut sender = Box::new(sender);
    let userdata = (&mut *sender as *mut SyncSender<SenderFlowStats>).cast();
    crate::ffi::check(
        unsafe {
            rist_sys::rist_sender_stats_callback_set(
                ctx,
                millis,
                Some(receive_sender_flow),
                userdata,
            )
        },
        "set sender flow statistics interval",
    )?;
    Ok((sender, receiver))
}

unsafe extern "C" fn receive_sender_flow(
    userdata: *mut c_void,
    version: u16,
    json: *mut std::ffi::c_char,
    size: u32,
) -> i32 {
    if !json.is_null() {
        let sender = unsafe { &*userdata.cast::<SyncSender<SenderFlowStats>>() };
        let json = unsafe { std::slice::from_raw_parts(json.cast::<u8>(), size as usize) }.to_vec();
        let _ = sender.try_send(SenderFlowStats { version, json });
    }
    0
}

fn stats_interval(interval: Duration) -> Result<i32> {
    let millis = crate::ffi::milliseconds(interval)?;
    if millis == 0 {
        return Err(Error::Configuration(
            "stats interval must be at least one millisecond".into(),
        ));
    }
    Ok(millis)
}

pub(crate) fn subscribe(
    ctx: *mut rist_sys::rist_ctx,
    interval: Duration,
    queue_capacity: usize,
) -> Result<(StatsCallback, Receiver<StatsReport>)> {
    let millis = stats_interval(interval)?;
    let (sender, receiver) = mpsc::sync_channel(queue_capacity);
    let mut sender = Box::new(sender);
    let userdata = (&mut *sender as *mut SyncSender<StatsReport>).cast();
    crate::ffi::check(
        unsafe { rist_sys::rist_stats_callback_set(ctx, millis, Some(receive_report), userdata) },
        "set statistics interval",
    )?;
    Ok((sender, receiver))
}

unsafe extern "C" fn receive_report(userdata: *mut c_void, raw: *const rist_stats) -> i32 {
    let Some(raw_ref) = (unsafe { raw.as_ref() }) else {
        return 0;
    };
    let sender = unsafe { &*userdata.cast::<SyncSender<StatsReport>>() };
    let snapshot = match raw_ref.stats_type {
        rist_sys::rist_stats_type_RIST_STATS_SENDER_PEER => {
            Some(StatsSnapshot::SenderPeer(SenderStats::from(unsafe {
                &raw_ref.stats.sender_peer
            })))
        }
        rist_sys::rist_stats_type_RIST_STATS_RECEIVER_FLOW => {
            Some(StatsSnapshot::ReceiverFlow(unsafe {
                ReceiverStats::from_callback(&raw_ref.stats.receiver_flow)
            }))
        }
        _ => None,
    };
    if let Some(snapshot) = snapshot {
        let json = if raw_ref.stats_json.is_null() {
            Vec::new()
        } else {
            unsafe {
                std::slice::from_raw_parts(
                    raw_ref.stats_json.cast::<u8>(),
                    raw_ref.json_size as usize,
                )
            }
            .to_vec()
        };
        let _ = sender.try_send(StatsReport {
            version: raw_ref.version,
            snapshot,
            json,
        });
    }
    unsafe { rist_sys::rist_stats_free(raw) };
    0
}
