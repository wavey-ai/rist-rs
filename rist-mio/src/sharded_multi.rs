//! Multi-core sharded fan-out sender built on [`MainMioMultiSender`].
//!
//! Each shard owns an independent UDP socket, `MainMioMultiSender`, send
//! history, and `sendmmsg(2)` batch on its own worker thread so encryption,
//! framing, kernel socket locks, and RTCP/NACK recovery scale linearly across
//! CPU cores with zero per-packet heap allocations once warm.

use super::{no_remote_peer_error, MainMioMultiSender, MAX_RIST_DATAGRAM_SIZE};
use rist_core::{CongestionControlMode, PskKey, RecoveryConfig, RecoveryTuning, SenderStats};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;

const COMPLETION_SPIN_ITERS: usize = 64;

enum ShardOp {
    Idle,
    SendPayload {
        ntp_timestamp: u64,
        now: Instant,
    },
    Service {
        now: Instant,
        ntp_timestamp: u64,
    },
    FlushPending,
    Configure(Box<ShardConfig>),
    AddPeer {
        shard: usize,
        peer: SocketAddr,
        weight: u32,
    },
    QueryStats,
    QueryAdvanced {
        shard: usize,
        local_peer: usize,
    },
    Shutdown,
}

#[derive(Clone)]
enum ShardConfig {
    TxKey(PskKey),
    RxKey(PskKey),
    RecoveryConfig(RecoveryConfig, CongestionControlMode),
    RecoveryTuning(RecoveryTuning),
    EnableAdvanced,
    AdvancedCompression(bool),
}

struct DispatchState {
    generation: u64,
    op: ShardOp,
}

struct ResultState {
    first_error: Option<io::Error>,
    added_peer: Option<usize>,
    next_deadline: Option<Instant>,
    stats: SenderStats,
    peer_advanced: Option<bool>,
}

impl ResultState {
    fn reset(&mut self, flow_id: u32) {
        self.first_error = None;
        self.added_peer = None;
        self.next_deadline = None;
        self.stats = SenderStats::new(flow_id);
        self.peer_advanced = None;
    }
}

struct SharedState {
    flow_id: u32,
    shard_count: usize,
    payload: RwLock<Vec<u8>>,
    dispatch: Mutex<DispatchState>,
    dispatch_cv: Condvar,
    done: AtomicUsize,
    accepted: AtomicUsize,
    done_lock: Mutex<()>,
    done_cv: Condvar,
    results: Mutex<ResultState>,
    op_guard: Mutex<()>,
}

/// Multi-core RIST Main/Advanced fan-out sender sharded across independent
/// worker threads and UDP sockets.
pub struct ShardedMainMultiSender {
    shared: Arc<SharedState>,
    shard_addrs: Vec<SocketAddr>,
    peer_map: Vec<(usize, usize)>,
    workers: Vec<JoinHandle<()>>,
}

impl ShardedMainMultiSender {
    /// Creates `shard_count` (clamped to at least 1) independent
    /// [`MainMioMultiSender`] workers bound to `local` (typically port `0`).
    pub fn bind(
        local: SocketAddr,
        flow_id: u32,
        history_packets: usize,
        shard_count: usize,
    ) -> io::Result<Self> {
        let shard_count = shard_count.max(1);
        let mut senders = Vec::with_capacity(shard_count);
        let mut shard_addrs = Vec::with_capacity(shard_count);
        for _ in 0..shard_count {
            let sender = MainMioMultiSender::bind(local, flow_id, history_packets)?;
            shard_addrs.push(sender.local_addr()?);
            senders.push(sender);
        }

        let shared = Arc::new(SharedState {
            flow_id,
            shard_count,
            payload: RwLock::new(Vec::with_capacity(MAX_RIST_DATAGRAM_SIZE)),
            dispatch: Mutex::new(DispatchState {
                generation: 0,
                op: ShardOp::Idle,
            }),
            dispatch_cv: Condvar::new(),
            done: AtomicUsize::new(0),
            accepted: AtomicUsize::new(0),
            done_lock: Mutex::new(()),
            done_cv: Condvar::new(),
            results: Mutex::new(ResultState {
                first_error: None,
                added_peer: None,
                next_deadline: None,
                stats: SenderStats::new(flow_id),
                peer_advanced: None,
            }),
            op_guard: Mutex::new(()),
        });

        let mut workers = Vec::with_capacity(shard_count);
        for (shard_id, sender) in senders.into_iter().enumerate() {
            let state = Arc::clone(&shared);
            let handle = thread::Builder::new()
                .name(format!("rist-shard-{shard_id}"))
                .spawn(move || shard_worker(shard_id, sender, state))?;
            workers.push(handle);
        }

        Ok(Self {
            shared,
            shard_addrs,
            peer_map: Vec::new(),
            workers,
        })
    }

    pub fn shard_count(&self) -> usize {
        self.shared.shard_count
    }

    pub fn peer_count(&self) -> usize {
        self.peer_map.len()
    }

    /// Local UDP socket addresses of each shard (one per worker thread).
    pub fn shard_addrs(&self) -> &[SocketAddr] {
        &self.shard_addrs
    }

    /// Returns the local UDP socket address of the shard that owns `peer`.
    pub fn peer_shard_addr(&self, peer: usize) -> Option<SocketAddr> {
        let &(shard, _) = self.peer_map.get(peer)?;
        self.shard_addrs.get(shard).copied()
    }

    /// Assigns `peer` round-robin to the next shard and returns its global peer
    /// index.
    pub fn add_peer(&mut self, peer: SocketAddr, weight: u32) -> io::Result<usize> {
        let shard = self.peer_map.len() % self.shared.shard_count;
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::AddPeer {
            shard,
            peer,
            weight,
        });
        let mut results = lock_unpoisoned(&self.shared.results);
        if let Some(error) = results.first_error.take() {
            return Err(error);
        }
        let local_peer = results.added_peer.expect("target shard added peer");
        let global_index = self.peer_map.len();
        self.peer_map.push((shard, local_peer));
        Ok(global_index)
    }

    pub fn set_tx_key(&mut self, key: PskKey) {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::Configure(Box::new(ShardConfig::TxKey(key))));
    }

    pub fn set_rx_key(&mut self, key: PskKey) {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::Configure(Box::new(ShardConfig::RxKey(key))));
    }

    pub fn set_recovery_config(
        &mut self,
        config: RecoveryConfig,
        congestion: CongestionControlMode,
    ) {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::Configure(Box::new(ShardConfig::RecoveryConfig(
            config, congestion,
        ))));
    }

    pub fn set_recovery_tuning(&mut self, tuning: RecoveryTuning) {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::Configure(Box::new(ShardConfig::RecoveryTuning(
            tuning,
        ))));
    }

    pub fn enable_advanced(&mut self) {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::Configure(Box::new(ShardConfig::EnableAdvanced)));
    }

    pub fn set_advanced_compression(&mut self, enabled: bool) {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::Configure(Box::new(
            ShardConfig::AdvancedCompression(enabled),
        )));
    }

    pub fn peer_uses_advanced(&self, peer: usize) -> Option<bool> {
        let &(shard, local_peer) = self.peer_map.get(peer)?;
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::QueryAdvanced { shard, local_peer });
        lock_unpoisoned(&self.shared.results).peer_advanced
    }

    /// Fans out `payload` across all shards in parallel. Zero heap allocations
    /// once the shared payload buffer and per-shard rings are warm.
    pub fn send_payload(
        &mut self,
        payload: &[u8],
        ntp_timestamp: u64,
        now: Instant,
    ) -> io::Result<usize> {
        if self.peer_map.is_empty() {
            return Err(no_remote_peer_error());
        }
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        {
            let mut slot = match self.shared.payload.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            slot.clear();
            slot.extend_from_slice(payload);
        }
        self.run_op(ShardOp::SendPayload { ntp_timestamp, now });
        let accepted = self.shared.accepted.load(Ordering::Acquire);
        let error = lock_unpoisoned(&self.shared.results).first_error.take();
        match error {
            Some(error) if accepted == 0 => Err(error),
            _ => Ok(accepted),
        }
    }

    /// Services incoming RTCP feedback, keepalives, and retransmissions across
    /// all shards in parallel. Returns the earliest next service deadline.
    pub fn service_all(&mut self, now: Instant, ntp_timestamp: u64) -> io::Result<Option<Instant>> {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::Service { now, ntp_timestamp });
        let mut results = lock_unpoisoned(&self.shared.results);
        if let Some(error) = results.first_error.take() {
            return Err(error);
        }
        Ok(results.next_deadline)
    }

    /// Flushes queued backpressure datagrams across all shards in parallel.
    pub fn flush_pending(&mut self) -> io::Result<usize> {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::FlushPending);
        let sent = self.shared.accepted.load(Ordering::Acquire);
        let error = lock_unpoisoned(&self.shared.results).first_error.take();
        match error {
            Some(error) if sent == 0 => Err(error),
            _ => Ok(sent),
        }
    }

    /// Aggregates [`SenderStats`] across every shard.
    pub fn stats(&self) -> SenderStats {
        let _guard = lock_unpoisoned(&self.shared.op_guard);
        self.run_op(ShardOp::QueryStats);
        lock_unpoisoned(&self.shared.results).stats
    }

    fn run_op(&self, op: ShardOp) {
        lock_unpoisoned(&self.shared.results).reset(self.shared.flow_id);
        self.shared.done.store(0, Ordering::Release);
        self.shared.accepted.store(0, Ordering::Release);
        {
            let mut dispatch = lock_unpoisoned(&self.shared.dispatch);
            dispatch.op = op;
            dispatch.generation = dispatch.generation.wrapping_add(1);
            self.shared.dispatch_cv.notify_all();
        }
        let target = self.shared.shard_count;
        for _ in 0..COMPLETION_SPIN_ITERS {
            if self.shared.done.load(Ordering::Acquire) == target {
                return;
            }
            std::hint::spin_loop();
        }
        let mut done_guard = lock_unpoisoned(&self.shared.done_lock);
        while self.shared.done.load(Ordering::Acquire) < target {
            done_guard = match self.shared.done_cv.wait(done_guard) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}

impl Drop for ShardedMainMultiSender {
    fn drop(&mut self) {
        {
            let mut dispatch = lock_unpoisoned(&self.shared.dispatch);
            dispatch.op = ShardOp::Shutdown;
            dispatch.generation = dispatch.generation.wrapping_add(1);
            self.shared.dispatch_cv.notify_all();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn shard_worker(shard_id: usize, mut sender: MainMioMultiSender, state: Arc<SharedState>) {
    let mut seen_generation = 0u64;
    let mut service_buf = vec![0u8; MAX_RIST_DATAGRAM_SIZE + 1];
    loop {
        let mut dispatch = lock_unpoisoned(&state.dispatch);
        while dispatch.generation == seen_generation {
            dispatch = match state.dispatch_cv.wait(dispatch) {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
        seen_generation = dispatch.generation;
        enum Work {
            SendPayload { ntp_timestamp: u64, now: Instant },
            Service { now: Instant, ntp_timestamp: u64 },
            FlushPending,
            Configure(Box<ShardConfig>),
            AddPeer { peer: SocketAddr, weight: u32 },
            QueryStats,
            QueryAdvanced { local_peer: usize },
            Noop,
            Shutdown,
        }
        let work = match &dispatch.op {
            ShardOp::Idle => Work::Noop,
            ShardOp::SendPayload { ntp_timestamp, now } => Work::SendPayload {
                ntp_timestamp: *ntp_timestamp,
                now: *now,
            },
            ShardOp::Service { now, ntp_timestamp } => Work::Service {
                now: *now,
                ntp_timestamp: *ntp_timestamp,
            },
            ShardOp::FlushPending => Work::FlushPending,
            ShardOp::Configure(config) => Work::Configure(config.clone()),
            ShardOp::AddPeer {
                shard,
                peer,
                weight,
            } => {
                if *shard == shard_id {
                    Work::AddPeer {
                        peer: *peer,
                        weight: *weight,
                    }
                } else {
                    Work::Noop
                }
            }
            ShardOp::QueryStats => Work::QueryStats,
            ShardOp::QueryAdvanced { shard, local_peer } => {
                if *shard == shard_id {
                    Work::QueryAdvanced {
                        local_peer: *local_peer,
                    }
                } else {
                    Work::Noop
                }
            }
            ShardOp::Shutdown => Work::Shutdown,
        };
        drop(dispatch);

        match work {
            Work::Shutdown => break,
            Work::Noop => {}
            Work::SendPayload { ntp_timestamp, now } => {
                if !sender.peers().is_empty() {
                    let payload = match state.payload.read() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    match sender.send_payload_with(&payload, ntp_timestamp, now, |_, _, _, _| {}) {
                        Ok(count) => {
                            state.accepted.fetch_add(count, Ordering::Relaxed);
                        }
                        Err(error) => {
                            let mut results = lock_unpoisoned(&state.results);
                            if results.first_error.is_none() {
                                results.first_error = Some(error);
                            }
                        }
                    }
                }
            }
            Work::Service { now, ntp_timestamp } => {
                if !sender.peers().is_empty() {
                    match sender.service(now, ntp_timestamp, &mut service_buf) {
                        Ok(deadline) => {
                            if let Some(deadline) = deadline {
                                let mut results = lock_unpoisoned(&state.results);
                                results.next_deadline = Some(match results.next_deadline {
                                    Some(existing) => existing.min(deadline),
                                    None => deadline,
                                });
                            }
                        }
                        Err(error) => {
                            let mut results = lock_unpoisoned(&state.results);
                            if results.first_error.is_none() {
                                results.first_error = Some(error);
                            }
                        }
                    }
                }
            }
            Work::FlushPending => match sender.flush_pending() {
                Ok(sent) => {
                    state.accepted.fetch_add(sent, Ordering::Relaxed);
                }
                Err(error) => {
                    let mut results = lock_unpoisoned(&state.results);
                    if results.first_error.is_none() {
                        results.first_error = Some(error);
                    }
                }
            },
            Work::Configure(config) => match *config {
                ShardConfig::TxKey(key) => sender.set_tx_key(key.fresh_sender_copy()),
                ShardConfig::RxKey(key) => sender.set_rx_key(key),
                ShardConfig::RecoveryConfig(config, congestion) => {
                    sender.set_recovery_config(config, congestion)
                }
                ShardConfig::RecoveryTuning(tuning) => sender.set_recovery_tuning(tuning),
                ShardConfig::EnableAdvanced => sender.enable_advanced(),
                ShardConfig::AdvancedCompression(enabled) => {
                    sender.set_advanced_compression(enabled)
                }
            },
            Work::AddPeer { peer, weight } => match sender.add_peer(peer, weight) {
                Ok(index) => {
                    lock_unpoisoned(&state.results).added_peer = Some(index);
                }
                Err(error) => {
                    lock_unpoisoned(&state.results).first_error = Some(error);
                }
            },
            Work::QueryStats => {
                let stats = sender.stats();
                let mut results = lock_unpoisoned(&state.results);
                merge_sender_stats(&mut results.stats, stats);
            }
            Work::QueryAdvanced { local_peer } => {
                lock_unpoisoned(&state.results).peer_advanced =
                    sender.peer_uses_advanced(local_peer);
            }
        }

        if state.done.fetch_add(1, Ordering::AcqRel) + 1 == state.shard_count {
            let _guard = lock_unpoisoned(&state.done_lock);
            state.done_cv.notify_one();
        }
    }
}

fn merge_sender_stats(total: &mut SenderStats, shard: SenderStats) {
    total.sent_packets = total.sent_packets.max(shard.sent_packets);
    total.sent_bytes = total.sent_bytes.max(shard.sent_bytes);
    total.add_peer_feedback(shard);
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
