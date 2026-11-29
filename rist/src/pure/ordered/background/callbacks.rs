use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering},
    Arc, Condvar, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::super::SequenceStream;
use super::{Notification, OrderedReceiver, ReadyBlock, ReceivedBlock, Shared};
use crate::pure::Result;

const MAX_CALLBACK_WORKERS: usize = 256;
const IDLE_TIME: Duration = Duration::from_secs(2);

thread_local! {
    static CALLBACK_RECEIVER: Cell<*const Shared> = const { Cell::new(ptr::null()) };
}

type SerializedCallback = Box<dyn FnMut(&ReceivedBlock) + Send>;
type ConcurrentCallback = Box<dyn Fn(&ReceivedBlock) + Send + Sync>;

pub(super) enum PacketCallback {
    Serialized(Mutex<SerializedCallback>),
    Concurrent(ConcurrentCallback),
}

impl PacketCallback {
    pub(super) fn serialized(callback: impl FnMut(&ReceivedBlock) + Send + 'static) -> Self {
        Self::Serialized(Mutex::new(Box::new(callback)))
    }

    pub(super) fn concurrent(callback: impl Fn(&ReceivedBlock) + Send + Sync + 'static) -> Self {
        Self::Concurrent(Box::new(callback))
    }

    fn invoke(&self, block: &ReceivedBlock, active: impl FnOnce() -> bool) -> bool {
        match self {
            Self::Serialized(callback) => {
                let Ok(mut callback) = callback.lock() else {
                    return false;
                };
                if !active() {
                    return false;
                }
                callback(block);
            }
            Self::Concurrent(callback) => {
                if !active() {
                    return false;
                }
                callback(block);
            }
        }
        true
    }
}

pub(super) fn is_current_receiver_callback(shared: &Shared) -> bool {
    CALLBACK_RECEIVER.with(|current| ptr::eq(current.get(), shared))
}

struct StreamState {
    active: AtomicBool,
    flow_id: AtomicU32,
}

struct MailboxState {
    pending: VecDeque<ReadyBlock>,
    closed: bool,
}

struct Mailbox {
    state: Mutex<MailboxState>,
    available: Condvar,
}

enum Enqueue {
    Accepted,
    Full,
    Closed,
}

impl Mailbox {
    fn new(first: ReadyBlock) -> Self {
        Self {
            state: Mutex::new(MailboxState {
                pending: VecDeque::from([first]),
                closed: false,
            }),
            available: Condvar::new(),
        }
    }

    fn push(&self, block: &mut Option<ReadyBlock>, limit: usize) -> Enqueue {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Enqueue::Closed;
        }
        if state.pending.len() >= limit {
            return Enqueue::Full;
        }
        state
            .pending
            .push_back(block.take().expect("undispatched block"));
        self.available.notify_one();
        Enqueue::Accepted
    }

    fn next(&self) -> Option<ReadyBlock> {
        let state = self.state.lock().unwrap();
        let (mut state, _) = self
            .available
            .wait_timeout_while(state, IDLE_TIME, |state| {
                !state.closed && state.pending.is_empty()
            })
            .unwrap();
        if !state.closed {
            if let Some(block) = state.pending.pop_front() {
                return Some(block);
            }
        }
        // Mark this mailbox closed while holding the lock so a racing
        // sender can put the block on a fresh worker.
        state.closed = true;
        None
    }

    fn close(&self) {
        self.state.lock().unwrap().closed = true;
        self.available.notify_one();
    }
}

struct CallbackWorker {
    input: Arc<Mailbox>,
    state: Arc<StreamState>,
    thread: Option<JoinHandle<()>>,
}

impl CallbackWorker {
    fn retire(&mut self) -> JoinHandle<()> {
        self.state.active.store(false, Ordering::Relaxed);
        self.input.close();
        self.thread.take().expect("active callback worker")
    }

    fn is_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }
}

pub(super) struct CallbackFlows {
    active: HashMap<SequenceStream, CallbackWorker>,
    retired: Vec<JoinHandle<()>>,
    pending_limit: usize,
    callback: Arc<PacketCallback>,
    shared: Arc<Shared>,
    notification: Arc<Notification>,
}

impl CallbackFlows {
    pub(super) fn new(
        callback: Arc<PacketCallback>,
        ordered_limit: usize,
        shared: Arc<Shared>,
        notification: Arc<Notification>,
    ) -> Self {
        Self {
            active: HashMap::new(),
            retired: Vec::new(),
            pending_limit: ordered_limit,
            callback,
            shared,
            notification,
        }
    }

    pub(super) fn dispatch(&mut self, ready: ReadyBlock, ordered: &OrderedReceiver) -> Result<()> {
        let stream = ready.stream;
        let flow_id = ready.block.metadata.flow_id;
        let mut ready = Some(ready);
        if let Some(worker) = self.active.get_mut(&stream) {
            worker.state.flow_id.store(flow_id, Ordering::Relaxed);
            match worker.input.push(&mut ready, self.pending_limit) {
                Enqueue::Accepted => return Ok(()),
                Enqueue::Full => {
                    self.drop_block();
                    return Ok(());
                }
                Enqueue::Closed => {}
            }
            // An idle worker can close its mailbox just as a new block
            // arrives. No callback can still be running on that thread.
            let mut old = self.active.remove(&stream).expect("disconnected worker");
            self.retired.push(old.retire());
        }
        // A new sequence stream can replace an old generation. Revoke it
        // before either worker can publish and wake a waiting reader.
        self.refresh(ordered);
        if self.active.len() + self.retired.len() >= MAX_CALLBACK_WORKERS {
            self.drop_block();
            return Ok(());
        }
        let input = Arc::new(Mailbox::new(ready.expect("undispatched block")));
        let state = Arc::new(StreamState {
            active: AtomicBool::new(true),
            flow_id: AtomicU32::new(flow_id),
        });
        let callback = Arc::clone(&self.callback);
        let shared = Arc::clone(&self.shared);
        let notification = Arc::clone(&self.notification);
        let worker_state = Arc::clone(&state);
        let blocks = Arc::clone(&input);
        let thread = thread::Builder::new()
            .name("rist-output".into())
            .spawn(move || receive(&blocks, &callback, &shared, &notification, &worker_state))?;
        self.active.insert(
            stream,
            CallbackWorker {
                input,
                state,
                thread: Some(thread),
            },
        );
        Ok(())
    }

    pub(super) fn refresh(&mut self, ordered: &OrderedReceiver) {
        // Check generations and update FIFO metadata under the same lock as
        // publication, including callbacks already running in retired flows.
        let mut output = self.shared.output.lock().unwrap();
        output.fifo.refresh(ordered);
        self.active.retain(|stream, worker| {
            if let Some(flow_id) = stream
                .live_output_flow_id(&ordered.receiver, &ordered.streams)
                .filter(|_| !worker.is_finished())
            {
                worker.state.flow_id.store(flow_id, Ordering::Relaxed);
                return true;
            }
            self.retired.push(worker.retire());
            false
        });
        self.retired.retain(|worker| !worker.is_finished());
    }

    fn drop_block(&self) {
        self.shared
            .dropped_callback_blocks
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn join(mut self) {
        for (_, mut worker) in self.active.drain() {
            self.retired.push(worker.retire());
        }
        for worker in self.retired {
            let _ = worker.join();
        }
    }
}

fn receive(
    blocks: &Mailbox,
    callback: &PacketCallback,
    shared: &Shared,
    notification: &Notification,
    state: &StreamState,
) {
    CALLBACK_RECEIVER.with(|current| current.set(shared));
    while let Some(mut ready) = blocks.next() {
        let active =
            || !shared.stop.load(Ordering::Relaxed) && state.active.load(Ordering::Relaxed);
        ready.block.metadata.flow_id = state.flow_id.load(Ordering::Relaxed);
        match panic::catch_unwind(AssertUnwindSafe(|| callback.invoke(&ready.block, active))) {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => {
                shared.close(Some(io::Error::other("receiver callback panicked").into()));
                shared.request_stop();
                break;
            }
        }
        shared.publish_if(ready, notification, |ready| {
            ready.block.metadata.flow_id = state.flow_id.load(Ordering::Relaxed);
            state.active.load(Ordering::Relaxed)
        });
    }
}
