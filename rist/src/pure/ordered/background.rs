use mio::{Events, Interest, Poll, Token, Waker};
use rist_core::{packet::gre::GreKeepalive, time::ntp_now};
use rist_mio::MAX_RIST_DATAGRAM_SIZE;
use std::io;
use std::net::SocketAddr;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Condvar, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::{
    fifo::OutputFifo, Error, OrderedReceiver, ReadyBlock, ReceivedBlock, Receiver, Result,
};

mod callbacks;
use callbacks::{CallbackFlows, PacketCallback};

const SOCKETS: Token = Token(0);
const SHUTDOWN: Token = Token(1);
const BATCH: usize = 64;

/// Configuration for a native receiver with its own I/O and playout thread.
pub struct BackgroundReceiverBuilder {
    ordered: OrderedReceiver,
    fifo: OutputFifo,
    callback: Option<Arc<PacketCallback>>,
    notification: Notification,
}

impl BackgroundReceiverBuilder {
    pub(super) fn with_default_fifo(ordered: OrderedReceiver) -> Self {
        Self::new(ordered, OutputFifo::default_size())
    }

    pub(super) fn new(ordered: OrderedReceiver, fifo: OutputFifo) -> Self {
        Self {
            ordered,
            fifo,
            callback: None,
            notification: Notification::default(),
        }
    }

    /// Set the ring size for each sequence stream. One slot is reserved, so
    /// size 1 disables FIFO delivery. Shrinking a populated FIFO drops its
    /// newest blocks first.
    pub fn output_fifo_size(mut self, size: u32) -> Result<Self> {
        self.fifo.set_size(size)?;
        Ok(self)
    }

    /// Deliver blocks to a shared mutable callback before FIFO admission.
    /// Callback calls are serialized across all streams. A long callback
    /// delays other callbacks while sockets and recovery timers keep running.
    /// The same queue limits apply as for concurrent callbacks.
    /// Use [`Self::on_packet_concurrent`] for independent stream callbacks.
    pub fn on_packet(mut self, callback: impl FnMut(&ReceivedBlock) + Send + 'static) -> Self {
        self.callback = Some(Arc::new(PacketCallback::serialized(callback)));
        self
    }

    /// Invoke the callback on a separate worker per active sequence stream.
    /// Blocks from one stream arrive in order. Calls for different streams
    /// can overlap, even when the application FIFO is full or disabled.
    /// Each call precedes that block's FIFO admission. The worker limit is
    /// 256, and each worker can queue up to the configured ordered packet
    /// limit. [`BackgroundReceiver::dropped_callback_blocks`] counts blocks
    /// discarded at those limits.
    pub fn on_packet_concurrent(
        mut self,
        callback: impl Fn(&ReceivedBlock) + Send + Sync + 'static,
    ) -> Self {
        self.callback = Some(Arc::new(PacketCallback::concurrent(callback)));
        self
    }

    /// Write a best-effort byte to an owned nonblocking descriptor whenever
    /// the FIFO admits a block. Keep the read end open and treat notification
    /// bytes as hints to drain the FIFO.
    #[cfg(unix)]
    pub fn notify_fd(mut self, fd: std::os::fd::OwnedFd) -> Result<Self> {
        use std::os::fd::AsRawFd;
        let status = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if status < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if status & libc::O_NONBLOCK == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "notification descriptor must operate in nonblocking mode",
            )
            .into());
        }
        self.notification = Notification(Some(fd.into()));
        Ok(self)
    }

    /// Register the transports and start the worker. The receiver owns its
    /// sockets and callback until it shuts down.
    pub fn start(self) -> Result<BackgroundReceiver> {
        let Self {
            mut ordered,
            fifo,
            callback,
            notification,
        } = self;
        let addresses = ordered.receiver.listener_addrs()?;
        let poll = Poll::new()?;
        match &mut ordered.receiver {
            Receiver::Simple(receiver) => {
                poll.registry()
                    .register(receiver, SOCKETS, Interest::READABLE)?;
            }
            Receiver::Main(receiver) => {
                receiver.enable_caller_probes(Instant::now());
                poll.registry()
                    .register(receiver, SOCKETS, Interest::READABLE)?;
            }
        }
        let shared = Arc::new(Shared {
            output: Mutex::new(Output {
                fifo,
                closed: false,
                failure: None,
            }),
            ready: Condvar::new(),
            stop: AtomicBool::new(false),
            dropped_callback_blocks: AtomicU64::new(0),
            waker: Waker::new(poll.registry(), SHUTDOWN)?,
        });
        let worker_shared = shared.clone();
        let worker = thread::Builder::new()
            .name("rist-receiver".into())
            .spawn(move || {
                let notification = Arc::new(notification);
                let mut callbacks = callback.map(|callback| {
                    CallbackFlows::new(
                        callback,
                        ordered.capacity,
                        Arc::clone(&worker_shared),
                        Arc::clone(&notification),
                    )
                });
                let result = panic::catch_unwind(AssertUnwindSafe(|| {
                    run(
                        ordered,
                        poll,
                        callbacks.as_mut(),
                        &notification,
                        &worker_shared,
                    )
                }))
                .unwrap_or_else(|_| Err(io::Error::other("receiver worker panicked").into()));
                worker_shared.close(result.err());
                if let Some(callbacks) = callbacks {
                    callbacks.join();
                }
            })?;
        Ok(BackgroundReceiver {
            shared,
            worker: Some(worker),
            addresses,
        })
    }
}

struct Output {
    fifo: OutputFifo,
    closed: bool,
    failure: Option<Arc<Error>>,
}

impl Output {
    fn failure(&self) -> Result<()> {
        match &self.failure {
            Some(error) => Err(Error::BackgroundReceiverStopped(error.clone())),
            None => Ok(()),
        }
    }
}

struct Shared {
    output: Mutex<Output>,
    ready: Condvar,
    stop: AtomicBool,
    dropped_callback_blocks: AtomicU64,
    waker: Waker,
}

impl Shared {
    fn close(&self, failure: Option<Error>) {
        self.stop.store(true, Ordering::Relaxed);
        let mut output = self.output.lock().unwrap();
        if output.failure.is_none() {
            output.failure = failure.map(Arc::new);
        }
        output.closed = true;
        self.ready.notify_all();
    }

    fn request_stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.waker.wake();
    }

    fn publish(&self, ready: ReadyBlock, notification: &Notification) {
        self.publish_if(ready, notification, |_| true);
    }

    fn publish_if(
        &self,
        mut ready: ReadyBlock,
        notification: &Notification,
        active: impl FnOnce(&mut ReadyBlock) -> bool,
    ) {
        let mut output = self.output.lock().unwrap();
        if self.stop.load(Ordering::Relaxed) || !active(&mut ready) || !output.fifo.push(ready) {
            return;
        }
        self.ready.notify_one();
        drop(output);
        notification.signal();
    }
}

/// Ordered receive output serviced by a native background thread.
/// Dropping this handle stops the worker and closes the transport sockets.
pub struct BackgroundReceiver {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
    addresses: Vec<SocketAddr>,
}

impl BackgroundReceiver {
    /// The bound media addresses, with the primary address first.
    pub fn listener_addrs(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// The primary bound media address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addresses[0]
    }

    /// Number of blocks dropped because callback capacity was exhausted.
    /// These blocks never reach the callback or its application FIFO.
    pub fn dropped_callback_blocks(&self) -> u64 {
        self.shared.dropped_callback_blocks.load(Ordering::Relaxed)
    }

    /// Read immediately from the deepest live sequence stream.
    pub fn try_read(&self) -> Result<Option<ReceivedBlock>> {
        self.read(Duration::ZERO)
    }

    /// Wait up to `timeout` for FIFO output. Returns `None` on timeout or
    /// after a stopped receiver's FIFO has drained. Background failures
    /// surface after available blocks have been read.
    pub fn read(&self, timeout: Duration) -> Result<Option<ReceivedBlock>> {
        Ok(self.read_with_backlog(timeout)?.map(|(block, _)| block))
    }

    /// Read a block and the number of blocks still queued on its stream.
    pub fn read_with_backlog(&self, timeout: Duration) -> Result<Option<(ReceivedBlock, usize)>> {
        let started = Instant::now();
        let mut output = self.shared.output.lock().unwrap();
        loop {
            if let Some(block) = output.fifo.read() {
                return Ok(Some(block));
            }
            output.failure()?;
            let remaining = timeout.saturating_sub(started.elapsed());
            if output.closed || remaining.is_zero() {
                return Ok(None);
            }
            (output, _) = self
                .shared
                .ready
                .wait_timeout(output, remaining.min(Duration::from_secs(3_600)))
                .unwrap();
        }
    }

    /// Request shutdown and wait for the transport and running callbacks.
    /// Blocks already in the application FIFO can still be read afterwards.
    /// A callback may request shutdown but cannot wait for its own thread.
    pub fn shutdown(&mut self) -> Result<()> {
        self.stop();
        self.shared.output.lock().unwrap().failure()
    }

    /// Wake the driver and request shutdown without waiting for it to exit.
    /// May be called concurrently with readers.
    pub fn request_shutdown(&self) {
        self.shared.request_stop();
    }

    fn stop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.request_shutdown();
            if worker.thread().id() != thread::current().id()
                && !callbacks::is_current_receiver_callback(&self.shared)
            {
                let _ = worker.join();
            }
        }
    }
}

impl Drop for BackgroundReceiver {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(
    mut ordered: OrderedReceiver,
    mut poll: Poll,
    mut callbacks: Option<&mut CallbackFlows>,
    notification: &Notification,
    shared: &Shared,
) -> Result<()> {
    notification.prepare()?;
    if shared.output.lock().unwrap().fifo.has_blocks() {
        notification.signal();
    }
    if let Receiver::Simple(receiver) = &mut ordered.receiver {
        if let Err(error) = receiver.send_feedback() {
            if !transient(&error) {
                return Err(error.into());
            }
        }
    }
    enable_recv_batching(&mut ordered.receiver);
    let mut events = Events::with_capacity(8);
    let mut scratch = [0; MAX_RIST_DATAGRAM_SIZE + 1];
    while !shared.stop.load(Ordering::Relaxed) {
        let more_control = drain_simple_control(&mut ordered.receiver, &mut scratch)?;
        let mut more_media = true;
        for _ in 0..BATCH {
            if shared.stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            match ordered.poll_output_inner(&mut scratch, true) {
                Ok((ready, progressed)) => {
                    if let Some(ready) = ready {
                        if let Some(callbacks) = callbacks.as_deref_mut() {
                            callbacks.dispatch(ready, &ordered)?;
                        } else {
                            shared.publish(ready, notification);
                        }
                    }
                    if !progressed {
                        more_media = false;
                        break;
                    }
                }
                Err(Error::OrderedOutput(_) | Error::OrderedStreamCapacity { .. }) => {}
                Err(Error::Io(error)) if packet_error(&error) => {}
                Err(error) => return Err(error),
            }
        }
        let transport_deadline = poll_transport(&mut ordered.receiver, Instant::now())?;
        if let Some(callbacks) = callbacks.as_deref_mut() {
            callbacks.refresh(&ordered);
        } else {
            shared.output.lock().unwrap().fifo.refresh(&ordered);
        }
        if more_media || more_control || has_buffered_datagrams(&ordered.receiver) {
            continue;
        }
        let deadline = transport_deadline
            .into_iter()
            .chain(ordered.next_timeout())
            .min();
        let timeout = deadline.map(|deadline| {
            let delay = deadline.saturating_duration_since(Instant::now());
            if delay.is_zero() {
                Duration::from_millis(1)
            } else {
                delay
            }
        });
        if let Err(error) = poll.poll(&mut events, timeout) {
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
    }
    Ok(())
}

fn enable_recv_batching(receiver: &mut Receiver) {
    match receiver {
        Receiver::Simple(receiver) => receiver.set_recv_batching(true),
        Receiver::Main(receiver) => receiver.set_recv_batching(true),
    }
}

fn has_buffered_datagrams(receiver: &Receiver) -> bool {
    match receiver {
        Receiver::Simple(receiver) => receiver.has_buffered_datagrams(),
        Receiver::Main(receiver) => receiver.has_buffered_datagrams(),
    }
}

fn drain_simple_control(receiver: &mut Receiver, scratch: &mut [u8]) -> io::Result<bool> {
    let Receiver::Simple(receiver) = receiver else {
        return Ok(false);
    };
    for _ in 0..BATCH {
        match receiver.try_recv_rtcp_and_respond_with_progress(scratch) {
            Ok((_, true)) => {}
            Ok((_, false)) => return Ok(false),
            Err(error) if packet_error(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn poll_transport(receiver: &mut Receiver, now: Instant) -> io::Result<Option<Instant>> {
    let now_ntp = ntp_now();
    match receiver {
        Receiver::Simple(receiver) => {
            ignore_transient(receiver.poll_rtcp_and_send(now, now_ntp))?;
            Ok(receiver.next_timeout())
        }
        Receiver::Main(receiver) => {
            ignore_transient(receiver.poll_rtcp_and_send_all(now, now_ntp))?;
            ignore_transient(
                receiver.poll_keepalive_all(now, GreKeepalive::librist_default([0; 6])),
            )?;
            Ok(receiver.next_timeout())
        }
    }
}

fn ignore_transient<T>(result: io::Result<T>) -> io::Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(error) if transient(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
    )
}

fn packet_error(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::InvalidData || transient(error)
}

#[derive(Default)]
struct Notification(#[cfg(unix)] Option<std::fs::File>);

impl Notification {
    fn prepare(&self) -> io::Result<()> {
        #[cfg(unix)]
        if self.0.is_some() {
            // A closed pipe reader is a dropped notification, even when the
            // host application has retained the default SIGPIPE disposition.
            // Keep the signal blocked on this worker for its entire lifetime.
            let mut mask = std::mem::MaybeUninit::uninit();
            let result = unsafe {
                libc::sigemptyset(mask.as_mut_ptr());
                libc::sigaddset(mask.as_mut_ptr(), libc::SIGPIPE);
                libc::pthread_sigmask(libc::SIG_BLOCK, mask.as_ptr(), std::ptr::null_mut())
            };
            if result != 0 {
                return Err(io::Error::from_raw_os_error(result));
            }
        }
        Ok(())
    }

    fn signal(&self) {
        #[cfg(unix)]
        if let Some(mut fd) = self.0.as_ref() {
            use io::Write;
            let _ = fd.write(&[0]);
        }
    }
}
