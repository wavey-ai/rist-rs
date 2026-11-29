//! Pure Rust async RIST transport built on Tokio.
//!
//! Provides [`AsyncReceiver`], [`AsyncSender`], and optional byte-stream
//! adapters ([`AsyncReceiverStream`] / [`AsyncSenderStream`]) backed directly
//! by the pure Rust `rist-core` and `rist-mio` engine with zero C dependencies.
//!
//! # Example
//!
//! ```no_run
//! use rist::tokio::{AsyncReceiver, AsyncSender};
//! use rist::Profile;
//!
//! # async fn example() -> rist::Result<()> {
//! let receiver = AsyncReceiver::bind(Profile::Main, "rist://@127.0.0.1:5000")?;
//! let mut sender = AsyncSender::connect(Profile::Main, "rist://127.0.0.1:5000").await?;
//! sender.send(b"hello").await?;
//! if let Some(block) = receiver.recv().await? {
//!     println!("received {} bytes", block.payload.payload.len());
//! }
//! # Ok(())
//! # }
//! ```

use crate::pure::{
    BackgroundReceiver, OrderedReceiver, Profile, ReceivedBlock, Receiver, Result, Sender,
    SenderStats,
};
use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use ::tokio::sync::{mpsc, oneshot, Mutex as TokioMutex};
use ::tokio::time::timeout;
use mio::{Events, Interest, Poll as MioPoll, Token, Waker};
use rist_core::time::ntp_now;
use rist_mio::MAX_RIST_DATAGRAM_SIZE;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const DEFAULT_QUEUE_CAPACITY: usize = 256;
const SENDER_SOCKET_TOKEN: Token = Token(0);
const SENDER_WAKE_TOKEN: Token = Token(1);

type ReceiveQueue = Arc<TokioMutex<mpsc::Receiver<ReceivedBlock>>>;
type ReadFuture = Pin<Box<dyn Future<Output = Option<ReceivedBlock>> + Send + 'static>>;
type WriteFuture = Pin<Box<dyn Future<Output = Result<usize>> + Send + 'static>>;

/// Async RIST receiver backed by [`BackgroundReceiver`] (with `recvmmsg(2)`
/// batching, zero-allocation in-place decryption, and ordered playout).
pub struct AsyncReceiver {
    queue: ReceiveQueue,
    background: BackgroundReceiver,
}

impl AsyncReceiver {
    /// Binds a pure Rust RIST receiver to `url` (e.g. `"rist://@:5000"`).
    pub fn bind(profile: Profile, url: &str) -> Result<Self> {
        Self::bind_with_capacity(profile, url, DEFAULT_QUEUE_CAPACITY)
    }

    /// Binds a pure Rust RIST receiver with a custom async channel capacity.
    pub fn bind_with_capacity(profile: Profile, url: &str, queue_capacity: usize) -> Result<Self> {
        let receiver = Receiver::bind_url(profile, url)?;
        let ordered = receiver.into_ordered(queue_capacity.max(256), Duration::ZERO);
        Self::from_ordered(ordered, queue_capacity)
    }

    /// Starts an async receiver from a preconfigured [`OrderedReceiver`].
    pub fn from_ordered(ordered: OrderedReceiver, queue_capacity: usize) -> Result<Self> {
        let (tx, rx) = mpsc::channel(queue_capacity.max(1));
        let background = ordered
            .background()
            .output_fifo_size(1)?
            .on_packet(move |block| {
                let _ = tx.try_send(block.clone());
            })
            .start()?;
        Ok(Self {
            queue: Arc::new(TokioMutex::new(rx)),
            background,
        })
    }

    /// Local listener addresses bound by this receiver.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        self.background.listener_addrs()
    }

    /// Receives the next ordered media block, or `Ok(None)` when closed.
    pub async fn recv(&self) -> Result<Option<ReceivedBlock>> {
        let mut guard = self.queue.lock().await;
        Ok(guard.recv().await)
    }

    /// Receives the next ordered media block, returning `Ok(None)` on timeout.
    pub async fn recv_timeout(&self, duration: Duration) -> Result<Option<ReceivedBlock>> {
        match timeout(duration, self.recv()).await {
            Ok(result) => result,
            Err(_) => Ok(None),
        }
    }

    /// Converts this datagram receiver into an [`AsyncRead`] byte stream,
    /// discarding packet boundaries.
    pub fn into_byte_stream(self) -> AsyncReceiverStream {
        AsyncReceiverStream {
            receiver: self,
            buffer: Vec::new(),
            offset: 0,
            pending_read: None,
        }
    }
}

/// [`AsyncRead`] adapter over [`AsyncReceiver`] that flattens datagram
/// boundaries into a contiguous byte stream.
pub struct AsyncReceiverStream {
    receiver: AsyncReceiver,
    buffer: Vec<u8>,
    offset: usize,
    pending_read: Option<ReadFuture>,
}

impl AsyncReceiverStream {
    /// Returns a reference to the underlying [`AsyncReceiver`].
    pub fn get_ref(&self) -> &AsyncReceiver {
        &self.receiver
    }

    /// Recovers the underlying [`AsyncReceiver`], dropping any buffered bytes.
    pub fn into_inner(self) -> AsyncReceiver {
        self.receiver
    }
}

impl AsyncRead for AsyncReceiverStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        if this.offset < this.buffer.len() {
            let available = &this.buffer[this.offset..];
            let count = available.len().min(buf.remaining());
            buf.put_slice(&available[..count]);
            this.offset += count;
            if this.offset == this.buffer.len() {
                this.buffer.clear();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.pending_read.is_none() {
            let queue = Arc::clone(&this.receiver.queue);
            this.pending_read = Some(Box::pin(async move {
                let mut guard = queue.lock().await;
                guard.recv().await
            }));
        }

        let future = this
            .pending_read
            .as_mut()
            .expect("pending read initialized");
        match future.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(block)) => {
                this.pending_read = None;
                let payload = block.payload.payload;
                let count = payload.len().min(buf.remaining());
                buf.put_slice(&payload[..count]);
                if count < payload.len() {
                    this.buffer = payload;
                    this.offset = count;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                this.pending_read = None;
                Poll::Ready(Ok(()))
            }
        }
    }
}

enum SenderCommand {
    Send {
        data: Vec<u8>,
        response: oneshot::Sender<Result<usize>>,
    },
    Shutdown,
}

/// Async RIST sender backed by a dedicated nonblocking pure Rust `mio::Poll`
/// worker thread that drives sends, RTCP NACKs, retransmissions, and timers.
pub struct AsyncSender {
    commands: mpsc::Sender<SenderCommand>,
    waker: Arc<Waker>,
    stats: Arc<Mutex<SenderStats>>,
    local_addr: SocketAddr,
    worker: Option<JoinHandle<()>>,
}

impl AsyncSender {
    /// Connects a pure Rust RIST sender to `url` (e.g. `"rist://127.0.0.1:5000"`).
    pub async fn connect(profile: Profile, url: &str) -> Result<Self> {
        let sender = Sender::connect_url(profile, url)?;
        Self::from_sender(sender)
    }

    /// Starts an async sender from a preconfigured pure Rust [`Sender`].
    pub fn from_sender(mut sender: Sender) -> Result<Self> {
        let local_addr = sender.local_addr()?;
        let stats = Arc::new(Mutex::new(sender.stats()));
        let poll = MioPoll::new()?;
        match &mut sender {
            Sender::Simple(inner) => {
                poll.registry()
                    .register(inner, SENDER_SOCKET_TOKEN, Interest::READABLE)?;
            }
            Sender::Main(inner) => {
                poll.registry()
                    .register(inner, SENDER_SOCKET_TOKEN, Interest::READABLE)?;
            }
        }
        let waker = Arc::new(Waker::new(poll.registry(), SENDER_WAKE_TOKEN)?);
        let (tx, rx) = mpsc::channel(DEFAULT_QUEUE_CAPACITY);
        let worker_stats = Arc::clone(&stats);
        let worker = thread::Builder::new()
            .name("rist-sender".into())
            .spawn(move || run_sender_worker(sender, poll, rx, worker_stats))?;

        Ok(Self {
            commands: tx,
            waker,
            stats,
            local_addr,
            worker: Some(worker),
        })
    }

    /// Local UDP address bound by the sender socket.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Sends one media payload datagram.
    pub async fn send(&mut self, data: &[u8]) -> Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(SenderCommand::Send {
                data: data.to_vec(),
                response: tx,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "RIST sender closed"))?;
        let _ = self.waker.wake();
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "RIST sender closed"))?
    }

    /// Returns the most recently sampled [`SenderStats`].
    pub fn stats(&self) -> SenderStats {
        match self.stats.lock() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    /// Converts this datagram sender into an [`AsyncWrite`] byte stream.
    pub fn into_byte_stream(self) -> AsyncSenderStream {
        AsyncSenderStream {
            sender: self,
            pending_write: None,
        }
    }
}

impl Drop for AsyncSender {
    fn drop(&mut self) {
        let _ = self.commands.try_send(SenderCommand::Shutdown);
        let _ = self.waker.wake();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// [`AsyncWrite`] adapter over [`AsyncSender`].
pub struct AsyncSenderStream {
    sender: AsyncSender,
    pending_write: Option<WriteFuture>,
}

impl AsyncSenderStream {
    /// Returns a reference to the underlying [`AsyncSender`].
    pub fn get_ref(&self) -> &AsyncSender {
        &self.sender
    }

    /// Recovers the underlying [`AsyncSender`].
    pub fn into_inner(self) -> AsyncSender {
        self.sender
    }
}

impl AsyncWrite for AsyncSenderStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_write.is_none() {
            let commands = this.sender.commands.clone();
            let waker = Arc::clone(&this.sender.waker);
            let data = buf.to_vec();
            this.pending_write = Some(Box::pin(async move {
                let (tx, rx) = oneshot::channel();
                commands
                    .send(SenderCommand::Send { data, response: tx })
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "RIST sender closed"))?;
                let _ = waker.wake();
                rx.await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "RIST sender closed"))?
            }));
        }
        let future = this.pending_write.as_mut().expect("pending write set");
        match future.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.pending_write = None;
                Poll::Ready(result.map_err(io::Error::other))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn run_sender_worker(
    mut sender: Sender,
    mut poll: MioPoll,
    mut commands: mpsc::Receiver<SenderCommand>,
    stats: Arc<Mutex<SenderStats>>,
) {
    let mut events = Events::with_capacity(8);
    let mut scratch = [0u8; MAX_RIST_DATAGRAM_SIZE + 1];
    let mut shutdown = false;

    while !shutdown {
        while let Ok(command) = commands.try_recv() {
            match command {
                SenderCommand::Send { data, response } => {
                    let result = sender.send(&data);
                    let _ = response.send(result);
                }
                SenderCommand::Shutdown => {
                    shutdown = true;
                    break;
                }
            }
        }
        if shutdown {
            break;
        }
        if commands.is_closed() {
            break;
        }

        let now = Instant::now();
        let ntp = ntp_now();
        let deadline = match &mut sender {
            Sender::Simple(inner) => inner.service(now, ntp, &mut scratch).ok().flatten(),
            Sender::Main(inner) => inner.service(now, ntp, &mut scratch).ok().flatten(),
        };
        if let Ok(mut guard) = stats.lock() {
            *guard = sender.stats();
        }

        let wait = deadline
            .map(|at| at.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|| Duration::from_millis(50))
            .min(Duration::from_millis(50));
        if let Err(error) = poll.poll(&mut events, Some(wait)) {
            if error.kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn pure_async_bind_connect_and_roundtrip() {
        let receiver = AsyncReceiver::bind(Profile::Main, "rist://@127.0.0.1:0?buffer=40").unwrap();
        let port = receiver.local_addrs()[0].port();
        let sender_url = format!("rist://127.0.0.1:{port}?buffer=40");
        let mut sender = AsyncSender::connect(Profile::Main, &sender_url)
            .await
            .unwrap();

        let payload = [0x47u8; 1316];
        for _ in 0..16 {
            assert_eq!(sender.send(&payload).await.unwrap(), 1316);
        }

        let mut received = 0usize;
        for _ in 0..16 {
            if let Some(block) = receiver
                .recv_timeout(Duration::from_millis(500))
                .await
                .unwrap()
            {
                assert_eq!(block.payload.payload.len(), 1316);
                assert_eq!(block.payload.payload[0], 0x47);
                received += 1;
            }
        }
        assert_eq!(received, 16);
        assert!(sender.stats().sent_packets >= 16);
    }

    #[tokio::test]
    async fn pure_async_timeout_and_empty_url() {
        let receiver = AsyncReceiver::bind(Profile::Main, "rist://@127.0.0.1:0").unwrap();
        assert!(receiver
            .recv_timeout(Duration::from_millis(50))
            .await
            .unwrap()
            .is_none());
        assert!(AsyncSender::connect(Profile::Main, "").await.is_err());
    }

    #[tokio::test]
    async fn pure_async_byte_stream_roundtrip() {
        let receiver = AsyncReceiver::bind(Profile::Main, "rist://@127.0.0.1:0?buffer=40")
            .unwrap()
            .into_byte_stream();
        let port = receiver.get_ref().local_addrs()[0].port();
        let mut sender =
            AsyncSender::connect(Profile::Main, &format!("rist://127.0.0.1:{port}?buffer=40"))
                .await
                .unwrap()
                .into_byte_stream();

        let message = b"Hello, pure Rust RIST stream!";
        sender.write_all(message).await.unwrap();

        let mut reader = receiver;
        let mut buf = vec![0u8; 64];
        let n = timeout(Duration::from_secs(2), reader.read(&mut buf))
            .await
            .expect("stream read timed out")
            .unwrap();
        assert_eq!(&buf[..n], message);
    }
}
