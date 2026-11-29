//! Pure Rust RIST (Reliable Internet Stream Transport) implementation.
//!
//! Supports Simple (TR-06-1), Main (TR-06-2), and Advanced (TR-06-4) profiles
//! with zero C dependencies.
//!
//! # Synchronous Example
//!
//! ```no_run
//! use rist::{Profile, Receiver, Sender};
//!
//! let mut receiver = Receiver::bind_url(Profile::Main, "rist://@127.0.0.1:5000")?;
//! let mut sender = Sender::connect_url(Profile::Main, "rist://127.0.0.1:5000")?;
//! sender.send(b"hello")?;
//! let mut buf = vec![0u8; 10_001];
//! if let Some(payload) = receiver.recv(&mut buf)? {
//!     println!("received {} bytes", payload.payload.len());
//! }
//! # Ok::<(), rist::Error>(())
//! ```

pub mod pure;

#[cfg(feature = "tokio")]
pub mod tokio;

pub use pure::*;
pub use rist_mio::ShardedMainMultiSender;
