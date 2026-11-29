//! Example pure Rust synchronous RIST sender.
//!
//! Run with: cargo run -p wavey-rist --example sender_sync

use rist::{Profile, Sender};
use std::thread;
use std::time::Duration;

fn main() -> rist::Result<()> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "rist://127.0.0.1:5000?buffer=1000".to_string());

    println!("Connecting to {url}");

    let mut sender = Sender::connect_url(Profile::Main, &url)?;
    println!("Connected from {}", sender.local_addr()?);

    let payload = vec![0x47u8; 1316];
    let mut total_sent = 0u64;
    let mut feedback_buf = vec![0u8; 2048];

    loop {
        match sender.send(&payload) {
            Ok(n) => {
                total_sent += n as u64;
                if total_sent % (1316 * 100) == 0 {
                    let stats = sender.stats();
                    println!(
                        "Sent {} bytes (retransmitted={})",
                        total_sent, stats.retransmitted_packets
                    );
                }
            }
            Err(e) => {
                eprintln!("Send error: {e}");
                break;
            }
        }

        let _ = sender.try_recv_feedback_and_retransmit(&mut feedback_buf);
        let _ = sender.poll_rtcp();
        thread::sleep(Duration::from_micros(1050));
    }

    Ok(())
}
