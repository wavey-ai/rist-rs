//! Example pure Rust async RIST sender.
//!
//! Run with: cargo run -p wavey-rist --example sender --features tokio

use rist::tokio::AsyncSender;
use rist::Profile;
use std::time::Duration;

#[tokio::main]
async fn main() -> rist::Result<()> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "rist://127.0.0.1:5000?buffer=1000".to_string());

    println!("Connecting to {url}");

    let mut sender = AsyncSender::connect(Profile::Main, &url).await?;
    println!("Connected from {}", sender.local_addr());

    let payload = vec![0x47u8; 1316];
    let mut total_sent = 0u64;

    loop {
        match sender.send(&payload).await {
            Ok(n) => {
                total_sent += n as u64;
                if total_sent % (1316 * 100) == 0 {
                    let stats = sender.stats();
                    println!(
                        "Sent {} bytes (quality={:.1}%, retransmitted={})",
                        total_sent,
                        stats.quality(),
                        stats.retransmitted_packets
                    );
                }
            }
            Err(e) => {
                eprintln!("Send error: {e}");
                break;
            }
        }

        tokio::time::sleep(Duration::from_micros(1050)).await;
    }

    Ok(())
}
