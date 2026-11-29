//! Example pure Rust async RIST receiver.
//!
//! Run with: cargo run -p wavey-rist --example receiver --features tokio

use rist::tokio::AsyncReceiver;
use rist::Profile;
use std::time::Duration;

#[tokio::main]
async fn main() -> rist::Result<()> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "rist://@127.0.0.1:5000?buffer=1000".to_string());

    println!("Listening on {url}");

    let receiver = AsyncReceiver::bind(Profile::Main, &url)?;

    let mut total_bytes = 0u64;
    let mut total_packets = 0u64;

    loop {
        if let Some(block) = receiver.recv_timeout(Duration::from_secs(1)).await? {
            total_bytes += block.payload.payload.len() as u64;
            total_packets += 1;

            if total_packets % 100 == 0 {
                println!(
                    "Received {} packets, {} bytes, flow_id={}",
                    total_packets, total_bytes, block.metadata.flow_id
                );
            }
        }
    }
}
