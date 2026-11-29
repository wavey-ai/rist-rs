# rist-rs

A high-performance, pure Rust implementation of **RIST (Reliable Internet Stream Transport)** covering **Simple (TR-06-1)**, **Main (TR-06-2)**, and **Advanced (TR-06-4)** profiles, alongside safe synchronous and Tokio wrappers for the C reference library [`librist`](https://code.videolan.org/rist/librist).

The protocol core (`rist-core`) and nonblocking UDP transport (`rist-mio`) are `#![forbid(unsafe_code)]`, require **no C dependencies**, target **Rust 1.74+**, and are engineered for ultra-low-latency broadcast delivery and high-scale multi-core fan-out.

---

## Bottom Line

### 1. Recovery & Efficiency vs. `librist 0.2.20`

Across 102 dedicated-host WAN and loss scenarios (London–London, London–New York, London–Sydney; 1–257 ms RTT; 0%, 1%, and 5% random loss; burst loss and 20 ms–1 s outages; product defaults — full methodology and per-case tables in [`benchmarks/2026-11-26-librist-parity`](benchmarks/2026-11-26-librist-parity/) and [`benchmarks/2026-11-28-librist-parity`](benchmarks/2026-11-28-librist-parity/)):

| Metric | `rist-rs` | `librist 0.2.20` |
| --- | --- | --- |
| Frames lost or late (all 102 cases) | **63** | 2,111 |
| Sender CPU per Gbit/s | **0.66–0.71×** | 1.00× |
| Receiver CPU per Gbit/s | **0.11–0.23×** | 1.00× |
| Highest 4K bitrate carried cleanly | **Every rung up to 334 Mbit/s** | Stops between 165 and 334 Mbit/s |
| Added tail latency (p99) | **Lower in all 102 cases** | Baseline |
| Bidirectional C interop suite | **48 / 48 passing** (Simple, Main, Advanced, PSK, SRP, multicast, split/merge, reflector) | Reference |

In deterministic loss/jitter/reordering simulation (`recovery_sim`, 8 scenarios up to 250 ms RTT and 5% bidirectional loss), `RecoveryTuning::default()` delivers **0 lost frames across all 8 scenarios** compared to **52 lost frames** under `librist` timing.

### 2. Sustained 250 Mbit/s AES-128 Performance (Linux x86_64)

Measured at 250.04 Mbit/s (23,750 pps, 1,316-byte MPEG-TS payloads, 1% bidirectional loss, pinned CPUs):

| Profile & Scenario | Delivered | Missing | Repaired | p50 / p99 Latency | TX / RX CPU | TX Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Main AES-128 (30 ms RTT, 30 s) | 250.04 Mbit/s | **0** | 7,051 / 7,051 | 45.43 / 80.56 ms | 19.22% / 14.39% | 11.64 MiB |
| Advanced Direct AES-128 (30 ms RTT, 30 s) | 250.04 Mbit/s | **0** | 7,047 / 7,047 | 45.46 / 80.77 ms | 19.20% / 15.03% | 12.46 MiB |
| Main AES-128 High-RTT (180 ms RTT, 450 ms buf, 12 s) | 250.04 Mbit/s | **0** | 2,861 / 2,861 | 270.19 / 274.74 ms | 19.44% / 15.03% | 37.08 MiB |

### 3. Throughput & Fan-Out at Scale (Linux x86_64, Loopback)

Measured with `sender_bench` (release, 1,316-byte payloads) using safe Linux `sendmmsg(2)` batching, cached AES key schedules, hoisted LZ4 compression, and multi-core sharding (`ShardedMainMultiSender`):

| Benchmark | Peers | ns / datagram | Aggregate Throughput | Notes |
| --- | ---: | ---: | ---: | --- |
| `rist-core` `send_payload_with` | 1 | 176.1 ns | **59.8 Gbit/s/core** | 0.000 allocs/pkt |
| `MainMioSender::send_payload_meta` | 1 | 3,921.0 ns | 2.69 Gbit/s/core | 1 `sendmsg`/pkt |
| `MainMioSender::send_payload_batch(64)` | 1 | 3,366.7 ns | **3.13 Gbit/s/core** | -14.1% CPU/pkt via `sendmmsg(64)` |
| `MainMioMultiSender` clear Main | 100 | 4,008.6 ns | **2.63 Gbit/s/core** | Single core, `sendmmsg(64)` |
| `MainMioMultiSender` AES-128 Main | 100 | 4,266.8 ns | **2.47 Gbit/s/core** | Cached AES schedules (+258 ns) |
| `MainMioMultiSender` Adv + LZ4 + AES-128 | 100 | 4,001.0 ns | **2.63 Gbit/s/core** | Hoisted LZ4 + cached AES |
| `ShardedMainMultiSender` (4 shards) AES-128 | 100 | 1,452.3 ns | **7.25 Gbit/s** | 4 independent cores/sockets |
| `ShardedMainMultiSender` (8 shards) AES-128 | 200 | **915.2 ns** | **11.50 Gbit/s** | **1.09M encrypted pkt/s** on loopback |

Hot-path heap allocations once warm: **0 allocs/packet** on single-peer and multipath TX (`sender_alloc`), and **1 alloc/packet** on clear and AES-128 RX (`receiver_alloc` — only the delivered payload buffer, with in-place decryption and `recvmmsg(32)` active).

### Caveats & Trade-Offs

- **Own benchmark suite:** The 102-case WAN comparison and loopback micro-benchmarks are our own test harnesses against `librist 0.2.20` (no commercial RIST stacks were measured).
- **Wire overhead under extreme loss:** At 5% loss with tight buffers or 1 s outages, `RecoveryTuning::default()` can emit 6–8.5% more wire bytes than `librist` due to redundant NACKs and late-repair duplication (median difference across all 102 cases is 0%). Switch to `RecoveryTuning::librist_like()` if strict wire-budget parity matters more than zero-frame-loss recovery.
- **No MAC on RIST PSK:** Per the RIST specification, Main and Advanced AES-CTR PSK provide confidentiality, not cryptographic integrity (see [Security Model](#security-model)).

---

## Workspace Crates

| Crate | Purpose | `unsafe` | C `librist` Required? |
| --- | --- | --- | --- |
| `rist-core` | Sans-I/O protocol engine: RTP/RTCP/GRE/VSF/Advanced framing, NACK recovery, RTT/congestion control, AES-CTR PSK, EAP-SRP v3/v4, LZ4, MPEG-TS NPD & split/merge, URL parser | `#![forbid(unsafe_code)]` | No |
| `rist-mio` | Nonblocking Mio UDP transport: Simple/Main/Advanced senders & receivers, multipath bonding, listeners, reflector, `sendmmsg`/`recvmmsg` batching, `ShardedMainMultiSender` | `#![forbid(unsafe_code)]` | No |
| `wavey-rist` (`rist`) | High-level API: `pure` module (ordered playout, background I/O, FIFO, callbacks, crystal drift tracking) + safe sync/Tokio `librist` FFI wrappers | FFI / OS clock only | Yes (`librist >= 0.2.20`) |
| `rist-tools` | `rist-udp` (native UDP/RTP ↔ RIST bridge) and `rist-loss-proxy` (deterministic loss injector & NDJSON verifier) | None | Only for `native-bridge` |
| `rist-sys` | Raw `bindgen` FFI bindings to `librist` | FFI | Yes (`librist >= 0.2.20`) |
| `rist-interop-tests` | 48-test black-box bidirectional interoperability suite against pinned `librist 0.2.20` | None | Yes (`librist >= 0.2.20`) |

---

## Protocol & Feature Coverage

- **Profiles:**
  - **Simple (TR-06-1):** Even/odd RTP+RTCP port pairs, range & bitmask NACKs, multipath bonding, caller & listener roles, independent non-adjacent RTCP discovery.
  - **Main (TR-06-2):** GRE v0/v2 reduced & full headers, virtual port multiplexing, keepalives, GRE v2 buffer negotiation, out-of-band data, weighted/duplicate bonding, Main reflector, authenticated NAT rebinding.
  - **Advanced (TR-06-4):** Direct encapsulation, 32-bit sequence space & configurable recovery depth (exponents 0–16), native NACK/Echo/Keepalive/Flow Attributes, Type 8 RTCP sender reports, reusable-table LZ4 compression, seamless Main fallback.
- **Security & Authentication:**
  - AES-128 / AES-192 / AES-256 CTR PSK with PBKDF2-HMAC-SHA256 derivation, cached expanded AES round-key schedules, automatic key rotation before 2³² packets, `FutureNonce` staging without evicting active keys, strict wrong-key header checks & nonce latching, and shared per-endpoint rekey DoS budgets.
  - EAP-SRP v3 & v4 mutual authentication, RFC 5054 group validation, directional passphrase publication/rollover, periodic reauthentication, and pluggable application verifier providers (`SrpVerifierProvider`).
- **Networking & Scale:**
  - IPv4 and IPv6 unicast, IPv4 ASM/SSM and IPv6 ASM multicast with interface selection (`miface`) and source filtering.
  - Safe Linux/BSD `sendmmsg(2)` (64-datagram batches) and `recvmmsg(2)` (32-datagram slab ring) with zero hot-path allocations.
  - Multi-core `ShardedMainMultiSender` scaling encryption, framing, socket locks, and RTCP/NACK handling linearly across CPU cores.
  - RTT-based path muting, stall detection, sole-carrier protection, trickle probing, and MPEG-TS 188/204-byte null-packet deletion & split/merge pairing.
- **24/7 Playout & Recovery:**
  - Source, Arrival, and RTC playout timing modes with ordered delivery, caller-driven FIFOs, concurrent per-flow callbacks, and continuous 1-second minimum-delay crystal clock-drift tracking in `RtpClock` (keeping ±50 ppm crystal skew under < 1 ms over multi-hour runs without chasing queuing jitter).
  - Configurable `RecoveryTuning::default()` (low-latency zero-loss defaults) and `RecoveryTuning::librist_like()` (exact `librist` 5 ms retry cadence, smoothed repair gate, and retry-on-`EAGAIN` behavior).

---

## Quick Start

### Pure Rust Transport (`rist-mio` — Zero C Dependencies)

```toml
[dependencies]
rist-core = { path = "rist-core" }
rist-mio = { path = "rist-mio" }
```

#### High-Throughput Single Stream (`send_payload_batch` + `recvmmsg`)

```rust
use rist_core::packet::rtcp::NackMode;
use rist_core::PskKey;
use rist_mio::{MainMioReceiver, MainMioSender};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
let secret = b"broadcast-psk-secret";

// Receiver with Linux/BSD recvmmsg(32) batching + zero-alloc in-place AES-128 decrypt
let mut receiver = MainMioReceiver::bind(local, 0x1122_3344, "rx-1", NackMode::Range)?;
receiver.set_rx_key(PskKey::receiver(128, secret)?);
receiver.set_recv_batching(true);

// Sender with Linux/BSD sendmmsg(64) batching
let mut sender = MainMioSender::connect(local, receiver.local_addr()?, 0x1122_3344, 4_096)?;
sender.set_tx_key(PskKey::new(128, secret)?);

let packet = [0x47u8; 1316];
let batch = [&packet[..]; 32];
sender.send_payload_batch(&batch, 0, Instant::now())?;

let mut scratch = vec![0u8; 10_001];
while let Some((_from, received)) = receiver.try_recv_payload(&mut scratch)? {
    assert_eq!(received.payload.len(), 1316);
}
```

#### Multi-Core Sharded Fan-Out (`ShardedMainMultiSender`)

```rust
use rist_core::PskKey;
use rist_mio::ShardedMainMultiSender;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;

let bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));

// Spawn 8 independent worker shards (each with its own UDP socket, history, and sendmmsg batch)
let mut sender = ShardedMainMultiSender::bind(bind_addr, 0x1122_3344, 2_048, 8)?;
sender.set_tx_key(PskKey::new(128, b"broadcast-psk-secret")?);
sender.enable_advanced();
sender.set_advanced_compression(true);

for peer_addr in receiver_addrs {
    sender.add_peer(peer_addr, 0)?; // weight 0 = fan-out copy to every peer
}

let payload = [0x47u8; 1316];
let accepted = sender.send_payload(&payload, 0, Instant::now())?;
let _next_deadline = sender.service_all(Instant::now(), 0)?;
let stats = sender.stats();
```

### Async Tokio API (`wavey-rist`)

```toml
[dependencies]
wavey-rist = { version = "0.1", features = ["tokio", "pure-rust"] }
```

```rust
use rist::tokio::{AsyncReceiver, AsyncSender};
use rist::Profile;

// Receiver
let mut receiver = AsyncReceiver::bind(Profile::Main, "rist://@:5000")?;
while let Some(data) = receiver.recv().await? {
    println!("received {} bytes", data.payload().len());
}

// Sender
let sender = AsyncSender::connect(Profile::Main, "rist://192.168.1.1:5000").await?;
sender.send(b"hello").await?;
```

Optional byte-stream adapters (`into_byte_stream()` implementing `AsyncRead`/`AsyncWrite`) and structured v3 stats (`raw_stats()` / `subscribe_stats()`) are also available. See [`rist/examples/`](rist/examples/) for runnable examples.

---

## CLI Tools (`rist-tools`)

### `rist-udp` — Native UDP/RTP ↔ RIST Bridge

Supports Simple, Main, and Advanced profiles, multipath bonding, multicast (`miface`, `source`, `ttl`), virtual port multiplexing (`multiplex-mode=0|1`), CBR pacing, and PSK/SRP URL options:

```sh
# Receive bonded RIST Main → RTP output
cargo run --release -p rist-tools --features native-bridge --bin rist-udp -- \
  receive main 'rist://@127.0.0.1:8200?buffer=100' \
  'rtp://127.0.0.1:7200?stream-id=4500&multiplex-mode=1&rtp-sequence=1&rtp-ptype=98'

# Send RTP input → RIST Main destination
cargo run --release -p rist-tools --features native-bridge --bin rist-udp -- \
  send main 'rtp://@127.0.0.1:7100?stream-id=4500&multiplex-mode=1&rtp-timestamp=1&rtp-sequence=1' \
  'rist://127.0.0.1:8200?buffer=100'
```

### `rist-loss-proxy` — Deterministic Loss Qualification Proxy

Injects deterministic first-send packet drops, emits 1 Hz NDJSON stats, and exits non-zero if any injected loss fails to recover:

```sh
cargo run --release -p rist-tools --bin rist-loss-proxy -- \
  --listen 127.0.0.1:27010 \
  --target 127.0.0.1:27000 \
  --drop-every 100 \
  --duration-seconds 600
```

---

## Security Model

RIST Main and Advanced PSK encryption uses AES-CTR with PBKDF2-HMAC-SHA256 derived keys and **no authentication tag (MAC)**, matching the VSF RIST specifications and `librist`:

- **Confidentiality, not integrity:** On-path bit flips are not cryptographically detected. If cryptographic integrity is required, tunnel RIST inside WireGuard, IPsec, or DTLS.
- **Unique nonces:** Every sender, multi-peer leg, and receiver session receives a distinct random 32-bit nonce and rotates before 2³² packets (default every 1,000,000 packets) so AES-CTR keystreams never repeat.
- **Hardened rejection & DoS bounds:** Keyed endpoints refuse clear traffic (except EAPOL for SRP) and validate decrypted RTP/RTCP/VSF headers strictly (rejecting wrong keys with ~1-in-2¹⁵ false-accept probability on data and ~1-in-2²² on RTCP). Unproven bad nonces latch on the first failure without evicting an established peer's active/previous keys, and unproven nonce derivations are rate-limited to 8/sec per peer and 64/sec shared across an endpoint.
- **Out-of-band / keepalive note:** OOB (GRE Full) payloads carry no inner header structure and must be treated as unauthenticated even when PSK is enabled. SRP authenticates peers during session establishment but does not add a per-packet MAC.

---

## Building, Testing & Benchmarking

### Pure Rust Only (No `librist` Installed)

```sh
cargo test -p rist-core -p rist-mio --locked
cargo clippy -p rist-core -p rist-mio -p rist-tools --all-targets --locked -- -D warnings
```

### Full Workspace + `librist 0.2.20` C Interop Gate

Requires `librist >= 0.2.20` discoverable via `pkg-config`:

```sh
RIST_INTEROP=1 cargo test --workspace --all-features --locked -- --test-threads=1
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
cargo fmt --all --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --locked --no-deps
```

### Release Micro-Benchmarks & Recovery Simulation

```sh
# Single-stream, sendmmsg batch, 100-peer single-core, and 4x100 / 8x200 sharded fan-out
cargo test -p rist-mio --release --test sender_bench --locked -- --ignored --nocapture --test-threads=1

# Receiver core throughput at 32k pps / 5% loss
cargo test -p rist-core --release --test receiver_bench --locked -- --ignored --nocapture

# Deterministic 8-scenario recovery simulation (defaults vs. librist timing)
cargo test -p rist-core --release --test recovery_sim --locked -- --ignored --nocapture
```

---

## Requirements & License

- **Rust:** 1.74 or newer (pure Rust crates `rist-core` and `rist-mio` have zero system library requirements)
- **Optional C library:** `librist >= 0.2.20` via `pkg-config` (only required for `rist-sys`, the `wavey-rist` C bindings, `rist-tools --features native-bridge`, and `rist-interop-tests`)
- **License:** MIT
