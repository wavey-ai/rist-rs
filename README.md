# rist-rs

## rist-rs against librist

On our own bench, rist-rs now beats librist v0.2.20, the reference C
implementation that FFmpeg and GStreamer use for RIST. Across the same 102
cases (26 November 2026, dedicated Linode instances, London to London, New
York and Sydney, 1 to 257 ms RTT, no added loss, 1% and 5% random loss,
burst loss and outages of 20 ms to 1 s):

| | rist-rs | librist |
| --- | --- | --- |
| Frames lost or late, all 102 cases | **63** (the previous rist-rs: 8,927 in its 94 cases) | 2,111 |
| Sender CPU per Gbit/s | **about 0.66–0.71×** librist's | 1× |
| Receiver CPU per Gbit/s | **about 0.11–0.23×** librist's | 1× |
| Highest 4K rate carried whole | **every rung to 334 Mbit/s**, in every condition | stops between 165 and 334 Mbit/s |
| Added latency (p99) | **lower in all 102 cases** | |
| Interop with librist, both ways | works in all 44 cells (Main profile) | |

All with the product's own settings, not a tuned profile.

What it does not show yet:

1. **Only librist.** No commercial RIST stack or other open-source
   implementation was measured.
2. **Our own test.** We chose the cases and wrote the bench. librist's figures
   are its 24 November baseline, not re-run in the same hour. Interop is
   proven against librist, not yet against real encoders and decoders.
3. **Profiles.** Main on the bench and Simple in the interop tests, without
   encryption; the Advanced profile is not covered.
4. **Known weak spots.**
   - Fan-out to 100 receivers from one host fails, as it does for librist; one
     sending thread runs out of CPU, so rist-rs loses slightly more frames
     outright there.
   - Up to 6 to 8.5 points more bytes on the wire at 5% loss with short
     buffers and during a 1 s outage, because some repair requests and late
     repairs are sent twice. The median difference across the 102 cases is
     zero.
   - One case lost one frame where librist lost none; the same case lost
     nothing in three other runs.

The report, charts, per-case tables and how it was measured are in
[benchmarks/2026-11-26-librist-parity](benchmarks/2026-11-26-librist-parity/).
The 28 November comparison adds a paired local Linux run, a CBR spacing
probe, and pinned interoperability results for the newer worktree.
[28 November evidence](benchmarks/2026-11-28-librist-parity/)

Pure Rust RIST protocol work plus the existing safe Rust bindings for
[librist](https://code.videolan.org/rist/librist).

RIST (Reliable Internet Stream Transport) is a protocol for reliable video streaming over lossy networks with low latency.

## Crates

- `rist-sys` - Raw FFI bindings generated via bindgen
- `rist-core` - Sans-I/O pure Rust protocol engine
- `rist-mio` - Nonblocking UDP transport for the pure Rust engine
- `rist-tools` - UDP/RTP adapters and loss and recovery qualification tools
- `wavey-rist` (`rist` library name) - Safe wrapper and public API
- `rist-interop-tests` - Black-box Rust/librist interoperability suite

## Features

- **Async Tokio support** - Enable with `tokio` feature
- **Optional stream adapters** - Explicit adapters implement `AsyncRead` and
  `AsyncWrite` when discarding packet boundaries is acceptable
- **Stats API** - Receive structured librist v3 statistics and the original JSON via `subscribe_stats()`
- **Configuration options** - Builder pattern for receiver/sender options

## C Parity Checklist

This checklist summarizes [the detailed parity review](RIST_PARITY_REVIEW.md).
A green tick means that the implementation and its tests are complete.
A red cross means that required work or verification remains.

- ✅ Workspace, build, CI, interoperability, and toolchain controls
- ✅ Security, SRP, EAP, PSK, parser bounds, and resource limits
  - A keyed Main endpoint drops clear packets other than EAPOL and never
    sends them; a Simple-profile endpoint refuses a key (Simple has no
    encryption). PSK itself has no authentication tag, so a host without the
    key can still forge packets that pass, with low probability (see the
    security note below).
- ✅ Bounded Simple and Main recovery, NACKs, retries, rollover, and backpressure
- ✅ Typed one-pass Main datagram dispatch with bounded queues
- ✅ Per-peer authentication, liveness, RTT, recovery, and feedback state
- ✅ Valid-traffic activity rules
- ✅ Authenticated NAT rebinding and restart reauthentication
- ✅ Simple RTP and RTCP even-odd port pairs
- ✅ All caller and listener combinations supported by current librist
  - Main plaintext and SRP roles pass C-to-Rust and Rust-to-C tests.
  - Simple reverse roles pass Rust-to-Rust tests as a Rust extension.
  - Pinned librist 0.2.20 cannot create a Simple sender listener on macOS. The C-to-C baseline fails with `EADDRINUSE` when it opens the control socket.
- ✅ IPv4 and IPv6 unicast behavior
  - Simple and Main pass native tests in both caller and listener roles.
  - Main passes current-C interoperability tests in both directions.
  - Simple passes current-C sender to Rust receiver tests.
  - Librist 0.2.20 Simple IPv6 receivers fail during setup with a bracketed literal. The synchronous and Tokio wrappers reject the affected configuration before peer creation. Pinned C-to-C and Rust-to-C tests pass on macOS and Linux when the C listener uses a hostname that resolves to IPv6. Native Simple accepts numeric IPv6 addresses and keeps link-local RTCP associations scoped to the interface. [Simple IPv6 evidence](benchmarks/2026-11-28-librist-parity/#simple-ipv6-listeners)
- ✅ IPv4 ASM and SSM multicast, IPv6 ASM, and multicast feedback
  - Simple and Main interoperate with librist 0.2.20 in both directions for IPv4 ASM and allowed-source SSM delivery on Linux.
  - Native tests cover named interfaces, IPv4 source filtering, and IPv6 ASM on macOS.
  - Advanced-configured multicast uses Main framing. Clear and AES-128 delivery passes in both directions on Linux. In the paired Main and Advanced IPv4 group tests, both engines sent unicast NACKs and group repairs. Rust filtered the excluded source in both profiles. The pinned C receiver joined without applying the configured source filter. [Multicast evidence](benchmarks/2026-11-28-librist-parity/)
- ✅ Socket buffers and truncated-datagram detection
  - Sockets request the current librist 8 MiB target and require its historical safe floor.
  - Small caller buffers use bounded scratch storage and return typed truncation errors.
  - Datagrams above librist's 10,000-byte limit fail before protocol parsing.
- ✅ Allocation-free caller multipath after warm-up, including zero-weight duplication alongside weighted selection
  - The Advanced hot-path test enables LZ4 and AES-128 on all three legs.
- ✅ Recovery priority and RTT route selection for configured and discovered receive bonds
  - Simple, Main, and Advanced receive bonds can discover paths on multiple local listeners. Main and Advanced send NACKs through a proven sibling when the preferred leg stops making progress and the sibling has time to repair the gap. Advanced Direct retains full-width recovery and a shared source clock.
- ✅ Simple and Main sender RTT muting, stall detection, sole-carrier protection, trickle traffic, and rejoin
  - Simple receive bonds also relearn stale RTCP ports without dropping shared media or recovery state.
- ✅ Native multi-sender listeners use one weight per listener and send to its active receivers
  - Simple discovers receivers on the paired RTCP port. Main has clear, PSK, and SRP listener coverage. Two librist callers with separate SRP credentials and AES keys receive the expected weighted shares.
  - Advanced negotiates framing and keys separately for callers and listener children. A pinned librist test covers both roles with distinct AES key sizes.
  - Main and Advanced native listeners accept application-backed SRP verifiers and poll verifier generations. Pinned Main tests cover encrypted media from a native single or weighted listener and media after reauthentication on a native receiver.
  - Native SRP refresh retries each pending proof stage every 500 ms with a five-retry limit per stage. The previous media authorization expires after 1.5 seconds. An in-progress fresh proof can complete after that deadline. A pinned Main test recovered a lost proof acknowledgment.
  - Main authenticated media passes in both directions against librist 0.2.20 with explicit RFC 5054 groups at 1,024 and 2,048 bits. The native client accepts librist's eight-byte challenge padding.
- ❌ Split, merge, reflector, compression, and CBR behavior
  - Unbonded native Simple and Main support split and merge. MPEG-TS pairs pass both directions against librist.
    The ordered receiver reorders the wire packets before merging and preserves librist's
    sequence metadata for both complete pairs and unmatched halves.
  - Simple, Main, and Advanced send split halves across weighted paths. Native Advanced regression coverage includes compressed halves and 32-bit rollover. Encrypted, compressed Advanced split and auto-merge pass against librist in both directions.
  - The Main reflector forwards media and reverse feedback. A pinned librist publisher and subscriber pass with separate SRP credentials and a shared AES-128 media key. A native reconnect test verifies that the new subscriber tuple proves its media key again.
  - Advanced has LZ4 block compression. Native and librist Main CBR both measured a median intra-burst gap near 3 ms in a controlled loopback test. Broader pacing and transport combinations remain open. [Local benchmark evidence](benchmarks/2026-11-28-librist-parity/)
- ❌ Complete per-peer configuration and statistics
  - Main sender bonds expose per-leg recovery and session settings, packet counters, RTT, and mute state. Main receive source tuples can independently configure recovery, session timing, CNAME, and PSK. Receive path statistics distinguish the local and remote endpoint.
  - Simple receivers apply source-specific CNAME, recovery, and session settings to configured callers, explicit bond legs, and passive sources. Per-peer and per-path flow statistics work in each role. Configured caller flow statistics start fresh when its active wire SSRC changes.
  - Simple receive bonds can set source overrides for a specific local listener and remote RTP tuple. A source discovered on two listeners keeps each leg's settings, feedback CNAME, and path statistics.
  - A locally dropped Main or Advanced datagram leaves the admitted original in shared history. Sender legs account successful originals separately from shared admissions. Optional repair copies refund their counters and bandwidth if the socket drops them. [Socket fault evidence](benchmarks/2026-11-28-librist-parity/#default-sender-clock-and-socket-backpressure)
- ❌ Advanced profile data, control, recovery, encryption, and negotiation
  - Negotiated Direct media, Main GRE encapsulation, 32-bit sequences, native NACKs and echo, Flow Attributes, LZ4, and AES-CTR PSK are implemented. Clear compressed and PSK media pass bidirectional librist tests.
  - Single-sender Direct media and repairs reuse the shared RTP history and skip Main encryption. Warm encrypted original and split sends allocate no heap buffers. Encrypted Main fallback remains available when Direct negotiation expires.
  - Native ordered playout supports source, arrival, and realtime timing. Advanced Direct realtime uses librist Type 8 sender reports, with buffered source timing at startup. Clear Direct sessions also accept the VSF synchronization control for the selected flow. Pinned librist Advanced senders passed the realtime deadline test with clear traffic and AES-128.
  - Validated Type 8 RTCP binds an Advanced Direct wire SSRC to the logical receive flow. Before Type 8, a fresh bare sender report and SDES plus a matching same-path keepalive can supply a provisional logical ID for the first Direct packet. Recovery uses the wire identity until Type 8 confirms the binding. Ordered receive metadata exposes both identifiers.
  - A same-flow Main/Direct change on the sole contributing path starts a new receive generation. When both widths are active on separate bond paths, each width has shared recovery across its own legs. A four-leg test covers Main RTP rollover, full-width Direct recovery, and a late Type 8 flow-ID confirmation.
  - A late Type 8 report can confirm an active Direct flow's logical ID while preserving recovery, timing, and queued output. Blocks still held for ordered or FIFO delivery use the confirmed ID when read.
  - Advanced accepts recovery-depth exponents 0–16 on 64-bit platforms, with lazy send-history allocation and bounded receiver hole tracking. Bidirectional EAP v4 tests install the negotiated media passphrase.
  - Native Advanced callers publish their configured EAP-SRP v4 transmit passphrases and wait for acknowledgment on each path. A confirmed leg keeps carrying traffic when another leg retries its publication. Both native/librist directions passed three consecutive authenticated sessions with key rotation and two injected Direct losses per session. [Rejoin evidence](benchmarks/2026-11-28-librist-parity/#authenticated-advanced-rejoin-and-rekey)
  - Main and Advanced send GRE v2 buffer offers at startup. The receiver validates offers and steps the playout window toward the negotiated target. Repair requests can stay eligible through 110% of the live window. Ordered playout can release an aged contiguous packet beyond the same threshold and discards queued packets older than twice the live window. The first packet behind a gap retains its original deadline under normal queue age. [Interoperability evidence](benchmarks/2026-11-28-librist-parity/)
  - After 101 consecutive stale drops, ordered playout waits for an eligible original and marks its first release as a buffer start on the same flow. Main loopback matched librist at the threshold and when a late source had to wait a full buffer window. [Loopback evidence](benchmarks/2026-11-28-librist-parity/#stale-queue-restart)
- ❌ Complete public API and URL-option parity
  - The librist-backed API exposes peer handles and CNAME, packet metadata, typed per-peer and aggregate JSON statistics, callbacks, out-of-band queues, descriptor I/O, custom transport, and TUN support on Linux and macOS.
  - A librist-backed receiver can configure its output FIFO size before start, independently of peer creation.
  - Native single and multipath senders accept an NTP source timestamp per block. Simple and Main also accept explicit 16-bit RTP sequences while maintaining the automatic counter and retransmission history. Advanced retains its managed sequence and split mode requires automatic sequences.
  - Sender `timing-mode=arrival` stamps original Simple, Main, and Advanced media using the local arrival clock. The setting is per path, and repairs retain the supplied source timestamp. [Wire evidence](benchmarks/2026-11-28-librist-parity/#sender-arrival-timestamps)
  - Senders accept `timing-mode=rtc` as source timing. With no supplied timestamp, the native sender samples the monotonic clock at admission. Sender reports pair a monotonic RTP timestamp with realtime NTP. [Sender clock evidence](benchmarks/2026-11-28-librist-parity/#default-sender-clock-and-socket-backpressure)
  - Native `OrderedReceiver::recv_block` exposes the receive path, SSRC, wire and reported sequences, ports, base timestamp, capture time when available, and release flags. Independent streams have separate ordered queues under one pending-packet limit. Direct subflows retain one SSRC sequence and separate source clocks. A merged block preserves the even half's metadata.
  - Direct ordered reads process a bounded batch of immediately available media while waiting for an ordered block.
  - Ordered, queued, and background receive blocks expose an owned peer ID. `Receiver::receive_peer_path` finds the peer's current path while its session is retained. Authenticated Main migration preserves the ID across a UDP tuple change.
  - Advanced receiver URLs accept `virt-dst-port` for Direct packets without a Flow ID. Native receivers derive the implicit source port from the receiver peer ID, support per-listener and per-source destination overrides, and preserve both explicit wire ports when a Flow ID is present.
  - `OrderedReceiver::with_output_fifo` adds a caller-driven application FIFO. Each flow reserves one ring slot, drops the newest block when full, and reports overflow on queued blocks until the next successful enqueue. `OrderedReceiver::background` drives socket readiness, control, and playout independently of callbacks. Thread-safe callbacks registered with `on_packet_concurrent` run in order on separate flow workers. The background receiver supports blocking FIFO reads, callback-only delivery, and an owned notification descriptor on Unix.
  - Native and librist-backed FIFO readers can report the remaining backlog in the stream they read. Unix applications using the librist-backed sender or receiver can install an owned custom datagram transport before starting the context.
  - On Unix, a librist-backed sender or receiver can load SRP verifiers from an application provider on a configured authenticator peer. Pinned tests cover both listener roles, generation-only polling, and reauthentication after the supplied generation changes.
  - Native unbonded Simple listeners track RTP and recovery independently by source and SSRC. Pinned librist combined the two wire SSRCs in the Simple receive-block probe. [Receive-block evidence](benchmarks/2026-11-28-librist-parity/)
  - Main and Advanced have receive-flow deadlines and optional timeout notifications. Expiry discards queued output and recovery for the retired flow. A returning flow can start again at sequence zero. Authenticated SRP migration and partial bond retirement preserve live sequence state.
  - Main accepts a sequence rollback on a retained flow when the RTP clock advances. Ordered output reports a discontinuity, keeps the sender report and flow identity, and resumes recovery without counting the sequence jump as packet loss.
  - Simple realtime receive learns an independently bound RTCP source when a validated Sender Report matches one observed RTP source by listener, address, SSRC, and clock. Explicit `ReceiverBuilder::simple_source_rtcp` mappings and valid adjacent reports take priority. An inferred association supplies the capture clock and receives recovery feedback until it expires or becomes ambiguous. Mixed timing keeps that association on its own path. The native explicit bond still shares ordering and repairs across those paths.
- ❌ Measured throughput, latency, memory, and recovery parity
  - The Linux comparison covers clear Main at roughly 25 and 167 Mbit/s, clear Simple and Advanced at 25 Mbit/s, and 30-second encrypted Main and Advanced runs under loss. The Advanced AES-128 rerun recovered all 768 missing originals across the sequence rollover. A paired Main blackhole test measures failover and reverse NACK routing. Higher rates, longer runs, multicast, and more multipath topologies still need comparative measurements. [Local benchmark evidence](benchmarks/2026-11-28-librist-parity/)
  - Default sender history uses the configured maximum recovery buffer and twice the larger of the smoothed and last RTT, bounded by the effective configured limits. It uses the maximum RTT before measurement and after samples go stale. Shared senders size history for their current paths and listener settings. Timed history reuses expired packet buffers even when the sequence index has vacant slots. `RecoveryTuning::librist_like()` uses librist's effective configured-minimum RTT. [Retention measurements](benchmarks/2026-11-28-librist-parity/#adaptive-sender-history)
  - Native sender and receiver builders accept `recovery_tuning`. `RecoveryTuning::librist_like()` selects librist's smoothed repair bandwidth gate, shared 5 ms retry cycles, caller registration offers, and shared Main/Advanced multipath history target. Default native tuning keeps immediate retries, per-path offers, and a repair-only send budget. [Pinned behavior](benchmarks/2026-11-28-librist-parity/#librist-session-buffer-offers)
  - Compatibility pacing preserves the 5 ms clock through idle periods and checks repeated NACKs at ingress. The Main comparison matched repeat admission and stale history rejection in all three congestion modes. [Retry measurements](benchmarks/2026-11-28-librist-parity/#librist-retry-cadence)
  - The compatibility preset retries an encoded media datagram up to ten total attempts on `EAGAIN`. An `ENOBUFS` failure or exhausted budget leaves the media available for NACK recovery. `socket_backpressure_stats` exposes retry and drop counts. [Backpressure evidence](benchmarks/2026-11-28-librist-parity/#default-sender-clock-and-socket-backpressure)
  - In the paired Main source-timing test at 250.04 Mbit/s, 180 ms RTT and 1% loss each way, Rust delivered all 285,000 measured blocks. Pinned librist delivered 284,863 blocks. Application latency p99 was about 541 ms in both runs. [Source-timing measurements](benchmarks/2026-11-28-librist-parity/#default-sender-clock-and-socket-backpressure)

### Security note: RIST Main PSK has no authentication tag

RIST Main profile PSK encryption (AES-CTR with a key derived from the
passphrase by PBKDF2, as in librist) encrypts each packet but adds no
authentication tag. What that means:

- **Confidentiality, not integrity.** Without the passphrase nobody can read
  the media or control payloads (the GRE header, with the nonce and sequence,
  stays clear), as long as no keystream is used twice. There is no
  cryptographic integrity check and no sender authentication of data packets.
- **Confidentiality rests on unique nonces.** The AES-CTR counter comes only
  from the GRE sequence, so two packets sent under the same nonce (AES key)
  and sequence share a keystream, and the XOR of their ciphertexts is the XOR
  of their plaintexts, which MPEG-TS's known bytes make readable. rist-rs
  gives every sender, multi-peer sender peer and receiver session its own
  random 32-bit nonce, and renews it every `key-rotation` packets (default
  1,000,000) and in any case before 2^32 packets, so the 32-bit sequence
  never wraps under one nonce, also with `key-rotation=0` (no rotation) or a
  value above 2^32. If the operating system's random source fails, a new
  nonce comes from a process-wide counter: unique, though predictable. The
  nonce is only 32 bits: across many sessions under one passphrase, two
  picking the same nonce becomes likely after some tens of thousands of
  nonces (the birthday bound), and rotating often makes more of them. A
  librist peer picks its own nonces.
- **Wrong keys and forgeries are caught by header checks only.** After
  decryption rist-rs checks what librist checks (RTP version 2, VSF protocol
  and subtype) and more: no RTP padding or CSRC, MPEG-TS payload type, the
  RIST header extension when flagged, well-formed RTCP compounds and lengths.
  A nonce that fails the checks is shut out (at its first failure until it
  has passed them, at the seventh in a row after, as librist does). These
  checks reject a wrong key or a forged packet with high probability but not
  with cryptographic strength: random data passes the data-packet checks
  about once in 2^15 tries, RTCP about once in 2^22. Per wrong-key nonce,
  the first data or RTCP packet decides: about one such nonce in 32,600
  gets a garbage packet delivered (rarely more than one) before it is shut
  out; the rest are shut out at once.
- **How often a forger gets garbage through.** A forger needs no key: it
  can put a new nonce on every packet, and each new nonce is another try at
  about 1 in 32,600 (3.1e-5). The limit is how fast rist-rs takes new
  nonces, each a PBKDF2 derivation: at most 8 a second for one session (one
  source address and port), and at most 64 a second for all sessions of a
  keyed endpoint together (`MAX_SHARED_RECEIVE_REKEYS_PER_SECOND`, shared by
  every copy of the configured key) while a session's current nonce has
  not passed the checks: new sessions and candidate sources, and any
  session whose last nonce failed. A forger gets no more tries than that
  shared budget: a session whose nonce passed (by chance, or with a
  replayed packet of a correct peer) gets one change outside it, but only
  after spending one inside it on the nonce that passed. A sustained flood therefore gets about one garbage data
  packet delivered every 68 minutes from a single source address and port,
  and at most about one every 8.5 minutes (2e-3 a second) however many
  addresses and ports it uses.
- **What a flood costs and whom it delays.** A session whose current nonce
  passed the checks (an established peer with the right passphrase)
  changes nonce under its own limit of 8 a second only, so a flood from
  other addresses cannot hold up its nonce rotation. It can delay a new
  peer's first packets: until the shared budget allows the new peer's
  nonce, they are dropped (counted in `decrypt_rejected`), much as a flood
  can fill a listening receiver's session capacity. Each forged packet
  from a new address and port still creates a session (up to the
  endpoint's session capacity), but a session derives its own transmit key
  only when it first sends, and a keyed endpoint sends nothing (no
  keepalive, RTCP or feedback) to a session whose data or RTCP never passed
  the checks, so the flood costs at most 64 derivations a second of CPU for
  its nonces (128 if it replays captured packets of a correct peer),
  however many sessions it creates and the caller evicts, plus at most 8 a
  second for each established peer. Nor does it reflect anything to the
  addresses it forges.
- **Keepalives, buffer negotiation and out-of-band data are barely
  checked.** They carry too little structure to tell a wrong key: one of
  valid form neither proves a nonce nor counts against it. One that is
  malformed after decryption (a keepalive or buffer negotiation shorter
  than its fixed fields, a VSF whose protocol is not RIST) counts as a
  failure like a bad data packet. A wrong key's or a forger's out-of-band
  (GRE full) packet is always accepted and delivered, as
  `MainReceiverEvent::Oob` or `MainSenderEvent::Oob`, with garbage bytes;
  keepalives and buffer negotiation messages are likewise accepted with
  garbage contents. Treat out-of-band data from a keyed peer as
  unauthenticated. RIST control
  packets rist-rs does not use (VSF subtypes such as 0x8001, which librist
  also drops quietly, and keepalive extensions of an unknown form) are
  dropped without counting against the nonce, so a correct peer that sends
  one is never shut out.
- **Bit flips go undetected.** AES-CTR is malleable: an on-path attacker can
  change bits of an encrypted payload, for example media bytes, and the
  receiver cannot tell as long as the headers still pass.
- **A spoofed packet can stall a stream.** Packets forged with a peer's
  nonce (it is in the clear GRE header) and sent from the peer's own
  address and port can get that nonce shut out until the peer's nonce
  changes, as with librist. A receiver that sends only feedback changes
  its nonce only after `key-rotation` packets of its own, so in practice
  its feedback stays shut out for the session. In rist-mio's endpoints,
  packets from any other address cannot do this: each source has its own
  receive state, so they are decrypted (if at all) with a state of their
  own, as librist picks the peer by address before it picks a key. A
  caller ignores datagrams from other addresses before decoding them; a
  keyed listening receiver keeps one session per source address and port;
  a keyed listening sender keeps one receive state per candidate source
  until it has chosen its peer, then ignores other sources without
  decrypting them.
- **A keyed listening sender chooses its receiver by RTCP.** It takes as
  its peer the first source whose RTCP passes the checks; a keepalive,
  buffer negotiation or out-of-band packet, which a host without the key
  can forge, never chooses it. A forger can still be chosen if one of its
  RTCP packets passes the checks by chance, about once in 2^22 tries at no
  more than 64 tries a second: about a day of sustained flooding on
  average, and only before the real receiver has been chosen, since the
  sender keeps the peer it chose. An unkeyed listening sender takes the
  first source that sends it anything, as before.
- **A keyed listening receiver takes as its peer only a source whose data
  or RTCP passed the checks.** Its peer is the source `poll_rtcp_and_send`,
  `send_feedback` and `poll_session_and_send_keepalive` serve. A keepalive,
  buffer negotiation or out-of-band packet, which a host without the key
  can forge, is still returned as an event but neither makes its source the
  peer nor counts as that source's activity until the source's data or RTCP
  has passed (`MainReceiverCore::rx_peer_proven`). A clear EAPOL packet
  does not make its source the peer until that source has completed SRP,
  but it does count as the session's activity, so a handshake in progress
  is not evicted as idle. `poll_keepalive_all` and
  `poll_all_rtcp_and_send` likewise send nothing to such a session. A
  forger whose data passes by chance (about one nonce in 32,600, see above)
  can still become the peer.
- **SRP does not change this.** EAP-SRP authenticates the peers to each
  other when a session is set up; it adds no per-packet integrity.

What rist-rs does with a key: a receiver drops every unencrypted packet
except EAPOL (which SRP needs) and counts it in `clear_packets_dropped`;
encrypted packets that fail the checks count in `decrypt_rejected`, packets
of a shut-out nonce in `decrypt_latched` (receiver and sender stats). An
endpoint with a key sends nothing clear but EAPOL: given only a receive key
it encrypts with the same passphrase, and given only a transmit key it also
drops clear packets from its peer. A Simple-profile sender or receiver
given a key (`psk`, `secret=` or SRP) is refused with
`EncryptionUnsupported`, since Simple cannot encrypt. Where integrity
matters, carry RIST over an authenticated transport such as WireGuard or
IPsec.

### Needletail Readiness

Needletail uses Main-profile IPv4 unicast from a caller to a local listener.
Media uses 1,316-byte MPEG-TS payloads and flow ID `0x11223344`.

- ✅ Main caller-to-listener data and control interoperate with current librist.
- ✅ Dynamic librist media flows receive scheduled NACKs, and retry SSRC markers preserve recovery state.
- ✅ Bounded recovery supports Needletail's buffer, bandwidth, RTT, reorder, retry, and congestion controls.
- ✅ Socket buffers, backpressure, exact recovery bytes, and truncated-datagram handling are ready.
- ✅ `av-contrib` production ingest selects the pure Rust receiver.
- ✅ `rist-loss-proxy` injects deterministic first-send loss and measures successful recovery.
- ❌ Live 4K, sustained-loss, recovery, CPU, memory, and continuity qualification remains.

One product-level qualification gate remains before Needletail can use pure RIST in production.

### Loss Qualification

Build the release proxy:

```sh
cargo build --release -p rist-tools --bin rist-loss-proxy
```

Put the proxy between the RIST sender and receiver:

```sh
target/release/rist-loss-proxy \
  --listen 127.0.0.1:27010 \
  --target 127.0.0.1:27000 \
  --drop-every 100 \
  --duration-seconds 600
```

Send the source to port `27010`.
The proxy emits NDJSON statistics once per second.
It exits with status 1 when an injected loss has no observed retransmission.

## Usage

Add to your `Cargo.toml`:

```toml
[dependencies]
rist = { version = "0.1", features = ["tokio"] }
```

### Async Example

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

### Stream API

The async types implement standard Tokio traits for stream-like usage:

```rust
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Explicitly opt into an adapter that discards datagram boundaries.
let mut receiver = receiver.into_byte_stream();
let mut buf = vec![0u8; 1316];
let n = receiver.read(&mut buf).await?;

let mut sender = sender.into_byte_stream();
sender.write_all(b"data").await?;
```

### Configuration Options

```rust
use rist::{ReceiverOptions, SenderOptions, RecoveryMode};
use std::time::Duration;

let recv_opts = ReceiverOptions::new()
    .recovery_mode(RecoveryMode::Time)
    .recovery_length_min(Duration::from_millis(50))
    .recovery_length_max(Duration::from_millis(500))
    .fifo_size(4096);

let send_opts = SenderOptions::new()
    .recovery_length_max(Duration::from_millis(1000));
```

### Stats

```rust
// Receiver stats
if let Some(stats) = receiver.raw_stats() {
    println!("quality: {:.1}%, rtt: {}ms, received: {}",
        stats.quality, stats.rtt, stats.received);
}

// Sender stats
if let Some(stats) = sender.raw_stats() {
    println!("quality: {:.1}%, rtt: {}ms, retransmitted: {}",
        stats.quality, stats.rtt, stats.retransmitted);
}
```

### UDP and RTP bridge

`rist-udp` uses the native transport. Build it with `native-bridge` and the
workspace's librist development dependency.

```sh
cargo run -p rist-tools --features native-bridge --bin rist-udp -- \
  receive main 'rist://@127.0.0.1:8200?buffer=100' \
  'rtp://127.0.0.1:7200?stream-id=4500&multiplex-mode=1&rtp-sequence=1&rtp-ptype=98'

cargo run -p rist-tools --features native-bridge --bin rist-udp -- \
  send main 'rtp://@127.0.0.1:7100?stream-id=4500&multiplex-mode=1&rtp-timestamp=1&rtp-sequence=1' \
  'rist://127.0.0.1:8200?buffer=100'

cargo run -p rist-tools --features native-bridge --bin rist-udp -- \
  send main 'udp://@127.0.0.1:7100?stream-id=4500&multiplex-mode=1' \
  'udp://@127.0.0.1:7102?stream-id=4600&multiplex-mode=1' \
  'rist://@127.0.0.1:8200?buffer=100'
```

Use `udp://` for payload-only datagrams. On RTP input, `rtp-timestamp=1`
uses the incoming 90 kHz timestamp, and `rtp-sequence=1` carries the
incoming sequence through Simple or Main. Each RTP output has its own
sequence counter unless `rtp-sequence=1` selects the delivered RIST sequence.
Output payload type defaults to 33. Multiple output URLs can select Main
or Advanced streams by virtual destination port (`multiplex-mode=0`) or
virtual source port (`multiplex-mode=1`). Output `cbr-output` settings apply
to the shared receiver. Multicast sockets use `miface`, with IPv4 `source`
filtering on input and `ttl` on output.

Pass several input URLs in order before the RIST destinations. Give each
input a distinct `stream-id`. The input that opens each RIST context
requires an even ID. Put comma-separated RIST URLs in the
last argument to send each flow to several peers. Peer options apply to
their own URLs, including `weight`, `cname`, encryption and caller
`local-port`.
Peers with `weight=0` each receive a copy. When every peer is a caller,
each UDP input opens a separate RIST flow. If the list includes a
listener, mode 1 or mode 2 inputs share a flow across all peers.

In Main or Advanced mode 1, each block and its retransmissions carry the
input's virtual source port. When its stream ID is nonzero, the first
input supplies the shared destination port. Advanced Direct encodes
source ports in the 12-bit inner Flow ID field. Simple combines the
inputs without virtual ports. When inputs share a sequence space, leave
`rtp-sequence` off unless the input RTP sources already coordinate their
sequence numbers.

For `receive`, pass a comma-separated list of unicast RIST URLs to bond
several paths into one receiver. Include `@` where the path should listen.
Each caller uses its own socket and can set `local-port` and `miface`.
Settings such as `recovery-priority`, `session-timeout`, and `buffer`
are configured per path. Main and Advanced also support separate PSK and
SRP credentials per path. Advanced paths can specify `virt-dst-port`
for packets without a Flow ID. Packets from the same flow share
duplicate detection and recovery. Source and arrival timing can differ
by path. Main and Advanced bonds with mixed realtime paths use the clock
policy of the first path to admit the flow through RTCP. An admitted realtime
path supplies the sender report. Advanced Direct uses a validated Type 8
report for its capture clock. Simple keeps the clock association on each
receive path. Merge mode and Advanced recovery depth apply to the whole
receiver.

## Examples

Protocol-level sender and receiver examples live with the `rist` crate.

```sh
cargo run -p wavey-rist --example receiver --features tokio
cargo run -p wavey-rist --example sender --features tokio
```

Application examples that combine RIST with browser playback or other services
belong in the consuming service repositories, not in this protocol crate.

## API Comparison with SRT

This library follows the same patterns as [sportsball-ai/av-rs](https://github.com/sportsball-ai/av-rs/tree/main/srt) SRT bindings for API consistency:

| Feature | SRT | RIST |
|---------|-----|------|
| Direction | Bidirectional (`AsyncStream`) | Unidirectional (`AsyncSender` / `AsyncReceiver`) |
| AsyncRead | `AsyncStream` | `AsyncReceiver` |
| AsyncWrite | `AsyncStream` | `AsyncSender` |
| Stats | `raw_stats()` | `raw_stats()` |
| Options | `ConnectOptions` / `ListenerOptions` | `SenderOptions` / `ReceiverOptions` |
| Connect | `Connect` future | `Connect` future |

## Requirements

- librist 0.2.20 or later (`pkg-config` must find it)
- Rust 1.74+

## License

MIT
