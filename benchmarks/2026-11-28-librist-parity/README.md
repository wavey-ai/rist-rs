# Local profile comparisons with librist 0.2.20

On 28 November 2026, the native Rust transport delivered all 768 expected
frames across four measured cases. Librist delivered 758 frames across its
four cases. Both implementations delivered approximately 25.263 or
166.958 Mbit/s of benchmark payload, depending on the clip.

## Results

Each measured case ran for 8 seconds and expected 192 frames. The rate is
application payload bytes received, including harness framing, divided by
the send interval. P99 is frame completion latency for complete frames.
RSS is the whole process peak from Linux `getrusage`, in MiB. The sender
loads the source clip in memory and retains it during the run.

| Clip | Random loss | Transport | Received Mbit/s | Frame p99 ms | Frames lost | Data units missing | TX peak RSS MiB | RX peak RSS MiB |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2160p25 | 1% | rist-rs | 25.263 | 50.56 | 0 | 0 | 130.8 | 8.8 |
| 2160p25 | 1% | librist | 25.263 | 136.79 | 0 | 0 | 132.1 | 11.7 |
| 2160p25 | 5% | rist-rs | 25.263 | 88.31 | 0 | 0 | 130.8 | 8.7 |
| 2160p25 | 5% | librist | 25.262 | 136.74 | 1 | 1 | 131.8 | 11.4 |
| 2160p160 | 1% | rist-rs | 166.958 | 86.38 | 0 | 0 | 829.6 | 11.0 |
| 2160p160 | 1% | librist | 166.958 | 146.65 | 0 | 0 | 830.6 | 16.0 |
| 2160p160 | 5% | rist-rs | 166.958 | 92.54 | 0 | 0 | 829.5 | 11.6 |
| 2160p160 | 5% | librist | 166.942 | 144.02 | 9 | 12 | 830.7 | 16.1 |

The eight data cases and both zero-loss sanity cases completed. Native Rust
used 0.030–0.084 sender cores and 0.010–0.038 receiver cores in the measured
cases. Librist used 0.036–0.103 sender cores and 0.030–0.088 receiver cores.
These figures divide each process's measured CPU seconds by the 8-second
send interval.

## Configuration and limits

Both transports ran unencrypted Main profile with one sender and one
receiver in isolated network namespaces on the existing Arch Linux dev box.
Linux netem set a 30 ms round trip and random loss. The harness pinned its
sender to CPU 12 and its sole receiver to CPU 13. Both configurations used
120 ms for recovery or ordered delivery. The Rust adapter delivers
in-order packets immediately and waits on gaps according to its ordered
delivery deadline. Librist uses a fixed 120 ms playout buffer. The p99
figures reflect those delivery policies.

The result covers two offered rates, one RTT, and one run per condition.
Capacity ceilings, long-run memory growth, encryption, other profiles,
multicast, and multipath need separate measurement. The dev box was already
running and the incremental lab cost was **$0**.

## Constant-bitrate output spacing

A native Rust Main sender fed each receiver four 1,316-byte packets every
12 ms on loopback. Both receivers used a 120 ms recovery setting and an
8 ms maximum output jitter setting. The probe ran each receiver with
pacing on and off, three times per mode. Each repetition warmed up for
200 bursts and then measured 200 bursts. All modes delivered all 2,400
measured packets across their three repetitions.

| Receiver | CBR | Intra-burst gap p50 ms | Intra-burst gap p95 ms | Intra-burst gaps below 1 ms |
| --- | --- | ---: | ---: | ---: |
| rist-rs | Off | 0.002 | 0.113 | 100% |
| rist-rs | On | 2.993 | 3.069 | 0% |
| librist | Off | <0.001 | 0.001 | 100% |
| librist | On | 2.994 | 3.107 | 0% |

The nominal gap was 3 ms. The table pools the 1,800 intervals between
consecutive packets within a burst per mode. It measures application
delivery on one host with clear Main media and zero injected loss.
The two receivers use their respective delivery policies above.

The archive `~/needletail-data/rist-parity-20261128-cbr.RghazR/` holds the
per-packet send and delivery times, summaries, build logs, the probe
`cbr-spacing.rs`, and the `run.sh` runner. Its manifest identifies the
workspace snapshot and librist build. To build the probe with the pinned
librist installation, place it at `rist-interop-tests/examples/cbr-spacing.rs`
in that snapshot.

```sh
cargo run --release --locked -p rist-interop-tests --example cbr-spacing -- rust-on
```

## Simple and native Advanced

A separate IPv4 probe sent 2,375 synthetic 1,316-byte payloads per second
through a veth pair between Linux network namespaces. Netem applied 15 ms
delay and 1% random loss in each direction. Both engines used a 120 ms
buffer setting, a 15 ms minimum RTT, and a 15 ms reorder setting. Each case
used clear media with compression disabled, a 3-second warmup, and a
4-second measurement. The Rust ordered receiver released in-order media on
arrival and waited for gaps. Librist held media in its playout buffer.

| Profile | Transport | Received Mbit/s | Packet p99 ms | Missing packets | TX peak RSS MiB | RX peak RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Simple | rist-rs | 25.004 | 49.45 | 0 | 9.0 | 4.1 |
| Simple | librist | 25.004 | 135.82 | 0 | 8.3 | 6.8 |
| Advanced | rist-rs | 25.004 | 49.14 | 0 | 9.0 | 4.1 |
| Advanced | librist | 25.004 | 135.79 | 0 | 8.5 | 6.7 |

Each receiver delivered all 9,500 measured packets. Wire observations matched
every Advanced packet ID to a native Baseline.Direct datagram and recorded
104 marked recovery datagrams at the Rust receiver and 97 at the librist
receiver. Peak RSS is the Linux process high-water mark for separate sender
and receiver processes. These four single runs characterize packet latency
and delivery for one offered rate and one loss condition.

The archive `~/needletail-data/rist-parity-20261128-profiles-final.XwIonm/`
holds the probe source and runner, application and wire timestamps, netem
counters, results, and source identifiers. The probe used the source from
Linux run `run.GpPls2` and the pinned librist build below. Four earlier runs are
preserved at `~/needletail-data/rist-parity-20261128-profiles.y0DG53/`.

## IPv4 group recovery and source filtering

Separate Linux namespaces put the receiver and two sender addresses on
an isolated veth bridge. Clients selected either Main or Advanced and
sent 96 tagged 188-byte clear payloads. In each ASM and matching-source
SSM loss case, a bridge rule dropped only the original for tag 50. Its
counter recorded one drop. All eight cases delivered 96 distinct IDs.
Captures showed the receiver's NACK reaching the sender by unicast and a
single marked repair returning on the subscribed multicast group. Both
configured profiles used Main GRE for all observed group media and repairs.

| Profile | Address policy | Distinct IDs delivered by rist-rs | Distinct IDs delivered by librist |
| --- | --- | ---: | ---: |
| Main | ASM with one original dropped | 96 | 96 |
| Main | Matching-source SSM with one original dropped | 96 | 96 |
| Main | Sender excluded by configured SSM filter | 0 | 96 |
| Main | Same excluded sender and group, source filter omitted | 96 | 96 |
| Advanced | ASM with one original dropped | 96 | 96 |
| Advanced | Matching-source SSM with one original dropped | 96 | 96 |
| Advanced | Sender excluded by configured SSM filter | 0 | 96 |
| Advanced | Same excluded sender and group, source filter omitted | 96 | 96 |

The excluded sender's 96 originals reached the receiver interface in
each cell. The native SSM receivers installed the expected source in the
Linux kernel include table. Pinned librist 0.2.20's URL parser populated
the requested source. Its listener joined using a peer-owned source field
that was empty at socket creation. The C log showed the ASM join path, and
its kernel source table was empty.

The Main and Advanced manifests identify the exact Rust source from Linux
run `run.qmjuvl` and the pinned C source and binary. Sources, capture rows,
join state, nftables rules and counters, and endpoint logs are archived in
`~/needletail-data/rist-parity-20261129-multicast-recovery.xcthb7/`
and `~/needletail-data/rist-parity-20261129-advanced-group-recovery.UetW3P/`.
These are clear IPv4 group recovery cases on one local link. Incremental
lab cost was $0.

## Sustained media with AES-128

The sustained probe sent 71,250 tagged, 1,316-byte MPEG-TS-sized payloads
over 30 seconds after a 3-second warmup. It used one IPv4 veth pair, 15 ms
netem delay and seeded 1% random loss in each direction, 120 ms buffering,
15 ms minimum RTT, and a 15 ms reorder setting. Main and native Advanced
used AES-128 with a fixed test passphrase. Simple used clear RTP. Compression
was disabled. The Rust ordered receiver released in-order packets on arrival
and waited for gaps. Librist used its playout buffer.

| Profile | Transport | Received Mbit/s | Packet p99 ms | Missing at delivery | Repaired / missing originals | Repair p99 ms | TX / RX peak RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Simple clear | rist-rs | 25.004 | 52.72 | 0 | 766 / 766 | 84.96 | 9.0 / 5.3 |
| Simple clear | librist | 25.004 | 135.62 | 0 | 762 / 762 | 95.90 | 12.2 / 8.5 |
| Main AES-128 | rist-rs | 25.004 | 48.94 | 0 | 763 / 763 | 64.19 | 9.1 / 5.3 |
| Main AES-128 | librist | 25.004 | 135.58 | 0 | 770 / 770 | 95.68 | 8.8 / 8.5 |
| Advanced AES-128 | rist-rs before fix | 24.953 | 133.27 | 145 | 620 / 765 | 85.37 | 9.3 / 5.6 |
| Advanced AES-128 | librist | 25.004 | 135.53 | 0 | 764 / 764 | 95.91 | 9.1 / 8.4 |
| Advanced AES-128 | rist-rs after fix | 25.004 | 48.92 | 0 | 768 / 768 | 62.71 | 9.3 / 5.3 |

Wire observations captured receiver ingress after netem. The decoder checked
the format and decrypted the tagged prefixes of every observed Main and
Advanced media packet. All timed Advanced packets used native Direct. The
packet sockets reported zero capture drops. A marked repair counts as
recovered when the original is absent at ingress and the receiver delivers
its application ID. Repair p99 measures sender write to first marked repair
at ingress among those recovered IDs. Simple and Main each crossed a 16-bit
RTP sequence wrap. Before the fix, the Rust Advanced receiver built native
NACKs from a 16-bit RTCP representation. All 145 originals missing at or
above sequence 65,536 remained undelivered. After the scheduler began
emitting full-width native NACKs, the same-rate rerun with the same netem
seeds recovered all 146 originals missing at or above that boundary.

The raw runs are under
`~/needletail-data/rist-parity-20261128-sustained-crypto.1Ny5Vl/`. The manifest
identifies the Rust source archive used in the Linux integration run below,
the pinned C shared library, and the exact probe inputs. The archive retains
per-packet sender and receiver times, raw ingress prefixes, wire classifications,
and netem statistics. These single runs cover one offered rate, one impairment
setting, and one key size. The incremental lab cost was $0.

The fixed Advanced rerun archive is
`~/needletail-data/rist-parity-20261128-sustained-advanced-fix.qXplqd/`.
Its Rust source archive SHA-256 is
`ed8d08825e322bc6146258de8519c9b62591445787f46acb9f8e41adab31708e`.

## Main AES-128 bonded failover

One weighted sender and one bonded receiver used two independent IPv4
bridges and shared one Main flow. Both senders used weights 1 and 1 and
sent 71,250 tagged 1,316-byte payloads over 30 seconds after a 3-second
warmup. Each direction on each leg began with 15 ms delay and seeded 1%
loss. Ten seconds into the measurement, the test blackholed both directions
on the primary leg for five seconds. The sibling kept its original settings.
The buffer and session timeout were configured to 120 and 1,000 ms,
respectively. Before the cut, both senders split original media evenly.

| Transport | Received Mbit/s | Packet p99 ms | Missing at delivery | Repaired / missing originals | Repair p99 ms | TX / RX peak RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| rist-rs | 24.903 | 121.29 | 287 | 709 / 996 | 87.50 | 15.1 / 5.7 |
| librist | 24.936 | 137.59 | 193 | 906 / 1,099 | 130.52 | 9.0 / 8.5 |

| Transport | Last primary original after cut | First primary original after restore | Primary originals recovered via sibling during the cut | Outgoing primary control after last original until restore |
| --- | ---: | ---: | ---: | ---: |
| rist-rs | 254 ms | 64 ms | 32 / 302 | 96 |
| librist | 346 ms | 347 ms | 225 / 411 | 52 |

The Rust sender reported the primary stalled in the first sample at 258 ms
after the cut. The sibling continued carrying originals throughout the outage.
Rust attempted sibling retries for 32 of the primary originals lost during
the cut. Librist attempted them for 296. Both restored weighted media after
the leg returned, with no application losses among payloads sent after
restoration. The measured route change came from a bidirectional blackhole.

Sender egress captures preceded netem and receiver ingress captures followed
it. They verified encrypted Main for every captured measured datagram and
reported zero packet-socket drops. Repair p99 measures sender write to
first marked retry at ingress for recovered IDs. Application p99 reflects
the respective ordered delivery and playout policies above. These two runs
cover one topology, one offered rate, and one outage per engine.

Source SHA-256 `620c1ef626b88c0e42fbc71f3fce9fca9c257e9213b261bbf7cf6cffb22a4029`
matches the Linux SRP restart fix snapshot below. Raw sender and receiver
timestamps, four wire records per case, qdisc events, and the route audit
are under `~/needletail-data/rist-parity-20261128-bond-failover.1t13AN/`.
Incremental lab cost was $0.

A separate repeat decoded reverse AES-128 GRE control at receiver egress
and sender ingress. For primary originals lost during the cut, Rust sent
the first NACK on that leg for 121 of 306 IDs. Librist did so for 120 of
411. In all 241 cases, the primary had produced no original at receiver
ingress for at least 60 ms while a sibling original had arrived within
30 ms. No matching request arrived on the blackholed leg. After any repeated
requests, the sibling delivered a NACK to the sender within 120 ms of the
original write for 278 Rust IDs and 369 librist IDs. The applications
received 256 and 368 of the missing primary originals, respectively.
All eight reverse-control decoders and capture sockets reported zero errors
or drops.

Both pairs used the same endpoint executable and netem schedules. The
second capture added hex encoding of reverse controls on the dedicated
capture CPUs. The sender's p99 schedule lateness fell from 0.883 to 0.249 ms
for Rust and 2.409 to 0.246 ms for librist. Delivered counts also varied by
run. The performance table describes the first pair, and the reverse-route
evidence describes the traced pair. Raw control captures, per-ID traces,
and decoder source are under
`~/needletail-data/rist-parity-20261128-bond-nacks.NZxpKC/`.

The cadence-aware recovery route used the same traced setup and a fresh
paired librist run. Rust sent 319 of 331 first requests over the active
sibling. The remaining 12 also reached the sender through the sibling
before the 120 ms target. All 331 primary originals lost during the cut
were repaired through that leg and delivered. The pinned-C result varied
across the paired repeats.

| Transport | Received Mbit/s | Packet p99 ms | Missing at delivery | Repaired / missing originals | Cut-primary repairs via sibling | Repair p99 ms | TX / RX peak RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| rist-rs with cadence-aware routing | 25.004 | 63.08 | 0 | 1,020 / 1,020 | 331 / 331 | 90.46 | 15.1 / 5.8 |
| librist | 24.923 | 135.70 | 230 | 864 / 1,094 | 193 / 406 | 130.03 | 8.9 / 8.5 |

The paired follow-up source SHA-256 is
`432dc9a9db8def46c94af0e379acb6f9c4bffacb486002c47140f1ee16042ff3`.
All captures and reverse-control decoders reported zero drops or errors.
The source, configuration, and raw results are under
`~/needletail-data/rist-parity-20261128-bond-nack-fix.KCj12F/`.

## Source and raw evidence

The raw archive is `~/needletail-data/rist-parity-20261128-local/` on the dev
box. It retains `manifest.json`, the matrix and invocation, the per-case
summaries, frame data, network and CPU samples, build logs, and the verified
Rust source snapshot.

| Input | Identity |
| --- | --- |
| Rust baseline | `7fb6a17d4aaeea1880ea4d64d06ef46de5297ee7` with the measured worktree edits |
| Rust harness build identifier | `7fb6a17d4aae-dirty-c8d8d9c4fb` |
| Rust source-file list SHA-256 | `91088b161217c36064401a5a93f09f7a39ec12e0a53fc611a36862ce9598a8c8` |
| Rust source archive SHA-256 | `80b9221daa52b9bed083396185b84638fffc0c41ad489c3b980017cfe42d614a` |
| librist | `4f45ef8f78983892d52ccd52d9f675435b23738f` |
| Transport benchmark harness | `2efcdee8f686529d9254610b2ae190e562b5cdb0` |
| Case matrix SHA-256 | `e57b43d796fe78d5b51feeff38e123b0558077613477462e57c89ccf0a3b6587` |

The pinned Linux interoperability, CBR, and Simple/Advanced probes used the
shared library archived with its source and Meson settings under
`~/needletail-data/rist-parity-20261128-pinned-librist.rBIxU3/`.

## Linux integration snapshot

The all-feature workspace run against the pinned librist build reported 496
passing results, including two doctests and 43 interop results, with three
ignored tests. All-target check, formatting, strict Clippy, and strict
rustdoc passed. The interoperability binary's opt-in wrong-key stress test
ran separately on the preceding integration snapshot. All 500 librist
sessions sent encrypted traffic and the Rust receiver delivered zero
payloads. That workload is under
`~/needletail-data/rist-parity-20261128-linux/run.NOGOCH/`.

The source archive SHA-256 is
`a7b729e3c33ab229c210c4e537de2a0cb54db954ee1e1a8e2380ba48e0bf45d5`.
The source, manifests, and test logs are under
`~/needletail-data/rist-parity-20261128-linux/run.GpPls2/`.

macOS reported 490 passing runtime tests, two passing doctests, and three ignored tests. Strict Clippy, the Rust 1.74 check, and the separate 500-session wrong-key workload passed. Raw logs are under `~/needletail-data/rist-parity-20261128-macos.vJTf9U/`.

The follow-up Advanced integration snapshot reported 502 runtime passes
and two doctest passes, with three ignored and 45 reported pinned-C interop cases.
All-target check, formatting, strict Clippy, and strict rustdoc passed. The
opt-in stress workload was disabled for this invocation. The source archive
SHA-256 is `a80e423c764517725486d690a1cfd5db58e4edb4da5b04f333ceff750e0a8492`.
It precedes the two macOS Main SRP test-fixture changes that tolerate typed
clear-packet rejection during bootstrap. The logs, source, and manifest are
under `~/needletail-data/rist-parity-20261128-linux/run.ruYFKC/`.

The SRP restart fix snapshot reported 503 runtime passes, two doctest passes,
three ignored tests, and 45 pinned-C interop results on Linux. All-target
check, formatting, strict Clippy, and strict rustdoc passed. The opt-in stress
workload was disabled for this invocation. The source archive SHA-256 is
`620c1ef626b88c0e42fbc71f3fce9fca9c257e9213b261bbf7cf6cffb22a4029`. The
source and logs are under `~/needletail-data/rist-parity-20261128-linux/run.6GDdEz/`.

On that source, macOS reported 43 pinned-C interop passes and passed strict
Clippy and the Rust 1.74 check. An earlier full debug run had two timing-dependent
PSK test failures under high host load. Both passed separately in a release
build. Raw logs are under `~/needletail-data/rist-advanced-bond-macos.L7RB49/`.

The subsequent integration snapshot reported 520 runtime passes, two doctest
passes, and three ignored tests. The main pinned-C interop binary reported
46 passes, with the opt-in stress workload disabled. Separate pinned-C
integration binaries exercised adaptive buffers, Advanced splitting, and
multiple listeners. Formatting, all-target check, strict Clippy, and strict
rustdoc passed. The source archive SHA-256 is
`fcb9fb06700d6920e15634a830d42e63a2ea5147c04acf88a13587c9242e5f9d`.
Source, manifest, and logs are under
`~/needletail-data/rist-parity-20261128-linux/run.qmjuvl/`.

The RTC and RTP metadata integration snapshot reported 530 runtime passes,
two doctest passes, and three ignored tests. The main pinned-C interop
binary reported 46 passes, with the opt-in stress workload disabled.
All-target check, formatting, strict Clippy, and strict rustdoc passed.
The dedicated RTC timing rerun also passed. Source archive SHA-256
`a0639969916e6da936106443593745bb91f428728f45de8a2ce2c265787e566e`
and all logs are under `~/needletail-data/rist-parity-20261128-linux/run.VbPckI/`.

The native receive-block integration snapshot reported 552 runtime passes,
two doctest passes, and three ignored tests. The main pinned-C interop
binary reported 46 passes, with the opt-in stress workload disabled. The
separate `receive_block` binary passed its pinned-C Main field and rollover
test. All-target check, formatting, strict Clippy, and strict rustdoc passed.
Source archive SHA-256
`719d675ce81faad54bada857211a46b4182ba522afd14bc11a74b8675f792adc`
and all logs are under `~/needletail-data/rist-parity-20261128-linux/run.GdmEg7/`.

The receive-epoch integration snapshot reported 564 runtime passes, two
doctest passes, and three ignored tests. The main pinned-C interop binary
reported 46 passes, with the opt-in stress workload disabled. The native
regressions exercised same-tuple eviction and restart in Main and Advanced,
plus cursor retention until the last bonded leg retires. All-target check,
formatting, strict Clippy, and strict rustdoc passed. Source archive SHA-256
`b57fc95154e31a06d180fd3e652c78add1b9e1c69049365eadefbc8a9a864422`
and the five gate logs are under
`~/needletail-data/rist-parity-20261128-linux/run.jceeVW/`.

The flow-retirement and output-FIFO snapshot reported 576 runtime passes,
two doctest passes, and three ignored tests. The main pinned-C interop
binary reported 46 passes. Both receive-block interop tests passed. The
FIFO regression synchronized with librist's output callback and verified
that a four-slot ring retained the oldest three blocks, reported overflow,
and cleared the flag after a successful enqueue. All-target check,
formatting, strict Clippy, and strict rustdoc passed. Source archive
SHA-256 `325ee528ce8de5be0b73a4874e21e52398e84bcf5267ae4efd3ae18e9d8338a9`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.VVyEUa/`.

On macOS, all 18 native receive-block tests and all three Main and Advanced
expiry tests passed. The workspace all-feature, all-target build passed
with Rust 1.74. Logs are under
`~/needletail-data/rist-parity-20261129-macos.W7d2gf/`. The separate pinned-C
FIFO test and its source are under
`~/needletail-data/rist-parity-20261129-c-fifo-macos.wSJOli/`.

The retained Main sequence snapshot reported 589 runtime passes, two
doctest passes, and three ignored tests. All-target check, formatting,
strict Clippy, and strict rustdoc passed. A pinned librist sender sent
sequences `1094, 1095, 5, 6` with advancing RTP timestamps. Both the pinned
librist and native receivers reported flags `2, 0, 1, 0` on the same flow.
Native regressions also covered clear and AES-128 receive bonds, repairs
after the jump, and split halves arriving out of order. Source archive
SHA-256 `8067228ece421f481e25a32709863fc23c2e303d7a0282c011d49733d8e7d528`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.DHkMhg/`.

On macOS, 20 native receive-block tests, three Main rollback transport
tests, the ordered stream-isolation regression, and all four pinned-C
receive-block tests passed. The all-feature, all-target workspace build
also passed with Rust 1.74. Logs are under
`~/needletail-data/rist-parity-20261129-main-rollback-macos.GYBQge/`.

The retained Advanced Direct snapshot reported 599 runtime passes, two
doctest passes, and three ignored tests. All-target check, formatting,
strict Clippy, and strict rustdoc passed. Identical loopback packets with
Type 8 reports and two wire SSRCs held logical flow 42 in both librist and
native receive. A `95 → 0` restart reported flags `1, 0` on the next two
blocks. A `95 → 96` continuation reported flags `0, 0`. Native tests
also verified rollover, a repair on the new wire SSRC, capture-clock
scope, and receive-flow expiry. The standalone librist FIFO size setter
passed the existing FIFO overflow probe. Source archive SHA-256
`0d80b5a20038f87fddb9986cd66190b318a9098d3bdd75a0a4dfd3fc7affc094`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.70ePke/`.

The same source passed 21 native receive-block tests, 12 MIO receive tests,
six interop tests, and the all-feature, all-target Rust 1.74 build on
macOS. Logs are under
`~/needletail-data/rist-parity-20261129-advanced-alias-macos.7Zeg7V/`.

The late Type 8 snapshot reported 609 runtime passes, two doctest passes,
and three ignored tests. All-target check, formatting, strict Clippy, and
strict rustdoc passed. On the same wire fixture, pinned librist reported
the bare RTCP flow ID 42 before Type 8, and Rust reported the provisional
wire SSRC `0x12345678`. Both receivers requested the missing sequence 96
before and after the late report. The repair and held original 97 came out
in order as flow 42 with clear flags. Native tests also retained a queued
FIFO block, completed a pending split pair, protected a separate live
flow, and promoted at the configured tracker limit. Source archive
SHA-256 `09cdcfa55ce015db35e9764ba847aff37025b930f81368016f3ca59cc044ff03`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.9WiXJJ/`.

The same source passed 23 native receive-block tests, 15 MIO receive tests,
eight interop tests, and the all-feature, all-target Rust 1.74 build on
macOS. Logs are under
`~/needletail-data/rist-parity-20261129-late-type8-macos.hv5qFu/`.

The Simple realtime association snapshot reported 623 runtime passes, two
doctest passes, and three ignored tests. All-target check, formatting,
strict Clippy, and strict rustdoc passed. The paired probe delivered both
streams from independently bound, nonadjacent ports on the same address.
Pinned librist reported flow 42 for both streams. Native receive reported
flows 42 and 84 and matched each Sender Report's capture time. A stock
librist Simple sender also drove native realtime receive with automatic
pairing. Native tests verified both RTP and RTCP arrival orders, configured
callers, adjacent control taking precedence, a bonded repair on the learned
RTCP socket, and immediate revocation when inference became ambiguous.
Source archive SHA-256
`8c5c66bbab93325fa5d155377454a427f7d771c3692f0fdbb84f5a4e9422c880`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.VtISOn/`.

The same source passed 26 native receive-block tests, the RTC clock anchor
test, 26 Simple MIO unit tests, 12 Simple multipath tests, three interop
tests, and the all-feature, all-target Rust 1.74 build on macOS. Logs are
under `~/needletail-data/rist-parity-20261129-simple-rtc-macos.wXnif9/`.

The UDP/RTP bridge snapshot reported 638 runtime passes, two doctest passes,
and three ignored tests. All-target check, formatting, strict Clippy, and
strict rustdoc passed. Both Main CLI directions ran actual librist and
native executables on loopback. Each delivered the original payload on
stream 4500, with RTP sequence 41, timestamp 90000, and payload type 98.
Pinned reference tests also verified timestamp flooring, the zero timestamp
sentinel, and both preserved and regenerated RTP sequences. The native CLI
test covered UDP and RTP payloads, virtual-port filtering, sequence rollover,
and RTP headers with CSRC entries, extensions, and padding. Source archive
SHA-256 `f97399351ac6f06112d9f37443eb3daf4744c45682a9c136b757e3d73f068713`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.x60sYv/`.

The same source passed 11 tools unit tests, the native CLI loopback test,
all four pinned adapter interop tests, and the all-feature, all-target Rust
1.74 build on macOS. Logs and the three CLI executable hashes are under
`~/needletail-data/rist-parity-20261129-udp-bridge-macos.VVQXkv/`.

The multi-input bridge snapshot reported 646 runtime passes, two doctest
passes, and three ignored tests. All-target check, formatting, strict Clippy,
and strict rustdoc passed. In the paired Main loopback tests, both the pinned
C sender and the native sender lost an original from input 4500 before
sending from input 4600. The C receiver requested the missing sequence,
received a marked repair with source port 4500, and delivered both payloads
on their assigned outputs. The shared destination stayed at 4500. The native
CLI tests also covered separate caller flows and receiver feedback to a
shared listener. Source archive SHA-256
`2ba2613770ac73b002cda2a285203ecbcac0619359cfa30b4e32f7a7b85b0785`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.fSuMON/`.

The same snapshot passed the two bridge CLI tests, six pinned adapter tests,
and all-feature, all-target Rust 1.74 check on macOS. Logs and executable
hashes are under
`~/needletail-data/rist-parity-20261129-multi-input-macos.Yaodv7/`.
A separate clear native Advanced Direct loopback captured sequences 2 and 3
with the same wire SSRC, inner source IDs 3500 and 3600, and outer destination
3500. The expected RTP outputs received both payloads and wire sequences.
The probe and logs are under
`~/needletail-data/rist-parity-20261129-advanced-shared-ingress-macos.f6Zqka/`.

The RIST peer-list snapshot passed 658 runtime tests and two doctests on
Linux, with three ignored tests. All-target check, formatting, strict Clippy,
and strict rustdoc passed. With two distinct AES-128 keys, the pinned C and
native senders each replicated RTP sequences 41 and 42 on one SSRC to the
peer port pairs `32769:4500` and `32770:4600`. A pinned C sender connected to
both passive native CLI listeners before sending three marked RTP packets.
The receiver delivered sequences 91 through 93 exactly once. Native tests
also verified that the higher-priority listener sent the NACK and that
Simple, Main, and Advanced sender peers emitted their configured CNAMEs.
Source archive SHA-256
`59ee92150e86a7c7f5446808b9947be768bae546ce8ee57f5a0f742e512743a1`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.NVmDCc/`.

The same snapshot passed nine native CLI and nine pinned adapter cases on
macOS, plus the all-feature, all-target Rust 1.74 check. The compiled tool
hashes and logs are under
`~/needletail-data/rist-parity-20261129-peer-list-macos.gyiEtX/`.

The active receive-bond snapshot passed 670 runtime tests and two doctests
on Linux, with three ignored tests. All-target check, formatting, strict
Clippy, and strict rustdoc passed. A pinned librist 0.2.20 sender replicated
one Main flow over two independently keyed AES-128 paths. The native and
pinned C receivers each connected both paths in the all-caller and mixed
cases and delivered RTP sequences 101 through 103 once. Native callers
used the requested local ports. The pinned C CLI used distinct ephemeral
ports in those cells.

The native wire tests covered a Simple caller's initial RTCP, matching
RTP and RTCP source filters, recovery through the preferred leg, independent
SRP startup retries, 32-bit Advanced NACKs, and stable Advanced source IDs
across rejoin. They also verified that Advanced single and multipath senders
wrap their legacy RTCP echo replies in Type 8 after negotiation. Source
archive SHA-256
`d1147b665b88021d2b4790f1cc01e61232ae4705739928d85a0c5ff646291c95`
and Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.jRjXxB/`.

The same snapshot passed 11 native CLI, 11 pinned adapter, and 20 native
wire cases on macOS, plus the all-feature, all-target Rust 1.74 check.
The tool hashes and logs are under
`~/needletail-data/rist-parity-20261129-active-receive-macos.2U25NO/`.

The path timing snapshot passed 681 runtime tests and two doctests on
Linux, with three ignored tests. All-target check, formatting, strict
Clippy, and strict rustdoc passed. The paired Main fixture sent a single
flow in Source, Arrival, Source order across two configured listeners.
Both receivers used the intended timestamp domain per path. Pinned C
used a monotonic arrival timestamp and Rust used its wall-anchored
arrival clock. The fixture verifies timestamp selection and continuity.

The pinned Advanced fixture verified a provisional logical ID before
Type 8 and repairs on both sides of confirmation. Native fixtures
covered conflicting evidence, source and arrival deadlines across all
three profiles, and 199-hole bonded NACK groups across sequence wrap.
The exact Linux source archive SHA-256 is
`705e9e0eada8d632d75cf173c5afee14dc0363cb765d00b671ebc9426025c396`.
All-gate and focused interop logs are under
`~/needletail-data/rist-parity-20261128-linux/run.OYpkMD/`.

The same snapshot passed 10 playout tests, 11 native CLI tests, and 17
focused interop cases on macOS. The all-feature, all-target Rust 1.74
check passed. Logs and binary hashes are under
`~/needletail-data/rist-parity-20261129-path-timing-macos.e2QR5T/`.

The shared receive clock and framing snapshot passed 687 runtime tests
and two doctests on Linux, with three ignored tests. All-target check,
formatting, strict Clippy, and strict rustdoc passed. Focused runs passed
all four Main mixed timing, six Advanced restart, and 11 adapter cases.
The Linux source archive SHA-256 is
`aee64a1662dc16401a04043e35139387fd029936f5365690da7611ad7348dbdd`.
All-gate and focused logs are under
`~/needletail-data/rist-parity-20261128-linux/run.reSqvD/`.

The paired Main timing fixture observed the same monotonic arrival epoch
in Rust and pinned C on Linux and macOS. Both receivers waited for a
sender report on the RTC path when it admitted the flow first, then
released media from its Source sibling. The Advanced fixture exercised
Main-to-Direct and Direct-to-Main changes on a sole contributing path.
The mixed-framing fixture verified that each framing requested and
accepted repairs on its own route. On macOS, 10 playout, 11 native CLI,
42 focused wire, and 21 interop cases passed, along with the all-feature,
all-target Rust 1.74 check. Logs and hashes are under
`~/needletail-data/rist-parity-20261129-rtc-buffer-macos.U0bY9n/`.

Two release runs of this snapshot delivered all 9,500 packets each on
the impaired Main bond. The pinned C sender observed both configured
receiver CNAMEs through surviving-path repair and preferred-path
rejoin. Logs, packet records, and binary hashes are under
`~/needletail-data/rist-parity-20261129-bond-cname.YBvhCs/`.

The paired Advanced mixed-clock fixture passed on macOS with a 240 ms
buffer and 125 ms of simulated capture age. In the settled run, Source-first
playout took 241.538 ms in Rust and 245.122 ms in librist. Both RTC-first
receivers gated media on a sender report from the realtime path. After the
report, Rust released in 116.027 ms and pinned librist in 0.108 ms. Rust
uses the reconstructed capture time plus the configured buffer for this
deadline. Logs and hashes are under
`~/needletail-data/rist-parity-20261129-advanced-mixed-rtc.WhpjrB/`.

The paired Simple fixture gave two listener pairs the same SSRC. Pinned
librist marked the first block on each pair as a separate buffer start.
Both exposed the same RTP timestamp phase for the test media. The native
typed bond shared ordering and repair state, with the realtime path
waiting for its own control association. The low-level path configuration
also passed with no receiver-wide playout setting. Logs and the transport
fixture repeats are under
`~/needletail-data/rist-parity-20261129-simple-mixed-clock.4GNXeP/`.

The final mixed-clock and buffer snapshot passed 695 runtime tests and
two doctests on Linux, with three ignored tests. Workspace all-target
check, formatting, strict Clippy, and strict rustdoc passed. The primary
pinned-librist suite passed all 46 cases. The Linux source archive
SHA-256 is
`32135ac3679c5d3a583647d5f8b0fb3784a27e675d6dd1748e42e5b8442120b1`.
The first run of this exact source hit a local bind conflict before a
CLI sender reached readiness. The failure is archived in `run.HLdS6r`.
All five checks passed on the same-source rerun in `run.vc3Rkl`. Both
archives are under `~/needletail-data/rist-parity-20261128-linux/`.
A separate 100-repeat bridge probe passed 99 times. One run received an
unexpected non-RTP datagram on an output socket. The bind conflict did
not recur. Raw logs are under
`~/needletail-data/rist-parity-20261129-cli-bind-repeat.oqLphc/`.

On macOS, 287 core, 14 Simple transport, 26 receive-block, and 21 focused
interop cases passed, along with the all-feature, all-target Rust 1.74
check. Follow-up Simple receive-order fixture repeats passed ten times.
Logs and hashes are under
`~/needletail-data/rist-parity-20261129-mixed-clock-playout-macos.c1sM7P/`
and `~/needletail-data/rist-parity-20261129-simple-fixtures-macos.ot1tVN/`.

## Pinned librist transport baselines

- A pinned C Advanced Direct sender and a native Rust RTC receiver used a
  350 ms configured buffer and a UDP relay that added 160 ms to each Direct
  original. Relative to the wrapped sender-report deadline, maximum absolute
  errors among three measured packets per mode were 0.518 ms clear and
  0.499 ms AES-128 on Linux, and 1.298 ms clear and 0.937 ms AES-128 on macOS.
  The test source matches across the archived runs. The Linux run above
  includes the individual errors in `advanced-rtc-timing.log`. The macOS
  source and log are under `~/needletail-data/rist-advanced-rtc-macos.ou33C1/`.
- Pinned C Simple and Main emitted automatic RTP sequence 2, explicit 7,
  then automatic 3, and used the explicit RTP timestamp 2,521,111,807.
  Native tests covered explicit sequences across rollover, recovery of a
  supplied sequence, explicit metadata on both paths, split rejection,
  and the independent local RTCP clock. Probe source and logs are under
  `~/needletail-data/rist-parity-20261129-rtp-metadata.DQxWYY/`.
- Pinned C receive blocks for Main and Advanced Direct kept two overlapping
  SSRCs in separate flows. Both first blocks carried flow-buffer-start
  flag `2`. Repaired sequence 160 carried flag `0`, and sequence 181
  carried discontinuity flag `1` after unrecoverable sequence 180. The
  Simple overlap case delivered a single sequence stream mixing both
  inputs and reported physical UDP ports in its port fields.
- Six standalone pinned C Simple callers used nonconsecutive RTP and RTCP
  source-port pairs while sending to consecutive destination ports. Two
  RTP source ports were even. The wire capture and source are under
  `~/needletail-data/rist-rs-simple-source-pairs-20261129/rist-simple-source-pairs.zwf_wj7j/`.
- In pinned C pair mode, all three profiles returned a 376-byte block
  with half the even wire sequence for 223 of 224 records. Main and
  Advanced used the even half's ports. A recovered even half kept the
  retransmission's destination port `1968`, compared with `4456` in the
  original. When the odd half of record 180 was lost, the even half
  arrived alone as raw sequence `360` and the next merged block carried
  discontinuity flag `1`.
- With a 250 ms buffer in both pinned C Advanced Direct timing trials,
  median application read delay was 251.108 ms in source mode and 0.074 ms
  in RTC mode.
  Across 96 measured blocks in each mode, receive-block timestamps
  tracked the submitted media cadence within 0.022 µs after aligning
  the first timestamp. The three receive-block findings use archived C
  endpoint source, API rows, wire captures, and an independent audit at
  `~/needletail-data/rist-parity-20261129-receive-blocks.XDNizv/`.
- A macOS loopback probe sent Advanced Direct packets with absent
  and explicit Flow ID extensions into pinned librist. A caller reported
  implicit source port 32769 and a single listener's first child reported
  32770. With two listeners configured before discovery, their first children
  reported `(32771, 17000)` and `(32772, 17001)` for the two configured
  destinations. Explicit all-zero Flow IDs reported `(0, 0)`.
  Probe source, logs, and build manifest are under
  `~/needletail-data/rist-parity-20261129-advanced-direct-virtual-ports.B7RCdF/`.
- A fixed UDP relay kept the receiver's tuple unchanged across independent
  C sender processes. Main reset from wire sequence 1095 to 5 on the same
  SSRC. Advanced Direct reset from 95 to 0 with a fresh wire SSRC while
  the C receiver reported the same logical flow. At about 575 ms of
  media silence, C retained the same peer and emitted discontinuity flag
  `1`. At about 1,625 ms, the peer had timed out and changed while the
  flow state was retained, so the reset still emitted flag `1`. The Main
  continuation control at the latter interval emitted flag `0`.
- Pinned C separately retained the flow for at least 2,000 ms even with
  a 650 ms configured peer timeout. After about 3,225 ms of media silence,
  logs showed flow deletion and both profiles emitted buffer-start flag
  `2` on the first restarted block. All eight C cases delivered 96 of 96
  restarted blocks and repaired the single discarded original for tag
  40. Earlier and post-expiry runs are archived in
  `~/needletail-data/rist-parity-20261129-pinned-restart-relay.qMLuLm/`
  and `~/needletail-data/rist-parity-20261129-c-flow-retention.Yp0iwk/`.
- Against the same Main relay setup, the earlier native source from
  `run.GdmEg7` logged explicit peer eviction at both idle intervals and
  captured all 96 restarted IDs at receiver ingress, including the marked
  repair for tag 40. Each ordered receiver returned zero restarted
  blocks. The historical witnesses are under
  `~/needletail-data/rist-parity-20261129-rust-restart-before.7K6RI0/`
  and `~/needletail-data/rist-parity-20261129-rust-restart-before-retention.6b7X9u/`.
- On Linux, a pinned C Main sender's AES-128 offer lowered the native Rust
  listener's effective buffer within its configured 80–350 ms bounds. The
  ordered output used that buffer. On macOS, pinned C receivers with the same
  interval reported 140 ms in eight Rust sender cases covering Main and
  Advanced, caller and listener roles, and clear and AES-128 media. The Rust
  senders advertised 140 ms from a 130 ms configured recovery buffer and a
  5 ms minimum RTT. All eight cases delivered media and the Advanced cases
  emitted Direct media. Probe source and logs are under
  `~/needletail-data/rist-parity-20261129-automatic-buffer-offer.GME5uN/`.
- On macOS, pinned librist retransmitted EAPOL START after 500 ms during
  in-flight SRP. The Rust authenticator formerly rotated the request ID and
  rejected the valid outstanding proof. With progress-aware handling, both
  affected Main interoperability cases passed and a second trace showed the
  original requests completing. EAP headers and the trace manifest are in
  `~/needletail-data/rist-srp-startup-20261128/rist-srp-eap-trace.JdPLyT/`.
- A pinned librist publisher and subscriber passed through the native Main
  reflector with separate SRP credentials and a shared AES-128 media key.
  A native test requires a reconnecting subscriber to prove that key from
  its new address. The focused runs are in
  `~/needletail-data/rist-parity-20261128-reflector.y1RMRi/`.
- The macOS C-to-C Simple reverse-role probe failed with `EADDRINUSE`
  while creating a sender listener. Its Main control case passed.
  Source and logs are in `~/needletail-data/rist-parity-20261128-simple-reverse.WPnshU/`.
- The Linux Advanced multicast probe dropped media sequence 50. The clear
  receiver sent a unicast GRE NACK and the sender repaired sequence 50 on
  the group. AES-128 recovered the dropped packet through encrypted Main
  GRE. The same C build received from a source excluded by the configured
  SSM filter. Wire captures and logs are in
  `~/needletail-data/rist-parity-20261128-advanced-multicast.lP2mbn/`.
- With a 250 ms buffer, the C-to-C Advanced Direct timing probe measured
  median packet latency of 259.375 ms in source mode and 5.270 ms in RTC
  mode. Wire observations verified 230 Direct datagrams in each case.
  Source mode delivered 225 packets and RTC mode delivered 230. Probe code,
  captures and per-packet measurements are in
  `~/needletail-data/rist-parity-20261128-advanced-rtc.AF5mxB/`.

## Sustained Main receive bonds

One pinned librist Main sender duplicated a common flow over two weight-zero
paths with separate AES-128 keys. The receiver used either two active URLs
or one active and one passive URL. Both CLI receivers used source timing,
a fixed 150 ms buffer, a 10–50 ms RTT range, a 15 ms reorder setting, and
CBR output off. Each cell used two repeats with two seconds of warmup and
five seconds of measurement. A loopback generator sent 1,316-byte RTP
payloads at 2,375 or 9,500 packets per second. Ranges span the two repeats.

| Receive URLs | Delivered Mbit/s | Receiver | p50 ms | p99 ms | RX peak RSS MiB | RX CPU % of one core |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Two active | 25.004 | librist | 150.42 | 153.48–153.52 | 6.93–7.07 | 7.21–7.60 |
| Two active | 25.004 | rist-rs | 150.42 | 150.88–150.91 | 4.98–5.09 | 6.01–6.34 |
| Two active | 100.016 | librist | 150.06 | 153.44–153.48 | 8.90–8.97 | 27.03–27.45 |
| Two active | 100.016 | rist-rs | 150.17 | 150.84 | 7.79–7.82 | 19.22–19.41 |
| Active and passive | 25.004 | librist | 150.42 | 153.48–153.51 | 6.97–7.08 | 6.81 |
| Active and passive | 25.004 | rist-rs | 150.42 | 150.90–151.01 | 5.03–5.14 | 6.20–6.41 |
| Active and passive | 100.016 | librist | 150.06 | 153.46 | 8.83–8.92 | 26.40–29.05 |
| Active and passive | 100.016 | rist-rs | 150.16–150.27 | 150.88–150.92 | 7.79–7.81 | 18.43 |

Receivers delivered all 475,000 measured packet IDs across the 16 runs,
with zero duplicates and exact RTP sequences and payload types. The
sender reported steady traffic on both legs in every run. Latency spans
the ingress UDP send to the egress RTP receive using one host's monotonic
clock. CPU is process user plus system time during the measurement
interval, and RSS is the process high water mark. These results cover
healthy IPv4 loopback on one dedicated Linux development host at the two
offered rates. The 100 Mbit/s runs crossed one 16-bit sequence rollover.

The benchmark used the source from `run.jRjXxB` with SHA-256
`d1147b665b88021d2b4790f1cc01e61232ae4705739928d85a0c5ff646291c95`.
The release `rist-udp` binary SHA-256 was
`388c96c26d40ed3d4a31b91f8b7f1d9d6de29c540360c6320c89b6c6322fd545`.
The sender and reference receiver used librist 0.2.20 at
`4f45ef8f78983892d52ccd52d9f675435b23738f`. The probe, hashes, per-packet
timestamps, process samples, and logs are under
`~/needletail-data/rist-parity-20261129-sustained-active.Xjqf7X/`.

## Main receive bonds with an interrupted preferred path

One optimized librist Main sender split a common 25.004 Mbit/s flow across
two weight-one, independently keyed AES-128 paths. Each receiver used two
active URLs or one active and one passive URL. Both used source timing, a
150 ms buffer, 10–50 ms RTT settings, a 15 ms reorder setting, 50 ms
keepalives, a configured 500 ms session timeout, and CBR output off.

Two loopback forwarders applied 5–9 ms per-direction delay and discarded
every 97th sender-to-receiver datagram of at least 1,200 bytes during the
measurement. The preferred active path dropped all traffic in both
directions from 2.0 to 2.8 seconds. Each impaired case used two repeats at
2,375 packets per second after two seconds of warmup. Each measured six
seconds of 1,316-byte payloads and drained for 600 ms.

| Receive URLs | Receiver | Delivered Mbit/s | p50 ms | p99 ms | Missing of 14,250 | RX peak RSS MiB | RX CPU % of one core |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Two active | librist | 23.581–23.616 | 156.85–156.97 | 159.85–159.95 | 791–811 | 7.02–7.05 | 6.21–7.05 |
| Two active | rist-rs | 25.004 | 155.60–156.26 | 156.32–157.44 | 0 | 5.19–5.24 | 4.87–6.22 |
| Active and passive | librist | 23.583–23.586 | 156.62–156.67 | 159.80–159.83 | 808–810 | 6.99–7.00 | 6.33–7.22 |
| Active and passive | rist-rs | 25.004 | 156.56–156.95 | 157.67–158.16 | 0 | 5.17 | 5.33–5.54 |

All four matched healthy runs used immediate forwarding and delivered
every packet. Healthy p99 was 150.88–150.91 ms for rist-rs and
153.22–153.23 ms for librist. Duplicate delivery was zero across all 12
runs. During the outage, the preferred path
forwarded zero media-sized packets in every impaired repeat. The sender
reported 782–838 retries on the sibling with a Rust receiver across seven
complete 100 ms report intervals per cut. It reported zero with a C
receiver. The preferred path sent zero retries within those intervals
with either receiver. Port observations and peer IDs identified each
route. These counters measure sender transmissions, and the per-ID logs
measure delivery at the application.

Both engines delivered all IDs scheduled after restoration. The restored
path forwarded its first media-sized packet 31.51–39.83 ms after the cut
with a Rust receiver and 13.36–17.74 ms with a C receiver.
This comparison covers a single dedicated Linux development host, one
offered rate, and one fixed impairment policy. Loss ordinals vary with
the traffic seen by each path, including repairs.

The release Rust source archive from `run.OYpkMD` has SHA-256
`705e9e0eada8d632d75cf173c5afee14dc0363cb765d00b671ebc9426025c396`.
The release `rist-udp` SHA-256 was
`7557859fee9ef97973d3fb9755532d29e06c8ddf8dfe31d93877259ebef57d6d`.
The C tools used librist 0.2.20 at
`4f45ef8f78983892d52ccd52d9f675435b23738f`. The probe, exact hashes, per-ID
timings, path ledgers, sender retry counters, and process samples are under
`~/needletail-data/rist-parity-20261129-impaired-active.S6lJxX/`.

## Main playout during a negotiated buffer reduction

A clear Main source on Linux loopback sent 1,000 numbered 188-byte
packets, one every 8 ms. Both receivers started with a 560 ms midpoint
from a configured 120–1,000 ms range. The sender offered a 120 ms buffer
at 1.8 seconds. The receiver tools ran with source timing and CBR off.
The pending cohort contains packets sent in the 300 ms before each
engine's adjustment marker and delivered after that marker. For librist
the marker is the flow rescale log. For Rust it is the first negotiated
peer window advertisement.

| Receiver | Delivered | Before offer p50 ms | Settled p50 ms | Fastest pending ms |
| --- | ---: | ---: | ---: | ---: |
| librist 0.2.20 | 1,000 | 565.175 | 125.176 | 504.092 |
| Previous rist-rs | 1,000 | 561.157 | 121.156 | 561.142 |
| rist-rs with playout ramp | 1,000 | 561.161 | 121.166 | 499.170 |

Separate runs omitted one sequence near the start of the ramp. Both
tools delivered all 999 offered packets in each run. The first packet
after the gap kept its original deadline. Its latency was 560.126 and
565.223 ms in two librist repeats, and 561.186 ms in Rust. The fastest
other pending packet was 509.076 and 509.186 ms in librist and 499.170 ms
in Rust. The successor arrived before the first ramp step in each case.
These runs cover normal queue age and do not exercise librist's stale
packet release or drop thresholds.

The initial pair and pinned gap repeats are archived under
`~/needletail-data/rist-parity-20261129-pending-buffer.cBF3fR/` and
`~/needletail-data/rist-parity-20261129-pending-buffer-gap.ejVZv1/`.
The Rust ramp comparison used an intermediate release source archive
with SHA-256
`0c86690dfbf36bb7eaa34eb66982318f2f1df43f89792f656a0a57ec94038e23`.
Source, binaries, per-ID timestamps, feedback, and logs are under
`~/needletail-data/rist-parity-20261129-pending-ramp.IU04xu/`.

An optimized repeat from the first integration snapshot of these changes
delivered 1,000/1,000 in the continuous case, with a 499.217 ms fastest
pending packet. In the gap case it delivered 999/999 and the successor
waited 561.174 ms. The source archive SHA-256 was
`77436ed7f984c9ce32786a9b9672d3ab598860b9feb01e87d47c4f08e53054f9`.
The hashes and raw results are under
`~/needletail-data/rist-parity-20261129-pending-final.2a3Eee/`.

The repair-window regression uses the same 560-to-120 ms transition.
The receiver requested a missing sequence 250 ms into the ramp and accepted
its repair at 300 ms. After the window settled, a separate 150 ms old hole
expired. The peer could see the negotiated 120 ms target as soon as the
ramp started. All 288 core tests and strict core Clippy passed on macOS.
Logs and source-file hashes are under
`~/needletail-data/rist-parity-20261129-live-repair-window.U1KGRK/`.

## Configured sender UDP ports

An isolated Linux loopback probe forced the first automatic UDP bind in
each child bridge to claim a port planned for fixed ingress or a fixed
RIST source. It exercised Main and Advanced single sockets and both ends
of the adjacent Simple RTP/RTCP pair. The previous Rust build failed to
start all 14 children with `EADDRINUSE`. The updated build bound all
configured endpoints and started all 14. In two Main cases, one tagged
RTP input arrived with its sequence preserved at both independently
keyed receivers.

The updated optimized `rist-udp` SHA-256 is
`c40c7291420256b003e53f2b1170b881da790e47c2797887c97f88847f16f2d9`.
The source overlay SHA-256 is
`909f9f16cc4622f2ab4a3bbaca65c2c6a40d2123a7cef98f7401d7a801b83203`.
The overlay applies to the earlier `32135ac` integration snapshot. The
probe source, bind traces, process logs, and hashes are under
`~/needletail-data/rist-parity-20261129-deterministic-bind.16OAYJ/`.
The same overlay passed 11 bridge tests, 11 pinned adapter tests, 19
sender and allocation tests, and strict Clippy on macOS. Logs are under
`~/needletail-data/rist-parity-20261129-bridge-bind-macos.0YjaLF/`.

## Background receive and custom transport APIs

Native background receive requested and accepted a Simple repair without
application polling. Focused tests covered active Main startup, queued
foreign traffic, FIFO backlog and overflow, callback-only mode, shutdown,
and Unix notification on FIFO admission. The pinned comparison delivered
the same Main sequences through librist and native callbacks with FIFO
ring size one. The librist-backed FIFO reported remaining counts 2, 1,
and 0 as its three queued blocks were read.
The native receiver uses one worker for control and all callbacks. The
focused seven-test suite also passed on Rust 1.74. Logs are under
`~/needletail-data/rist-parity-20261129-background-receive.qiAmFG/`.

Pinned librist loopback exercised the Unix custom transport in both
directions. Tests covered flat send fallback, vectored UDP over IPv4 and
IPv6, receive callbacks, one transient backpressure error, callback
ownership through shutdown, and restoration of the default transport.
Targeted logs and source hashes are under
`~/needletail-data/rist-parity-20261129-custom-transport.hA67pU/` and
`~/needletail-data/rist-pinned-fifo-backlog-macos.bg86JS/`.

The integrated macOS snapshot passed 288 core tests, 35 native receiver
and transport tests, 17 pinned interop cases, and 11 native bridge
tests. The all-feature, all-target Rust 1.74 check passed. Source and
binary hashes are under
`~/needletail-data/rist-parity-20261129-receiver-apis-macos.f8FgdP/`.

The same source passed 706 runtime tests and two doctests on Linux, with
three ignored. The primary pinned suite passed all 46 cases. Workspace
all-target check, formatting, strict Clippy, and strict rustdoc passed.
Dedicated runs passed both custom transport cases, all seven native
background cases, one pinned callback-only comparison, and four pinned
receive-block cases. The Linux source archive SHA-256 is
`8475c70555925924556655325e344636abd0c40840a88b4314c34059522d6541`.
The Mac and Linux archives contained the same 158 source files by file
hash. Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.Z8wzUB/`.

## Queued packet age and repair expiry

Linux loopback used Main Source timing and a 200 ms recovery window.
An RTP timestamp advanced by 650 ms while the wire send cadence stayed
steady. A second probe used a 900 ms advance with a 400 ms window and a
sender offer that brought the target to 200 ms.

| Case | librist 0.2.20 | Previous Rust | Updated Rust |
| --- | ---: | ---: | ---: |
| Fixed window, normal contiguous delay | 203.20 ms | 200.27 ms | 200.49 ms |
| Fixed window, aged contiguous delay | 223.48 ms | 400.67 ms | 220.73 ms |
| Fixed window, aged head behind a gap | Dropped | Delivered | Dropped |
| Resizing window, aged contiguous delay | 442.06 ms | 801.03 ms | 440.50 ms |
| Resizing window, aged head behind a gap | Dropped | Delivered | Dropped |

Both updated Rust and pinned librist delivered the younger successor
after discarding an aged head. Under resize, the successor was released
approximately 761 ms and 795 ms after the stale-head ingress, respectively.
The previous Rust build delivered the aged head at about 801 ms and its
successor around 981 ms after head ingress. The receivers started changing
their live windows at different times.

With the fixed 200 ms window, pinned librist sent a request with the
hole aged 216 ms and reported its age expiry at 221 ms. Rust's last
observed request in that probe was 205.33 ms after gap ingress. The
deterministic Rust core test requests the hole at exactly 220 ms and
expires it on the next nanosecond. The C receiver can interpolate
the missing packet time, and its observed retry cadence differs from
Rust's. [Pinned receive implementation](https://github.com/eerimoq/librist/blob/v0.2.20/src/rist-common.c)

The Rust overlay SHA-256 is
`9523f816501dfa9c78df03439a585394b7bcce9a61f041b7fafa4fe379b1d3cc`
over the preceding `8475c705` snapshot. The optimized native binary
SHA-256 is
`8c275c08dd114b5b8067ab0561859131ea7cabff70b89ae7011e59e4f8bd84d8`.
Raw wire frames, stderr, commands, and the hash-verified manifest are
under `~/needletail-data/rist-parity-20261129-receive-age.698fug/`.

## Stale queue restart

The Linux loopback probe used Main Source timing, one logical flow, and
a fixed 200 ms recovery window. Both implementations discarded the old
media groups. The flags below come from the public read-block APIs.

| Media left waiting past twice the buffer | librist 0.2.20 | Native Rust |
| --- | --- | --- |
| 100 consecutive packets | Sequence 202, flags 0 | Sequence 202, flags 0 |
| 101 consecutive packets | Sequence 203, buffer start | Sequence 203, buffer start |
| 51 packets, a successful release, then 50 packets | Sequences 153 and 205, flags 0 | Sequences 153 and 205, flags 0 |
| 101 packets, then a current retry and three behind originals | Sequence 213, buffer start | Sequence 213, buffer start |

The retry did not start the waiting period. Both receivers took sequence
213 after a full buffer window had elapsed from the first refused original.
The first block released about 203 ms after it arrived in librist and
200 ms in Rust. The preceding native snapshot emitted sequence 203 with
flags 0 in the 101-drop case.

Raw media and control frames, receiver output, source hashes, and commands
are under `~/needletail-data/rist-parity-20261129-stale-streak.Bx3Rc0/`.
The `final-native/` run used source archive SHA-256
`455e961fc34899db6baca577b6767d151ece05654d6af0ce638febe4b59a3e2c`.
The complete `manifest-final.json` has 153 files and SHA-256
`f6d76265499b9c61a2a798e7f22ed0b8a0bfc1729eb3db6a8c0571b14eb38cc2`.

## Mixed framing across four legs

A native receive bond held two Main fallback paths and two Advanced Direct
paths on the same logical flow. Each pair shared a recovery queue. The
Main repair crossed the 16-bit sequence wrap. The Direct repair used a
full-width sequence and targeted the Direct wire SSRC. A late Type 8
report confirmed the Direct flow ID while retaining both queues. Changing
the first Direct path to Main kept Direct live. Changing the last path
retired Direct while Main retained its epoch and pending state.

Pinned librist uses a single sequence width per receive flow. Its
framing-change tests compare the sequential Main/Direct transition with
Rust. The four-leg test measures simultaneous recovery in the native bond.
Raw test logs and source hashes are under
`~/needletail-data/rist-parity-20261129-mixed-width-bond-recovery.jw7hAf/`.

## Application-backed native SRP

Pinned Main receiver callers received encrypted media from a single native
listener and a weighted native listener using application-owned verifier
records. A pinned Main sender reauthenticated to a native receiver after
a generation change and delivered encrypted media with the new proof in
about 768 ms. The test advanced the native poll clock to the 60-second
generation check. The proof and media passed over UDP.

The core test covers generation-only lookups, retaining the existing
authorization during the 1.5-second proof grace period, and expiry. Both
pinned Advanced EAP v4 passphrase tests also passed. Logs, matched source
checksums, and the run manifest are under
`~/needletail-data/rist-parity-20261129-native-srp-verifier.6vixSI/`.

A separate macOS test polled ordinary RTCP on real clocks and completed
the new proof in 60.696 seconds. The fixture drained all receive events
every 2 ms and sent media every 20 ms. Its first version read one event
per media send and reached the authorization timeout while periodic
control accumulated. Both attempts are archived under
`~/needletail-data/rist-parity-20261129-native-srp-live.m8Dy8v/` and
`~/needletail-data/rist-parity-20261129-native-srp-live.o2xeJt/`.

The integrated Linux snapshot passed 724 runtime tests and two doctests,
with four ignored. All 46 tests in the primary pinned interoperability
suite passed. The all-target check, formatting, strict Clippy, and strict
rustdoc gates passed. The macOS snapshot contained the same 162 files by
content hash and passed the focused transport and interoperability suites
and the all-feature, all-target Rust 1.74 check. The two manifests are
under `~/needletail-data/rist-parity-20261128-linux/run.oahfql/` and
`~/needletail-data/rist-parity-20261129-reanchor-cohorts-native-srp-macos.qL6IzH/`.

## Receive peer identity

Native ordered blocks record the transport peer that delivered them. On
Simple and Main, two sources with the same flow ID receive distinct peer
IDs. Multiple flows from the same retained source use that source's ID.
The bond tests distinguish the two legs of one shared receive flow.
Merged blocks inherit the even half's peer and path. Advanced FIFO
output retains the peer through Type 8 flow-ID confirmation.

A Main socket test authenticated the sender on a new UDP tuple. The
receive peer ID and recovery epoch survived reassociation, and the ID
resolved to the new path. Evicting a peer and accepting a new session on
the same tuple produces a new ID. A Simple background test kept the ID
through loss feedback and a repaired block.

## Explicit SRP groups

Pinned librist 0.2.20 appends eight zero bytes to explicit-group
challenges. Native decoding accepts that precise padding before applying
the existing group validation. Native senders write the canonical
challenge. Authenticated AES-128 Main media passed in both directions for
the RFC 5054 1,024-bit and 2,048-bit groups sent explicitly. The pinned
C-to-C baseline emitted the padded challenges and produced neither a
server proof nor media for either group.

The initial 1,024-bit run and challenge bytes are archived under
`~/needletail-data/rist-parity-20261129-explicit-srp-group-macos.hv6Umq/`.
The two-group comparison is recorded in the integrated macOS run.

## SRP proof retries

A macOS loopback relay dropped the first acknowledgment of a refreshed
Main proof from a pinned librist sender. The native receiver retransmitted
the same EAP validator in a valid Main envelope. The relay observed a
497 ms interval between the two validators. The new proof and authenticated
media arrived 1.356 seconds after the refresh began. The fixture advanced
the initial generation poll and used real timing for the proof exchange.

Core tests cover every proof stage, exact retransmits, five retries per
stage, expiration of the prior media grant, and clean rejoin. The native
Main listener socket test verifies the retry deadline and accepts the
fresh acknowledgment after the original media grant has expired.
Raw timings, sources, and logs are under
`~/needletail-data/rist-parity-20261129-srp-retry.OiLjMM/`.

The real-clock version recovered one lost acknowledgment and resumed
authenticated media at 61.234 seconds. With two lost acknowledgments,
the earlier authorization expired at 61.476 seconds, and the fresh proof
completed at 61.727 seconds. Both probes started before the 60-second
generation check and drained pending events. The raw runs are under
`~/needletail-data/rist-parity-20261129-srp-live-retry.Vlmqsl/` and
`~/needletail-data/rist-parity-20261129-srp-live-expired.RVd23O/`.

## Simple source configuration and statistics

Two pinned Simple listener pairs emitted their configured CNAMEs in
echo responses. Native Simple used the selected leg's CNAME in a bonded
NACK, recovered the missing packet, and reported separate path counts.
A passive source retained its own CNAME, expiry, and recovery deadlines
while a different source kept an independent flow. Per-source recovery
also sets the ordered arrival window when timed playout is configured.
Configured callers retain lifetime aggregate counters and report the
active wire flow's counters without carrying over the old SSRC's totals.
Raw logs and source hashes are under
`~/needletail-data/rist-parity-20261129-simple-peer-configuration.g3wEYR/`.

## Ordered receive at 250 Mbit/s

The initial 30-second AES-128 runs reused the 15 ms netem link and 1%
random loss in each direction. Each sender offered approximately
250.04 Mbit/s of 1,316-byte payloads. With a 100 µs sleep after a read
returned without a block, the earlier native receiver delivered
61.64 Mbit/s in Main and 61.00 Mbit/s in Advanced. Pinned librist
delivered 247.68 Mbit/s in each profile.

The 10-second Main diagnostic on the same native build isolated the
polling effect. Sleeping after a held packet limited delivery to
61.30 Mbit/s. The 8 MiB socket buffer filled and the host counted
226,379 receive-buffer errors across warmup and measurement. With
immediate retries, the same binary delivered 250.04 Mbit/s, recovered
all 2,369 missing measured originals, and recorded no receive-buffer
errors. Busy polling used 99.11% of one CPU. Direct ordered receive now
processes up to 64 inputs before returning without a block, while FIFO
and background drivers keep their own polling budgets.

Initial runs and the polling diagnostic are archived under
`~/needletail-data/rist-parity-20261129-sustained-250.ORr3t8/` and
`~/needletail-data/rist-parity-20261129-250-receive-diagnostics.ZN78uV/`.

The bounded-read Rust replay kept the original polling loop and link
settings. Each native profile delivered all 712,500 measured packets
with zero receive-buffer or capture drops.

| Profile | Engine | Delivered Mbit/s | Missing at delivery | Repaired / absent ingress originals | Application p99 ms | TX / RX CPU | TX / RX peak RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Main AES-128 | Native Rust | 250.04 | 0 | 7,054 / 7,054 | 80.27 | 19.18% / 14.60% | 49.37 / 24.98 |
| Main AES-128 | librist | 247.68 | 6,720 | 344 / 7,064 | 135.40 | 33.77% / 30.11% | 17.55 / 26.99 |
| Advanced Direct AES-128 | Native Rust | 250.04 | 0 | 7,051 / 7,051 | 80.48 | 20.12% / 14.94% | 49.64 / 25.65 |
| Advanced Direct AES-128 | librist | 247.68 | 6,720 | 344 / 7,064 | 135.38 | 32.94% / 31.66% | 19.38 / 30.36 |

CPU percentages are relative to one core. Application timing reflects
the two playout policies used by the earlier 25 Mbit/s probe. The initial
fixed replay and the complete repeat with CPU sampling are under
`~/needletail-data/rist-parity-20261129-250-bounded-drain.eq03m5/` and
`~/needletail-data/rist-parity-20261129-250-bounded-drain-cpu.nqvB41/`.

In a separate Main control, the probe held the sender history at 4,096
packets and disabled time-based growth. Peak sender RSS fell from
49.37 MiB to 9.63 MiB. It still delivered all 712,500 measured packets
and repaired all 7,045 originals lost on the link. Its packet p99 was
80.63 ms. This measures a 172 ms history at the tested rate. Raw logs,
the exact probe change, and the manifest are under
`~/needletail-data/rist-parity-20261129-250-fixed-history.RNrNT6/`.

The integrated Linux run passed 736 runtime tests and two doctests,
with five ignored, and all 46 tests in the primary pinned suite.
Workspace checks, strict Clippy, formatting, and strict rustdoc passed.
The final macOS focus run covered peer identity, Simple settings,
the real socket retry test, and both explicit group sizes including
the all-C baseline. The Rust 1.74 all-feature, all-target check passed.
The Linux workspace and macOS source archives contained the same 166
files. Their content differed only in the asynchronous CNAME test
fixture. That fixture revision passed the 52-test native library
subset and strict Clippy on Linux as well. Raw logs are under
`~/needletail-data/rist-parity-20261128-linux/run.IqD1RG/`,
`~/needletail-data/rist-parity-20261129-peer-identity-srp-macos.QPchsG/`,
and `~/needletail-data/rist-parity-20261129-cname-fixture-linux.nV08Rt/`.

## Adaptive sender history

Default time-based history uses the maximum configured recovery buffer
plus twice the larger of the smoothed and last RTT sample, bounded by
the effective configured limits. It uses the maximum RTT until a valid
sample arrives and when samples become stale. Shared histories account
for the current per-path requirements and listener configurations. The
configured-minimum policy in `RecoveryTuning::librist_like()` uses the
pinned formula, including the retry-budget floor on the minimum RTT.
Adaptive history also respects that floor so it covers the advertised
time window. The original packet-count floor stays in effect as excess
history slots are reclaimed.

The 250.04 Mbit/s Main AES-128 probe used 1% loss in each direction.
The 30 ms RTT run used a 120 ms recovery buffer and the 180 ms RTT run
used a 450 ms recovery buffer. Both native runs configured a 15 ms
minimum RTT.

| Setup | Measured packets delivered | Ingress losses repaired | TX peak RSS |
| --- | ---: | ---: | ---: |
| 30 ms RTT, previous default | 712,500 / 712,500 | 7,054 / 7,054 | 49.37 MiB |
| 30 ms RTT, adaptive history | 712,500 / 712,500 | 7,042 / 7,042 | 15.55 MiB |
| 180 ms RTT, previous default | 285,000 / 285,000 | 2,852 / 2,852 | about 49.6 MiB |
| 180 ms RTT, adaptive history | 285,000 / 285,000 | 2,850 / 2,850 | 49.65 MiB |
| 180 ms RTT, fixed 4,096 packets | 282,170 / 285,000 | 25 / 2,855 | 9.62 MiB |

The fixed history covered only about 172 ms at 250.04 Mbit/s. At the
180 ms configured RTT floor it refused 14,209 of 14,259 NACK entries
for lack of history. At the 15 ms floor the adaptive run handled 7,323
NACK entries without a history or age refusal. Its oldest first repair
was sent about 389 ms after the original. The 50 Mbit/s fixed-history
control covered about 862 ms and repaired all losses at the 180 ms
configured floor.

Pinned librist's default 100 Mbit/s bandwidth setting limited repairs
at the 250 Mbit/s offered rate. An explicit 500 Mbit/s setting removed
those skips. With that setting and a configured 180 ms minimum RTT,
librist repaired all 2,843 missing originals at ingress and delivered
284,873 of 285,000 measured packets. The adaptive Rust run and the
separate matched-capacity comparison were carried out on the same
isolated host and link topology. [Pinned history and bandwidth handling](https://github.com/eerimoq/librist/blob/v0.2.20/src/rist-common.c)

Raw statistics, exact snapshots, and link settings are under
`~/needletail-data/rist-parity-20261129-adaptive-history.tL9GDH/`,
`~/needletail-data/rist-parity-20261129-high-rtt.7dkp74/`, and
`~/needletail-data/rist-parity-20261129-high-rtt-wide.pGb4Bo/`.

The 30-second RTT-step probe kept one AES-128 Main stream at
250.04 Mbit/s with a 450 ms recovery buffer and 1% loss in each
direction. The test changed both link directions from 15 ms to 90 ms
and back to 15 ms. It delivered all 712,500 packets and repaired every
missing original in each phase (2,372, 2,414, and 2,409). The sender's
median RTT tracked 30.22, 179.88, and 30.43 ms. It refused no NACKs for
missing history, packet age, bandwidth, exhausted retries, or queue limits.
There were no UDP or capture drops. Sampled sender RSS was 27.06 MiB at
the end of the first phase and 49.82 MiB at the end of the high-RTT
phase. It was 50.39 MiB at the end of the 10-second return to low RTT.
The 58-file manifest, phase boundaries, and exact snapshot are under
`~/needletail-data/rist-parity-20261129-rtt-step.yCWGKq/`.

A scratch replay measured the ring capacity. It grew from 16,384 to
32,768 slots and compacted to 16,384 slots 0.98 seconds after RTT fell.
Sender RSS fell from a sampled 51.77 MiB just before compaction to
50.39 MiB after it, versus 27.09 MiB at the end of the first low-RTT
phase. The replay delivered every measured packet and recovered all
7,188 ingress losses. Raw samples, source, and the instrumentation diff
are under `~/needletail-data/rist-parity-20261129-history-capacity.9hTlW5/`.

### Timed packet buffer reuse

Timed histories reuse buffers from expired packets when inserting into
vacant slots. The sequence lookup remains a power-of-two ring. The
packet-count floor and retention plus 12.5% headroom bound reclamation.

Both sides of the Main AES-128 A/B offered 250.04 Mbit/s, delivered
every measured packet, and repaired every ingress loss. The workloads
used the same 1% loss in each direction, 450 ms recovery buffer, and
read-only glibc allocator instrumentation.

| Workload | Delivered | Repaired, baseline / reuse | Peak TX RSS MiB, baseline / reuse | TX CPU, baseline / reuse |
| --- | ---: | ---: | ---: | ---: |
| 30 → 180 → 30 ms RTT, 30 s | 712,500 | 7,182 / 7,175 | 51.35 / 37.96 | 19.54% / 19.27% |
| Steady 180 ms RTT, 12 s | 285,000 | 2,834 / 2,850 | 49.69 / 36.19 | 19.35% / 19.69% |

There were no history or age refusals, kernel drops, or capture drops.
Both step runs compacted from 32,768 to 16,384 logical slots. The
baseline's active allocations fell from 45.67 to 23.29 MiB during
compaction while the glibc arena held at 44.84 MiB. With reuse, active
allocations fell from 32.30 to 23.91 MiB and the arena held at 31.23
MiB. Sampled RSS at the end of the low-RTT return fell from 50.28 to
36.91 MiB between builds. The raw samples, packet traces, and exact
snapshots are under `~/needletail-data/rist-parity-20261129-allocator-baseline.TGuHoz/`
and `~/needletail-data/rist-parity-20261129-allocator-candidate.JP0iNz/`.
The buffer reuse snapshot also passed all 302 core tests, the focused
native socket and pinned loss suites, strict Clippy, and the Rust 1.74
workspace check on macOS.
`~/needletail-data/rist-parity-20261129-history-payload-reuse-macos.MUltT8/`
contains the logs and exact source archive.

### Librist session buffer offers

The compatibility preset shares the negotiated Main and Advanced
buffer offer across the sender session. Pinned Main and Advanced
registered with 200 ms and 300 ms buffers, a 5 ms RTT floor, and
20 retries offered 220 ms and 330 ms during registration. After GRE v2
negotiation, both legs received 330 ms. Reversing registration order
produced the shared 220 ms offer. In the mixed case, admission on the
200 ms listener replaced the prior 330 ms target with 220 ms. The
caller's later GRE v2 negotiation returned that listener-derived value.

Native compatibility reproduces the registration and negotiated values
and the mixed listener-child update. Main and Advanced caller builders
send three initial offers after applying each peer's settings, before
the first media or timer poll. Direct MIO callers can invoke
`announce_registered_peer` once those settings are complete. The
default native mode sends distinct encrypted offers when paths have
separate configured windows. Native listeners admit children on validated
feedback or authentication. The earlier pinned capture setup is under
`~/needletail-data/rist-parity-20261129-session-buffer-offer.RRIq81/`.

#### Shared sender history with unequal buffers

The compatibility preset now uses the shared Main and Advanced offer
as the sender's retirement target. A new media packet retires an oldest
packet that has reached the target and can retire a second when the
oldest age exceeds 110% of the target. Idle time alone keeps existing
history. [Pinned eviction loop](https://github.com/eerimoq/librist/blob/v0.2.20/src/rist-common.c#L4341-L4369)

A paired clear Main run duplicated 17,600 originals at 16.84 Mbit/s to
two pinned C receivers. The link applied 110 ms delay each way and 1%
forward loss. Each counted request had reached the sender at about
331–335 ms while at least 25 ms of original submissions remained.

| Registration order | Final offer on both paths | Pinned C wire repairs / requested | Rust wire repairs / requested |
| --- | ---: | ---: | ---: |
| 120 ms, then 650 ms | 714 ms | 238 / 238 | 237 / 238 |
| 650 ms, then 120 ms | 150 ms | 0 / 242 | 0 / 239 |

Rust reported zero history refusals with the longer target and 704 with
the shorter target. Those counters cover all received NACK entries,
including entries outside the table's sampled age band. Both captures
had zero socket drops. Raw packets, request joins, and exact snapshots
are under `~/needletail-data/rist-parity-20261129-heterogeneous-history-c.HbgRrk/`
and `~/needletail-data/rist-parity-20261129-heterogeneous-history-rust.HWOufC/`.
The storage-only snapshot passed 306 core and nine native and pinned
offer tests, strict Clippy, and the Rust 1.74 check on macOS.
`~/needletail-data/rist-parity-20261129-context-retention-macos.q8DWAW/`
contains its checks and source.

### Simple IPv6 listeners

Pinned librist 0.2.20 truncates the bracketed IPv6 string while parsing
the RTP socket address. The Simple receive constructor reuses that
string to set up the adjacent RTCP socket and dereferences the failed
creation result. [Pinned URL parser](https://github.com/eerimoq/librist/blob/4f45ef8f78983892d52ccd52d9f675435b23738f/src/udpsocket.c#L733-L753) · [Pinned receiver constructor](https://github.com/eerimoq/librist/blob/4f45ef8f78983892d52ccd52d9f675435b23738f/src/rist.c#L1274-L1283)

The pinned C listener received complete transport-stream payloads
from both a pinned C sender and a native sender at `[::1]` when the
listener URL used `localhost`. The fixture verifies an IPv6-first
resolution before running. Both macOS and Linux passed, including the
existing pinned C-to-Rust numeric IPv6 case. Simple native bonded
control discovery now includes IPv6 scope IDs when associating a
non-adjacent RTCP source and comparing competing legs. Raw logs and
snapshots are under
`~/needletail-data/rist-parity-20261129-simple-ipv6-hostname-macos.5ywD7p/`
and `~/needletail-data/rist-parity-20261129-simple-ipv6-hostname-linux.6xC78g/`.

The safe sync and Tokio wrapper paths now return a configuration error
for typed and bracketed Simple receiver addresses with the pinned
0.2.20 library. The guard uses the effective profile after any accepted
URL override. Hostname URLs and native numeric IPv6 remain supported.
Guard tests, raw compilation logs, and exact touched sources are under
`~/needletail-data/rist-parity-20261129-simple-ffi-ipv6-guard-macos.eMUu1r/`.

### Librist repair bandwidth

The compatibility preset gates repairs on the sum of the selected
smoothed primary and repair rates. The selected 100 ms and one-second
sampling windows depend on congestion mode. Main and Advanced count
wire bytes, and Simple measures primary traffic on its RTCP peer.
The pinned library accepts the `return-bandwidth` option without
applying it to receiver NACKs. Native compatibility follows that
behavior. [Pinned repair gate](https://github.com/eerimoq/librist/blob/v0.2.20/src/udp.c)

The 180 ms RTT Main AES-128 comparison sent 250.04 Mbit/s of original
payload. Both engines kept sending originals at that rate under both
bandwidth settings. The table counts measured packets over 12 seconds
after a three-second warmup. [Pinned rate estimator](https://github.com/eerimoq/librist/blob/v0.2.20/src/rist-common.c)

| Engine | Cap Mbit/s | Delivered / 285,000 | Ingress losses repaired | Sender bandwidth refusals |
| --- | ---: | ---: | ---: | ---: |
| Native compatibility | 100 | 282,330 | 203 / 2,873 | 10,574 |
| Pinned C | 100 | 282,424 | 301 / 2,855 | 7,576 |
| Native compatibility | 500 | 285,000 | 2,847 / 2,847 | 0 |
| Pinned C | 500 | 284,873 | 2,843 / 2,843 | 0 |

Both engines suppressed all repairs after saturation at 100 Mbit/s.
The last marked repair was observed 4.00 seconds after launch in Rust
and 4.57 seconds in C. At 500 Mbit/s the same eight-second steady window
contained 1,918 marked Rust repairs and 1,913 marked C repairs. No run
had UDP or capture drops. Rust logged no history or age refusals. The
per-second wire counts, sender samples, and exact source are under
`~/needletail-data/rist-parity-20261129-bandwidth-ab.mjE5vr/`.

The integrated Linux workspace passed 757 runtime tests and two
doctests, with five ignored. The primary pinned suite passed all 46
cases. All-target checking, strict Clippy, formatting, and strict
rustdoc passed. The targeted macOS run and the Rust 1.74 check passed
on the same 168 source files. The latest Main receive rollback fixture
waits for the UDP input to be consumed before checking the pending half.
It passed 30 consecutive macOS runs, the full macOS MIO suite, and the
Linux targeted suite with strict Clippy. Raw evidence is under
`~/needletail-data/rist-parity-20261128-linux/run.7PA63e/`,
`~/needletail-data/rist-parity-20261129-compat-recovery-macos.RcSpp1/`,
`~/needletail-data/rist-parity-20261129-bandwidth.DKteAv/`, and
`~/needletail-data/rist-parity-20261129-main-rollback-fixture-linux.0mVmCJ/`.

### Librist retry cadence

The compatibility preset queues feedback requests across the sender's
paths and drains successful repairs in 5 ms cycles. The session quota is
derived from the bandwidth and recovery window of qualifying registered
peers, with a floor of two successful repairs. Refused requests do not
consume that quota. The runtime reports remaining work through
`next_timeout` so an idle sender can finish repairs through `service`.
[Pinned sender loop](https://github.com/eerimoq/librist/blob/v0.2.20/src/rist-common.c#L4251-L4295)

One clear Main range NACK requested 12 intentionally omitted originals.
Each engine repaired all 12 IDs, and the capture saw all 240 originals
without dropped captures. At a 2 Mbit/s cap, each engine sent six groups
of two. Rust's group gaps ranged from 5.10 to 5.14 ms and C's from 4.56
to 5.14 ms. At 200 Mbit/s both sent a single group, spanning 0.102 ms
in Rust and 0.133 ms in C.

Before the idle-clock change, the first repair arrived about 1.1 ms
after the request reached Rust and about 4.0 ms after it reached C in
the narrow run. The earlier Rust build started an empty retry queue
immediately. C used its running protocol tick.
Both captures and the probe are under
`~/needletail-data/rist-parity-20261129-retry-cadence-c.qMME18/`
and `~/needletail-data/rist-parity-20261129-retry-cadence-rust.6V32OV/`.
The native socket fixtures and strict Clippy logs are under
`~/needletail-data/rist-parity-20261129-retry-cadence.ZSpcEF/`.

The compatibility preset now waits for the next 5 ms tick after the
first original, without waking while the retry queue is empty. It
applies repeat spacing on NACK arrival and checks queue residence when
a repair is due. Time-based compatibility history retires oldest
packets while media continues.
[Pinned retry admission](https://github.com/eerimoq/librist/blob/v0.2.20/src/udp.c#L1335-L1443)

The idle and repeat probe sent 240 originals in each run over a 1 ms
link in each direction. With Normal, Aggressive, and Off congestion
control, pinned C and current Rust admitted the same five, three, and
eight repeats respectively. Both refused a packet requested after
about 3.8 seconds while originals continued. The earlier Rust source
served that packet. Across 12 idle NACKs per mode, median time from
NACK ingress to marked repair ingress was 2.80–3.69 ms in C and
2.93–3.16 ms in current Rust. It was 1.11–1.15 ms in the earlier Rust
source. Raw captures and source checksums are under
`~/needletail-data/rist-parity-20261129-retry-first-stage.xR7GuD/`
and `~/needletail-data/rist-parity-20261129-retry-ingress-wire.YsfS5h/`.

The current native Main compatibility replay also delivered all
285,000 measured packets at 250.04 Mbit/s over the AES-128 link with
180 ms RTT and 1% loss in each direction. All 2,855 missing originals
were repaired. The sender refused no requests for history age or
bandwidth, and there were no socket or capture drops. Delivery p99
was 478.64 ms, sender peak RSS was 33.58 MiB, and sender CPU was 19.94%
of one core. Raw evidence is under
`~/needletail-data/rist-parity-20261129-retry-ingress-250.UbeEJF/`.

The paced native compatibility replay also delivered all 285,000
measured packets at 250.04 Mbit/s on the 180 ms RTT AES-128 link with
a 450 ms recovery buffer and 500 Mbit/s cap. It recovered all 2,838
ingress losses with no history, age, or bandwidth refusals and no UDP
or capture drops. Sender peak RSS was 36.18 MiB and CPU was 20.19% of
one core. Application p99 was 481.97 ms. The earlier unpaced Rust run
also delivered every measured packet, with p99 of 474.44 ms.

First-repair ingress p95 was 287.21 ms with pacing and 284.96 ms in
the earlier run. Repairs arriving after 400 ms accounted for 37 of
2,838 with pacing and 24 of 2,847 in the earlier run. The two loss
realizations put that late group on opposite sides of the p99 cutoff.
Samples and exact sources are under
`~/needletail-data/rist-parity-20261129-paced-250.NSlNzs/`.

The integrated Linux workspace passed 773 runtime tests and two
doctests, with five ignored. All 48 primary pinned cases passed, along
with all-target checking, strict Clippy, formatting, and strict
rustdoc. The macOS source archive had identical contents across all
170 files and passed the targeted suites and Rust 1.74 checks. Raw logs
and source hashes are under
`~/needletail-data/rist-parity-20261128-linux/run.RiYTDb/` and
`~/needletail-data/rist-parity-20261129-session-retry-macos.UVNt5g/`.

### Cross-host Main and shared UDP input

On the public UDP path from macOS to the existing Arch host, each
AES-128 Main interoperability direction delivered all 1,800 measured
IDs at 3.16 Mbit/s. Raw packet captures had no socket drops. The macOS
sender probe reached the end of the stream, then its Linux-only RSS
check returned an error. Receiver exits and the exact ID comparison
confirm delivery. The run measured no absolute one-way latency. Raw
data is under `~/needletail-data/rist-parity-20261129-cross-host.kRXSaC/`.

Native and pinned `rist-udp` Main fixtures accepted odd stream IDs on
later shared inputs and kept the ID in media and repairs. The mixed
mode 1/2 bridge preserved the complete mode 2 RTP packet in both
interoperability directions. The 12 adapter tests passed on macOS and
Linux. Source snapshots, strict Clippy, and Rust 1.74 logs are under
`~/needletail-data/rist-parity-20261129-shared-udp-modes-macos.rPlvUV/`
and `~/needletail-data/rist-parity-20261129-shared-udp-modes-linux.sR7lvr/`.

### Authenticated Advanced rejoin and rekey

A native Advanced listener received three consecutive pinned librist
sender sessions with EAP-SRP v4, independent transmit passphrases,
and new source tuples. Each session sent at least 40 Direct originals.
The listener recovered both injected losses, with Direct NACKs and
marked repairs in the capture. The relay dropped every observed
future-nonce announcement. Delivered media spanned at least four
nonces per session. The native listener retired both former tuples
after fresh authentication. The comparison used a rotation setting of
24 and 17 ms between sends. An exploratory run at 12 hit the native
key-derivation limit.

Three native Advanced caller lifetimes also delivered to a pinned
listener with distinct v4 media secrets and two marked Direct repairs
per lifetime. In the first lifetime, the relay dropped the initial
passphrase publication and the first acknowledgment. The sender
resent the same authenticated message twice and held media until
the acknowledgment arrived. Local decryption with each lifetime's
transmit secret confirmed the Direct payload. This exercised a single
native caller per session.
[Pinned passphrase handling](https://github.com/eerimoq/librist/blob/v0.2.20/src/proto/eap.c#L835-L931)

Raw relay logs, exploratory runs, and source hashes are under
`~/needletail-data/rist-parity-20261129-advanced-auth-publication.BSlYmU/`.

The same source snapshot passed 781 Linux runtime tests and two
doctests, with five ignored. It passed all 48 primary pinned cases,
all-feature and all-target checking, strict Clippy, formatting, and
strict rustdoc. macOS passed the focused native and pinned suites and
the all-feature, all-target Rust 1.74 check. The snapshots share
SHA-256 `c67bd7fca01150ddf0138f661316afa5e072e740b3d18eeb2bfc2b69208de2cf`.
Logs are under `~/needletail-data/rist-parity-20261128-linux/run.gqXVie/`
and `~/needletail-data/rist-parity-20261129-v4-publication-macos.dsTdr8/`.

In the bonded comparison, two legs on one native Advanced sender
published distinct EAP-SRP v4 transmit secrets to pinned C listeners. The healthy
leg kept delivering while the relay dropped the other leg's first
passphrase publication and first acknowledgment. After confirmation,
the impaired leg recovered both deliberately dropped Direct originals.
The wire capture verified both media secrets and showed librist's
protected receiver SSRC in the NACK body, paired with the unprotected
SSRC in the header. The native sender accepts that form on the
established path and still rejects unrelated targets.
Raw traces and exact sources are archived under
`~/needletail-data/rist-parity-20261129-advanced-bonded-v4.Ho7m3N/`.
[Pinned Advanced NACK construction](https://github.com/eerimoq/librist/blob/v0.2.20/src/udp.c#L702-L734)

### Sender arrival timestamps

The pinned library stamps originals at egress in arrival mode and
retrieves the supplied source timestamp for repairs. The native
sender stores the source time in the shared history and stamps the
original for each path during egress. A caller or
listener can select arrival mode independently on each bond leg.
The native fixtures exercised Simple RTP, Main GRE, and Advanced
Direct, including Advanced fallback to Main. Warm weighted sends
allocate no heap buffers with arrival mode selected on one leg.
[Pinned original timestamp](https://github.com/eerimoq/librist/blob/v0.2.20/src/udp.c#L328-L336)
[Pinned repair timestamp](https://github.com/eerimoq/librist/blob/v0.2.20/src/udp.c#L1299-L1316)

The pinned Simple and Advanced Direct baseline delivered all 96 IDs
per profile. Every marked repair carried the caller timestamp. The
native Simple sender delivered all 96 IDs to the pinned receiver with
an arrival clock on the originals and an exact caller timestamp in
all 21 observed repairs. The mixed sender test used an offset of eight
seconds to distinguish the two clocks. Native and pinned Main used the
same RTP timestamp for repairs on macOS and Linux. Raw capture, source,
and test logs are under
`~/needletail-data/rist-parity-20261129-arrival-wire.oLZcM9/`,
`~/needletail-data/rist-parity-20261129-arrival-simple-native.B8AF53/`,
`~/needletail-data/rist-parity-20261129-sender-arrival-macos.qXKVkT/`,
and `~/needletail-data/rist-parity-20261129-sender-arrival-linux.yvbJJ3/`.

The paired Main arrival run offered 250.04 Mbit/s for 12 measured
seconds. Both engines used AES-128, a 450 ms buffer, 180 ms RTT, and
1% loss in each direction on the same host. Pinned C used its 1 ms
jitter setting. Rust used the compatibility retry cadence.

| Metric | Native Rust | Pinned librist 0.2.20 |
| --- | ---: | ---: |
| Delivered packets | 285,000 / 285,000 | 284,891 / 285,000 |
| Delivered Mbit/s | 250.040 | 249.944 |
| Application p99 ms | 540.453 | 540.909 |
| TX / RX CPU, % of one core | 19.86 / 17.52 | 33.97 / 31.87 |
| TX / RX peak RSS, MiB | 33.88 / 38.30 | 38.57 / 28.48 |

Both wire captures showed a repair for every missing original.
The pinned application missed 109 IDs despite full wire coverage.
Fifty-one had arrived as marked repairs and 58 as originals. The
missing IDs were spread across all 12 seconds, with four to 14 per
second and at most two consecutive IDs. Neither run recorded socket
or capture drops. Source, CSV samples, and packet captures are under
`~/needletail-data/rist-parity-20261129-main-arrival-250.WN4b2B/`.

The integrated Linux workspace passed 788 runtime tests and two
doctests, with five ignored. All 48 primary pinned cases, all-target
checking, strict Clippy, formatting, and strict rustdoc passed.
The macOS targeted workspace and Rust 1.74 all-target checks passed.
The macOS archive has one test-only change which waits for the
expected Advanced NACK datagrams before reading their targets. That
fixture passed 25 local repetitions and the full 16-test Advanced
receiver suite on both platforms. Raw suites and exact snapshots are
under `~/needletail-data/rist-parity-20261128-linux/run.B9eOZG/`,
`~/needletail-data/rist-parity-20261129-bond-arrival-macos.HOUDlb/`,
and `~/needletail-data/rist-parity-20261129-bond-arrival-fixture-linux.pZ8jeg/`.

### Default sender clock and socket backpressure

When the application omits a media timestamp, both native and pinned
senders sample the local monotonic clock. RTCP sender reports derive the
RTP field from that clock and carry realtime NTP separately. The native
Advanced Type 8 fixture observed an inner and outer RTP clock difference
of 4 µs in the macOS repeat. Sender `timing-mode=rtc` has the source-mode
egress behavior. The pinned Main test gave both modes the same explicit
timestamp and saw exactly 11,070,000 RTP ticks on originals and repairs.
Native Advanced carried the supplied timestamp through Main fallback,
Direct originals, and Direct repairs. Raw tests are under
`~/needletail-data/rist-parity-20261129-default-clock-macos.SJHcpg/`,
`~/needletail-data/rist-parity-20261129-default-clock-linux.uv56C1/`,
and `~/needletail-data/rist-parity-20261129-sender-rtc.mb73kx/`.
[Pinned zero-timestamp selection](https://github.com/eerimoq/librist/blob/v0.2.20/src/rist.c#L637-L652)
[Pinned sender-report clocks](https://github.com/eerimoq/librist/blob/v0.2.20/src/proto/rtp.c#L48-L66)

The pinned Simple, Main, and Advanced Direct fault replay verified an
inline retry after `EAGAIN`, a single attempt on `ENOBUFS`, and a limit
of ten total attempts under persistent `EAGAIN`. The retry bytes were
identical. Both terminal original failures were recovered by NACK
with the supplied source timestamp. All 96 writes were admitted and
delivered in each profile. Native compatibility mode implements those
socket limits and exposes separate retry and drop counters. Native
tests verified that a failed repair leaves its successful-send count
available and a later NACK retrieves the stored timestamp. The default
native transport still uses its bounded deferred queue. The pinned
raw archive is `~/needletail-data/rist-parity-20261129-c-socket-pressure.j0PuJm/`.
[Pinned Simple and Direct send loops](https://github.com/eerimoq/librist/blob/v0.2.20/src/udp.c#L177-L289)
[Pinned Main send loop](https://github.com/eerimoq/librist/blob/v0.2.20/src/proto/gre.c#L158-L210)

The paired Linux replay used the same socket faults for the native
sender and pinned receiver in each profile. The first transient
`EAGAIN` reused the entire datagram. Both terminal failures were recovered
on a receiver NACK, approximately 65 and 38 ms after the failed original
attempt. All 96 blocks arrived once in each profile. Each native sender
recorded ten socket retries and two drops. Aggregate native original
statistics counted 96 application admissions, including two originals
that could only be delivered as repairs. Per-peer callback units still
require comparison. The raw archive is
`~/needletail-data/rist-parity-20261129-native-socket-pressure.lYcLv8/`.
The manifest SHA-256 is
`e8a21b5d6eb565a5d0b126c502de1a7dc426cc3aaae88d63bc0b7f545676d55d`.

The integrated Linux workspace passed 796 runtime tests and two doctests
with five ignored. Strict Clippy, rustdoc, formatting and the all-target
check passed. The macOS gate passed the targeted native and pinned
suites, including ten sender timing cases, 12 UDP adapter cases, the
Simple IPv6 cases, and the Rust 1.74 all-target check. Both gates used the
same frozen source archive as the native socket replay. Raw gate logs
are under `~/needletail-data/rist-parity-20261128-linux/run.mcE9qL/` and
`~/needletail-data/rist-parity-20261129-clock-pressure-macos.y0JFGb/`.
The source SHA-256 is
`16a4cc2d0df5a641f1a64fdde4ef1c6c183448c0afdb5e2aeddf74040a179dc0`.

The follow-up analysis of the prior 250 Mbit/s arrival run found that
50 of 51 missing repaired IDs reached C ingress after both adjacent
IDs were already released. The 58 missing IDs that arrived as
originals reached ingress about 431 to 450 ms before the next application
delivery. The sampled receiver counters leave those 58 unresolved.
Raw data and the join are under
`~/needletail-data/rist-parity-20261129-main-arrival-250-miss-analysis/`.

The paired Main AES-128 source-timing run used 250.04 Mbit/s offered
traffic over 180 ms RTT and independent 1% loss in each direction. Both
senders and receivers used source timing, a 450 ms window and a 500,000
kbit/s repair cap. The measurement covered 285,000 blocks per engine
after three seconds of warm-up. Neither run recorded UDP receive-buffer
or capture drops.

| Engine | Delivered | Repaired at application | Delivered Mbit/s | Application p99 ms | TX / RX CPU | TX / RX peak RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rust | 285,000 | 2,846 | 250.040 | 540.50 | 20.95% / 18.37% | 33.93 / 38.16 |
| librist 0.2.20 | 284,863 | 2,777 | 249.920 | 540.86 | 34.73% / 31.48% | 38.44 / 28.42 |

CPU percentages are relative to one core. The raw capture, application
IDs and setup are under
`~/needletail-data/rist-parity-20261129-main-source-250.MnncpF/`.
The manifest SHA-256 is
`50060c50924b880a4dc296c36deb252acdef5606c3b8922867cdd656db76dfa4`.
Of 137 missing librist application IDs, 73 originals reached receiver
ingress 443 to 451 ms before the following ID was delivered. Another 63
arrived only as repairs, 19 to 225 ms after both adjacent IDs were
delivered. One ID had no decoded ingress packet. The capture and
aggregate counters leave the disposition of the 73 early originals
unresolved. The per-ID join is in
`~/needletail-data/rist-parity-20261129-main-source-250-miss-analysis.7a7HgD/`.

## Single-sender Direct transmit

Direct originals and split media use Direct framing after negotiation.
Repairs use the same framing when triggered by a native NACK,
Main-encapsulated feedback, or a scheduled copy. The transport test
verifies AES key rotation, 32-bit sequence rollover, stored timestamps
and ports, exact returned wire packets for each NACK form, and encrypted
Main fallback after timeout.
The warmed AES-128 fixture with fixed history recorded zero allocations
for originals and split media. Its scheduled repair allocates one
metadata batch. Raw tests and source checksums are under
`~/needletail-data/rist-parity-20261129-direct-send.NCqq14/`.

The integrated AES-128 replay delivered the full 250.04 Mbit/s in all
three runs. Each run recovered all ingress losses and had zero duplicate
deliveries, UDP or capture drops, or history or age refusals. The Direct
capture verified encrypted Advanced framing for every measured delivery.

| Profile | RTT ms | Run | Delivered | Repaired | Application p99 ms | TX / RX CPU | TX / RX peak RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Main | 30.305 | 30 s | 712,500 | 7,022 | 81.52 | 18.63% / 14.70% | 15.43 / 25.32 |
| Advanced Direct | 30.315 | 30 s | 712,500 | 7,056 | 79.92 | 18.43% / 14.60% | 16.22 / 25.36 |
| Main | 180.281 | 12 s | 285,000 | 2,862 | 273.66 | 18.85% / 15.45% | 49.64 / 23.38 |

The 180 ms sender handled 7,364 NACK entries. CPU percentages are
relative to one core. The 140-file manifest, link configuration, and raw
captures are under
`~/needletail-data/rist-parity-20261129-final-benchmark.5hHVh0/`.
The benchmark source archive SHA-256 is
`83916f24c32dd2245380358e5a01aab8716ccaaa6ef9ced88be9d022b3291a5d`.

## Listener-scoped Simple source settings

Native Simple can configure CNAME, recovery, and session settings for
one local listener and remote RTP tuple. The matching leg inherits any
unspecified options from its listener, including before the first media
when the RTP and RTCP port pair identifies the source. New controls
on a proven exact path keep independent statistics. Shared recovery
can fail over to the standby after the preferred leg expires.

The pinned C baseline sent distinct CNAMEs to the same remote source
from two named local listener pairs. Native tests cover the same
two-listener layout, exact-leg feedback, standby takeover, and
successful NACK accounting on the leg that sent it. Raw logs and the
source snapshot are under
`~/needletail-data/rist-parity-20261129-simple-path-options.14Fjo4/`.

The integrated Linux workspace passed 746 runtime tests and two
doctests, with five ignored. All 46 tests in the primary pinned suite
passed, along with the all-target check, strict Clippy, formatting, and
strict rustdoc. The macOS run passed the 300-test core suite, the
targeted native and pinned suites, and the Rust 1.74 all-target check.
Both archives contain the same 167 files and compiled the same
production source. The macOS snapshot includes the fixture change that
waits for the Advanced NACK datagrams. The corrected test passed 50
consecutive attempts on macOS. The updated 16-test Advanced receiver
suite and strict Clippy passed on Linux. Raw logs and exact sources are
under
`~/needletail-data/rist-parity-20261128-linux/run.QODs1B/`,
`~/needletail-data/rist-parity-20261129-adaptive-history-direct-scoped-macos.Pp5QJA/`,
`~/needletail-data/rist-parity-20261129-advanced-repair-fixture.6sG9Kg/`, and
`~/needletail-data/rist-parity-20261129-advanced-repair-fixture-linux.2Zps0X/`.

## SRP verifier providers and per-flow callbacks

Unix librist-backed listeners accepted application-owned SRP verifiers
in both sender and receiver roles. The live generation probe observed a
generation-only query, a fresh server proof after changing the advertised
generation, and subsequent media. The ignored rotation test took about
61 seconds because the pinned library checks generations at that interval.
The explicit-group challenge in the pinned library includes trailing
padding. The tested C-to-C pairing could not authenticate with that
group. The passing listener and rotation cases use the default
2,048-bit group. Logs, source hashes, and the proof trace are under
`~/needletail-data/rist-parity-20261129-srp-verifier.9B1Ch2/`.

In native background receive, one callback was deliberately held while a
second flow's callback and application FIFO continued. The transport
requested and accepted the first flow's repair while its callback was
blocked. Other tests covered queue-capacity drops, callback-only mode,
Unix notifications, and retirement of a callback on a replaced Main flow.
The concurrent entry point is `on_packet_concurrent`. The existing mutable
callback remains serialized across flows. All 11 native background tests
passed on stable Rust and Rust 1.74. Logs are under
`~/needletail-data/rist-parity-20261129-per-flow-background-callbacks.Qjb50a/`.

The integrated macOS snapshot passed 290 core tests, 51 native crate
unit tests, 37 background and receive-block tests, and 17 pinned
interoperability cases. The routine pinned run left the separately
verified live rotation case ignored. The all-feature, all-target Rust
1.74 check passed. Logs and hashes are under
`~/needletail-data/rist-parity-20261129-playout-srp-callbacks-macos.6QZRgd/`.

The same snapshot passed 716 runtime tests and two doctests on Linux,
with four ignored. The primary pinned suite passed all 46 cases.
Workspace all-target check, formatting, strict Clippy, and strict
rustdoc passed. Focused runs passed all 11 native background cases,
the pinned callback-only comparison, and both pinned SRP listener
roles. The Linux source archive SHA-256 is
`2e2f4c813e6b5393b93317fa2d683b11e9b557252d4f883143d82d802bfb3528`.
The macOS and Linux archives contained the same 160 files by content
hash. Linux logs are under
`~/needletail-data/rist-parity-20261128-linux/run.jowC8D/`.
