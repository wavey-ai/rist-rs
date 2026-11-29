# Remaining librist parity work

The [README checklist](README.md#c-parity-checklist) records implemented
behavior and tests against librist 0.2.20. The
[July review](RIST_PARITY_REVIEW.md) covers an earlier revision.

## Native transport

- Qualify Main and Advanced listener reauthentication, credential rotation,
  and rejoin under sustained impairment. Extend the Main lost-proof-ACK
  comparison to earlier proof loss, multiple peers, and Advanced.
  Qualify discovery across heterogeneous networks and concurrent senders.
  Native receive bonds can discover paths across multiple local listeners
  in Simple, Main, and Advanced.
- Qualify automatic Main and Advanced flow expiry and timeout notifications
  with prolonged loss, late control, and sessions that change framing.
  Native timers retire expired media, ordering, and recovery state while
  keeping the peer session and any surviving bond leg.
- Qualify retained Main sequence rollback with old media still in playout,
  long loss bursts, and source clock steps. Native Main handles rollback
  with an advancing RTP clock and preserves the flow and sender report.
- Extend the Main loopback CBR comparison to impaired links, other profiles,
  and combinations of pacing, split/merge, and bonding.
- Qualify Main reflector recovery under impairment and publisher rejoin.
  Current tests cover librist SRP with AES-128 and a native subscriber rejoin.
- Expose remaining RTP and clock options. Qualify negotiated receive buffers
  under sustained loss, with multiple active flows and mixed peer windows.
  Qualify the compatibility preset's shared Main and Advanced buffer
  offers and history retirement through reconnects and on Advanced Direct
  flows under sustained loss. Native compatibility builders offer buffers
  at caller registration. Pinned librist can admit a clear listener child
  on keepalive. Native listener admission requires validated feedback or
  authentication.
  Compare interpolated repair age and retry cadence across timing modes during
  resize. Qualify the stale-queue restart under buffer resize and mixed clocks.
  Qualify realtime timing across hosts, simulated clock steps, and changing
  network delays.

## Native Advanced

- Qualify sustained recovery with high recovery-depth exponents. The
  full platform range is accepted, with send history allocated on demand
  and a bounded number of missing-packet records.
- Exercise Advanced bonded failover and rekeying under impairment. Qualify
  sustained multicast recovery under loss and multiple simultaneous receivers.
  The Linux group comparison covers one injected loss in Main framing. Verify
  flow events and timestamp discontinuities for multiple concurrent streams.
- Qualify Advanced Direct flow identity when native keepalive precedes
  validated control, evidence is ambiguous, or a wire SSRC changes without
  a matching Type 8 report. A fresh same-path bare SR/SDES and matching
  keepalive supplies the provisional logical ID in the paired first-packet
  case. Also qualify independently clocked senders in the same bond.
- Qualify Advanced Direct split and merge through failover, reconnect, and
  transitions where legs negotiate at different rates. Qualify simultaneous
  Main fallback and Direct recovery through repeated framing changes and
  asymmetric loss. Each width can share repairs across multiple active legs.
- Exercise authenticated Advanced rekeying, reauthentication, and local
  playout timing against librist, including mixing Main fallback with
  Advanced control. Three consecutive Direct sessions passed in each
  native/pinned direction with rotation, dropped originals, and dropped
  nonce announcements. Native callers retransmit v4 passphrase publication
  independently on each bond leg. Qualify higher rotation rates and a
  prolonged authentication outage during weighted failover. Advanced Direct
  realtime playout passes the Rust receiver test against a pinned librist sender's
  wrapped sender reports. The pinned C-to-C Direct baseline released
  packets before the configured buffer elapsed,
  also on a mixed-clock bond. Qualify encrypted native synchronization
  messages and mixed-clock paths across rejoin and independent wire clocks.

## API and measurement

- Qualify native background receive, per-flow callbacks, and notification
  under sustained load and flow churn. Compare residence age for callback
  backlogs and the effects of the per-flow queue bound.
  Qualify Simple realtime association under load, across
  hosts, and through repeated control-port changes. Native inference handles
  independent source ports with one matching RTP and RTCP source. Use an
  explicit mapping for indistinguishable same-host sources.
- Finish URL options and address-family portability for each role.
  The native `rist-udp` bridge accepts multiple UDP or RTP inputs and
  outputs. Main mode 1 shares a RIST listener and preserves each input's
  virtual source port in repairs, including odd IDs on later shared inputs.
  Mode 2 preserves the entire incoming RTP packet across a shared flow.
  Sender peer lists support callers and
  listeners. Unicast receive lists can mix active callers and passive
  listeners with separate sockets, session settings, authentication, and
  recovery priority. Source and arrival timing are scoped to each path.
  Compare mixed-clock release deadlines over longer runs against librist.
  Pinned Simple keeps independent queues across listeners. Native explicit
  Simple bonds share ordering and repairs while maintaining each path's
  clock association. Qualify independent buffer negotiation
  under sustained loss and mixed receive bonds across hosts. Verify the
  arrival clock on Windows and across device suspend and resume.
  Sender arrival and default RTP timestamps pass the native and pinned wire
  fixtures. Compatibility mode matches the pinned socket retry limit and
  keeps its recovery history after failed writes. Qualify longer socket
  backpressure and platform-specific clocks. Qualify the remaining librist
  tool options, including interface behavior and multicast.
  Extend custom datagram transport beyond the Unix librist adapter to
  native readiness backends. Qualify application-backed native SRP with
  larger explicit groups, sustained loss, and Advanced rekeying against
  pinned librist. Librist-backed receive blocks need a peer ID copied at
  packet admission or an upstream peer lifetime guarantee. Extend
  per-source configuration and statistics to the full native capability
  matrix. Qualify listener-scoped Simple settings across physical
  interfaces and through repeated source changes.
- Extend paired throughput, latency, memory, and recovery tests to higher
  rates, longer encrypted runs, multicast, and more multipath topologies.
  The comparison includes 30-second AES-128 runs for Main and Advanced,
  a Main two-leg blackhole test, and repeated Main active and mixed bond
  runs with healthy 25 and 100 Mbit/s streams and a 25 Mbit/s path cut.
  Both native encrypted profiles delivered the full offered 250 Mbit/s
  under the local-link loss probe. Qualify memory and repair history
  after longer outages and under sustained multipath load. The 30 to 180 to
  30 ms RTT step recovered every loss. The sender's RSS stayed elevated after
  its history compacted back to the low-RTT slot count. Reusing expired
  payload buffers reduced peak RSS at 180 ms by about 27%. Measure
  reclamation after repeated RTT spikes and reduce the overhead of the
  sequence index on long-RTT paths. Compare exported sender bandwidth
  estimators and retry-queue pressure with the pinned library. The
  compatibility queue uses a 5 ms clock and checks repeat spacing at
  feedback ingress. Cross-host AES-128 Main passed at 3.16 Mbit/s in both
  interoperability directions. Extend cross-host runs to longer impairments,
  higher rates, and multipath.
- Extend bidirectional interoperability across current librist platforms.
  The pinned Simple IPv6 receiver passes with an IPv6-resolving hostname.
  Bracketed numeric listener addresses still need an upstream fix.
