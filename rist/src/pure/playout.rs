use rist_core::packet::rtcp::SenderReport;
use rist_core::time::MPEGTS_CLOCK_HZ;
use rist_core::{OrderedPayloadBuffer, TimingMode, VirtualPorts};
use rist_mio::{
    AdvancedMediaMetadata, RtpMediaMetadata, WireOrderInput, WireReceivePath,
    WireRtpClockAssociation,
};
use std::io;
use std::time::{Duration, Instant};

use super::{ReceiveTimestamp, ReceiveTimestampClock};

#[derive(Default)]
pub(super) struct RtpClocks {
    by_ports: Vec<(VirtualPorts, RtpClock, RtcClock)>,
    simple_rtc_by_path: Vec<(WireReceivePath, WireRtpClockAssociation, RtcClock)>,
}

const CLOCKS_PER_STREAM: usize = rist_core::main_profile::DEFAULT_MAIN_FLOWS_PER_PEER;

impl RtpClocks {
    pub(super) fn reset_source(&mut self) {
        for (_, source, _) in &mut self.by_ports {
            *source = RtpClock::default();
        }
    }

    fn for_ports(&mut self, ports: VirtualPorts) -> &mut (VirtualPorts, RtpClock, RtcClock) {
        if let Some(index) = self.by_ports.iter().position(|(key, _, _)| *key == ports) {
            if index + 1 < self.by_ports.len() {
                let clock = self.by_ports.remove(index);
                self.by_ports.push(clock);
            }
        } else {
            if self.by_ports.len() == CLOCKS_PER_STREAM {
                self.by_ports.remove(0);
            }
            self.by_ports
                .push((ports, RtpClock::default(), RtcClock::default()));
        }
        self.by_ports.last_mut().expect("an RTP clock was selected")
    }

    fn rtc_clock(
        &mut self,
        path: WireReceivePath,
        ports: VirtualPorts,
        association: Option<WireRtpClockAssociation>,
    ) -> &mut RtcClock {
        let Some(association) = association else {
            return &mut self.for_ports(ports).2;
        };
        let clocks = &mut self.simple_rtc_by_path;
        if let Some(index) = clocks.iter().position(|(source, _, _)| *source == path) {
            if index + 1 < clocks.len() {
                let entry = clocks.remove(index);
                clocks.push(entry);
            }
        } else {
            if clocks.len() == CLOCKS_PER_STREAM {
                clocks.remove(0);
            }
            clocks.push((path, association, RtcClock::default()));
        }
        let entry = clocks.last_mut().expect("an RTC path was selected");
        if entry.1 != association {
            entry.1 = association;
            entry.2 = RtcClock::default();
        }
        &mut entry.2
    }
}

pub(super) struct PacketTiming {
    pub(super) arrived_at: Instant,
    pub(super) timestamp: ReceiveTimestamp,
    pub(super) capture_ntp: Option<u64>,
    pub(super) deadline: Option<Instant>,
    pub(super) packet_time: Option<Instant>,
}

pub(super) fn packet_timing(
    input: &WireOrderInput,
    clocks: &mut RtpClocks,
    ordering: &OrderedPayloadBuffer,
    mode: TimingMode,
    buffer: Option<Duration>,
    arrival_clock: (Instant, u64),
    now: Instant,
) -> io::Result<PacketTiming> {
    let arrived_at = input
        .advanced_media
        .map(|media| media.arrived_at)
        .or_else(|| input.rtp_media.map(|media| media.arrived_at))
        .unwrap_or(now);
    let timestamp = match (mode, input.advanced_media, input.rtp_media) {
        (TimingMode::Arrival, _, _) | (_, None, None) => ReceiveTimestamp {
            value: arrival_ntp(arrived_at, arrival_clock),
            clock: ReceiveTimestampClock::Arrival,
        },
        (_, Some(media), _) => ReceiveTimestamp {
            value: media.source_ntp,
            clock: ReceiveTimestampClock::AdvancedSource,
        },
        (_, None, Some(media)) => ReceiveTimestamp {
            value: (u64::from(media.timestamp) << 32) / MPEGTS_CLOCK_HZ,
            clock: ReceiveTimestampClock::Rtp,
        },
    };
    let mut capture_ntp = input.advanced_capture_ntp;
    let mut packet_time = None;
    let advance = !input.payload.duplicate && !input.payload.recovered;
    let deadline = if let Some(buffer) = buffer {
        Some(match mode {
            TimingMode::Source => {
                let source_at = if let Some(media) = input.advanced_media {
                    media.source_at
                } else if let Some(media) = input.rtp_media {
                    clocks
                        .for_ports(media.virtual_ports)
                        .1
                        .source_time(media, buffer, advance)
                } else {
                    arrived_at
                };
                packet_time = Some(source_at);
                source_release_deadline(source_at, arrived_at, buffer)
            }
            TimingMode::Arrival => {
                let estimated = input
                    .payload
                    .recovered
                    .then(|| ordering.interpolated_playout_deadline(input.payload.sequence))
                    .flatten();
                packet_time = estimated
                    .and_then(|deadline| deadline.checked_sub(buffer))
                    .or(Some(arrived_at));
                estimated.unwrap_or_else(|| arrived_at.checked_add(buffer).unwrap_or(arrived_at))
            }
            TimingMode::Rtc => {
                let local_clock = (rist_core::time::ntp_now(), Instant::now());
                if let Some(media) = input.advanced_media {
                    packet_time = capture_ntp
                        .and_then(|base| wall_packet_time(base, local_clock))
                        .or(Some(media.source_at));
                    advanced_rtc_deadline(media, capture_ntp, buffer, local_clock)
                } else {
                    let (media, report) =
                        input.rtp_media.zip(input.sender_report).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "realtime RTP requires an RTCP sender report",
                            )
                        })?;
                    let base = clocks
                        .rtc_clock(
                            input.path,
                            media.virtual_ports,
                            input.sender_report_association,
                        )
                        .source_ntp(media, report, advance);
                    capture_ntp = Some(base);
                    packet_time = wall_packet_time(base, local_clock);
                    wall_release_deadline(base, arrived_at, buffer, local_clock)
                }
            }
        })
    } else {
        None
    };
    Ok(PacketTiming {
        arrived_at,
        timestamp,
        capture_ntp,
        deadline,
        packet_time,
    })
}

fn arrival_ntp(at: Instant, (origin, origin_ntp): (Instant, u64)) -> u64 {
    let duration = at.max(origin) - at.min(origin);
    let delta = ((duration.as_nanos() << 32) / 1_000_000_000) as u64;
    if at >= origin {
        origin_ntp.wrapping_add(delta)
    } else {
        origin_ntp.wrapping_sub(delta)
    }
}

/// Anchor Rust's duration clock to the arrival timestamp origin used by librist.
pub(super) fn arrival_clock() -> (Instant, u64) {
    let before = Instant::now();
    let ntp = arrival_timestamp_ntp();
    let after = Instant::now();
    (before + (after - before) / 2, ntp)
}

pub(super) fn arrival_timestamp_ntp() -> u64 {
    arrival_clock_duration()
        .map(rist_core::time::ntp_from_unix_duration)
        .unwrap_or_else(rist_core::time::ntp_now)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn arrival_clock_duration() -> Option<Duration> {
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: CLOCK_MONOTONIC writes one timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, time.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: clock_gettime succeeded and initialized the timespec.
    let time = unsafe { time.assume_init() };
    Some(Duration::new(
        u64::try_from(time.tv_sec).ok()?,
        u32::try_from(time.tv_nsec).ok()?,
    ))
}

#[cfg(target_os = "macos")]
fn arrival_clock_duration() -> Option<Duration> {
    fn boot_time() -> Option<libc::timeval> {
        let mut mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
        let mut value = std::mem::MaybeUninit::<libc::timeval>::uninit();
        let mut size = std::mem::size_of::<libc::timeval>();
        // SAFETY: mib contains the two selectors for KERN_BOOTTIME and value
        // is writable for size bytes. The null new value makes this a read.
        let result = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                value.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        // SAFETY: a successful full-size read initializes the timeval.
        (result == 0 && size == std::mem::size_of::<libc::timeval>())
            .then(|| unsafe { value.assume_init() })
    }

    // The Darwin reference uses gettimeofday minus KERN_BOOTTIME, which
    // includes suspend. Sample again if a wall-clock change moved boottime.
    for _ in 0..3 {
        let boot = boot_time()?;
        let mut current = std::mem::MaybeUninit::<libc::timeval>::uninit();
        // SAFETY: gettimeofday writes one timeval; the unused timezone is null.
        if unsafe { libc::gettimeofday(current.as_mut_ptr(), std::ptr::null_mut()) } != 0 {
            return None;
        }
        // SAFETY: gettimeofday succeeded and initialized the timeval.
        let current = unsafe { current.assume_init() };
        let confirmation = boot_time()?;
        if boot.tv_sec == confirmation.tv_sec && boot.tv_usec == confirmation.tv_usec {
            let elapsed = (i128::from(current.tv_sec) - i128::from(boot.tv_sec)) * 1_000_000
                + i128::from(current.tv_usec)
                - i128::from(boot.tv_usec);
            return Some(Duration::from_micros(u64::try_from(elapsed).ok()?));
        }
    }
    None
}

#[cfg(windows)]
fn arrival_clock_duration() -> Option<Duration> {
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryPerformanceCounter(value: *mut i64) -> i32;
        fn QueryPerformanceFrequency(value: *mut i64) -> i32;
    }
    let mut ticks = 0;
    let mut frequency = 0;
    // SAFETY: LARGE_INTEGER is a signed 64-bit value with the alignment of i64.
    if unsafe { QueryPerformanceFrequency(&mut frequency) } == 0
        || unsafe { QueryPerformanceCounter(&mut ticks) } == 0
        || frequency <= 0
        || ticks < 0
    {
        return None;
    }
    let frequency = frequency as u128;
    let nanos = (ticks as u128 * 1_000_000_000 + frequency / 2) / frequency;
    Some(Duration::from_nanos(u64::try_from(nanos).ok()?))
}

#[cfg(not(any(unix, windows)))]
fn arrival_clock_duration() -> Option<Duration> {
    None
}

pub(super) fn release_deadline(media: AdvancedMediaMetadata, buffer: Duration) -> Instant {
    source_release_deadline(media.source_at, media.arrived_at, buffer)
}

pub(super) fn source_release_deadline(
    source_at: Instant,
    arrived_at: Instant,
    buffer: Duration,
) -> Instant {
    // Keep the original source target. The queue evaluates residence age
    // separately, with different limits for contiguous data and gaps.
    source_at.checked_add(buffer).unwrap_or(arrived_at)
}

pub(super) fn advanced_rtc_deadline(
    media: AdvancedMediaMetadata,
    capture_ntp: Option<u64>,
    buffer: Duration,
    local_clock: (u64, Instant),
) -> Instant {
    capture_ntp.map_or_else(
        || release_deadline(media, buffer),
        |source_ntp| wall_release_deadline(source_ntp, media.arrived_at, buffer, local_clock),
    )
}

fn wall_release_deadline(
    source_ntp: u64,
    arrived_at: Instant,
    buffer: Duration,
    (now_ntp, now): (u64, Instant),
) -> Instant {
    let local_delta = source_ntp.wrapping_sub(now_ntp) as i64;
    let wait_ns = ((i128::from(local_delta) * 1_000_000_000) >> 32) + buffer.as_nanos() as i128;
    let wait = Duration::from_nanos(wait_ns.clamp(0, i128::from(u64::MAX)) as u64);
    now.checked_add(wait).unwrap_or(arrived_at)
}

fn wall_packet_time(source_ntp: u64, (now_ntp, now): (u64, Instant)) -> Option<Instant> {
    let delta = source_ntp.wrapping_sub(now_ntp) as i64;
    let nanos = (i128::from(delta) * 1_000_000_000) >> 32;
    let distance = Duration::from_nanos(u64::try_from(nanos.unsigned_abs()).ok()?);
    if nanos < 0 {
        now.checked_sub(distance)
    } else {
        now.checked_add(distance)
    }
}

const RTP_DRIFT_WINDOW: Duration = Duration::from_secs(1);
const RTP_DRIFT_MAX_SLEW_NS: i64 = 500_000;
const RTP_DRIFT_MIN_SAMPLES: u32 = 8;

#[derive(Default)]
pub(super) struct RtpClock {
    anchor: Option<(u32, Instant)>,
    window_start: Option<Instant>,
    window_min_offset_ns: i64,
    window_samples: u32,
}

impl RtpClock {
    pub(super) fn source_time(
        &mut self,
        media: RtpMediaMetadata,
        buffer: Duration,
        advance: bool,
    ) -> Instant {
        let Some((timestamp, mut source_at)) = self.anchor else {
            if advance {
                self.anchor = Some((media.timestamp, media.arrived_at));
                self.window_start = Some(media.arrived_at);
                self.window_min_offset_ns = i64::MAX;
                self.window_samples = 0;
            }
            return media.arrived_at;
        };
        let delta = media.timestamp.wrapping_sub(timestamp) as i32;
        let distance =
            Duration::from_nanos(u64::from(delta.unsigned_abs()) * 1_000_000_000 / MPEGTS_CLOCK_HZ);
        let mut mapped = if delta < 0 {
            source_at.checked_sub(distance)
        } else {
            source_at.checked_add(distance)
        }
        .unwrap_or(media.arrived_at);
        let jump = mapped.max(media.arrived_at) - mapped.min(media.arrived_at);
        if advance && jump > buffer.saturating_mul(2).max(Duration::from_secs(1)) {
            // A discontinuous source clock starts a new arrival anchor.
            self.anchor = Some((media.timestamp, media.arrived_at));
            self.window_start = Some(media.arrived_at);
            self.window_min_offset_ns = i64::MAX;
            self.window_samples = 0;
            return media.arrived_at;
        }
        if advance {
            // Track the minimum arrival-vs-mapped offset over 1-second windows.
            // Queuing jitter is strictly positive delay, so the window minimum
            // isolates true crystal clock skew and slews the anchor gently
            // without chasing short-term jitter bursts.
            let offset_ns = signed_instant_diff_ns(media.arrived_at, mapped);
            self.window_min_offset_ns = self.window_min_offset_ns.min(offset_ns);
            self.window_samples = self.window_samples.saturating_add(1);
            let window_start = *self.window_start.get_or_insert(media.arrived_at);
            if media.arrived_at.saturating_duration_since(window_start) >= RTP_DRIFT_WINDOW {
                if self.window_samples >= RTP_DRIFT_MIN_SAMPLES {
                    let slew_ns = (self.window_min_offset_ns / 8)
                        .clamp(-RTP_DRIFT_MAX_SLEW_NS, RTP_DRIFT_MAX_SLEW_NS);
                    if slew_ns != 0 {
                        source_at = shift_instant_ns(source_at, slew_ns);
                        mapped = shift_instant_ns(mapped, slew_ns);
                        self.anchor = Some((timestamp, source_at));
                    }
                }
                self.window_start = Some(media.arrived_at);
                self.window_min_offset_ns = i64::MAX;
                self.window_samples = 0;
            }
            if delta >= 1 << 30 {
                self.anchor = Some((media.timestamp, mapped));
            }
        }
        mapped
    }
}

fn signed_instant_diff_ns(later: Instant, earlier: Instant) -> i64 {
    if later >= earlier {
        i64::try_from(later.duration_since(earlier).as_nanos()).unwrap_or(i64::MAX)
    } else {
        let mag = i64::try_from(earlier.duration_since(later).as_nanos()).unwrap_or(i64::MAX);
        -mag
    }
}

fn shift_instant_ns(instant: Instant, delta_ns: i64) -> Instant {
    let magnitude = Duration::from_nanos(delta_ns.unsigned_abs());
    if delta_ns >= 0 {
        instant.checked_add(magnitude).unwrap_or(instant)
    } else {
        instant.checked_sub(magnitude).unwrap_or(instant)
    }
}

#[derive(Default)]
pub(super) struct RtcClock {
    anchor: Option<(u32, u64)>,
}

impl RtcClock {
    #[cfg(test)]
    pub(super) fn release_deadline(
        &mut self,
        media: RtpMediaMetadata,
        report: SenderReport,
        buffer: Duration,
        advance: bool,
        local_clock: (u64, Instant),
    ) -> Instant {
        let source_ntp = self.source_ntp(media, report, advance);
        wall_release_deadline(source_ntp, media.arrived_at, buffer, local_clock)
    }

    fn source_ntp(&mut self, media: RtpMediaMetadata, report: SenderReport, advance: bool) -> u64 {
        // The first sender report establishes the NTP epoch of the flow.
        // Later reports may jitter and must not move an established timeline.
        let (timestamp, ntp) = self
            .anchor
            .unwrap_or((report.rtp_timestamp, report.ntp_timestamp));
        let delta = media.timestamp.wrapping_sub(timestamp) as i32;
        let ntp_delta = (i64::from(delta) << 32) / MPEGTS_CLOCK_HZ as i64;
        let source_ntp = ntp.wrapping_add_signed(ntp_delta);
        if self.anchor.is_none() {
            self.anchor = Some((timestamp, ntp));
        } else if advance && delta >= 1 << 30 {
            self.anchor = Some((media.timestamp, source_ntp));
        }

        source_ntp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pure::Receiver;
    use rist_core::advanced::AdvancedHeader;
    use rist_core::{MainSenderCore, Profile, PskKey, SimpleSenderCore, TimingMode};
    use std::net::{SocketAddr, UdpSocket};
    use std::thread;

    #[test]
    fn playout_preserves_the_source_target_for_queue_age_checks() {
        let start = Instant::now();
        let buffer = Duration::from_millis(50);
        let mut media = AdvancedMediaMetadata {
            header: AdvancedHeader::direct(3, 0, 2),
            source_ntp: 0,
            source_at: start,
            arrived_at: start + Duration::from_millis(7),
        };
        assert_eq!(release_deadline(media, buffer), start + buffer);
        media.source_at = start + Duration::from_secs(10);
        assert_eq!(release_deadline(media, buffer), media.source_at + buffer);
    }

    #[test]
    fn rtp_clocks_keep_separate_ports_through_the_90_khz_wrap() {
        let start = Instant::now();
        let mut clocks = RtpClocks::default();
        let mut media = RtpMediaMetadata {
            flow_id: 2,
            timestamp: u32::MAX - 899,
            virtual_ports: VirtualPorts::default(),
            bonded: true,
            arrived_at: start,
        };
        let window = Duration::from_millis(100);
        let first = media.virtual_ports;
        let second = VirtualPorts {
            src: first.src,
            dst: first.dst + 1,
        };
        assert_eq!(
            clocks.for_ports(first).1.source_time(media, window, true),
            start
        );
        media.timestamp = 900;
        media.arrived_at = start + Duration::from_millis(30);
        assert_eq!(
            clocks.for_ports(first).1.source_time(media, window, true),
            start + Duration::from_millis(20)
        );
        media.timestamp = 0;
        media.arrived_at = start + Duration::from_millis(40);
        assert_eq!(
            clocks.for_ports(second).1.source_time(media, window, true),
            media.arrived_at
        );
        assert_eq!(
            clocks.for_ports(first).1.source_time(media, window, false),
            start + Duration::from_millis(10)
        );
    }

    #[test]
    fn timed_receiver_urls_select_the_source_or_arrival_timeline() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let flow = 0x1122_3344;
        let delay = Duration::from_secs(1);
        // Keep the source spacing below the queue residence grace, so this
        // fixture distinguishes the two clocks without exercising age safety.
        let source_spacing = Duration::from_micros(62_500);
        for (profile, secret) in [
            (Profile::Simple, ""),
            (Profile::Main, ""),
            (Profile::Main, "&secret=timing-test-key&aes-type=128"),
        ] {
            for mode in ["source", "arrival"] {
                let receiver = Receiver::bind_url(
                    profile,
                    &format!("rist://@127.0.0.1:0?timing-mode={mode}&buffer=1000{secret}"),
                )
                .unwrap();
                let destination = receiver.local_addr().unwrap();
                let mut receiver = receiver.into_ordered(16, Duration::ZERO);
                let socket = UdpSocket::bind(local).unwrap();
                let mut simple = SimpleSenderCore::new(flow, 4);
                let mut main = MainSenderCore::new(flow, 4);
                if !secret.is_empty() {
                    main.set_tx_key(PskKey::new(128, b"timing-test-key").unwrap());
                }
                let start = Instant::now();
                for (payload, ntp) in [(b"first", 0), (b"other", 1 << 28)] {
                    let bytes = match profile {
                        Profile::Simple => simple.send_payload(payload, ntp, start).bytes,
                        Profile::Main => main.send_payload(payload, ntp, start).bytes,
                        Profile::Advanced => unreachable!(),
                    };
                    socket.send_to(&bytes, destination).unwrap();
                }
                let mut buf = [0; 1500];
                while receiver.pending_len() < 2 {
                    assert!(receiver.recv(&mut buf).unwrap().is_none());
                    assert!(
                        start.elapsed() < delay,
                        "{profile:?} {mode} did not buffer its RTP burst"
                    );
                    thread::yield_now();
                }
                let elapsed = start.elapsed();
                let first_due = receiver.next_output_deadline().unwrap();
                assert!(first_due >= start + delay);
                let first = receiver.release_at(first_due);
                assert_eq!(first[0].payload, b"first");
                let spacing = receiver
                    .next_output_deadline()
                    .map_or(Duration::ZERO, |next| next - first_due);
                if mode == "source" {
                    assert_eq!(spacing, source_spacing);
                } else {
                    assert!(
                        spacing <= elapsed,
                        "{profile:?} paced on the RTP source clock"
                    );
                }
            }
        }
    }

    #[test]
    fn receive_bonds_apply_source_and_arrival_deadlines_to_their_own_sockets() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let flow = 0x1122_3344;
        let buffer = Duration::from_secs(1);
        let source_spacing = Duration::from_micros(62_500);
        for profile in [Profile::Simple, Profile::Main, Profile::Advanced] {
            let receiver = Receiver::builder(profile)
                .bonded_receive_urls(&[
                    "rist://@127.0.0.1:0?timing-mode=source&buffer=1000",
                    "rist://@127.0.0.1:0?timing-mode=arrival&buffer=1000",
                ])
                .unwrap()
                .bind()
                .unwrap();
            let addresses = receiver.listener_addrs().unwrap();
            let mut receiver = receiver.into_ordered(16, Duration::ZERO);
            let wire = UdpSocket::bind(local).unwrap();
            let mut simple = SimpleSenderCore::new(flow, 8);
            let mut main = MainSenderCore::new(flow, 8);
            if profile == Profile::Advanced {
                let report = main.build_sender_report(rist_core::time::ntp_now());
                for address in &addresses {
                    wire.send_to(&report.bytes, address).unwrap();
                }
            }
            let start = Instant::now();
            for index in 0..4u32 {
                let payload = [index as u8];
                let ntp = u64::from(index) << 28;
                let bytes = match profile {
                    Profile::Simple => simple.send_payload(&payload, ntp, start).bytes,
                    Profile::Main => main.send_payload(&payload, ntp, start).bytes,
                    Profile::Advanced => {
                        let mut bytes = Vec::new();
                        AdvancedHeader::direct(index, index * 62_500, flow)
                            .encode(&payload, &mut bytes)
                            .unwrap();
                        bytes
                    }
                };
                wire.send_to(&bytes, addresses[(index / 2) as usize])
                    .unwrap();
            }
            let mut scratch = [0; 1500];
            while receiver.pending_len() < 4 {
                assert!(receiver.recv_block(&mut scratch).unwrap().is_none());
                assert!(
                    start.elapsed() < source_spacing,
                    "{profile:?} media did not enter the bond"
                );
                thread::yield_now();
            }
            let first = receiver.next_output_deadline().unwrap();
            assert!(first >= start + buffer);
            assert_eq!(receiver.release_at(first)[0].payload, [0]);
            let next = receiver.next_output_deadline().unwrap();
            assert_eq!(next - first, source_spacing, "{profile:?}");
            let remaining = receiver.release_at(next);
            assert_eq!(
                remaining
                    .iter()
                    .map(|packet| packet.payload[0])
                    .collect::<Vec<_>>(),
                [1, 2, 3],
                "{profile:?}"
            );
        }
    }

    #[test]
    fn receiver_caller_url_retains_timing_configuration() {
        let receiver = Receiver::connect_url(
            Profile::Main,
            "rist://127.0.0.1:5001?timing-mode=arrival&buffer-min=100&buffer-max=400",
        )
        .unwrap();
        let receiver = receiver.into_ordered(8, Duration::ZERO);
        let config = receiver.playout_config().unwrap();
        assert_eq!(config.mode, TimingMode::Arrival);
        assert_eq!(config.buffer, Duration::from_millis(250));

        let advanced = Receiver::bind_url(
            Profile::Advanced,
            "rist://@127.0.0.1:0?timing-mode=rtc&buffer=250",
        )
        .unwrap()
        .into_ordered(8, Duration::ZERO);
        let config = advanced.playout_config().unwrap();
        assert_eq!(config.mode, TimingMode::Rtc);
        assert_eq!(config.buffer, Duration::from_millis(250));
    }

    #[test]
    fn advanced_realtime_uses_wall_time_with_source_clock_during_startup() {
        let now = Instant::now();
        let buffer = Duration::from_millis(500);
        let media = AdvancedMediaMetadata {
            header: AdvancedHeader::direct(3, 0, 2),
            source_ntp: 1 << 29,
            source_at: now - Duration::from_millis(125),
            arrived_at: now,
        };
        assert_eq!(
            advanced_rtc_deadline(media, None, buffer, (0, now)),
            now + Duration::from_millis(375),
        );
        assert_eq!(
            advanced_rtc_deadline(media, Some(0_u64.wrapping_sub(1 << 30)), buffer, (0, now)),
            now + Duration::from_millis(250),
        );
        assert_eq!(
            advanced_rtc_deadline(media, Some(2 << 32), buffer, (0, now)),
            now + Duration::from_secs(2) + buffer,
        );
    }

    #[test]
    fn realtime_clock_keeps_sender_report_phase_through_rtp_and_ntp_wrap() {
        let now = Instant::now();
        let buffer = Duration::from_millis(250);
        let report = SenderReport {
            ssrc: 2,
            ntp_timestamp: u64::MAX - (1 << 30) + 1,
            rtp_timestamp: u32::MAX - 22_499,
            sender_packets: 0,
            sender_bytes: 0,
        };
        let mut media = RtpMediaMetadata {
            flow_id: 2,
            timestamp: 0,
            virtual_ports: VirtualPorts::default(),
            bonded: false,
            arrived_at: now,
        };
        let mut clock = RtcClock::default();
        assert_eq!(
            clock.release_deadline(media, report, buffer, true, (0, now)),
            now + buffer
        );

        media.timestamp = 22_500;
        let jittered_report = SenderReport {
            ntp_timestamp: 1 << 31,
            rtp_timestamp: 22_500,
            ..report
        };
        let later = now + Duration::from_millis(100);
        media.arrived_at = later;
        assert_eq!(
            clock.release_deadline(media, jittered_report, buffer, true, (1 << 29, later)),
            later + Duration::from_millis(375)
        );
    }

    #[test]
    fn simple_clock_reanchors_after_a_pairing_revision_and_keeps_sibling_clocks() {
        let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let path = WireReceivePath {
            local: addr(1000),
            remote: addr(2001),
            bonded: true,
        };
        let sibling = WireReceivePath {
            local: addr(3000),
            remote: addr(4001),
            bonded: true,
        };
        let association = WireRtpClockAssociation {
            local: addr(1001),
            remote: addr(7003),
            revision: 1,
        };
        let sibling_association = WireRtpClockAssociation {
            local: addr(3001),
            remote: addr(7005),
            revision: 2,
        };
        let renewed = WireRtpClockAssociation {
            revision: 3,
            ..association
        };
        let ports = VirtualPorts::default();
        let media = RtpMediaMetadata {
            flow_id: 42,
            timestamp: 9_000,
            virtual_ports: ports,
            bonded: true,
            arrived_at: Instant::now(),
        };
        let report = |ntp_timestamp| SenderReport {
            ssrc: 42,
            ntp_timestamp,
            rtp_timestamp: media.timestamp,
            sender_packets: 0,
            sender_bytes: 0,
        };
        let mut clocks = RtpClocks::default();
        let mut source_time = |path, association, ntp| {
            clocks
                .rtc_clock(path, ports, Some(association))
                .source_ntp(media, report(ntp), true)
        };
        assert_eq!(source_time(path, association, 10 << 32), 10 << 32);
        assert_eq!(
            source_time(sibling, sibling_association, 11 << 32),
            11 << 32
        );
        assert_eq!(source_time(path, association, 12 << 32), 10 << 32);
        assert_eq!(source_time(path, renewed, 13 << 32), 13 << 32);
        assert_eq!(
            source_time(sibling, sibling_association, 14 << 32),
            11 << 32
        );
    }

    #[test]
    fn realtime_receivers_wait_for_their_own_sender_report_and_use_its_wall_clock() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let flow = 0x1122_3344;
        let buffer = Duration::from_millis(750);
        for (profile, secret) in [
            (Profile::Simple, ""),
            (Profile::Main, ""),
            (Profile::Main, "&secret=timing-test-key&aes-type=128"),
        ] {
            let receiver = Receiver::bind_url(
                profile,
                &format!("rist://@127.0.0.1:0?timing-mode=rtc&buffer=750{secret}"),
            )
            .unwrap();
            let destination = receiver.local_addr().unwrap();
            let mut receiver = receiver.into_ordered(16, Duration::ZERO);
            let mut simple = (profile == Profile::Simple)
                .then(|| rist_mio::SimpleMioSender::connect(local, destination, flow, 8).unwrap());
            let main_socket = UdpSocket::bind(local).unwrap();
            let mut main = MainSenderCore::new(flow, 8);
            if !secret.is_empty() {
                main.set_tx_key(PskKey::new(128, b"timing-test-key").unwrap());
            }
            let sent_at = Instant::now();
            let report_ntp = rist_core::time::ntp_now().wrapping_sub(1 << 30);
            let mut buf = [0; 1500];
            for has_own_report in [false, true] {
                if let Some(simple) = &mut simple {
                    let report_flow = if has_own_report { flow } else { flow ^ 2 };
                    let report =
                        SimpleSenderCore::new(report_flow, 8).build_sender_report(report_ntp);
                    if has_own_report {
                        simple.send_rtcp(&report).unwrap();
                    } else {
                        let mut other =
                            rist_mio::SimpleMioSender::connect(local, destination, flow, 8)
                                .unwrap();
                        other.send_rtcp(&report).unwrap();
                    }
                } else {
                    let report = main.build_sender_report(report_ntp);
                    if has_own_report {
                        main_socket.send_to(&report.bytes, destination).unwrap();
                    } else {
                        UdpSocket::bind(local)
                            .unwrap()
                            .send_to(&report.bytes, destination)
                            .unwrap();
                    }
                }
                let timeout = Instant::now() + Duration::from_millis(250);
                loop {
                    let processed = match receiver.receiver_mut() {
                        Receiver::Simple(transport) => {
                            transport
                                .try_recv_rtcp_and_respond_with_progress(&mut buf)
                                .unwrap()
                                .1
                        }
                        Receiver::Main(transport) => {
                            let (media, processed) = transport
                                .try_recv_payload_for_ordering_with_progress(&mut buf)
                                .unwrap();
                            assert!(media.is_none());
                            processed
                        }
                    };
                    if processed {
                        break;
                    }
                    assert!(
                        Instant::now() < timeout,
                        "{profile:?} sender report did not arrive"
                    );
                    thread::yield_now();
                }
                let payload = if has_own_report { b"clock" } else { b"early" };
                let mut send_media = || {
                    if let Some(simple) = &mut simple {
                        let packet =
                            simple.build_payload_with_sequence(0, payload, report_ntp, sent_at);
                        simple.send_outbound(&packet).unwrap();
                    } else {
                        main.set_next_rtp_sequence(0);
                        let packet = main.send_payload(payload, report_ntp, sent_at);
                        main_socket.send_to(&packet.bytes, destination).unwrap();
                    }
                };
                if !has_own_report {
                    send_media();
                    loop {
                        let (media, processed) = match receiver.receiver_mut() {
                            Receiver::Simple(transport) => transport
                                .try_recv_payload_for_ordering_with_progress(&mut buf)
                                .unwrap(),
                            Receiver::Main(transport) => transport
                                .try_recv_payload_for_ordering_with_progress(&mut buf)
                                .unwrap(),
                        };
                        assert!(media.is_none(), "{profile:?} accepted a foreign report");
                        if processed {
                            break;
                        }
                        assert!(
                            Instant::now() < timeout,
                            "{profile:?} early media did not arrive"
                        );
                        thread::yield_now();
                    }
                    continue;
                }
                loop {
                    send_media();
                    assert!(receiver.recv(&mut buf).unwrap().is_none());
                    if receiver.next_output_deadline().is_some() || Instant::now() >= timeout {
                        break;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                let due = receiver
                    .next_output_deadline()
                    .unwrap_or_else(|| panic!("{profile:?} RTP after its own report, {secret:?}"));
                let expected = sent_at + buffer - Duration::from_millis(250);
                assert!(due.max(expected) - due.min(expected) < Duration::from_millis(50));
                let output = receiver.release_at(due);
                assert_eq!(output.len(), 1);
                assert_eq!(output[0].payload, b"clock");
            }
        }
    }

    #[test]
    fn ordered_advanced_receiver_dejitters_a_udp_burst_across_the_clock_wrap() {
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let flow = 0x1234_abcc;
        let receiver = Receiver::bind(Profile::Advanced, local, flow).unwrap();
        let destination = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind(local).unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let buffer = Duration::from_millis(200);
        let mut receiver = receiver
            .into_ordered(8, Duration::from_millis(500))
            .with_advanced_playout(buffer)
            .unwrap();
        let mut main = MainSenderCore::new(flow, 8);
        let initial = main.send_payload(b"Main", rist_core::time::ntp_now(), Instant::now());
        sender.send_to(&initial.bytes, destination).unwrap();
        let mut recv_buf = [0; 1500];
        let timeout = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(payload) = receiver.recv(&mut recv_buf).unwrap() {
                assert_eq!(payload.payload, b"Main");
                break;
            }
            assert!(Instant::now() < timeout, "Main fallback did not arrive");
            thread::sleep(Duration::from_millis(1));
        }
        for (sequence, timestamp) in [(1, u32::MAX - 4_999), (2, 15_000)] {
            let mut wire = Vec::new();
            AdvancedHeader::direct(sequence, timestamp, flow)
                .encode(b"Advanced", &mut wire)
                .unwrap();
            sender.send_to(&wire, destination).unwrap();
        }
        let first_due = loop {
            assert!(receiver.recv(&mut recv_buf).unwrap().is_none());
            if receiver
                .receiver()
                .advanced_media_metadata(sender_addr)
                .is_some_and(|media| media.header.sequence == 2)
            {
                break receiver.next_output_deadline().unwrap();
            }
            assert!(Instant::now() < timeout, "Advanced burst did not arrive");
            thread::sleep(Duration::from_millis(1));
        };
        for sequence in [1, 2] {
            loop {
                if let Some(payload) = receiver.recv(&mut recv_buf).unwrap() {
                    assert_eq!(payload.sequence, sequence);
                    assert!(Instant::now() >= first_due);
                    break;
                }
                assert!(Instant::now() < timeout, "ordered output did not release");
                thread::sleep(Duration::from_millis(1));
            }
            if sequence == 1 {
                let next = receiver.next_output_deadline().expect("second deadline");
                let expected = first_due + Duration::from_millis(20);
                assert!(
                    next.saturating_duration_since(expected)
                        .max(expected.saturating_duration_since(next))
                        <= Duration::from_micros(2)
                );
            }
        }
        assert_eq!(receiver.next_output_deadline(), None);
    }

    #[test]
    fn rtp_clock_tracks_persistent_crystal_drift_without_chasing_jitter() {
        // Simulate 1 full hour (3,600 s) at 10 packets/s with ±50 ppm crystal
        // skew (180 ms raw drift per hour, 6x a 30 ms playout buffer) plus
        // periodic 20 ms network queuing jitter bursts.
        let buffer = Duration::from_millis(30);
        for drift_ppm in [50_i64, -50_i64] {
            let mut clock = RtpClock::default();
            let start = Instant::now();
            let mut max_steady_error = Duration::ZERO;
            let step_ms = 100u64;
            for step in 0..36_000u64 {
                let true_elapsed_ns = step * step_ms * 1_000_000;
                // Receiver arrival time drifts relative to sender's 90 kHz clock.
                let skew_ns =
                    (i128::from(true_elapsed_ns) * i128::from(drift_ppm) / 1_000_000) as i64;
                // Add 20 ms queuing jitter on 40% of packets; 60% arrive on-time.
                let jitter_ns = if step % 5 < 2 { 20_000_000 } else { 0 };
                let arrived_ns = (true_elapsed_ns as i64 + skew_ns + jitter_ns).max(0) as u64;
                let arrived_at = start + Duration::from_nanos(arrived_ns);
                let rtp_ts = ((step * step_ms * MPEGTS_CLOCK_HZ) / 1_000) as u32;
                let media = RtpMediaMetadata {
                    flow_id: 2,
                    timestamp: rtp_ts,
                    virtual_ports: VirtualPorts::default(),
                    bonded: false,
                    arrived_at,
                };
                let source_at = clock.source_time(media, buffer, true);
                // Measure baseline error on unjittered packets once settled
                // (even when packet 0 arrived with a 20 ms jitter spike).
                if step >= 600 && jitter_ns == 0 {
                    let error = source_at.max(arrived_at) - source_at.min(arrived_at);
                    max_steady_error = max_steady_error.max(error);
                }
            }
            assert!(
                max_steady_error < Duration::from_millis(1),
                "drift {drift_ppm} ppm caused {max_steady_error:?} residual error after 1h"
            );
        }

        // With 0 ppm drift and heavy 25 ms jitter spikes, the minimum-delay
        // tracker must not chase jitter.
        let mut clock = RtpClock::default();
        let start = Instant::now();
        for step in 0..200u64 {
            let elapsed_ns = step * 100_000_000;
            let jitter_ns = if step % 3 == 1 { 25_000_000 } else { 0 };
            let media = RtpMediaMetadata {
                flow_id: 2,
                timestamp: ((step * 100 * MPEGTS_CLOCK_HZ) / 1_000) as u32,
                virtual_ports: VirtualPorts::default(),
                bonded: false,
                arrived_at: start + Duration::from_nanos(elapsed_ns + jitter_ns),
            };
            let source_at = clock.source_time(media, buffer, true);
            let expected = start + Duration::from_nanos(elapsed_ns);
            let diff = source_at.max(expected) - source_at.min(expected);
            assert!(
                diff <= Duration::from_micros(2),
                "jitter spike shifted source timeline by {diff:?}"
            );
        }
    }
}
