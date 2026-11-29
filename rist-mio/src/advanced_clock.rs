use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

use rist_core::advanced::ADVANCED_CLOCK_HZ;
use rist_core::packet::rtcp::SenderReport;

// A signed delta in the 1 MHz RTP clock becomes ambiguous after ~36 minutes.
const MAX_CAPTURE_CLOCK_AGE: Duration = Duration::from_secs(30 * 60);
const MAX_REPORT_ENCODING_DELAY_US: u32 = 100_000;

#[derive(Clone, Copy)]
pub(super) struct AdvancedCaptureClock {
    pub(super) ntp: u64,
    pub(super) rtp: u32,
    pub(super) received: Instant,
}

impl AdvancedCaptureClock {
    pub(super) fn from_type8(outer_rtp: u32, report: SenderReport, now: Instant) -> Option<Self> {
        // librist samples the same sender clock when it writes the inner 90 kHz
        // report and when it wraps it in the outer 1 MHz RTP header. There are
        // nine 1 MHz phases for a wrapping 90 kHz value, spaced ~477 seconds
        // apart. Choose the one nearest the outer sample to remove the time
        // taken to build and wrap the report.
        let (rtp, skew_us) = (0..9)
            .map(|phase| {
                let ticks = u64::from(report.rtp_timestamp) + (phase << 32);
                let rtp = ((100 * ticks + 4) / 9) as u32;
                let skew_us = (outer_rtp.wrapping_sub(rtp) as i32).unsigned_abs();
                (rtp, skew_us)
            })
            .min_by_key(|&(_, skew_us)| skew_us)?;
        (skew_us <= MAX_REPORT_ENCODING_DELAY_US).then_some(Self {
            ntp: report.ntp_timestamp,
            rtp,
            received: now,
        })
    }

    pub(super) fn current(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.received) <= MAX_CAPTURE_CLOCK_AGE
    }

    pub(super) fn source_ntp(
        &self,
        rtp: u32,
        arrived: Instant,
        arrival_ntp: u64,
        tolerance: Duration,
    ) -> Option<u64> {
        if !self.current(arrived) {
            return None;
        }
        let delta = i64::from(rtp.wrapping_sub(self.rtp) as i32);
        let ntp = self
            .ntp
            .wrapping_add_signed((delta << 32) / ADVANCED_CLOCK_HZ as i64);
        ntp_within(ntp, arrival_ntp, tolerance).then_some(ntp)
    }
}

pub(super) fn ntp_within(first: u64, second: u64, tolerance: Duration) -> bool {
    let delta = (first.wrapping_sub(second) as i64).unsigned_abs();
    u128::from(delta) <= (tolerance.as_nanos() << 32) / 1_000_000_000
}

pub(super) fn capture_clock_tolerance(buffer: Duration) -> Duration {
    buffer.saturating_mul(2).max(Duration::from_secs(1))
}

pub(super) fn store_capture_clock<Key: Eq + Hash>(
    clocks: &mut HashMap<Key, AdvancedCaptureClock>,
    key: Key,
    clock: AdvancedCaptureClock,
    now_ntp: u64,
    buffer: Duration,
    capacity: usize,
) {
    if clock.ntp == 0 || !ntp_within(clock.ntp, now_ntp, capture_clock_tolerance(buffer)) {
        return;
    }
    if let Some(previous) = clocks.get_mut(&key) {
        if !previous.current(clock.received) || (clock.ntp.wrapping_sub(previous.ntp) as i64) > 0 {
            *previous = clock;
        }
        return;
    }
    if clocks.len() >= capacity {
        clocks.retain(|_, existing| existing.current(clock.received));
    }
    if clocks.len() < capacity {
        clocks.insert(key, clock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rist_core::advanced::advanced_rtp_timestamp;
    use rist_core::time::mpegts_rtp_timestamp;

    #[test]
    fn type8_report_can_reconstruct_across_both_clock_rollovers() {
        let now = Instant::now();
        let clock_tolerance = Duration::from_secs(1);
        let ntp = u64::MAX - (1 << 23);
        let rtp = advanced_rtp_timestamp(ntp);
        let report = SenderReport {
            ssrc: 42,
            ntp_timestamp: ntp,
            rtp_timestamp: mpegts_rtp_timestamp(ntp),
            sender_packets: 0,
            sender_bytes: 0,
        };
        assert!(rtp > u32::MAX - 2000);
        let clock = AdvancedCaptureClock::from_type8(rtp.wrapping_add(20), report, now).unwrap();
        let original = ntp.wrapping_add(1 << 24);
        let capture = clock
            .source_ntp(
                advanced_rtp_timestamp(original),
                now + Duration::from_millis(4),
                original,
                clock_tolerance,
            )
            .unwrap();
        assert!(capture < 1 << 24);
        assert!(ntp_within(capture, original, Duration::from_micros(12)));
        assert!(AdvancedCaptureClock::from_type8(rtp.wrapping_add(101_000), report, now).is_none());
        assert!(clock
            .source_ntp(
                advanced_rtp_timestamp(original),
                now + MAX_CAPTURE_CLOCK_AGE + Duration::from_secs(1),
                original,
                clock_tolerance,
            )
            .is_none());
    }
}
