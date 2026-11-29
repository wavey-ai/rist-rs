use std::time::{Duration, Instant};

const MAX_RATE_WINDOW: Duration = Duration::from_secs(3);
const RATE_WINDOW: Duration = Duration::from_secs(1);
const MAX_SLIP: Duration = Duration::from_millis(50);

pub(super) struct Pacer {
    window_start: Option<Instant>,
    window_bytes: u64,
    rate_times_eight: u64,
    next_due: Option<Instant>,
    max_hold: Duration,
}

impl Pacer {
    pub(super) fn new(max_output_jitter: Duration) -> Self {
        Self {
            window_start: None,
            window_bytes: 0,
            rate_times_eight: 0,
            next_due: None,
            max_hold: max_output_jitter
                .saturating_mul(2)
                .max(Duration::from_millis(1)),
        }
    }

    pub(super) fn observe(&mut self, bytes: usize, now: Instant) {
        let Some(start) = self.window_start else {
            self.window_start = Some(now);
            return;
        };
        self.window_bytes = self.window_bytes.saturating_add(bytes as u64);
        let elapsed = now.saturating_duration_since(start);
        if elapsed < RATE_WINDOW {
            return;
        }
        if elapsed <= MAX_RATE_WINDOW {
            let scaled_bytes = u128::from(self.window_bytes) * 8 * 1_000_000_000;
            let bits_per_second =
                (scaled_bytes / elapsed.as_nanos()).min(u128::from(u64::MAX)) as u64;
            self.rate_times_eight = if self.rate_times_eight == 0 {
                bits_per_second.saturating_mul(8)
            } else {
                (self.rate_times_eight - self.rate_times_eight / 8).saturating_add(bits_per_second)
            };
        }
        self.window_start = Some(now);
        self.window_bytes = 0;
    }

    pub(super) fn deadline(&self, ready_at: Instant) -> Instant {
        self.next_due.map_or(ready_at, |due| {
            ready_at
                .checked_add(self.max_hold)
                .map_or(due, |limit| limit.min(due))
        })
    }

    pub(super) fn release(&mut self, bytes: usize, now: Instant) {
        let rate = self.rate_times_eight / 8;
        if rate == 0 {
            return;
        }
        // Re-anchor after a long stall or when max_hold bypassed the schedule.
        let due = self
            .next_due
            .filter(|&due| due <= now && now.saturating_duration_since(due) <= MAX_SLIP)
            .unwrap_or(now);
        let interval_ns = u128::from(bytes as u64) * 8 * 1_000_000_000 / u128::from(rate);
        self.next_due = due.checked_add(Duration::from_nanos(
            interval_ns.min(u128::from(u64::MAX)) as u64,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_rate_and_limits_scheduling_delay() {
        let start = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(5));
        let window_end = start + RATE_WINDOW;
        pacer.observe(100, start);
        pacer.observe(100_000, window_end);
        pacer.release(500, window_end);
        assert_eq!(
            pacer.deadline(window_end),
            window_end + Duration::from_millis(5)
        );

        // Give way to a payload that has aged past its permitted hold.
        pacer.release(4_000, window_end + Duration::from_millis(5));
        assert_eq!(
            pacer.deadline(window_end),
            window_end + Duration::from_millis(10)
        );
        pacer.release(500, window_end + Duration::from_millis(10));
        assert_eq!(
            pacer.deadline(window_end + Duration::from_millis(15)),
            window_end + Duration::from_millis(15)
        );
    }
}
