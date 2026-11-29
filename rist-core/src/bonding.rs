use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerSelection {
    DuplicateAll,
    Peer(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeightedPeerSelector {
    weights: Vec<u32>,
    remaining: Vec<u32>,
    previous: Vec<u32>,
}

impl WeightedPeerSelector {
    pub fn new() -> Self {
        Self {
            weights: Vec::new(),
            remaining: Vec::new(),
            previous: Vec::new(),
        }
    }

    pub fn with_weights(weights: impl IntoIterator<Item = u32>) -> Self {
        let mut selector = Self::new();
        for weight in weights {
            selector.add_peer(weight);
        }
        selector
    }

    pub fn add_peer(&mut self, weight: u32) -> usize {
        let index = self.weights.len();
        self.weights.push(weight);
        self.remaining.push(0);
        self.previous.push(0);
        index
    }

    pub fn set_weight(&mut self, index: usize, weight: u32) -> bool {
        let Some(slot) = self.weights.get_mut(index) else {
            return false;
        };
        *slot = weight;
        self.remaining[index] = 0;
        self.previous[index] = 0;
        true
    }

    pub fn len(&self) -> usize {
        self.weights.len()
    }

    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    pub fn weights(&self) -> &[u32] {
        &self.weights
    }

    pub fn select(&mut self) -> PeerSelection {
        self.select_weighted_by(|_, weight| weight)
            .map_or(PeerSelection::DuplicateAll, PeerSelection::Peer)
    }

    /// Selects the peer with the largest remaining quota, restarting the
    /// round when quotas are exhausted. A zero effective weight excludes a
    /// peer from the rotation. The caller sends duplicate legs separately.
    pub fn select_weighted_by(
        &mut self,
        mut effective_weight: impl FnMut(usize, u32) -> u32,
    ) -> Option<usize> {
        let mut selected = None;
        let mut largest = 0;
        for (index, &weight) in self.weights.iter().enumerate() {
            let effective = effective_weight(index, weight);
            let previous = &mut self.previous[index];
            self.remaining[index] = if *previous == 0 {
                effective
            } else {
                self.remaining[index].min(effective)
            };
            *previous = effective;
            if self.remaining[index] > largest {
                selected = Some(index);
                largest = self.remaining[index];
            }
        }
        if selected.is_none() {
            self.remaining.copy_from_slice(&self.previous);
            for (index, &remaining) in self.remaining.iter().enumerate() {
                if remaining > largest {
                    selected = Some(index);
                    largest = remaining;
                }
            }
        }
        if let Some(index) = selected {
            self.remaining[index] -= 1;
        }
        selected
    }
}

/// RTT thresholds for a weighted sender leg. A zero drop threshold disables
/// the policy. A zero or out-of-range restore threshold uses 80% of drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttMuteConfig {
    pub drop: Duration,
    pub restore: Duration,
    pub settle: Duration,
    pub trickle: u32,
}

impl Default for RttMuteConfig {
    fn default() -> Self {
        Self {
            drop: Duration::ZERO,
            restore: Duration::ZERO,
            settle: Duration::from_secs(2),
            trickle: 100,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RttMuteState {
    pub wants_mute: bool,
    pub muted: bool,
    pub mute_events: u64,
    pending_since: Option<Instant>,
    ramp_since: Option<Instant>,
    trickle_count: u32,
}

impl RttMuteState {
    pub fn observe(&mut self, config: RttMuteConfig, rtt: Option<Duration>, now: Instant) {
        if config.drop.is_zero() {
            self.pending_since = None;
            self.wants_mute = false;
            return;
        }
        let Some(rtt) = rtt else { return };
        let restore = if config.restore.is_zero() || config.restore >= config.drop {
            config.drop.saturating_mul(4) / 5
        } else {
            config.restore
        };
        let (crossed, dwell) = if self.wants_mute {
            (rtt < restore, config.settle.saturating_mul(2))
        } else {
            (rtt > config.drop, config.settle)
        };
        if !crossed {
            self.pending_since = None;
        } else if let Some(since) = self.pending_since {
            if now.saturating_duration_since(since) >= dwell {
                self.pending_since = None;
                self.wants_mute = !self.wants_mute;
            }
        } else {
            self.pending_since = Some(now);
        }
    }

    pub fn apply(&mut self, muted: bool, now: Instant) {
        if muted == self.muted {
            return;
        }
        self.muted = muted;
        if muted {
            self.mute_events += 1;
        } else {
            self.trickle_count = 0;
            self.ramp_since = Some(now);
        }
    }

    pub fn effective_weight(&self, config: RttMuteConfig, weight: u32, now: Instant) -> u32 {
        let ramp = config.settle.saturating_mul(2);
        if let Some(since) = self.ramp_since {
            let elapsed = now.saturating_duration_since(since);
            if weight > 1 && elapsed < ramp {
                return ((u128::from(weight) * elapsed.as_nanos() / ramp.as_nanos()) as u32).max(1);
            }
        }
        weight
    }

    pub fn should_trickle(&mut self, interval: u32, rtt: Duration, buffer: Duration) -> bool {
        if interval == 0 || (!buffer.is_zero() && rtt / 2 > buffer) {
            return false;
        }
        self.trickle_count += 1;
        if self.trickle_count < interval {
            return false;
        }
        self.trickle_count = 0;
        true
    }
}

impl Default for WeightedPeerSelector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_weights_select_duplicate_mode() {
        let mut selector = WeightedPeerSelector::with_weights([0, 0]);
        assert_eq!(selector.select(), PeerSelection::DuplicateAll);
        assert_eq!(selector.select(), PeerSelection::DuplicateAll);
    }

    #[test]
    fn positive_weights_select_largest_remaining_quota() {
        let mut selector = WeightedPeerSelector::with_weights([2, 1]);
        let selected = (0..6).map(|_| selector.select()).collect::<Vec<_>>();
        assert_eq!(
            selected,
            vec![
                PeerSelection::Peer(0),
                PeerSelection::Peer(0),
                PeerSelection::Peer(1),
                PeerSelection::Peer(0),
                PeerSelection::Peer(0),
                PeerSelection::Peer(1),
            ]
        );
    }
}
