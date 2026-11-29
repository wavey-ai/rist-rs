#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SenderStats {
    pub flow_id: u32,
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub retransmitted_packets: u64,
    pub retransmitted_bytes: u64,
    pub feedback_packets: u64,
    pub rtt_micros: Option<u64>,
    /// Sequences requested by received NACKs (before any refusal).
    pub nack_requests: u64,
    /// Requested sequences no longer (or never) in the send history.
    pub retransmit_refused_not_in_history: u64,
    /// Requested sequences older than the recovery buffer.
    pub retransmit_refused_too_old: u64,
    /// Retransmissions refused by the max_bitrate cap.
    pub retransmit_refused_bitrate: u64,
    /// Retransmissions refused because the previous one was less than an RTT ago.
    pub retransmit_refused_spacing: u64,
    /// Retransmissions refused because the sequence reached max_retries.
    pub retransmit_refused_max_retries: u64,
    /// Feedback packets that failed to decode.
    pub feedback_decode_errors: u64,
    /// Echo requests answered.
    pub echo_responses: u64,
    /// Second copies of late repairs sent (also in retransmitted_packets).
    pub duplicate_repairs: u64,
    /// Tail-loss probes sent (also in retransmitted_packets).
    pub tail_probes: u64,
    /// Repairs discarded after a full queue or a failed socket write.
    /// Excluded from the successful repair counters.
    pub repairs_dropped_queue_full: u64,
    /// PSK: unencrypted packets (not EAPOL) dropped because a key is
    /// configured.
    pub clear_packets_dropped: u64,
    /// PSK: encrypted packets that failed the checks after decryption (a
    /// wrong passphrase, or a forged or damaged packet) or carried a
    /// malformed encrypted header or a refused nonce change.
    pub decrypt_rejected: u64,
    /// PSK: encrypted packets dropped undecrypted because their nonce was
    /// shut out after failed checks.
    pub decrypt_latched: u64,
    /// PSK: nonces shut out after failed checks.
    pub nonce_latches: u64,
}

impl SenderStats {
    pub fn new(flow_id: u32) -> Self {
        Self {
            flow_id,
            sent_packets: 0,
            sent_bytes: 0,
            retransmitted_packets: 0,
            retransmitted_bytes: 0,
            feedback_packets: 0,
            rtt_micros: None,
            nack_requests: 0,
            retransmit_refused_not_in_history: 0,
            retransmit_refused_too_old: 0,
            retransmit_refused_bitrate: 0,
            retransmit_refused_spacing: 0,
            retransmit_refused_max_retries: 0,
            feedback_decode_errors: 0,
            echo_responses: 0,
            duplicate_repairs: 0,
            tail_probes: 0,
            repairs_dropped_queue_full: 0,
            clear_packets_dropped: 0,
            decrypt_rejected: 0,
            decrypt_latched: 0,
            nonce_latches: 0,
        }
    }

    pub fn retry_ratio(self) -> f64 {
        if self.sent_packets == 0 {
            return 0.0;
        }
        self.retransmitted_packets as f64 / self.sent_packets as f64
    }

    pub fn quality(self) -> f64 {
        (100.0 * (1.0 - self.retry_ratio())).clamp(0.0, 100.0)
    }

    /// Adds one path's feedback and repair counters while retaining the
    /// stream-level media ingress counts.
    pub fn add_peer_feedback(&mut self, peer: Self) {
        self.feedback_packets += peer.feedback_packets;
        self.retransmitted_packets += peer.retransmitted_packets;
        self.retransmitted_bytes += peer.retransmitted_bytes;
        self.nack_requests += peer.nack_requests;
        self.retransmit_refused_not_in_history += peer.retransmit_refused_not_in_history;
        self.retransmit_refused_too_old += peer.retransmit_refused_too_old;
        self.retransmit_refused_bitrate += peer.retransmit_refused_bitrate;
        self.retransmit_refused_spacing += peer.retransmit_refused_spacing;
        self.retransmit_refused_max_retries += peer.retransmit_refused_max_retries;
        self.feedback_decode_errors += peer.feedback_decode_errors;
        self.echo_responses += peer.echo_responses;
        self.duplicate_repairs += peer.duplicate_repairs;
        self.tail_probes += peer.tail_probes;
        self.repairs_dropped_queue_full += peer.repairs_dropped_queue_full;
        if let Some(rtt) = peer.rtt_micros {
            self.rtt_micros = Some(self.rtt_micros.map_or(rtt, |current| current.min(rtt)));
        }
        self.clear_packets_dropped += peer.clear_packets_dropped;
        self.decrypt_rejected += peer.decrypt_rejected;
        self.decrypt_latched += peer.decrypt_latched;
        self.nonce_latches += peer.nonce_latches;
    }

    pub(crate) fn record_send(&mut self, bytes: usize) {
        self.sent_packets += 1;
        self.sent_bytes += bytes as u64;
    }

    pub(crate) fn record_retransmit(&mut self, bytes: usize) {
        self.retransmitted_packets += 1;
        self.retransmitted_bytes += bytes as u64;
    }

    /// Takes back a retransmission that was counted but never reached the
    /// socket (see `repairs_dropped_queue_full`).
    pub(crate) fn record_unsent_retransmit(&mut self, bytes: usize) {
        self.retransmitted_packets = self.retransmitted_packets.saturating_sub(1);
        self.retransmitted_bytes = self.retransmitted_bytes.saturating_sub(bytes as u64);
        self.repairs_dropped_queue_full += 1;
    }

    pub(crate) fn record_feedback(&mut self) {
        self.feedback_packets += 1;
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReceiverStats {
    pub flow_id: u32,
    pub received_packets: u64,
    pub received_bytes: u64,
    pub duplicate_packets: u64,
    pub recovered_packets: u64,
    /// Repairs received after exactly three requests for the missing packet.
    pub recovered_on_third_request: u64,
    /// Repairs received after four or more requests for the missing packet.
    pub recovered_after_third_request: u64,
    pub total_missing_packets: u64,
    pub currently_missing_packets: u64,
    pub feedback_packets: u64,
    pub rtt_micros: Option<u64>,
    /// RTCP packets sent that carried a NACK (also counted in feedback_packets).
    pub nack_packets: u64,
    /// Sequences requested in NACK packets that were sent.
    pub nack_entries_sent: u64,
    /// Due sequences held back (packet limit or return-bandwidth refusal);
    /// they stay due and are requested later.
    pub nack_entries_deferred: u64,
    /// Holes still missing when they reached the recovery age.
    pub holes_expired: u64,
    /// Missing sequences beyond the 16-bit NACK horizon (never requestable).
    pub holes_unaddressable: u64,
    /// Open holes discarded by a sender restart or reconfiguration.
    pub holes_reset: u64,
    /// Packets that arrived after their hole had expired.
    pub late_packets: u64,
    /// Holes that reached max_retries NACKs.
    pub retries_exhausted: u64,
    /// Holes not requested because a NACK could no longer arrive in time.
    pub nack_too_late: u64,
    /// Data packets that carried the SSRC retry bit (retransmissions).
    pub retry_packets_received: u64,
    /// Smallest RTT sample (`rtt_micros` is the smoothed value).
    pub rtt_min_micros: Option<u64>,
    /// RTT samples from echo responses.
    pub rtt_samples_echo: u64,
    /// RTT samples from retry-marked repairs of holes NACKed once.
    pub rtt_samples_karn: u64,
    /// Echo requests sent.
    pub echo_requests_sent: u64,
    /// Originals that filled a hole (reordering samples).
    pub reorder_samples: u64,
    /// The first-NACK delay at the last poll.
    pub first_nack_delay_micros: u64,
    /// Sequences requested again in NACK copies (not attempts; also
    /// counted in nack_packets, not in nack_entries_sent).
    pub nack_copies_sent: u64,
    /// Times the highest sequence moved forward by more than half the
    /// 16-bit NACK horizon at once (a long outage, a sender restart, or a
    /// misread sequence: should stay near zero).
    pub forward_jumps: u64,
    /// Karn samples refused because they were under half the smallest
    /// echo-measured RTT (a repair that cannot answer the NACK it seems to).
    pub rtt_samples_karn_rejected: u64,
    /// Originals far behind the highest sequence that the receiver read as
    /// behind (stale) rather than as the first packet after a long gap.
    pub stale_far_behind: u64,
    /// Size of the duplicate-detection ring, in packets (it grows with the
    /// observed packet rate).
    pub duplicate_window_packets: u64,
    /// Holes opened below the first sequence seen at the start of a stream
    /// (`RecoveryTuning::startup_recovery`); also in total_missing_packets.
    pub startup_holes: u64,
    /// Packets taken below the first sequence seen at the start of a stream
    /// as its new start.
    pub startup_packets: u64,
    /// PSK: unencrypted packets (not EAPOL) dropped because a key is
    /// configured.
    pub clear_packets_dropped: u64,
    /// PSK: encrypted packets that failed the checks after decryption (a
    /// wrong passphrase, or a forged or damaged packet) or carried a
    /// malformed encrypted header or a refused nonce change.
    pub decrypt_rejected: u64,
    /// PSK: encrypted packets dropped undecrypted because their nonce was
    /// shut out after failed checks.
    pub decrypt_latched: u64,
    /// PSK: nonces shut out after failed checks.
    pub nonce_latches: u64,
}

impl ReceiverStats {
    pub fn new(flow_id: u32) -> Self {
        Self {
            flow_id,
            received_packets: 0,
            received_bytes: 0,
            duplicate_packets: 0,
            recovered_packets: 0,
            recovered_on_third_request: 0,
            recovered_after_third_request: 0,
            total_missing_packets: 0,
            currently_missing_packets: 0,
            feedback_packets: 0,
            rtt_micros: None,
            nack_packets: 0,
            nack_entries_sent: 0,
            nack_entries_deferred: 0,
            holes_expired: 0,
            holes_unaddressable: 0,
            holes_reset: 0,
            late_packets: 0,
            retries_exhausted: 0,
            nack_too_late: 0,
            retry_packets_received: 0,
            rtt_min_micros: None,
            rtt_samples_echo: 0,
            rtt_samples_karn: 0,
            echo_requests_sent: 0,
            reorder_samples: 0,
            first_nack_delay_micros: 0,
            nack_copies_sent: 0,
            forward_jumps: 0,
            rtt_samples_karn_rejected: 0,
            stale_far_behind: 0,
            duplicate_window_packets: 0,
            startup_holes: 0,
            startup_packets: 0,
            clear_packets_dropped: 0,
            decrypt_rejected: 0,
            decrypt_latched: 0,
            nonce_latches: 0,
        }
    }

    pub fn quality(self) -> f64 {
        let received_packets = self.unique_received_packets();
        let denominator = received_packets + self.currently_missing_packets;
        if denominator == 0 {
            return 100.0;
        }
        (100.0 * received_packets as f64 / denominator as f64).clamp(0.0, 100.0)
    }

    pub fn unique_received_packets(self) -> u64 {
        self.received_packets.saturating_sub(self.duplicate_packets)
    }

    pub(crate) fn record_receive(
        &mut self,
        bytes: usize,
        duplicate: bool,
        recovered: bool,
        newly_missing: usize,
        currently_missing: usize,
    ) {
        self.received_packets += 1;
        self.received_bytes += bytes as u64;
        if duplicate {
            self.duplicate_packets += 1;
        }
        if recovered {
            self.recovered_packets += 1;
        }
        self.total_missing_packets += newly_missing as u64;
        self.currently_missing_packets = currently_missing as u64;
    }

    pub(crate) fn record_feedback(&mut self) {
        self.feedback_packets += 1;
    }

    pub(crate) fn record_nack_packet(&mut self, entries: usize) {
        self.feedback_packets += 1;
        self.nack_packets += 1;
        self.nack_entries_sent += entries as u64;
    }

    pub(crate) fn apply_tracker_counters(&mut self, counters: crate::recovery::TrackerCounters) {
        self.holes_expired = counters.holes_expired;
        self.holes_unaddressable = counters.holes_unaddressable;
        self.holes_reset = counters.holes_reset;
        self.late_packets = counters.late_packets;
        self.retries_exhausted = counters.retries_exhausted;
        self.nack_too_late = counters.nack_too_late;
        self.startup_holes = counters.startup_holes;
        self.startup_packets = counters.startup_packets;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_quality_tracks_retries() {
        let mut stats = SenderStats::new(1);
        stats.record_send(100);
        stats.record_send(100);
        stats.record_retransmit(100);
        assert_eq!(stats.retry_ratio(), 0.5);
        assert_eq!(stats.quality(), 50.0);
    }

    #[test]
    fn receiver_quality_tracks_current_holes() {
        let mut stats = ReceiverStats::new(1);
        stats.record_receive(100, false, false, 0, 0);
        stats.record_receive(100, false, false, 2, 2);
        assert_eq!(stats.total_missing_packets, 2);
        assert_eq!(stats.quality(), 50.0);
        stats.record_receive(100, false, true, 0, 1);
        assert_eq!(stats.recovered_packets, 1);
        assert_eq!(stats.quality(), 75.0);
    }

    #[test]
    fn receiver_quality_excludes_duplicate_packets() {
        let mut stats = ReceiverStats::new(1);
        stats.record_receive(100, false, false, 0, 0);
        stats.record_receive(100, true, false, 0, 0);
        stats.record_receive(100, false, false, 1, 1);

        assert_eq!(stats.received_packets, 3);
        assert_eq!(stats.duplicate_packets, 1);
        assert_eq!(stats.unique_received_packets(), 2);
        assert_eq!(stats.quality(), 100.0 * 2.0 / 3.0);
    }
}
