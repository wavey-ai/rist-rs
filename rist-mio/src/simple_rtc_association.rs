use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rist_core::packet::rtcp::{RtcpPacket, SenderReport};
use rist_core::packet::rtp::{RtpHeader, RTP_PAYLOAD_TYPE_MPEGTS};
use rist_core::time::ntp_now;

use super::simple_receive_bond::SimpleBondAddr;
use super::{simple_rtcp_addr, simple_rtp_addr, DEFAULT_MAIN_PEER_CAPACITY};

type Source = (SimpleBondAddr, u32);

#[derive(Clone, Copy)]
pub(super) struct SimpleRtcMatch {
    pub(super) control: SimpleBondAddr,
    pub(super) report: SenderReport,
    pub(super) revision: u64,
    pub(super) arrived_at: Instant,
    pub(super) arrived_ntp: u64,
}

struct Observation<T> {
    value: T,
    arrived: Instant,
    lifetime: Duration,
}

#[derive(Clone, Copy)]
struct ObservedReport {
    report: SenderReport,
    arrived_ntp: u64,
}

impl<T> Observation<T> {
    fn live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.arrived) < self.lifetime
    }
}

#[derive(Default)]
pub(super) struct SimpleRtcAssociations {
    originals: HashMap<Source, Observation<u32>>,
    reports: HashMap<Source, Observation<ObservedReport>>,
    exact_reports: HashMap<Source, Observation<ObservedReport>>,
    inferred: HashMap<Source, (SimpleBondAddr, u64)>,
    overflow_until: Option<Instant>,
    last_revision: u64,
}

impl SimpleRtcAssociations {
    pub(super) fn observe_original(
        &mut self,
        source: SimpleBondAddr,
        header: RtpHeader,
        now: Instant,
        lifetime: Duration,
    ) {
        if header.payload_type != RTP_PAYLOAD_TYPE_MPEGTS || header.ssrc & 1 != 0 {
            return;
        }
        let key = (source, header.ssrc);
        if !self.originals.get(&key).is_some_and(|old| old.live(now)) {
            let canonical = simple_rtcp_addr(source.remote).ok();
            self.inferred.retain(|&other, (control, _)| {
                !same_source_scope(other, key)
                    && (control.listener != source.listener || Some(control.remote) != canonical)
            });
        }
        if !record(&mut self.originals, key, header.timestamp, now, lifetime) {
            self.record_overflow(now, lifetime);
        }
    }

    pub(super) fn observe_report(
        &mut self,
        control: SimpleBondAddr,
        report: SenderReport,
        now: Instant,
        lifetime: Duration,
    ) {
        let key = (control, report.ssrc & !1);
        let observed = ObservedReport {
            report,
            arrived_ntp: ntp_now(),
        };
        self.record_exact(key, observed, now, lifetime);
        if !self.reports.get(&key).is_some_and(|old| old.live(now)) {
            self.inferred
                .retain(|source, (old, _)| !same_source_scope((*old, source.1), key));
        }
        if !record(&mut self.reports, key, observed, now, lifetime) {
            self.record_overflow(now, lifetime);
        }
    }

    pub(super) fn observe_exact_report(
        &mut self,
        control: SimpleBondAddr,
        report: SenderReport,
        now: Instant,
        lifetime: Duration,
    ) {
        self.record_exact(
            (control, report.ssrc & !1),
            ObservedReport {
                report,
                arrived_ntp: ntp_now(),
            },
            now,
            lifetime,
        );
    }

    fn record_exact(
        &mut self,
        key: Source,
        value: ObservedReport,
        now: Instant,
        lifetime: Duration,
    ) {
        if !record(&mut self.exact_reports, key, value, now, lifetime) {
            // Exact candidates need no uniqueness proof. Keep the newest
            // report even when other reporters have filled this cache.
            if let Some(oldest) = self
                .exact_reports
                .iter()
                .min_by_key(|(key, report)| (report.arrived, **key))
                .map(|(&key, _)| key)
            {
                self.exact_reports.remove(&oldest);
            }
            record(&mut self.exact_reports, key, value, now, lifetime);
        }
    }

    pub(super) fn report_from(
        &self,
        control: SimpleBondAddr,
        ssrc: u32,
        now: Instant,
        lifetime: Duration,
    ) -> Option<SenderReport> {
        let report = self.exact_reports.get(&(control, ssrc & !1))?;
        (report.live(now) && now.saturating_duration_since(report.arrived) < lifetime)
            .then_some(report.value.report)
    }

    pub(super) fn exact(
        &mut self,
        source: SimpleBondAddr,
        control: SimpleBondAddr,
        report: SenderReport,
        now: Instant,
    ) -> SimpleRtcMatch {
        self.inferred.remove(&(source, report.ssrc & !1));
        let (arrived_at, arrived_ntp) = self
            .exact_reports
            .get(&(control, report.ssrc & !1))
            .filter(|seen| seen.value.report == report)
            .map_or_else(
                || (now, ntp_now()),
                |seen| (seen.arrived, seen.value.arrived_ntp),
            );
        SimpleRtcMatch {
            control,
            report,
            revision: 0,
            arrived_at,
            arrived_ntp,
        }
    }

    pub(super) fn matched(
        &mut self,
        source: SimpleBondAddr,
        ssrc: u32,
        now: Instant,
        lifetime: Duration,
        buffer: Duration,
        mut eligible: impl FnMut(SimpleBondAddr) -> bool,
    ) -> Option<SimpleRtcMatch> {
        let key = (source, ssrc & !1);
        if let Some(&(control, revision)) = self.inferred.get(&key) {
            let cached = self
                .originals
                .get(&key)
                .zip(self.reports.get(&(control, key.1)));
            if let Some((_, report)) = cached.filter(|(original, report)| {
                original.live(now)
                    && report.live(now)
                    && now.saturating_duration_since(report.arrived) < lifetime
                    && eligible(control)
                    && plausible_timestamp(original, report, buffer)
            }) {
                return Some(SimpleRtcMatch {
                    control,
                    report: report.value.report,
                    revision,
                    arrived_at: report.arrived,
                    arrived_ntp: report.value.arrived_ntp,
                });
            }
            self.inferred.remove(&key);
        }
        let candidate = self.unique_report(key, now, lifetime, buffer, eligible);
        let Some((control, report, arrived_at)) = candidate else {
            self.inferred.remove(&key);
            return None;
        };
        self.inferred.retain(|source, (control, _)| {
            self.originals.get(source).is_some_and(|rtp| rtp.live(now))
                && self
                    .reports
                    .get(&(*control, source.1))
                    .is_some_and(|rtcp| rtcp.live(now))
        });
        self.last_revision = self.last_revision.wrapping_add(1).max(1);
        self.inferred.insert(key, (control, self.last_revision));
        Some(SimpleRtcMatch {
            control,
            report: report.report,
            revision: self.last_revision,
            arrived_at,
            arrived_ntp: report.arrived_ntp,
        })
    }

    pub(super) fn inferred_is_current(
        &self,
        source: SimpleBondAddr,
        ssrc: u32,
        revision: u64,
        now: Instant,
    ) -> bool {
        let key = (source, ssrc & !1);
        self.inferred.get(&key).is_some_and(|(control, id)| {
            *id == revision
                && self.originals.get(&key).is_some_and(|rtp| rtp.live(now))
                && self
                    .reports
                    .get(&(*control, key.1))
                    .is_some_and(|rtcp| rtcp.live(now))
        })
    }

    fn unique_report(
        &self,
        key: Source,
        now: Instant,
        lifetime: Duration,
        buffer: Duration,
        mut eligible: impl FnMut(SimpleBondAddr) -> bool,
    ) -> Option<(SimpleBondAddr, ObservedReport, Instant)> {
        let original = self.originals.get(&key).filter(|obs| obs.live(now))?;
        if self.overflow_until.is_some_and(|until| now < until)
            || self.originals.iter().any(|(&other, observation)| {
                other != key && same_source_scope(other, key) && observation.live(now)
            })
        {
            return None;
        }
        let mut candidates = self.reports.iter().filter(|(control, observation)| {
            same_source_scope(**control, key)
                && observation.live(now)
                && now.saturating_duration_since(observation.arrived) < lifetime
                && eligible(control.0)
                && !self.canonical_for_other_source(control.0, key.0, now)
        });
        let (&(control, _), report) = candidates.next()?;
        if candidates.next().is_some() || !plausible_timestamp(original, report, buffer) {
            return None;
        }
        Some((control, report.value, report.arrived))
    }

    fn canonical_for_other_source(
        &self,
        control: SimpleBondAddr,
        source: SimpleBondAddr,
        now: Instant,
    ) -> bool {
        simple_rtp_addr(control.remote).is_ok_and(|rtp| {
            rtp != source.remote
                && self.originals.iter().any(|(&(path, _), observation)| {
                    path.listener == control.listener && path.remote == rtp && observation.live(now)
                })
        })
    }

    fn record_overflow(&mut self, now: Instant, lifetime: Duration) {
        // An observation we cannot retain may be another candidate for an
        // existing match. Suspend inference while that source could be live.
        if let Some(until) = now.checked_add(lifetime) {
            self.overflow_until = Some(self.overflow_until.map_or(until, |old| old.max(until)));
        }
        self.inferred.clear();
    }

    pub(super) fn forget_source(&mut self, source: SimpleBondAddr) {
        self.originals.retain(|(path, _), _| *path != source);
        self.inferred.retain(|(path, ssrc), (control, _)| {
            if *path == source {
                self.reports.remove(&(*control, *ssrc));
                self.exact_reports.remove(&(*control, *ssrc));
            }
            *path != source
        });
    }

    pub(super) fn invalidate_inferences(&mut self) {
        self.inferred.clear();
    }
}

fn record<T>(
    observations: &mut HashMap<Source, Observation<T>>,
    source: Source,
    value: T,
    now: Instant,
    lifetime: Duration,
) -> bool {
    if observations.len() >= DEFAULT_MAIN_PEER_CAPACITY && !observations.contains_key(&source) {
        observations.retain(|_, observation| observation.live(now));
        if observations.len() >= DEFAULT_MAIN_PEER_CAPACITY {
            return false;
        }
    }
    observations.insert(
        source,
        Observation {
            value,
            arrived: now,
            lifetime,
        },
    );
    true
}

fn same_source_scope(a: Source, b: Source) -> bool {
    a.1 == b.1 && a.0.listener == b.0.listener && same_rtc_host(a.0.remote, b.0.remote)
}

pub(super) fn same_rtc_host(a: SocketAddr, b: SocketAddr) -> bool {
    a.ip() == b.ip()
        && match (a, b) {
            (SocketAddr::V6(a), SocketAddr::V6(b)) => a.scope_id() == b.scope_id(),
            _ => true,
        }
}

fn plausible_timestamp(
    original: &Observation<u32>,
    control: &Observation<ObservedReport>,
    buffer: Duration,
) -> bool {
    let ticks = original
        .value
        .wrapping_sub(control.value.report.rtp_timestamp) as i32;
    let clock_delta_ns = i128::from(ticks) * 1_000_000_000 / 90_000;
    let arrival_delta_ns = original
        .arrived
        .saturating_duration_since(control.arrived)
        .as_nanos() as i128
        - control
            .arrived
            .saturating_duration_since(original.arrived)
            .as_nanos() as i128;
    clock_delta_ns.abs_diff(arrival_delta_ns) <= buffer.max(Duration::from_millis(20)).as_nanos()
}

pub(super) fn unambiguous_rtc_report(packets: &[RtcpPacket]) -> Option<SenderReport> {
    let mut reports = packets.iter().filter_map(|packet| match packet {
        RtcpPacket::SenderReport(report) => Some(*report),
        _ => None,
    });
    let first = reports.next()?;
    let ssrc = first.ssrc & !1;
    if reports.any(|report| report.ssrc & !1 != ssrc) {
        return None;
    }
    Some(first)
}

/// Obtain an unambiguous Sender Report corroborated by this compound's SDES.
pub(super) fn validated_rtc_report(packets: &[RtcpPacket]) -> Option<SenderReport> {
    let first = unambiguous_rtc_report(packets)?;
    let ssrc = first.ssrc & !1;
    packets.iter().any(|packet| matches!(
        packet,
        RtcpPacket::SourceDescription { ssrc: source, cname } if source & !1 == ssrc && !cname.is_empty()
    )).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    const LIFETIME: Duration = Duration::from_secs(4);
    const BUFFER: Duration = Duration::from_millis(100);

    fn path(listener: usize, port: u16, scope: u32) -> SimpleBondAddr {
        SimpleBondAddr {
            listener,
            remote: SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, scope).into(),
        }
    }

    fn report(ssrc: u32) -> SenderReport {
        SenderReport {
            ssrc,
            ntp_timestamp: 1 << 32,
            rtp_timestamp: 100,
            sender_packets: 0,
            sender_bytes: 0,
        }
    }

    #[test]
    fn independent_rtc_scopes_and_canonical_ownership_invalidate_only_the_right_clock() {
        let mut associations = SimpleRtcAssociations::default();
        let now = Instant::now();
        let reporter = path(0, 42001, 1);
        associations.observe_report(reporter, report(42), now, LIFETIME);
        let media = RtpHeader::new_mpegts(0, 100, 42);
        let source = path(0, 40301, 1);
        associations.observe_original(source, media, now, LIFETIME);
        let first = associations
            .matched(source, 42, now, LIFETIME, BUFFER, |_| true)
            .unwrap();
        for other in [path(1, 42000, 1), path(0, 42000, 2)] {
            associations.observe_original(other, media, now, LIFETIME);
            assert!(associations
                .matched(other, 42, now, LIFETIME, BUFFER, |_| true)
                .is_none());
        }
        assert_eq!(
            associations
                .matched(source, 42, now, LIFETIME, BUFFER, |_| true)
                .unwrap()
                .revision,
            first.revision
        );
        // A live RTP source on the canonical companion owns this control
        // address even though that source uses another SSRC.
        let owner = path(0, 42000, 1);
        associations.observe_original(owner, RtpHeader { ssrc: 100, ..media }, now, LIFETIME);
        assert!(!associations.inferred_is_current(source, 42, first.revision, now));
        assert!(associations
            .matched(source, 42, now, LIFETIME, BUFFER, |_| true)
            .is_none());
    }

    #[test]
    fn rtc_observation_capacity_fails_closed_without_blocking_an_exact_report() {
        let mut associations = SimpleRtcAssociations::default();
        let now = Instant::now();
        let source = path(0, 40001, 1);
        let control = path(0, 45000, 1);
        associations.observe_original(source, RtpHeader::new_mpegts(0, 100, 42), now, LIFETIME);
        associations.observe_report(control, report(42), now, LIFETIME);
        let first = associations
            .matched(source, 42, now, LIFETIME, BUFFER, |_| true)
            .unwrap();
        for i in 0..DEFAULT_MAIN_PEER_CAPACITY {
            associations.observe_report(path(0, 46000 + i as u16, 1), report(84), now, LIFETIME);
        }
        assert!(!associations.inferred_is_current(source, 42, first.revision, now));
        assert!(associations
            .matched(source, 42, now, LIFETIME, BUFFER, |_| true)
            .is_none());
        let exact = path(0, 43001, 1);
        associations.observe_exact_report(exact, report(42), now, LIFETIME);
        assert_eq!(
            associations.report_from(exact, 42, now, LIFETIME),
            Some(report(42))
        );
    }
}
