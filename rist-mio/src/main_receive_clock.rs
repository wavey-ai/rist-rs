use super::advanced_clock::{capture_clock_tolerance, store_capture_clock, AdvancedCaptureClock};
use super::pairing::RtpClockReference;
use super::MainReceiverPath;
use rist_core::advanced::{AdvancedFlowId, AdvancedHeader};
use rist_core::packet::rtcp::{decode_compound, RtcpPacket, SenderReport};
use rist_core::{MainReceiverCore, TimingMode};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct MainBondClocks {
    flows: HashMap<u32, BondClock>,
}

struct BondClock {
    realtime: bool,
    report: Option<SenderReport>,
    direct: HashMap<(u32, Option<AdvancedFlowId>), AdvancedCaptureClock>,
    legs: Vec<MainReceiverPath>,
    last_control: Instant,
}

pub(super) struct AdvancedBondReport {
    pub(super) outer: AdvancedHeader,
    pub(super) logical_flow_id: u32,
    pub(super) arrived_ntp: u64,
    pub(super) buffer: Duration,
}

impl BondClock {
    fn observe_direct_report(
        &mut self,
        report: SenderReport,
        wrapped: &AdvancedBondReport,
        now: Instant,
    ) {
        let Some(clock) = AdvancedCaptureClock::from_type8(wrapped.outer.timestamp, report, now)
        else {
            return;
        };
        let key = (wrapped.outer.ssrc & !1, wrapped.outer.flow_id);
        store_capture_clock(
            &mut self.direct,
            key,
            clock,
            wrapped.arrived_ntp,
            wrapped.buffer,
            2 * super::DEFAULT_MAIN_PEER_CAPACITY,
        );
    }
}

impl MainBondClocks {
    pub(super) fn observe_control(
        &mut self,
        path: MainReceiverPath,
        mode: TimingMode,
        compound: &[u8],
        limits: (usize, Duration),
        active: impl Fn(u32) -> bool,
        time: (Instant, Option<AdvancedBondReport>),
    ) {
        let Ok(packets) = decode_compound(compound) else {
            return;
        };
        let (capacity, timeout) = limits;
        let (now, wrapped) = time;
        self.flows.retain(|&flow, clock| {
            active(flow) || now.saturating_duration_since(clock.last_control) < timeout
        });
        for packet in packets {
            match packet {
                RtcpPacket::SourceDescription { ssrc, .. } => {
                    let flow = ssrc & !1;
                    if self.flows.len() >= capacity && !self.flows.contains_key(&flow) {
                        continue;
                    }
                    let clock = self.flows.entry(flow).or_insert_with(|| BondClock {
                        realtime: mode == TimingMode::Rtc,
                        report: None,
                        direct: HashMap::new(),
                        legs: Vec::new(),
                        last_control: now,
                    });
                    if clock.legs.len() < super::DEFAULT_MAIN_PEER_CAPACITY
                        && !clock.legs.contains(&path)
                    {
                        clock.legs.push(path);
                    }
                    clock.last_control = now;
                }
                RtcpPacket::SenderReport(report) if mode == TimingMode::Rtc => {
                    if let Some(clock) = self.flows.get_mut(&(report.ssrc & !1)) {
                        if clock.realtime && clock.legs.contains(&path) {
                            clock.report.get_or_insert(report);
                            clock.last_control = now;
                            if let Some(wrapped) = wrapped
                                .as_ref()
                                .filter(|wrapped| wrapped.logical_flow_id == report.ssrc & !1)
                            {
                                clock.observe_direct_report(report, wrapped, now);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub(super) fn observe_source_media(&mut self, flow: u32, now: Instant, capacity: usize) {
        if self.flows.len() < capacity {
            self.flows.entry(flow).or_insert_with(|| BondClock {
                realtime: false,
                report: None,
                direct: HashMap::new(),
                legs: Vec::new(),
                last_control: now,
            });
        }
    }

    pub(super) fn realtime(&self, flow: u32, path: TimingMode) -> bool {
        self.flows
            .get(&flow)
            .map_or(path == TimingMode::Rtc, |clock| clock.realtime)
    }

    pub(super) fn report(&self, flow: u32) -> Option<SenderReport> {
        self.flows.get(&flow)?.report
    }

    pub(super) fn direct_capture_ntp(
        &self,
        flow: u32,
        path: MainReceiverPath,
        media: AdvancedHeader,
        time: (Instant, u64),
        buffer: Duration,
    ) -> Option<u64> {
        let clock = self.flows.get(&flow)?;
        if !clock.realtime || !clock.legs.contains(&path) {
            return None;
        }
        let wire = media.ssrc & !1;
        let capture = |flow_id| {
            clock.direct.get(&(wire, flow_id))?.source_ntp(
                media.timestamp,
                time.0,
                time.1,
                capture_clock_tolerance(buffer),
            )
        };
        capture(media.flow_id).or_else(|| {
            // Pinned librist omits the Flow ID from its wrapped reports.
            media.flow_id?;
            capture(None)
        })
    }

    pub(super) fn remove(&mut self, flow: u32) {
        self.flows.remove(&flow);
    }
}

pub(super) fn packet_report(
    clocks: Option<&MainBondClocks>,
    mode: TimingMode,
    flow: u32,
    legacy_rtc: bool,
    receiver: &MainReceiverCore,
) -> RtpClockReference {
    match clocks {
        Some(clocks) if clocks.realtime(flow, mode) => {
            RtpClockReference::Required(clocks.report(flow))
        }
        None if legacy_rtc => RtpClockReference::Required(receiver.sender_report_for_flow(flow)),
        _ => RtpClockReference::NotRequired,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rist_core::advanced::advanced_rtp_timestamp;
    use rist_core::packet::rtcp::{encode_sdes_cname, encode_sender_report};
    use rist_core::time::{mpegts_rtp_timestamp, ntp_from_unix_duration};

    #[test]
    fn realtime_direct_reference_requires_an_attached_path_and_exact_wire_flow() {
        const FLOW: u32 = 42;
        const WIRE: u32 = 400;
        let reporter = MainReceiverPath::primary(([127, 0, 0, 1], 2000).into());
        let sibling = MainReceiverPath::primary(([127, 0, 0, 1], 2002).into());
        let outsider = MainReceiverPath::primary(([127, 0, 0, 1], 2004).into());
        let now = Instant::now();
        let ntp = ntp_from_unix_duration(Duration::from_secs(1_700_000_123));
        let tick = advanced_rtp_timestamp(ntp);
        let ports = AdvancedFlowId::new(1968, 1970, 0);
        let mut outer = AdvancedHeader::main_gre(0, tick, WIRE);
        outer.flow_id = Some(ports);
        let buffer = Duration::from_millis(200);
        let report = SenderReport {
            ssrc: FLOW,
            ntp_timestamp: ntp,
            rtp_timestamp: mpegts_rtp_timestamp(ntp),
            sender_packets: 0,
            sender_bytes: 0,
        };
        let mut compound = Vec::new();
        encode_sender_report(report, &mut compound);
        encode_sdes_cname(FLOW, "bond", &mut compound);

        let mut clocks = MainBondClocks::default();
        let mut media = AdvancedHeader::direct(0, tick, WIRE);
        media.flow_id = Some(ports);
        let limits = (4, Duration::from_secs(1));
        let wrapped = || AdvancedBondReport {
            outer,
            logical_flow_id: FLOW,
            arrived_ntp: ntp,
            buffer,
        };
        clocks.observe_control(
            reporter,
            TimingMode::Rtc,
            &compound,
            limits,
            |_| false,
            (now, Some(wrapped())),
        );
        clocks.observe_control(
            sibling,
            TimingMode::Source,
            &compound,
            limits,
            |_| false,
            (now, Some(wrapped())),
        );
        let capture = |clocks: &MainBondClocks, flow, path, media| {
            clocks.direct_capture_ntp(flow, path, media, (now, ntp), buffer)
        };
        assert_eq!(capture(&clocks, FLOW, sibling, media), None);
        clocks.observe_control(
            reporter,
            TimingMode::Rtc,
            &compound,
            limits,
            |_| false,
            (now, Some(wrapped())),
        );
        assert!(
            capture(&clocks, FLOW, sibling, media)
                .unwrap()
                .abs_diff(ntp)
                < 1 << 16
        );
        assert_eq!(capture(&clocks, FLOW + 2, sibling, media), None);
        assert_eq!(capture(&clocks, FLOW, outsider, media), None);
        media.ssrc += 2;
        assert_eq!(capture(&clocks, FLOW, sibling, media), None);
        media.ssrc = WIRE;
        media.flow_id = Some(AdvancedFlowId::new(1972, 1974, 0));
        assert_eq!(capture(&clocks, FLOW, sibling, media), None);
        media.flow_id = Some(ports);
        clocks.remove(FLOW);
        assert_eq!(capture(&clocks, FLOW, sibling, media), None);
    }
}
