use rist_core::advanced::{
    AdvancedControl, AdvancedEncapsulation, AdvancedNack, AdvancedNackLoss, AdvancedPacket,
    MAIN_ADVANCED_CAPABILITIES,
};
use rist_core::packet::gre::{encode_encrypted_reduced_payload, GreKeepalive, ReducedHeader};
use rist_core::packet::rtcp::{encode_nack_compound, NackMode};
use rist_core::time::ntp_now;
use rist_core::{
    CongestionControlMode, MainReceiverCore, PskKey, RecoveryConfig, RecoveryTuning, VirtualPorts,
};
use rist_mio::{MainMioSender, MainSenderEvent};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

const FLOW: u32 = 42;
const SECRET: &[u8] = b"bandwidth test";

#[test]
fn main_and_direct_wire_media_only_gate_repairs_in_librist_aggressive_mode() {
    for direct in [false, true] {
        for (tuning, mode, expected_repair) in [
            (
                RecoveryTuning::librist_like(),
                CongestionControlMode::Normal,
                true,
            ),
            (
                RecoveryTuning::librist_like(),
                CongestionControlMode::Aggressive,
                false,
            ),
            (
                RecoveryTuning::default(),
                CongestionControlMode::Aggressive,
                true,
            ),
        ] {
            let local = "127.0.0.1:0".parse().unwrap();
            let sink = UdpSocket::bind(local).unwrap();
            let mut sender =
                MainMioSender::connect(local, sink.local_addr().unwrap(), FLOW, 64).unwrap();
            sender.set_tx_key(PskKey::new(128, SECRET).unwrap());
            sender.set_recovery_config(
                RecoveryConfig {
                    length_min: Duration::from_secs(5),
                    length_max: Duration::from_secs(5),
                    max_bitrate: 1,
                    ..RecoveryConfig::default()
                },
                mode,
            );
            sender.set_recovery_tuning(RecoveryTuning {
                duplicate_late_repairs: false,
                history_by_time: false,
                librist_retry_pacing: false,
                ..tuning
            });
            let address = sender.local_addr().unwrap();
            let mut peer = MainReceiverCore::new(FLOW, "sink", NackMode::Range);
            peer.set_tx_key(PskKey::new(128, SECRET).unwrap());
            let mut scratch = [0; 2048];
            if direct {
                sender.enable_advanced(VirtualPorts::default());
                sink.send_to(&peer.build_feedback().bytes, address).unwrap();
                let mut advertisement = GreKeepalive::librist_default([0; 6]);
                advertisement.json = &MAIN_ADVANCED_CAPABILITIES;
                sink.send_to(&peer.build_keepalive(advertisement).bytes, address)
                    .unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                while !matches!(
                    sender.try_recv_event(&mut scratch).unwrap(),
                    Some(MainSenderEvent::Keepalive { .. })
                ) {
                    assert!(Instant::now() < deadline, "peer did not advertise Direct");
                    std::thread::yield_now();
                }
            }

            // Enough data for the short estimator to exceed 1 kbit/s, with the
            // originals and NACK in the same long estimator window.
            let start = Instant::now() - Duration::from_millis(180);
            let ntp = ntp_now();
            let mut requested = 0;
            for i in 0..32 {
                let packet = sender
                    .send_payload(&[b'x'; 64], ntp, start + Duration::from_millis(i))
                    .unwrap();
                if direct {
                    assert_eq!(
                        AdvancedPacket::decode(&packet.bytes)
                            .unwrap()
                            .header
                            .encapsulation,
                        AdvancedEncapsulation::Direct
                    );
                }
                requested = packet.rtp_sequence;
            }

            let mut nack = Vec::new();
            if direct {
                AdvancedControl::Nack(AdvancedNack {
                    media_ssrc: FLOW,
                    first: requested,
                    loss: AdvancedNackLoss::Range { additional: 0 },
                })
                .encode_packet(3, ntp_now(), FLOW, &mut nack)
                .unwrap();
            } else {
                let rtcp = encode_nack_compound(NackMode::Range, FLOW, "sink", &[requested]);
                nack = encode_encrypted_reduced_payload(
                    1,
                    0,
                    ReducedHeader {
                        src_port: 0,
                        dst_port: 0,
                    },
                    &rtcp,
                    &mut PskKey::new(128, SECRET).unwrap(),
                );
            }
            sink.send_to(&nack, address).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let retries = loop {
                if let Some(MainSenderEvent::Feedback { retries, .. }) =
                    sender.try_recv_event(&mut scratch).unwrap()
                {
                    if sender.stats().nack_requests > 0 {
                        break retries;
                    }
                }
                assert!(Instant::now() < deadline, "sender did not receive NACK");
                std::thread::yield_now();
            };
            assert_eq!(
                retries.len(),
                usize::from(expected_repair),
                "direct={direct} mode={mode:?}"
            );
            assert_eq!(
                sender.stats().retransmit_refused_bitrate,
                u64::from(!expected_repair)
            );
            let original = sender
                .send_payload(b"still sending", ntp, Instant::now())
                .unwrap();
            assert_eq!(original.rtp_sequence, requested + 1);
        }
    }
}
