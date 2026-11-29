use rist_core::advanced::{
    advanced_rtp_timestamp, AdvancedControl, AdvancedEncapsulation, AdvancedHeader, AdvancedPacket,
    AdvancedPsk, ADVANCED_CAPABLE,
};
use rist_core::packet::gre::{decode_main_packet, MainPacket};
use rist_core::packet::rtcp::{decode_nacks_from_compound, NackMode};
use rist_core::time::ntp_now;
use rist_core::{MainSenderCore, MergeMode, PskKey, ReceivedPayload};
use rist_mio::{MainMioMultiSender, MainMioReceiver, MainReceiverEvent, WireOrderInput};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const FLOWS: [u32; 2] = [42, 84];
const PASSPHRASE: &[u8] = b"advanced receive regression";

fn local() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

struct Path {
    socket: UdpSocket,
    listener: Option<SocketAddr>,
    key: PskKey,
    iv: u32,
}

impl Path {
    fn new() -> Self {
        let socket = UdpSocket::bind(local()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Self {
            socket,
            listener: None,
            key: PskKey::new(128, PASSPHRASE).unwrap(),
            iv: 0,
        }
    }

    fn establish(&self, receiver: &mut MainMioReceiver, flow: u32) {
        self.send_report(receiver, flow, None);
        assert!(matches!(receive(receiver), MainReceiverEvent::Rtcp { .. }));
    }

    fn send_report(&self, receiver: &MainMioReceiver, flow: u32, wire_ssrc: Option<u32>) {
        let mut sender = MainSenderCore::new(flow, 16).with_tx_key(self.key.fresh_sender_copy());
        let stamp = ntp_now();
        let report = sender.build_sender_report(stamp);
        let mut wrapped = Vec::new();
        let bytes = if let Some(wire) = wire_ssrc {
            AdvancedHeader::main_gre(0, advanced_rtp_timestamp(stamp), wire | 1)
                .encode(&report.bytes, &mut wrapped)
                .unwrap();
            &wrapped
        } else {
            &report.bytes
        };
        self.socket
            .send_to(
                bytes,
                self.listener
                    .unwrap_or_else(|| receiver.local_addr().unwrap()),
            )
            .unwrap();
    }

    fn advertise_wire(&self, receiver: &MainMioReceiver, wire: u32) {
        let mut bytes = Vec::new();
        AdvancedControl::Keepalive {
            mac: [0; 6],
            capabilities: ADVANCED_CAPABLE,
            json: &[],
        }
        .encode_packet(0, ntp_now(), wire | 1, &mut bytes)
        .unwrap();
        self.socket
            .send_to(
                &bytes,
                self.listener
                    .unwrap_or_else(|| receiver.local_addr().unwrap()),
            )
            .unwrap();
    }

    fn send(
        &mut self,
        receiver: &mut MainMioReceiver,
        flow: u32,
        sequence: u32,
        time: u32,
        repair: bool,
    ) -> ReceivedPayload {
        self.send_datagram(receiver, flow, sequence, time, repair);
        let MainReceiverEvent::Payload { from, payload } = receive(receiver) else {
            panic!("expected media");
        };
        assert_eq!(from, self.socket.local_addr().unwrap());
        assert_eq!(payload.payload, sequence.to_be_bytes());
        assert_eq!(payload.sequence, sequence);
        payload
    }

    fn send_datagram(
        &mut self,
        receiver: &MainMioReceiver,
        flow: u32,
        sequence: u32,
        time: u32,
        repair: bool,
    ) {
        let mut header = AdvancedHeader::direct(sequence, time, flow);
        header.retransmit = repair;
        let mut payload = sequence.to_be_bytes();
        let iv = self.iv;
        self.iv += 1;
        self.key.encrypt_in_place(1, iv, &mut payload);
        header.psk = AdvancedPsk::AesCtr {
            nonce: self.key.nonce(),
            iv,
        };
        let mut bytes = Vec::new();
        header.encode(&payload, &mut bytes).unwrap();
        self.socket
            .send_to(
                &bytes,
                self.listener
                    .unwrap_or_else(|| receiver.local_addr().unwrap()),
            )
            .unwrap();
    }

    fn send_for_ordering(
        &mut self,
        receiver: &mut MainMioReceiver,
        flow: u32,
        sequence: u32,
        time: u32,
    ) -> WireOrderInput {
        self.send_datagram(receiver, flow, sequence, time, false);
        let until = Instant::now() + Duration::from_secs(1);
        let mut buffer = [0; 1500];
        loop {
            if let Some(input) = receiver.try_recv_payload_for_ordering(&mut buffer).unwrap() {
                assert_eq!(input.path.remote, self.socket.local_addr().unwrap());
                assert_eq!(input.payload.sequence, sequence);
                return input;
            }
            assert!(Instant::now() < until, "expected a Direct media packet");
            std::thread::yield_now();
        }
    }

    fn nacks(&self) -> Vec<(u32, u32)> {
        let mut requests = Vec::new();
        let mut buffer = [0; 1500];
        loop {
            match self.socket.recv_from(&mut buffer) {
                Ok((count, from)) => {
                    if let Ok(packet) = AdvancedPacket::decode(&buffer[..count]) {
                        if let Ok(AdvancedControl::Nack(nack)) = packet.control() {
                            if let Some(listener) = self.listener {
                                assert_eq!(from, listener);
                            }
                            requests.extend(
                                nack.sequences().map(|sequence| (nack.media_ssrc, sequence)),
                            );
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("feedback receive failed: {err}"),
            }
        }
        requests
    }

    fn wait_for_nacks(&self, count: usize) -> Vec<(u32, u32)> {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut requests = self.nacks();
        while requests.len() < count {
            assert!(Instant::now() < deadline, "received NACKs {requests:?}");
            std::thread::yield_now();
            requests.extend(self.nacks());
        }
        requests
    }
}

fn receive(receiver: &mut MainMioReceiver) -> MainReceiverEvent {
    let mut buffer = [0; 1500];
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        if let Some(event) = receiver.try_recv_event(&mut buffer).unwrap() {
            return event;
        }
        assert!(
            Instant::now() < until,
            "receiver did not accept the datagram"
        );
        std::thread::yield_now();
    }
}

#[test]
fn four_bond_legs_share_repair_within_each_width_during_late_type8_promotion() {
    let flow = FLOWS[0];
    let wire = 0x1000_0200;
    let mut receiver = MainMioReceiver::bind(local(), flow, "cohorts", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let [mut main_a, mut main_b, mut direct_a, mut direct_b] = [(); 4].map(|()| Path::new());
    let primary = receiver.local_addr().unwrap();
    for (index, path) in [&mut main_a, &mut main_b, &mut direct_a, &mut direct_b]
        .into_iter()
        .enumerate()
    {
        let address = if index == 0 { primary } else { local() };
        path.listener = Some(
            receiver
                .add_bonded_listener(address, index as u32 + 1)
                .unwrap(),
        );
        path.establish(&mut receiver, flow);
    }
    let mut main_first = MainSenderCore::new(flow, 16).with_tx_key(main_a.key.fresh_sender_copy());
    let mut main_second = MainSenderCore::new(flow, 16).with_tx_key(main_b.key.fresh_sender_copy());
    let send_main =
        |path: &Path, sender: &mut MainSenderCore, receiver: &mut MainMioReceiver, sequence| {
            sender.set_next_rtp_sequence(sequence);
            let packet = sender.send_payload(b"main", ntp_now(), Instant::now());
            path.socket
                .send_to(&packet.bytes, path.listener.unwrap())
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            let mut scratch = [0; 1500];
            loop {
                if let Some(input) = receiver
                    .try_recv_payload_for_ordering(&mut scratch)
                    .unwrap()
                {
                    assert_eq!(input.path.remote, path.socket.local_addr().unwrap());
                    return input;
                }
                assert!(Instant::now() < deadline, "Main packet did not arrive");
                std::thread::yield_now();
            }
        };
    let main_epoch = send_main(&main_a, &mut main_first, &mut receiver, 65_534).receive_epoch;
    let main_duplicate = send_main(&main_b, &mut main_second, &mut receiver, 65_534);
    assert_eq!(main_duplicate.receive_epoch, main_epoch);
    assert!(main_duplicate.payload.duplicate);
    main_second.set_next_rtp_sequence(65_535);
    main_second.send_payload(b"main repair", ntp_now(), Instant::now());

    let direct_epoch = direct_a
        .send_for_ordering(&mut receiver, wire, 0x2_fffe, 1000)
        .receive_epoch;
    let direct_duplicate = direct_b.send_for_ordering(&mut receiver, wire, 0x2_fffe, 1000);
    assert_eq!(direct_duplicate.receive_epoch, direct_epoch);
    assert!(direct_duplicate.payload.duplicate);
    assert_ne!(main_epoch, direct_epoch);
    assert_eq!(
        receiver.receive_flow_id_for_epoch(direct_epoch, true),
        Some(wire)
    );
    let direct_gap = direct_a.send_for_ordering(&mut receiver, wire, 0x3_0000, 3000);
    assert_eq!(direct_gap.payload.newly_missing, [0x2_ffff]);
    let main_gap = send_main(&main_a, &mut main_first, &mut receiver, 65_536);
    assert_eq!(main_gap.payload.newly_missing, [65_535]);
    assert_eq!(main_gap.receive_epoch, main_epoch);

    direct_b.send_report(&receiver, flow, Some(wire));
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::Rtcp { .. }
    ));
    assert_eq!(
        receiver.receive_flow_id_for_epoch(direct_epoch, true),
        Some(flow)
    );
    assert_eq!(
        receiver.receive_flow_id_for_epoch(main_epoch, true),
        Some(flow)
    );

    receiver
        .poll_all_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let requests = direct_b.nacks();
        if !requests.is_empty() {
            assert_eq!(requests, [(wire, 0x2_ffff)]);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "selected Direct path received no NACK"
        );
        std::thread::yield_now();
    }
    let mut scratch = [0; 1500];
    let mut receive_key = PskKey::receiver(128, PASSPHRASE).unwrap();
    let main_repair = loop {
        match main_b.socket.recv_from(&mut scratch) {
            Ok((len, from)) => {
                assert_eq!(Some(from), main_b.listener);
                if let Ok(MainPacket::Reduced(packet)) =
                    decode_main_packet(&scratch[..len], Some(&mut receive_key))
                {
                    let requested = decode_nacks_from_compound(&packet.payload).unwrap();
                    if !requested.is_empty() {
                        assert_eq!(requested, [65_535]);
                        let retries = main_second
                            .handle_reduced_feedback(packet.reduced, &packet.payload)
                            .unwrap();
                        assert_eq!(retries.len(), 1);
                        break retries.into_iter().next().unwrap();
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::yield_now()
            }
            Err(error) => panic!("feedback receive failed: {error}"),
        }
        assert!(
            Instant::now() < deadline,
            "selected Main path received no NACK"
        );
    };
    assert!(direct_a.nacks().is_empty());
    assert!(main_a.nacks().is_empty());
    main_b
        .socket
        .send_to(&main_repair.bytes, main_b.listener.unwrap())
        .unwrap();
    let MainReceiverEvent::Payload { from, payload } = receive(&mut receiver) else {
        panic!("expected Main repair");
    };
    assert_eq!(from, main_b.socket.local_addr().unwrap());
    assert_eq!(payload.sequence, 65_535);
    assert!(payload.recovered);
    assert!(
        direct_b
            .send(&mut receiver, wire, 0x2_ffff, 2000, true)
            .recovered
    );
    assert!(receiver.missing_sequences().is_empty());

    // A width switch detaches only that leg. The surviving cohort continues
    // to own its epoch until the last Direct leg switches.
    let mut fallback = MainSenderCore::new(flow, 16).with_tx_key(direct_a.key.fresh_sender_copy());
    let joined = send_main(&direct_a, &mut fallback, &mut receiver, 65_537);
    assert_eq!(joined.receive_epoch, main_epoch);
    assert!(joined.payload.newly_missing.is_empty());
    assert!(receiver.receive_epoch_active(direct_epoch, flow, true));

    let mut fallback = MainSenderCore::new(flow, 16).with_tx_key(direct_b.key.fresh_sender_copy());
    let joined = send_main(&direct_b, &mut fallback, &mut receiver, 65_538);
    assert_eq!(joined.receive_epoch, main_epoch);
    assert!(joined.payload.newly_missing.is_empty());
    assert!(!receiver.receive_epoch_active(direct_epoch, flow, true));
    assert!(receiver.receive_epoch_active(main_epoch, flow, true));
}

#[test]
fn bonded_main_and_direct_keep_their_recovery_widths_during_a_leg_upgrade() {
    let flow = FLOWS[0];
    let wire = 0x1000_0200;
    let mut receiver = MainMioReceiver::bind(local(), flow, "mixed", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let main = Path::new();
    let mut upgrading = Path::new();
    for (path, priority) in [(&main, 1), (&upgrading, 10)] {
        receiver
            .add_bonded_peer(path.socket.local_addr().unwrap(), priority)
            .unwrap();
        path.establish(&mut receiver, flow);
    }
    let mut main_sender = MainSenderCore::new(flow, 16).with_tx_key(main.key.fresh_sender_copy());
    let send_main =
        |path: &Path, sender: &mut MainSenderCore, receiver: &mut MainMioReceiver, sequence| {
            sender.set_next_rtp_sequence(sequence);
            let packet = sender.send_payload(b"main", ntp_now(), Instant::now());
            path.socket
                .send_to(&packet.bytes, receiver.local_addr().unwrap())
                .unwrap();
            let MainReceiverEvent::Payload { payload, .. } = receive(receiver) else {
                panic!("expected Main media");
            };
            assert_eq!(payload.sequence, sequence);
            payload
        };
    send_main(&main, &mut main_sender, &mut receiver, 100);
    send_main(&upgrading, &mut main_sender, &mut receiver, 101);
    main_sender.set_next_rtp_sequence(102);
    main_sender.send_payload(b"main", ntp_now(), Instant::now());
    assert_eq!(
        send_main(&main, &mut main_sender, &mut receiver, 103).newly_missing,
        [102]
    );

    // The higher priority leg negotiates a new clock and sequence width.
    // Its high sequence must leave the other leg's missing Main packet live.
    upgrading.send_report(&receiver, flow, Some(wire));
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::Rtcp { .. }
    ));
    upgrading.send(&mut receiver, wire, 0x2_0000, 1000, false);
    assert_eq!(
        upgrading
            .send(&mut receiver, wire, 0x2_0002, 3000, false)
            .newly_missing,
        [0x2_0001]
    );
    assert_eq!(receiver.missing_sequences(), [102]);

    receiver
        .poll_all_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let requests = upgrading.nacks();
        if !requests.is_empty() {
            assert_eq!(requests, [(wire, 0x2_0001)]);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "upgraded path received no Direct NACK"
        );
        std::thread::yield_now();
    }
    let mut scratch = [0; 1500];
    let mut receive_key = PskKey::receiver(128, PASSPHRASE).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let repair = loop {
        match main.socket.recv_from(&mut scratch) {
            Ok((len, from)) => {
                assert_eq!(from, receiver.local_addr().unwrap());
                if let Ok(MainPacket::Reduced(packet)) =
                    decode_main_packet(&scratch[..len], Some(&mut receive_key))
                {
                    let requested = decode_nacks_from_compound(&packet.payload).unwrap();
                    if !requested.is_empty() {
                        assert_eq!(requested, [102]);
                        let retries = main_sender
                            .handle_reduced_feedback(packet.reduced, &packet.payload)
                            .unwrap();
                        assert_eq!(retries.len(), 1);
                        break retries.into_iter().next().unwrap().bytes;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::yield_now();
            }
            Err(error) => panic!("feedback receive failed: {error}"),
        }
        assert!(
            Instant::now() < deadline,
            "unchanged path received no Main NACK"
        );
    };
    let local = receiver.local_addr().unwrap();
    upgrading.socket.send_to(&repair, local).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let (input, consumed) = receiver
            .try_recv_payload_for_ordering_with_progress(&mut scratch)
            .unwrap();
        assert!(input.is_none(), "Main repair arrived on the upgraded path");
        if consumed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "wrong-path repair did not arrive"
        );
        std::thread::yield_now();
    }
    assert_eq!(receiver.missing_sequences(), [102]);

    main.socket.send_to(&repair, local).unwrap();
    let MainReceiverEvent::Payload { payload, .. } = receive(&mut receiver) else {
        panic!("expected a Main repair");
    };
    assert_eq!(payload.sequence, 102);
    assert!(payload.recovered);
    assert!(
        upgrading
            .send(&mut receiver, wire, 0x2_0001, 2000, true)
            .recovered
    );
    assert!(receiver.missing_sequences().is_empty());
}

#[test]
fn bare_report_and_keepalive_identify_first_media_while_repairs_stay_on_the_wire() {
    let logical = FLOWS[0];
    let wire = 0x1000_0200;
    let mut receiver = MainMioReceiver::bind(local(), logical, "direct", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut path = Path::new();
    path.establish(&mut receiver, logical);
    path.advertise_wire(&receiver, wire);
    let first = path.send_for_ordering(&mut receiver, wire, 0x1_ffff, 1000);
    let gap = path.send_for_ordering(&mut receiver, wire, 0x2_0001, 3000);
    assert_eq!(first.logical_flow_id, logical);
    assert_eq!(gap.logical_flow_id, logical);
    assert_eq!(first.ssrc, wire);
    assert_eq!(gap.payload.newly_missing, [0x2_0000]);
    assert_eq!(
        receiver.receive_flow_id_for_epoch(first.receive_epoch, false),
        Some(wire)
    );
    assert_eq!(
        receiver.reported_receive_flow_id_for_epoch(first.receive_epoch, false),
        Some(logical)
    );
    receiver
        .poll_all_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    assert_eq!(path.wait_for_nacks(1), [(wire, 0x2_0000)]);

    // The same tuple can later carry independent media with the reported ID.
    // Discovery must preserve both epochs and the original wire's open gap.
    let other = path.send_for_ordering(&mut receiver, logical, 5, 4_000_000);
    assert_eq!(other.logical_flow_id, logical);
    assert!(!other.payload.duplicate);
    assert_ne!(other.receive_epoch, first.receive_epoch);
    assert_eq!(
        receiver.reported_receive_flow_id_for_epoch(first.receive_epoch, false),
        Some(wire)
    );
    assert!(
        path.send(&mut receiver, wire, 0x2_0000, 2000, true)
            .recovered
    );
    let continuation = path.send_for_ordering(&mut receiver, wire, 0x2_0002, 4000);
    assert_eq!(continuation.logical_flow_id, wire);
    assert_eq!(continuation.receive_epoch, first.receive_epoch);
    assert!(!continuation.sequence_discontinuity);
}

#[test]
fn bare_direct_reporting_requires_one_candidate_and_one_physical_path() {
    let [logical, alternative] = FLOWS;
    let wire = 0x1000_0200;
    for (competing_report, other_path, keepalive_wire) in [
        (true, false, wire),
        (false, true, wire),
        (false, false, wire + 2),
    ] {
        let mut receiver =
            MainMioReceiver::bind(local(), logical, "direct", NackMode::Range).unwrap();
        receiver.enable_advanced();
        receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
        let mut path = Path::new();
        let sibling = Path::new();
        path.establish(&mut receiver, logical);
        if competing_report {
            path.establish(&mut receiver, alternative);
        }
        if other_path {
            sibling.establish(&mut receiver, logical);
            sibling.advertise_wire(&receiver, keepalive_wire);
        } else {
            path.advertise_wire(&receiver, keepalive_wire);
        }
        let input = path.send_for_ordering(&mut receiver, wire, 95, 1000);
        assert_eq!(input.logical_flow_id, wire);
    }
}

#[test]
fn a_competing_bare_report_revokes_an_existing_hint() {
    let [logical, competing] = FLOWS;
    let wire = 0x1000_0200;
    let mut receiver = MainMioReceiver::bind(local(), logical, "direct", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut path = Path::new();
    path.establish(&mut receiver, logical);
    path.advertise_wire(&receiver, wire);
    let first = path.send_for_ordering(&mut receiver, wire, 95, 1000);
    assert_eq!(first.logical_flow_id, logical);

    path.establish(&mut receiver, competing);
    assert_eq!(
        receiver.reported_receive_flow_id_for_epoch(first.receive_epoch, false),
        Some(wire)
    );
    path.establish(&mut receiver, logical);
    let next = path.send_for_ordering(&mut receiver, wire, 96, 2000);
    assert_eq!(next.logical_flow_id, wire);
    assert_eq!(next.receive_epoch, first.receive_epoch);
}

#[test]
fn another_bond_leg_does_not_inherit_an_unwrapped_report_hint() {
    let logical = FLOWS[0];
    let wire = 0x1000_0200;
    let mut receiver = MainMioReceiver::bind(local(), logical, "direct", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut first_path = Path::new();
    let mut sibling = Path::new();
    for path in [&first_path, &sibling] {
        receiver
            .add_bonded_peer(path.socket.local_addr().unwrap(), 0)
            .unwrap();
        path.establish(&mut receiver, logical);
    }
    first_path.advertise_wire(&receiver, wire);
    let first = first_path.send_for_ordering(&mut receiver, wire, 95, 1000);
    assert!(first.path.bonded);
    assert_eq!(first.logical_flow_id, logical);
    let duplicate = sibling.send_for_ordering(&mut receiver, wire, 95, 1000);
    assert!(duplicate.payload.duplicate);
    assert_eq!(duplicate.receive_epoch, first.receive_epoch);
    assert_eq!(duplicate.logical_flow_id, wire);
    assert_eq!(
        receiver.reported_receive_flow_id_for_epoch(first.receive_epoch, true),
        Some(wire)
    );
}

#[test]
fn direct_nacks_keep_all_32_sequence_bits_for_interleaved_flows() {
    for mode in [NackMode::Range, NackMode::Bitmask] {
        let [one, two] = FLOWS;
        let mut receiver = MainMioReceiver::bind(local(), one, "receiver", mode).unwrap();
        receiver.enable_advanced();
        receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
        let mut path = Path::new();
        path.establish(&mut receiver, one);
        path.establish(&mut receiver, two);
        path.send(&mut receiver, one, 0x12_fffe, 1000, false);
        path.send(&mut receiver, two, 0x27_0000, 1000, false);
        path.send(&mut receiver, one, 0x13_0001, 4000, false);
        path.send(&mut receiver, two, 0x27_0002, 3000, false);

        receiver
            .poll_all_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
            .unwrap();
        let requests = path.wait_for_nacks(3);
        for (flow, missing) in [(one, 0x12_ffff), (one, 0x13_0000), (two, 0x27_0001)] {
            assert!(
                requests.contains(&(flow, missing)),
                "missing native request {flow}:{missing:#x} in {requests:?}"
            );
        }
        assert!(
            path.send(&mut receiver, one, 0x13_0000, 3000, true)
                .recovered
        );
    }
}

#[test]
fn advanced_bond_shares_clock_gaps_duplicates_and_repair_route() {
    exercise_direct_bond(false);
}

#[test]
fn advanced_bond_discovers_direct_paths_on_separate_listener_sockets() {
    exercise_direct_bond(true);
}

#[test]
fn bonded_type8_ssrc_replacement_targets_the_new_wire_and_expires_its_aliases() {
    let flow = FLOWS[0];
    let old_wire = 0x1000_0200;
    let new_wire = 0x4000_0300;
    let mut receiver = MainMioReceiver::bind(local(), flow, "bond", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut primary = Path::new();
    let mut sibling = Path::new();
    for (path, priority) in [(&primary, 10), (&sibling, 1)] {
        receiver
            .add_bonded_peer(path.socket.local_addr().unwrap(), priority)
            .unwrap();
        path.send_report(&receiver, flow, Some(old_wire));
        assert!(matches!(
            receive(&mut receiver),
            MainReceiverEvent::Rtcp { .. }
        ));
    }
    let old = primary.send_for_ordering(&mut receiver, old_wire, 93, 1000);
    let old_gap = sibling.send_for_ordering(&mut receiver, old_wire, 95, 3000);
    assert_eq!(old_gap.payload.newly_missing, [94]);
    assert_eq!(old.logical_flow_id, flow);
    assert_eq!(old.ssrc, old_wire);
    assert_eq!(old.receive_epoch, old_gap.receive_epoch);

    sibling.send_report(&receiver, flow, Some(new_wire));
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::Rtcp { .. }
    ));
    sibling.send_datagram(&receiver, new_wire, 0, 4000, true);
    let mut scratch = [0; 1500];
    assert!(receiver
        .try_recv_payload_for_ordering(&mut scratch)
        .unwrap()
        .is_none());
    assert_eq!(receiver.missing_sequences(), [94]);

    let restarted = sibling.send_for_ordering(&mut receiver, new_wire, 0, 4000);
    assert_eq!(restarted.receive_epoch, old.receive_epoch);
    assert_eq!(restarted.logical_flow_id, flow);
    assert_eq!(restarted.ssrc, new_wire);
    assert!(restarted.sequence_discontinuity);
    assert!(!restarted.payload.duplicate);
    assert!(restarted.payload.newly_missing.is_empty());
    assert!(receiver.missing_sequences().is_empty());

    // The preferred old path cannot retake the flow with stale control or repairs.
    primary.send_report(&receiver, flow, Some(old_wire));
    primary.send_datagram(&receiver, old_wire, 96, 5000, false);
    primary.send_datagram(&receiver, old_wire, 1, 5000, true);
    assert!(receiver
        .try_recv_payload_for_ordering(&mut scratch)
        .unwrap()
        .is_none());
    let gap = sibling.send_for_ordering(&mut receiver, new_wire, 2, 6000);
    assert_eq!(gap.payload.newly_missing, [1]);
    assert!(!gap.sequence_discontinuity);
    receiver
        .poll_all_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    assert_eq!(sibling.wait_for_nacks(1), [(new_wire, 1)]);
    assert!(primary.nacks().is_empty());
    assert!(
        sibling
            .send(&mut receiver, new_wire, 1, 5000, true)
            .recovered
    );

    assert_eq!(
        receiver.expire_receive_flows(Instant::now() + Duration::from_secs(5)),
        1
    );
    primary.send_report(&receiver, flow, Some(old_wire));
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::Rtcp { .. }
    ));
    let fresh = primary.send_for_ordering(&mut receiver, old_wire, 0, 7000);
    assert_eq!(fresh.logical_flow_id, flow);
    assert_ne!(fresh.receive_epoch, old.receive_epoch);
    assert!(!fresh.sequence_discontinuity);
}

#[test]
fn type8_ssrc_replacement_preserves_full_width_rollover_and_forward_gaps() {
    let flow = FLOWS[0];
    let first_wire = 0x1000_0200;
    let second_wire = 0x4000_0300;
    let third_wire = 0x4000_0400;
    let mut receiver = MainMioReceiver::bind(local(), flow, "direct", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut path = Path::new();
    let mut epoch = None;
    for (wire, sequence) in [(first_wire, u32::MAX), (second_wire, 0), (third_wire, 2)] {
        path.send_report(&receiver, flow, Some(wire));
        assert!(matches!(
            receive(&mut receiver),
            MainReceiverEvent::Rtcp { .. }
        ));
        let input = path.send_for_ordering(&mut receiver, wire, sequence, sequence);
        assert_eq!(input.logical_flow_id, flow);
        assert_eq!(
            input.receive_epoch,
            *epoch.get_or_insert(input.receive_epoch)
        );
        assert_eq!(input.ssrc, wire);
        assert!(!input.sequence_discontinuity);
        assert!(!input.payload.duplicate);
    }
    assert_eq!(receiver.missing_sequences(), [1]);
    receiver
        .poll_all_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    assert_eq!(path.wait_for_nacks(1), [(third_wire, 1)]);
    assert!(path.send(&mut receiver, third_wire, 1, 1, true).recovered);
}

#[test]
fn late_type8_promotes_at_the_flow_limit_and_preserves_recovery() {
    let wire = 0x1000_0200;
    let logical = FLOWS[0];
    let mut receiver = MainMioReceiver::bind(local(), wire, "direct", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_runtime_limits(1, 1).unwrap();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut path = Path::new();
    path.establish(&mut receiver, wire);
    let first = path.send_for_ordering(&mut receiver, wire, 95, 1000);
    let gap = path.send_for_ordering(&mut receiver, wire, 97, 3000);
    assert_eq!(first.logical_flow_id, wire);
    assert_eq!(gap.payload.newly_missing, [96]);
    let epoch = first.receive_epoch;

    path.send_report(&receiver, logical, Some(wire));
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::Rtcp { .. }
    ));
    assert_eq!(
        receiver.receive_flow_id_for_epoch(epoch, false),
        Some(logical)
    );
    assert_eq!(
        receiver.peer_flow_ids(path.socket.local_addr().unwrap()),
        Some(vec![logical])
    );
    assert_eq!(receiver.missing_sequences(), [96]);
    receiver
        .poll_all_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
        .unwrap();
    assert_eq!(path.wait_for_nacks(1), [(wire, 96)]);
    assert!(path.send(&mut receiver, wire, 96, 2000, true).recovered);
    let next = path.send_for_ordering(&mut receiver, wire, 98, 4000);
    assert_eq!(next.receive_epoch, epoch);
    assert_eq!(next.logical_flow_id, logical);
    assert_eq!(next.ssrc, wire);
    assert!(!next.sequence_discontinuity);
    assert!(receiver.missing_sequences().is_empty());
}

#[test]
fn late_type8_does_not_merge_a_provisional_wire_with_existing_media() {
    let [wire, logical] = FLOWS;
    let mut receiver = MainMioReceiver::bind(local(), wire, "direct", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut path = Path::new();
    path.establish(&mut receiver, wire);
    let first = path.send_for_ordering(&mut receiver, wire, 95, 1000);
    let other = path.send_for_ordering(&mut receiver, logical, 5, 1000);
    assert_ne!(first.receive_epoch, other.receive_epoch);

    path.send_report(&receiver, logical, Some(wire));
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::Rtcp { .. }
    ));
    for (baseline, sequence) in [(first, 96), (other, 6)] {
        let next = path.send_for_ordering(&mut receiver, baseline.ssrc, sequence, 2000);
        assert_eq!(next.receive_epoch, baseline.receive_epoch);
        assert_eq!(next.logical_flow_id, baseline.logical_flow_id);
        assert!(!next.sequence_discontinuity);
        assert!(next.payload.newly_missing.is_empty());
    }
}

#[test]
fn arrival_held_advanced_half_resolves_the_promoted_id_when_read_for_ordering() {
    let wire = 0x1000_0200;
    let logical = FLOWS[0];
    let mut receiver = MainMioReceiver::bind(local(), logical, "direct", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    receiver
        .set_merge_mode(MergeMode::Pairs, Duration::from_secs(1))
        .unwrap();
    let mut path = Path::new();
    path.establish(&mut receiver, logical);
    path.send_datagram(&receiver, wire, 0, 1000, false);
    path.send_report(&receiver, logical, Some(wire));
    assert!(matches!(
        receive(&mut receiver),
        MainReceiverEvent::Rtcp { .. }
    ));

    let mut scratch = [0; 1500];
    let half = receiver
        .try_recv_payload_for_ordering(&mut scratch)
        .unwrap()
        .expect("even half is held");
    let odd = path.send_for_ordering(&mut receiver, wire, 1, 1000);
    assert_eq!(half.logical_flow_id, logical);
    assert_eq!(half.ssrc, wire);
    assert_eq!(half.receive_epoch, odd.receive_epoch);
    assert_eq!(half.payload.sequence, 0);
    assert!(half
        .pair_merge
        .unwrap()
        .can_pair_with(odd.pair_merge.unwrap()));
}

#[test]
fn bonded_direct_epoch_and_clock_end_with_the_last_media_leg() {
    let flow = FLOWS[0];
    let mut receiver = MainMioReceiver::bind(local(), flow, "bond", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut primary = Path::new();
    let mut sibling = Path::new();
    for (path, priority) in [(&primary, 10), (&sibling, 1)] {
        receiver
            .add_bonded_peer(path.socket.local_addr().unwrap(), priority)
            .unwrap();
        path.establish(&mut receiver, flow);
    }
    let first = primary.send_for_ordering(&mut receiver, flow, 0x2500, 1000);
    let cutoff = Instant::now();
    let second = sibling.send_for_ordering(&mut receiver, flow, 0x2502, 3000);
    assert_ne!(first.receive_epoch, 0);
    assert_eq!(first.receive_epoch, second.receive_epoch);
    assert_eq!(second.payload.newly_missing, vec![0x2501]);
    assert_eq!(
        second.advanced_media.unwrap().source_at - first.advanced_media.unwrap().source_at,
        Duration::from_millis(2)
    );
    let now = Instant::now();
    assert_eq!(receiver.evict_idle_peers(now, now - cutoff), 1);
    assert!(receiver.receive_epoch_active(first.receive_epoch, flow, true));
    assert_eq!(receiver.missing_sequences(), vec![0x2501]);

    assert_eq!(receiver.evict_idle_peers(Instant::now(), Duration::ZERO), 1);
    assert!(!receiver.receive_epoch_active(first.receive_epoch, flow, true));
    assert!(receiver.missing_sequences().is_empty());

    primary.establish(&mut receiver, flow);
    let resumed = primary.send_for_ordering(&mut receiver, flow, 0, 4000);
    assert_ne!(resumed.receive_epoch, first.receive_epoch);
    assert!(receiver.receive_epoch_active(resumed.receive_epoch, flow, true));
    assert!(!resumed.payload.duplicate);
    assert!(resumed.payload.newly_missing.is_empty());
    let timing = resumed.advanced_media.unwrap();
    assert_eq!(timing.source_at, timing.arrived_at);
}

fn exercise_direct_bond(separate_listeners: bool) {
    let flow = FLOWS[0];
    let mut receiver = MainMioReceiver::bind(local(), flow, "receiver", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let mut high = Path::new();
    let mut low = Path::new();
    let high_addr = high.socket.local_addr().unwrap();
    let low_addr = low.socket.local_addr().unwrap();
    if separate_listeners {
        low.listener = Some(receiver.local_addr().unwrap());
        receiver
            .add_bonded_listener(low.listener.unwrap(), 1)
            .unwrap();
        high.listener = Some(receiver.add_bonded_listener(local(), 10).unwrap());
    } else {
        receiver.add_bonded_peer(high_addr, 10).unwrap();
        receiver.add_bonded_peer(low_addr, 1).unwrap();
    }
    high.establish(&mut receiver, flow);
    low.establish(&mut receiver, flow);

    high.send(&mut receiver, flow, 0x39_fffe, 1000, false);
    let first = receiver.advanced_media_metadata(high_addr).unwrap();
    low.send(&mut receiver, flow, 0x3a_0000, 3000, false);
    let next = receiver.advanced_media_metadata(low_addr).unwrap();
    assert_eq!(
        next.source_at.duration_since(first.source_at),
        Duration::from_millis(2)
    );
    assert!(
        high.send(&mut receiver, flow, 0x3a_0000, 3000, false)
            .duplicate
    );
    assert_eq!(receiver.missing_sequences(), vec![0x39_ffff]);

    let until = Instant::now() + Duration::from_secs(1);
    loop {
        receiver
            .poll_all_rtcp_and_send(Instant::now() + Duration::from_millis(40), ntp_now())
            .unwrap();
        if high.nacks().contains(&(flow, 0x39_ffff)) {
            break;
        }
        assert!(
            Instant::now() < until,
            "priority leg did not receive the NACK"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(low.nacks().is_empty());
    assert!(
        low.send(&mut receiver, flow, 0x39_ffff, 2000, true)
            .recovered
    );
    assert!(receiver.missing_sequences().is_empty());
}

#[test]
fn weighted_advanced_endpoints_repair_an_encrypted_loss_after_rollover() {
    const LOST: u32 = 0x2_0000;
    let flow = FLOWS[0];
    let mut sender = MainMioMultiSender::bind(local(), flow, 32).unwrap();
    sender.enable_advanced();
    sender.set_tx_key(PskKey::new(128, PASSPHRASE).unwrap());
    sender.set_next_rtp_sequence(LOST - 2);
    let sender_addr = sender.local_addr().unwrap();
    let mut receiver = MainMioReceiver::bind(local(), flow, "bond", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_rx_key(PskKey::receiver(128, PASSPHRASE).unwrap());
    let receiver_addr = receiver.local_addr().unwrap();
    let relays = [10, 1].map(|priority| {
        let socket = UdpSocket::bind(local()).unwrap();
        socket.set_nonblocking(true).unwrap();
        let source = socket.local_addr().unwrap();
        receiver.add_bonded_peer(source, priority).unwrap();
        sender.add_peer(source, 1).unwrap();
        socket
    });

    let mut dropped = 0;
    let mut request_routes = Vec::new();
    let mut path_buffer = [0; 1500];
    let mut receiver_buffer = [0; 1500];
    let mut sender_buffer = [0; 1500];
    let mut received = Vec::new();
    let mut drive = |sender: &mut MainMioMultiSender, receiver: &mut MainMioReceiver| {
        let now = Instant::now();
        let ntp = ntp_now();
        sender.service(now, ntp, &mut sender_buffer).unwrap();
        for (leg, relay) in relays.iter().enumerate() {
            loop {
                let (len, from) = match relay.recv_from(&mut path_buffer) {
                    Ok(datagram) => datagram,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("relay receive failed: {error}"),
                };
                let bytes = &path_buffer[..len];
                let destination = if from == receiver_addr {
                    if let Ok(AdvancedControl::Nack(nack)) =
                        AdvancedPacket::decode(bytes).and_then(AdvancedPacket::control)
                    {
                        if nack.sequences().any(|sequence| sequence == LOST) {
                            request_routes.push(leg);
                        }
                    }
                    sender_addr
                } else {
                    assert_eq!(from, sender_addr);
                    if AdvancedPacket::decode(bytes).is_ok_and(|packet| {
                        packet.header.encapsulation == AdvancedEncapsulation::Direct
                            && packet.header.sequence == LOST
                            && !packet.header.retransmit
                    }) {
                        dropped += 1;
                        continue;
                    }
                    receiver_addr
                };
                relay.send_to(bytes, destination).unwrap();
            }
        }
        while let Some(event) = receiver.try_recv_event(&mut receiver_buffer).unwrap() {
            if let MainReceiverEvent::Payload { payload, .. } = event {
                received.push(payload);
            }
        }
        receiver
            .poll_all_rtcp_and_send(Instant::now(), ntp_now())
            .unwrap();
        receiver
            .poll_keepalive_all(
                Instant::now(),
                rist_core::packet::gre::GreKeepalive::librist_default([0; 6]),
            )
            .unwrap();
        received
            .iter()
            .any(|payload| payload.sequence == LOST && payload.recovered)
    };

    let until = Instant::now() + Duration::from_secs(4);
    while [0, 1]
        .into_iter()
        .any(|peer| sender.peer_uses_advanced(peer) != Some(true))
    {
        drive(&mut sender, &mut receiver);
        assert!(
            Instant::now() < until,
            "the weighted paths did not negotiate Direct"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut weights = [0; 2];
    for sequence in LOST - 2..LOST + 6 {
        let result = sender
            .send_payload(&sequence.to_be_bytes(), ntp_now(), Instant::now())
            .unwrap();
        assert_eq!(result.peers.len(), 1);
        weights[result.peers[0]] += 1;
    }
    assert_eq!(weights, [4, 4]);
    while !drive(&mut sender, &mut receiver) {
        assert!(
            Instant::now() < until,
            "native Direct repair did not arrive"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(dropped, 1);
    assert!(!request_routes.is_empty());
    assert!(request_routes.iter().all(|leg| *leg == 0));
    for sequence in LOST - 2..LOST + 6 {
        assert!(received
            .iter()
            .any(|packet| packet.sequence == sequence && packet.payload == sequence.to_be_bytes()));
    }
}
