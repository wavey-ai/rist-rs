use rist_core::advanced::{
    decompress_lz4, AdvancedCompression, AdvancedControl, AdvancedEncapsulation, AdvancedPacket,
    AdvancedPsk,
};
use rist_core::packet::gre::{decode_eapol_payload, GreKeepalive};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{
    EapCode, EapSrpClientSession, EapSrpMessage, EapSrpSubtype, EapolFrame, Error,
    MainSessionConfig, PskKey, SrpCredentialStore, VirtualPorts,
};
use rist_mio::{MainMioMultiSender, MainMioReceiver, MainMioSender};
use std::collections::BTreeSet;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

const FLOW: u32 = 0x3141_5926;
const SEND_PERIOD: Duration = Duration::from_millis(17);
const SESSION_TIMEOUT: Duration = Duration::from_millis(300);
const ROTATION: u64 = 24;
const NATIVE_ROTATION: u64 = 15;
const DIRECT_PACKETS: usize = 40;

fn local() -> SocketAddr {
    (Ipv4Addr::LOCALHOST, 0).into()
}

fn payload(epoch: u8, index: u32) -> [u8; 188 * 7] {
    let mut payload = [0xff; 188 * 7];
    for (chunk_index, packet) in payload.chunks_exact_mut(188).enumerate() {
        packet[..4].copy_from_slice(&[0x47, 0x01, 0x20, 0x10 | (chunk_index as u8 & 15)]);
        packet[4..8].copy_from_slice(b"RKEY");
        packet[8] = epoch;
        packet[9..13].copy_from_slice(&index.to_be_bytes());
    }
    payload
}

fn payload_matches(data: &[u8], epoch: u8) -> bool {
    data.get(9..13)
        .is_some_and(|index| data == payload(epoch, u32::from_be_bytes(index.try_into().unwrap())))
}

#[derive(Debug, Default)]
struct WireStats {
    originals: usize,
    forward_nonces: BTreeSet<[u8; 4]>,
    dropped_nonce_announcements: usize,
    dropped: BTreeSet<u32>,
    requested: BTreeSet<u32>,
    repaired: BTreeSet<u32>,
}

/// One new relay tuple per authenticated lifetime. Control is forwarded in
/// both directions. Only native Direct originals and nonce announcements
/// are impaired so the same fixture works with encrypted inner GRE.
struct Relay {
    direction: &'static str,
    epoch: u8,
    tx: UdpSocket,
    rx: UdpSocket,
    publisher: Option<SocketAddr>,
    subscriber: SocketAddr,
    started: Instant,
    wire: WireStats,
    first_direct: Option<Vec<u8>>,
    passphrase_publications: Vec<EapolFrame>,
    passphrase_acknowledgments: usize,
    drop_originals: bool,
    drop_nonce_announcements: bool,
}

impl Relay {
    fn new(direction: &'static str, epoch: u8, subscriber: SocketAddr) -> Self {
        let tx = UdpSocket::bind(local()).unwrap();
        let rx = UdpSocket::bind(local()).unwrap();
        tx.set_nonblocking(true).unwrap();
        rx.set_nonblocking(true).unwrap();
        Self {
            direction,
            epoch,
            tx,
            rx,
            publisher: None,
            subscriber,
            started: Instant::now(),
            wire: WireStats::default(),
            first_direct: None,
            passphrase_publications: Vec::new(),
            passphrase_acknowledgments: 0,
            drop_originals: true,
            drop_nonce_announcements: true,
        }
    }

    fn ingress(&self) -> SocketAddr {
        self.tx.local_addr().unwrap()
    }

    fn peer(&self) -> SocketAddr {
        self.rx.local_addr().unwrap()
    }

    fn poll(&mut self) {
        let mut wire = [0; 10_001];
        for _ in 0..128 {
            let (len, publisher) = match self.tx.recv_from(&mut wire) {
                Ok(packet) => packet,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("relay publisher receive: {error}"),
            };
            self.publisher.get_or_insert(publisher);
            assert_eq!(self.publisher, Some(publisher));
            if self.forward(&wire[..len]) {
                self.rx.send_to(&wire[..len], self.subscriber).unwrap();
            }
        }
        for _ in 0..128 {
            let (len, subscriber) = match self.rx.recv_from(&mut wire) {
                Ok(packet) => packet,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("relay subscriber receive: {error}"),
            };
            assert_eq!(subscriber, self.subscriber);
            if let Ok(packet) = AdvancedPacket::decode(&wire[..len]) {
                if let Ok(AdvancedControl::Nack(nack)) = packet.control() {
                    self.wire.requested.extend(nack.sequences());
                    eprintln!(
                        "nack,{},{},{},{},{},{:?}",
                        self.direction,
                        self.epoch,
                        self.started.elapsed().as_micros(),
                        packet.header.ssrc,
                        nack.media_ssrc,
                        nack.sequences().collect::<Vec<_>>()
                    );
                }
            }
            if self.direction == "rust-to-c" {
                if let Some(publication) = self.passphrase_publications.first() {
                    if decode_eapol_payload(&wire[..len])
                        .and_then(|packet| packet.frame.eap_packet())
                        .is_ok_and(|packet| {
                            packet.code == EapCode::Success
                                && packet.identifier == publication.eap_packet().unwrap().identifier
                        })
                    {
                        self.passphrase_acknowledgments += 1;
                        let dropped = self.epoch == 0 && self.passphrase_acknowledgments == 1;
                        eprintln!(
                            "v4-confirmation,{},{},{},{}",
                            self.epoch,
                            self.started.elapsed().as_micros(),
                            self.passphrase_acknowledgments,
                            usize::from(!dropped)
                        );
                        if dropped {
                            continue;
                        }
                    }
                }
            }
            if let Some(publisher) = self.publisher {
                self.tx.send_to(&wire[..len], publisher).unwrap();
            }
        }
    }

    fn forward(&mut self, wire: &[u8]) -> bool {
        if self.direction == "rust-to-c" {
            if let Ok(packet) = decode_eapol_payload(wire) {
                let frame = packet.frame;
                if frame.eap_packet().is_ok_and(|packet| {
                    packet.code == EapCode::Response
                        && packet.identifier & 0xc0 == 0
                        && EapSrpMessage::from_eap_packet(&packet).is_ok_and(|message| {
                            message.subtype == EapSrpSubtype::PassphraseRequestResponse
                        })
                }) {
                    assert_eq!(frame.version, 4);
                    self.passphrase_publications.push(frame);
                    let forward = self.epoch != 0 || self.passphrase_publications.len() != 1;
                    eprintln!(
                        "v4-publication,{},{},{},{}",
                        self.epoch,
                        self.started.elapsed().as_micros(),
                        self.passphrase_publications.len(),
                        usize::from(forward)
                    );
                    return forward;
                }
            }
        }
        let Ok(packet) = AdvancedPacket::decode(wire) else {
            return true;
        };
        if self.drop_nonce_announcements
            && matches!(packet.control(), Ok(AdvancedControl::FutureNonce { .. }))
        {
            self.wire.dropped_nonce_announcements += 1;
            eprintln!(
                "wire,{},{},{},nonce_announcement,{},0",
                self.direction,
                self.epoch,
                self.started.elapsed().as_micros(),
                packet.header.sequence
            );
            return false;
        }
        if packet.header.encapsulation != AdvancedEncapsulation::Direct {
            return true;
        }
        if self.first_direct.is_none() {
            assert!(
                self.direction != "rust-to-c"
                    || self.passphrase_acknowledgments >= if self.epoch == 0 { 2 } else { 1 }
            );
            self.first_direct = Some(wire.to_vec());
        }
        let header = packet.header;
        let AdvancedPsk::AesCtr { nonce, .. } = header.psk else {
            panic!(
                "unencrypted Direct media in authenticated lifetime {}",
                self.epoch
            );
        };
        let fresh_nonce = self.wire.forward_nonces.insert(nonce);
        let forward = if header.retransmit {
            if self.wire.dropped.contains(&header.sequence) {
                self.wire.repaired.insert(header.sequence);
            }
            true
        } else {
            self.wire.originals += 1;
            if self.drop_originals && matches!(self.wire.originals, 8 | 9) {
                self.wire.dropped.insert(header.sequence);
                false
            } else {
                true
            }
        };
        eprintln!(
            "wire,{},{},{},{},{},{},{},{}",
            self.direction,
            self.epoch,
            self.started.elapsed().as_micros(),
            if header.retransmit {
                "repair"
            } else {
                "original"
            },
            header.sequence,
            forward as u8,
            fresh_nonce as u8,
            u32::from_be_bytes(nonce)
        );
        forward
    }

    fn verify(&self) {
        assert!(self.wire.originals >= DIRECT_PACKETS, "{:?}", self.wire);
        assert!(self.wire.forward_nonces.len() >= 3, "{:?}", self.wire);
        assert!(self.wire.dropped_nonce_announcements > 0, "{:?}", self.wire);
        assert_eq!(self.wire.dropped.len(), 2);
        assert!(
            self.wire.dropped.is_subset(&self.wire.requested),
            "{:?}",
            self.wire
        );
        assert_eq!(self.wire.repaired, self.wire.dropped, "{:?}", self.wire);
        eprintln!("summary,{},{},{:?}", self.direction, self.epoch, self.wire);
    }
}

#[test]
fn bonded_native_advanced_callers_confirm_distinct_v4_keys_with_only_one_impaired_leg() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let bootstraps = ["bond-bootstrap-left", "bond-bootstrap-right"];
    let passphrases = ["bond-transmit-left-v4", "bond-transmit-right-v4"];
    let mut sender = MainMioMultiSender::bind(local(), FLOW, 512).unwrap();
    sender.enable_advanced();
    sender.set_advanced_compression(true);
    sender.set_keepalive_mac([0; 6]);
    let mut receivers = Vec::new();
    let mut relays = Vec::new();
    for (index, (bootstrap, passphrase)) in bootstraps.into_iter().zip(passphrases).enumerate() {
        let reservation = UdpSocket::bind(local()).unwrap();
        let subscriber = reservation.local_addr().unwrap();
        drop(reservation);
        let mut receiver = rist::Receiver::new(rist::Profile::Advanced).unwrap();
        receiver
            .add_peer(&format!(
                "rist://@{subscriber}?buffer=350&secret={bootstrap}&aes-type=128&username=loopback&password=loopback-authentication",
            ))
            .unwrap();
        receiver.start().unwrap();
        let mut relay = Relay::new("rust-to-c", index as u8, subscriber);
        relay.drop_originals = index == 0;
        relay.drop_nonce_announcements = index == 0;
        let registered = sender.add_peer(relay.ingress(), 0).unwrap();
        assert_eq!(registered, index);
        assert!(sender.set_peer_psk(
            index,
            PskKey::with_key_rotation(128, NATIVE_ROTATION, bootstrap.as_bytes()).unwrap(),
            PskKey::receiver(128, bootstrap.as_bytes()).unwrap(),
        ));
        assert!(sender.set_peer_srp_client(
            index,
            EapSrpClientSession::new("loopback", b"loopback-authentication")
                .with_tx_passphrase(passphrase.as_bytes()),
        ));
        receivers.push(receiver);
        relays.push(relay);
    }
    sender
        .send_keepalive_to_all(GreKeepalive::librist_default([0; 6]))
        .unwrap();
    for relay in &mut relays {
        relay.poll();
    }
    sender.start_srp_authentication_all().unwrap();

    let mut delivered = [BTreeSet::new(), BTreeSet::new()];
    let mut isolation_observed = false;
    let mut next_send = Instant::now();
    let mut index = 0u32;
    let mut scratch = [0; 10_001];
    let end = Instant::now() + Duration::from_secs(12);
    while Instant::now() < end {
        let now = Instant::now();
        for relay in &mut relays {
            relay.poll();
        }
        sender.service(now, ntp_now(), &mut scratch).unwrap();
        let ready = [
            sender.peer_srp_authenticated(0),
            sender.peer_srp_authenticated(1),
        ];
        if relays[0].passphrase_acknowledgments == 1
            && relays[1].passphrase_acknowledgments >= 1
            && relays[1].wire.originals >= 4
            && delivered[1].len() >= 4
        {
            assert_eq!(ready, [Some(false), Some(true)]);
            isolation_observed = true;
        }
        if ready.contains(&Some(true)) && now >= next_send {
            let result = sender
                .send_payload(&payload(0, index), ntp_now(), now)
                .unwrap();
            assert!(!result.peers.is_empty());
            for peer in result.peers {
                assert_eq!(ready[peer], Some(true));
                assert!(relays[peer].passphrase_acknowledgments >= if peer == 0 { 2 } else { 1 });
            }
            index += 1;
            next_send = now + SEND_PERIOD;
        }
        for relay in &mut relays {
            relay.poll();
        }
        for (receiver, delivered) in receivers.iter().zip(&mut delivered) {
            for _ in 0..128 {
                let Some(block) = receiver.read(Duration::ZERO).unwrap() else {
                    break;
                };
                assert!(payload_matches(block.payload(), 0));
                delivered.insert(u32::try_from(block.sequence()).unwrap());
            }
        }
        if relays.iter().zip(&delivered).all(|(relay, delivered)| {
            relay.wire.originals >= DIRECT_PACKETS
                && delivered.len() >= DIRECT_PACKETS - 2
                && relay.wire.dropped.is_subset(delivered)
        }) {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }

    assert!(
        isolation_observed,
        "second caller must flow while the first confirmation is lost"
    );
    assert!(sender.srp_authenticated());
    assert_eq!(relays[0].passphrase_publications.len(), 3);
    assert_eq!(relays[0].passphrase_acknowledgments, 2);
    assert!(relays[0]
        .passphrase_publications
        .windows(2)
        .all(|pair| pair[0] == pair[1]));
    assert_eq!(relays[1].passphrase_publications.len(), 1);
    assert_eq!(relays[1].passphrase_acknowledgments, 1);
    assert_ne!(
        relays[0].passphrase_publications[0],
        relays[1].passphrase_publications[0]
    );
    relays[0].verify();
    assert!(relays[1].wire.dropped.is_empty() && relays[1].wire.repaired.is_empty());
    assert!(relays[0].wire.dropped.is_subset(&delivered[1]));
    for (peer, (relay, passphrase)) in relays.iter().zip(passphrases).enumerate() {
        assert!(delivered[peer].len() >= DIRECT_PACKETS - 2);
        assert!(relay.wire.dropped.is_subset(&delivered[peer]));
        let direct = AdvancedPacket::decode(relay.first_direct.as_deref().unwrap()).unwrap();
        let AdvancedPsk::AesCtr { nonce, iv } = direct.header.psk else {
            panic!("clear Direct media on caller {peer}");
        };
        let mut key = PskKey::receiver(128, passphrase.as_bytes()).unwrap();
        let plain = key.decrypt(nonce, 1, iv, direct.payload).unwrap();
        let plain = match direct.header.compression {
            AdvancedCompression::None => plain,
            AdvancedCompression::Lz4 => decompress_lz4(&plain).unwrap(),
        };
        assert!(payload_matches(&plain, 0));
        eprintln!(
            "bond-delivery,{peer},{},{:?}",
            delivered[peer].len(),
            relay.wire
        );
    }
}

#[test]
fn pinned_advanced_v4_senders_rejoin_native_receiver_through_loss_and_nonce_changes() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let mut store = SrpCredentialStore::new();
    store
        .stage_password("loopback", b"loopback-authentication")
        .unwrap();
    let mut receiver = MainMioReceiver::bind(local(), FLOW, "rejoin", NackMode::Range).unwrap();
    receiver.enable_advanced();
    receiver.set_session_config(MainSessionConfig {
        keepalive_interval: Duration::from_millis(50),
        session_timeout: SESSION_TIMEOUT,
    });
    receiver.set_tx_key(PskKey::new(128, b"return-direction-bootstrap").unwrap());
    receiver.set_rx_key(PskKey::receiver(128, b"wrong-until-authenticated-v4").unwrap());
    receiver.enable_srp_authenticator(store);
    let subscriber = receiver.local_addr().unwrap();
    let mut scratch = [0; 10_001];
    let mut retired_relays = Vec::<Relay>::new();
    for epoch in 0..3 {
        if let Some(previous) = retired_relays.last() {
            thread::sleep(SESSION_TIMEOUT + Duration::from_millis(50));
            assert!(
                receiver
                    .poll_peer_session(previous.peer(), Instant::now())
                    .unwrap()
                    .timed_out
            );
        }
        let mut relay = Relay::new("c-to-rust", epoch, subscriber);
        let mut sender = rist::Sender::with_flow_id(rist::Profile::Advanced, FLOW).unwrap();
        sender.add_peer(&format!(
            "rist://{}?compression=1&buffer=350&secret=loopback-transmit-{epoch}&aes-type=128&key-rotation={ROTATION}&username=loopback&password=loopback-authentication",
            relay.ingress(),
        )).unwrap();
        sender.start().unwrap();

        let limit = Instant::now() + Duration::from_secs(8);
        let mut next_send = Instant::now();
        let mut count = 0u32;
        let mut delivered = BTreeSet::new();
        let mut repaired = BTreeSet::new();
        let mut delivered_nonces = BTreeSet::new();
        while Instant::now() < limit {
            let now = Instant::now();
            if now >= next_send {
                sender.send(&payload(epoch, count)).unwrap();
                count += 1;
                next_send = now + SEND_PERIOD;
            }
            relay.poll();
            for _ in 0..128 {
                match receiver.try_recv_payload_for_ordering(&mut scratch) {
                    Ok(Some(input)) => {
                        if let Some(media) = input.advanced_media {
                            assert_eq!(input.path.remote, relay.peer());
                            assert!(payload_matches(&input.payload.payload, epoch));
                            let AdvancedPsk::AesCtr { nonce, .. } = media.header.psk else {
                                panic!("clear Direct media")
                            };
                            delivered_nonces.insert(nonce);
                            delivered.insert(input.payload.sequence);
                            if input.payload.recovered {
                                repaired.insert(input.payload.sequence);
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(error)
                        if delivered.is_empty()
                            && matches!(
                                error
                                    .get_ref()
                                    .and_then(|error| error.downcast_ref::<Error>()),
                                Some(Error::PskCheckFailed | Error::PskNonceLatched)
                            ) =>
                    {
                        eprintln!("startup,c-to-rust,{epoch},{error}");
                    }
                    Err(error) => panic!(
                        "lifetime {epoch} after {} packets: {error}",
                        delivered.len()
                    ),
                }
            }
            receiver.poll_all_rtcp_and_send(now, ntp_now()).unwrap();
            receiver
                .poll_keepalive_all(now, GreKeepalive::librist_default([0; 6]))
                .unwrap();
            relay.poll();
            if relay.wire.originals >= DIRECT_PACKETS
                && relay.wire.dropped_nonce_announcements > 0
                && delivered_nonces.len() >= 3
                && delivered.len() >= DIRECT_PACKETS - 2
                && relay.wire.dropped.is_subset(&repaired)
            {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(receiver.peer_authenticated(relay.peer()), Some(true));
        if let Some(previous) = retired_relays.last() {
            assert_eq!(receiver.peer_authenticated(previous.peer()), None);
        }
        relay.verify();
        assert!(relay.wire.dropped.is_subset(&repaired));
        assert!(delivered_nonces.len() >= 3 && delivered.len() >= DIRECT_PACKETS - 2);
        eprintln!(
            "delivery,c-to-rust,{epoch},{},{},{}",
            delivered.len(),
            repaired.len(),
            delivered_nonces.len()
        );
        drop(sender);
        // Finish the old path's in-flight deliveries before timing its silence.
        relay.poll();
        for _ in 0..128 {
            if receiver.try_recv_event(&mut scratch).unwrap().is_none() {
                break;
            }
        }
        retired_relays.push(relay);
    }
}

#[test]
fn native_advanced_v4_senders_rejoin_pinned_receiver_through_loss_and_nonce_changes() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let reservation = UdpSocket::bind(local()).unwrap();
    let subscriber = reservation.local_addr().unwrap();
    drop(reservation);
    let mut receiver = rist::Receiver::new(rist::Profile::Advanced).unwrap();
    receiver.add_peer(&format!(
        "rist://@{subscriber}?buffer=350&secret=bootstrap-advanced-loopback&aes-type=128&username=loopback&password=loopback-authentication",
    )).unwrap();
    receiver.start().unwrap();
    let mut scratch = [0; 10_001];
    let mut retired_relays = Vec::new();
    for epoch in 0..3 {
        if epoch != 0 {
            thread::sleep(SESSION_TIMEOUT + Duration::from_millis(80));
            while receiver.read(Duration::ZERO).unwrap().is_some() {}
        }
        let mut relay = Relay::new("rust-to-c", epoch, subscriber);
        let passphrase = format!("native-loopback-transmit-{epoch}");
        let mut sender =
            MainMioSender::connect(local(), relay.ingress(), FLOW + 2 * u32::from(epoch), 512)
                .unwrap();
        sender.enable_advanced(VirtualPorts::default());
        sender.set_advanced_compression(true);
        sender.set_tx_key(
            PskKey::with_key_rotation(128, NATIVE_ROTATION, b"bootstrap-advanced-loopback")
                .unwrap(),
        );
        sender.set_rx_key(PskKey::receiver(128, b"bootstrap-advanced-loopback").unwrap());
        sender.set_srp_client_session(
            EapSrpClientSession::new("loopback", b"loopback-authentication")
                .with_tx_passphrase(passphrase.as_bytes()),
        );
        sender.set_keepalive_mac([0; 6]);
        sender
            .send_keepalive(GreKeepalive::librist_default([0; 6]))
            .unwrap();
        relay.poll();
        sender.start_srp_authentication().unwrap();

        let limit = Instant::now() + Duration::from_secs(9);
        let mut next_send = Instant::now();
        let mut count = 0u32;
        let mut delivered = BTreeSet::new();
        while Instant::now() < limit {
            let now = Instant::now();
            relay.poll();
            sender.service(now, ntp_now(), &mut scratch).unwrap();
            if sender.srp_authenticated() && now >= next_send {
                sender
                    .send_payload(&payload(epoch, count), ntp_now(), now)
                    .unwrap();
                count += 1;
                next_send = now + SEND_PERIOD;
            }
            relay.poll();
            for _ in 0..128 {
                let Some(block) = receiver.read(Duration::ZERO).unwrap() else {
                    break;
                };
                assert!(
                    payload_matches(block.payload(), epoch),
                    "unexpected payload in lifetime {epoch}"
                );
                delivered.insert(u32::try_from(block.sequence()).unwrap());
            }
            if relay.wire.originals >= DIRECT_PACKETS
                && delivered.len() >= DIRECT_PACKETS - 2
                && relay.wire.dropped.is_subset(&delivered)
            {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            sender.srp_authenticated(),
            "SRP did not establish in lifetime {epoch}"
        );
        eprintln!(
            "delivery,rust-to-c,{epoch},{},{}",
            delivered.len(),
            sender.stats().retransmitted_packets
        );
        relay.verify();
        if epoch == 0 {
            assert_eq!(relay.passphrase_publications.len(), 3);
            assert_eq!(relay.passphrase_acknowledgments, 2);
            assert!(relay
                .passphrase_publications
                .windows(2)
                .all(|pair| pair[0] == pair[1]));
        }
        assert!(
            relay.wire.dropped.is_subset(&delivered),
            "{:?} vs {delivered:?}",
            relay.wire.dropped
        );
        assert!(delivered.len() >= DIRECT_PACKETS - 2);

        // A v4 application passphrase distinct from the configured bootstrap
        // key must actually encrypt the delivered Direct packets.
        let direct = AdvancedPacket::decode(relay.first_direct.as_deref().unwrap()).unwrap();
        let AdvancedPsk::AesCtr { nonce, iv } = direct.header.psk else {
            panic!("clear Direct media");
        };
        let mut key = PskKey::receiver(128, passphrase.as_bytes()).unwrap();
        let plain = key.decrypt(nonce, 1, iv, direct.payload).unwrap();
        let plain = match direct.header.compression {
            AdvancedCompression::None => plain,
            AdvancedCompression::Lz4 => decompress_lz4(&plain).unwrap(),
        };
        assert!(payload_matches(&plain, epoch));
        drop(sender);
        retired_relays.push(relay);
    }
}
