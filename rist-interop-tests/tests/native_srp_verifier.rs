use rist::pure::{self, Profile, SrpHashVersion, SrpUserRecord, SrpVerifierProvider};
use rist_core::packet::gre::decode_eapol_payload;
use rist_core::{EapCode, EapSrpMessage, EapSrpSubtype, EapolFrame, SrpGroup};
use rist_mio::MainReceiverEvent;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const USERNAME: &str = "native-provider-test";
const PASSWORD: &str = "local-verifier-test";
const PSK: &str = "12345678";
const WAIT: Duration = Duration::from_secs(5);

struct State {
    records: [SrpUserRecord; 2],
    generation: AtomicUsize,
    lookups: AtomicUsize,
    checks: AtomicUsize,
}

impl State {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            records: [1, 2].map(|generation| {
                SrpUserRecord::from_password_with_salt(
                    USERNAME,
                    PASSWORD,
                    [generation as u8; 16],
                    generation,
                    SrpHashVersion::CorrectSha256,
                    SrpGroup::default_2048(),
                    true,
                )
                .unwrap()
            }),
            generation: AtomicUsize::new(1),
            lookups: AtomicUsize::new(0),
            checks: AtomicUsize::new(0),
        })
    }
}

struct Verifiers(Arc<State>);

impl SrpVerifierProvider for Verifiers {
    fn lookup(&self, username: &str, maximum: SrpHashVersion) -> Option<SrpUserRecord> {
        assert_eq!(username, USERNAME);
        assert_eq!(maximum, SrpHashVersion::CorrectSha256);
        self.0.lookups.fetch_add(1, Relaxed);
        Some(self.0.records[self.0.generation.load(Relaxed) - 1].clone())
    }

    fn current_generation(
        &self,
        username: &str,
        maximum: SrpHashVersion,
        cached: u64,
    ) -> Option<u64> {
        assert_eq!(username, USERNAME);
        assert_eq!(maximum, SrpHashVersion::CorrectSha256);
        assert_eq!(cached, 1);
        self.0.checks.fetch_add(1, Relaxed);
        Some(self.0.generation.load(Relaxed) as u64)
    }
}

fn listener_url() -> String {
    format!("rist://@127.0.0.1:0?buffer=80&secret={PSK}&aes-type=128")
}

fn caller_url(addr: SocketAddr) -> String {
    format!(
        "rist://{addr}?buffer=80&secret={PSK}&aes-type=128&username={USERNAME}&password={PASSWORD}"
    )
}

fn payload(marker: u8) -> [u8; 188] {
    let mut bytes = [marker; 188];
    bytes[..4].copy_from_slice(&[0x47, 0x01, 0x01, 0x10]);
    bytes
}

fn recv_or_startup_clear<T>(result: pure::Result<Option<T>>) -> Option<T> {
    match result {
        Ok(event) => event,
        Err(pure::Error::Io(error))
            if matches!(
                error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<rist_core::Error>()),
                Some(rist_core::Error::ClearPacketWithPsk)
            ) =>
        {
            None
        }
        Err(error) => panic!("unexpected native SRP receive error: {error:?}"),
    }
}

struct ProofRelay {
    socket: UdpSocket,
    authenticator: SocketAddr,
    client: Option<SocketAddr>,
    drop_refresh_ack: bool,
    dropped_ack: bool,
    validators: Vec<(Instant, EapolFrame)>,
}

impl ProofRelay {
    fn new(authenticator: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        Self {
            socket,
            authenticator,
            client: None,
            drop_refresh_ack: false,
            dropped_ack: false,
            validators: Vec::new(),
        }
    }

    fn forward(&mut self) {
        let mut buffer = [0; 2048];
        loop {
            let (length, from) = match self.socket.recv_from(&mut buffer) {
                Ok(received) => received,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(error) => panic!("SRP relay receive failed: {error:?}"),
            };
            let bytes = &buffer[..length];
            let destination = if from == self.authenticator {
                if self.drop_refresh_ack {
                    if let Ok(packet) = decode_eapol_payload(bytes) {
                        let validator = packet.frame.eap_packet().is_ok_and(|eap| {
                            eap.code == EapCode::Request
                                && EapSrpMessage::from_eap_packet(&eap).is_ok_and(|message| {
                                    message.subtype == EapSrpSubtype::ServerValidator
                                })
                        });
                        if validator {
                            self.validators.push((Instant::now(), packet.frame));
                        }
                    }
                }
                self.client.expect("the client initiated SRP")
            } else {
                self.client = Some(from);
                if self.drop_refresh_ack && !self.dropped_ack {
                    if let (Some((_, validator)), Ok(ack)) =
                        (self.validators.first(), decode_eapol_payload(bytes))
                    {
                        let identifier = validator.eap_packet().unwrap().identifier;
                        if ack.frame.eap_packet().is_ok_and(|eap| {
                            eap.code == EapCode::Success && eap.identifier == identifier
                        }) {
                            self.dropped_ack = true;
                            continue;
                        }
                    }
                }
                self.authenticator
            };
            self.socket.send_to(bytes, destination).unwrap();
        }
    }
}

#[test]
fn pinned_sender_reauthenticates_to_native_verifier_after_generation_change() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let state = State::new();
    let mut native = pure::Receiver::builder(Profile::Main)
        .listen_url(&listener_url())
        .unwrap()
        .srp_verifier_provider(Verifiers(Arc::clone(&state)))
        .bind()
        .unwrap();
    let mut relay = ProofRelay::new(native.local_addr().unwrap());
    let mut pinned = rist::Sender::new(rist::Profile::Main).unwrap();
    pinned
        .add_peer(&caller_url(relay.socket.local_addr().unwrap()))
        .unwrap();
    pinned.start().unwrap();
    let mut buffer = [0; 2048];
    let initial = payload(0x36);
    let deadline = Instant::now() + WAIT;
    loop {
        pinned.send(&initial).unwrap();
        relay.forward();
        if let Some(MainReceiverEvent::Payload { payload, .. }) =
            recv_or_startup_clear(native.recv_main_event(&mut buffer))
        {
            assert_eq!(payload.payload, initial);
            break;
        }
        assert!(Instant::now() < deadline, "initial authenticated media");
        thread::sleep(Duration::from_millis(3));
    }
    assert!(native.srp_authenticated());
    assert_eq!(state.lookups.load(Relaxed), 1);
    assert_eq!(state.checks.load(Relaxed), 0);

    state.generation.store(2, Relaxed);
    relay.drop_refresh_ack = true;
    let rotation = Instant::now();
    // Advance only the native verifier's polling deadline. The pinned peer
    // exchanges a real EAP proof and both peers keep their real media clocks.
    assert_eq!(
        native
            .poll_srp_reauthentication(rotation + Duration::from_secs(61))
            .unwrap(),
        1
    );
    assert!(native.srp_authenticated());
    assert_eq!(state.lookups.load(Relaxed), 1);
    assert_eq!(state.checks.load(Relaxed), 1);

    let refreshed = payload(0x7a);
    let deadline = Instant::now() + WAIT;
    let mut proved = false;
    let mut retried_on_timer = false;
    loop {
        let requests = native.poll_srp_reauthentication(Instant::now()).unwrap();
        retried_on_timer |= relay.dropped_ack && relay.validators.len() == 1 && requests == 1;
        pinned.send(&refreshed).unwrap();
        relay.forward();
        match recv_or_startup_clear(native.recv_main_event(&mut buffer)) {
            Some(MainReceiverEvent::Eapol { frame, .. })
                if frame
                    .eap_packet()
                    .is_ok_and(|eap| eap.code == EapCode::Success)
                    && state.lookups.load(Relaxed) == 2 =>
            {
                proved = true;
                assert!(native.srp_authenticated());
                eprintln!(
                    "pinned client acknowledged the new native proof after {:?}",
                    rotation.elapsed()
                );
            }
            Some(MainReceiverEvent::Payload { payload, .. })
                if proved && payload.payload == refreshed =>
            {
                break;
            }
            _ => {}
        }
        assert!(Instant::now() < deadline, "refreshed authenticated media");
        thread::sleep(Duration::from_millis(3));
    }
    assert_eq!(state.lookups.load(Relaxed), 2);
    assert_eq!(state.checks.load(Relaxed), 1);
    assert!(relay.dropped_ack);
    assert!(retried_on_timer);
    assert!(relay.validators.len() >= 2);
    let (first_at, first) = &relay.validators[0];
    let (retry_at, retry) = &relay.validators[1];
    assert_eq!(retry, first);
    let interval = retry_at.duration_since(*first_at);
    eprintln!(
        "pinned client recovered its dropped ACK after a GRE EAP validator retry at {interval:?}"
    );
}

fn receive_from_native_listener<T>(
    mut native: T,
    addr: SocketAddr,
    mut authenticates: impl FnMut(&mut T, &mut [u8]) -> bool,
    mut send: impl FnMut(&mut T, &[u8]) -> pure::Result<()>,
) {
    let mut pinned = rist::Receiver::new(rist::Profile::Main).unwrap();
    pinned.add_peer(&caller_url(addr)).unwrap();
    pinned.start().unwrap();
    let mut buffer = [0; 2048];
    let bytes = payload(0x59);
    let deadline = Instant::now() + WAIT;
    while !authenticates(&mut native, &mut buffer) {
        assert!(Instant::now() < deadline, "native sender authentication");
        thread::sleep(Duration::from_millis(3));
    }
    let deadline = Instant::now() + WAIT;
    loop {
        match send(&mut native, &bytes) {
            Ok(()) => {}
            Err(pure::Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("authenticated native send failed: {error:?}"),
        }
        if let Some(block) = pinned.read(Duration::from_millis(20)).unwrap() {
            assert_eq!(block.payload(), bytes);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "pinned receiver authenticated media"
        );
    }
}

#[test]
fn pinned_receiver_authenticates_to_native_single_and_weighted_listeners() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let state = State::new();
    let single = pure::Sender::builder(Profile::Main)
        .listen_url(&listener_url())
        .unwrap()
        .srp_verifier_provider(Verifiers(Arc::clone(&state)))
        .connect()
        .unwrap();
    let address = single.local_addr().unwrap();
    receive_from_native_listener(
        single,
        address,
        |sender, buf| {
            recv_or_startup_clear(sender.recv_main_event(buf));
            sender.srp_authenticated()
        },
        |sender, bytes| {
            sender.poll_keepalive([1, 2, 3, 4, 5, 6])?;
            sender.send(bytes).map(|_| ())
        },
    );
    assert_eq!(state.lookups.load(Relaxed), 1);

    let state = State::new();
    let weighted = pure::MultiSender::builder(Profile::Main)
        .listener_with_verifier_provider(&listener_url(), Verifiers(Arc::clone(&state)))
        .unwrap()
        .connect()
        .unwrap();
    let address = weighted.listener_addrs().unwrap()[0];
    receive_from_native_listener(
        weighted,
        address,
        |sender, buf| {
            recv_or_startup_clear(sender.try_recv_event(buf));
            sender.peer_local_addr(0).unwrap().is_some() && sender.srp_authenticated()
        },
        |sender, bytes| {
            sender.poll_keepalive([1, 2, 3, 4, 5, 6])?;
            sender.send(bytes).map(|_| ())
        },
    );
    assert_eq!(state.lookups.load(Relaxed), 1);
}
