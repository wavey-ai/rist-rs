#![cfg(unix)]

use rist::{
    DatagramTransport, Error, PeerHandle, Profile, Receiver, Sender, SrpVerifier, SrpVerifierGroup,
    SrpVerifierHashVersion, SrpVerifierProvider, SystemDatagramTransport,
};
use rist_core::auth::{EapCode, EapSrpMessage, EapSrpSubtype};
use rist_core::packet::gre::{decode_main_packet, BufferNegotiation, GreKeepalive, MainPacket};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{PskKey, SrpGroup, SrpHashVersion, SrpUserRecord};
use rist_mio::MainMioReceiver;
use std::ffi::CStr;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const USERNAME: &str = "provider-test";
const PASSWORD: &str = "local-test-verifier-only";
const MEDIA: [u8; 188] = [0x47; 188];
const WAIT: Duration = Duration::from_secs(5);

fn record(generation: u64) -> SrpVerifier {
    let group = SrpGroup::default_2048();
    let record = SrpUserRecord::from_password_with_salt(
        USERNAME,
        PASSWORD,
        [generation as u8; 16],
        generation,
        SrpHashVersion::CorrectSha256,
        group,
        true,
    )
    .unwrap();
    SrpVerifier::new(
        record.salt.clone(),
        record.verifier.clone(),
        SrpVerifierGroup::Default2048,
        SrpVerifierHashVersion::CorrectSha256,
        generation,
    )
    .unwrap()
}

struct State {
    current: Mutex<SrpVerifier>,
    lookups: Mutex<Vec<(SrpVerifierHashVersion, u64)>>,
    queries: Mutex<Vec<(SrpVerifierHashVersion, u64, u64)>>,
    drops: AtomicUsize,
}

impl State {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            current: Mutex::new(record(1)),
            lookups: Mutex::new(Vec::new()),
            queries: Mutex::new(Vec::new()),
            drops: AtomicUsize::new(0),
        })
    }
}

struct Provider(Arc<State>);

impl Drop for Provider {
    fn drop(&mut self) {
        self.0.drops.fetch_add(1, Relaxed);
    }
}

impl SrpVerifierProvider for Provider {
    fn lookup(&self, username: &CStr, maximum: SrpVerifierHashVersion) -> Option<SrpVerifier> {
        if username.to_bytes() != USERNAME.as_bytes() {
            return None;
        }
        let verifier = self.0.current.lock().unwrap().clone();
        self.0
            .lookups
            .lock()
            .unwrap()
            .push((maximum, verifier.generation()));
        Some(verifier)
    }

    fn current_generation(
        &self,
        username: &CStr,
        maximum: SrpVerifierHashVersion,
        cached: u64,
    ) -> Option<u64> {
        if username.to_bytes() != USERNAME.as_bytes() {
            return None;
        }
        let generation = self.0.current.lock().unwrap().generation();
        self.0
            .queries
            .lock()
            .unwrap()
            .push((maximum, cached, generation));
        Some(generation)
    }
}

struct Refuse;

impl SrpVerifierProvider for Refuse {
    fn lookup(&self, _: &CStr, _: SrpVerifierHashVersion) -> Option<SrpVerifier> {
        None
    }
}

fn endpoint() -> SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn caller_url(address: SocketAddr) -> String {
    format!("rist://{address}?buffer=80&username={USERNAME}&password={PASSWORD}")
}

fn listen_url(address: SocketAddr) -> String {
    format!("rist://@{address}?buffer=80")
}

fn drive(receiver: &Receiver, sender: &Sender) -> bool {
    sender.send(&MEDIA).unwrap();
    let Some(block) = receiver.read(Duration::from_millis(50)).unwrap() else {
        return false;
    };
    assert_eq!(block.payload(), MEDIA);
    true
}

fn receive_media(receiver: &Receiver, sender: &Sender) {
    let deadline = Instant::now() + WAIT;
    while !drive(receiver, sender) {
        assert!(
            Instant::now() < deadline,
            "SRP session did not deliver media"
        );
    }
}

#[test]
fn pinned_listening_receiver_uses_owned_verifier_and_releases_it_on_remove() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let mut receiver = Receiver::new(Profile::Main).unwrap();
    let mut sender = Sender::new(Profile::Main).unwrap();
    let address = endpoint();
    let listener = receiver.create_peer(&listen_url(address)).unwrap();
    let caller = sender.create_peer(&caller_url(address)).unwrap();
    let state = State::new();
    assert!(matches!(
        receiver.set_peer_srp_verifier_provider(caller, Refuse),
        Err(Error::UnknownPeer)
    ));
    assert!(matches!(
        sender.set_peer_srp_verifier_provider(caller, Refuse),
        Err(Error::Configuration(_))
    ));
    receiver
        .set_peer_srp_verifier_provider(listener, Provider(Arc::clone(&state)))
        .unwrap();
    assert!(matches!(
        receiver.set_peer_srp_verifier_provider(listener, Refuse),
        Err(Error::Configuration(_))
    ));
    receiver.start().unwrap();
    sender.start().unwrap();
    assert!(matches!(
        receiver.set_peer_srp_verifier_provider(listener, Refuse),
        Err(Error::AlreadyStarted)
    ));
    receive_media(&receiver, &sender);
    assert!(state
        .lookups
        .lock()
        .unwrap()
        .contains(&(SrpVerifierHashVersion::CorrectSha256, 1)));
    assert!(state.queries.lock().unwrap().is_empty());
    assert_eq!(state.drops.load(Relaxed), 0);
    receiver.remove_peer(listener).unwrap();
    assert_eq!(state.drops.load(Relaxed), 1);
}

#[test]
fn pinned_listening_sender_authenticates_a_native_srp_caller() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let address = endpoint();
    let flow = 0x1122_3344;
    let mut sender = Sender::with_flow_id(Profile::Main, flow).unwrap();
    // Match the pinned Main sender-listener SRP interop configuration.
    let aes = "&secret=local-test-session-key&aes-type=128";
    let listener = sender
        .create_peer(&format!("{}{aes}", listen_url(address)))
        .unwrap();
    let state = State::new();
    let proofs = Arc::new(AtomicUsize::new(0));
    sender
        .set_datagram_transport(Proofs(Arc::clone(&proofs)))
        .unwrap();
    sender
        .set_peer_srp_verifier_provider(listener, Provider(Arc::clone(&state)))
        .unwrap();
    sender.start().unwrap();

    let mut receiver = MainMioReceiver::connect(
        "127.0.0.1:0".parse().unwrap(),
        address,
        flow,
        "verifier-client",
        NackMode::Range,
    )
    .unwrap();
    receiver.set_tx_key(PskKey::new(128, b"local-test-session-key").unwrap());
    receiver.set_rx_key(PskKey::receiver(128, b"local-test-session-key").unwrap());
    receiver.enable_srp_client(USERNAME, PASSWORD.as_bytes());
    let keepalive = || GreKeepalive::librist_default([1, 2, 3, 4, 5, 6]);
    receiver.send_keepalive_to(address, keepalive()).unwrap();
    receiver.start_srp_authentication().unwrap();
    let mut scratch = [0; 2048];
    let deadline = Instant::now() + WAIT;
    while !receiver.srp_authenticated() {
        if let Err(error) = receiver.try_recv_event(&mut scratch) {
            assert!(
                matches!(
                    error
                        .get_ref()
                        .and_then(|source| source.downcast_ref::<rist_core::Error>()),
                    Some(rist_core::Error::ClearPacketWithPsk)
                ),
                "unexpected startup error: {error:?}"
            );
        }
        assert!(
            Instant::now() < deadline,
            "listening sender did not authenticate the caller, verifier lookups {:?}, validated proofs {}",
            state.lookups.lock().unwrap(),
            proofs.load(Relaxed),
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    receiver.send_keepalive_to(address, keepalive()).unwrap();
    receiver
        .send_buffer_negotiation_to(address, BufferNegotiation::session(1000, 250))
        .unwrap();
    receiver
        .poll_rtcp_and_send(Instant::now(), ntp_now())
        .unwrap();
    receiver
        .poll_rtcp_and_send(Instant::now() + Duration::from_secs(1), ntp_now())
        .unwrap();
    assert!(proofs.load(Relaxed) > 0);
    let deadline = Instant::now() + WAIT;
    loop {
        sender.send(&MEDIA).unwrap();
        if let Some((_, packet)) = receiver.try_recv_payload(&mut scratch).unwrap() {
            assert_eq!(packet.payload, MEDIA);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "authenticated sender did not deliver media"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(state
        .lookups
        .lock()
        .unwrap()
        .contains(&(SrpVerifierHashVersion::CorrectSha256, 1)));
    assert_eq!(state.drops.load(Relaxed), 0);
    drop(sender);
    assert_eq!(state.drops.load(Relaxed), 1);
}

struct Proofs(Arc<AtomicUsize>);

impl DatagramTransport for Proofs {
    fn send_to(
        &self,
        fd: RawFd,
        bytes: &[u8],
        destination: Option<SocketAddr>,
        flags: i32,
    ) -> io::Result<usize> {
        let sent = SystemDatagramTransport.send_to(fd, bytes, destination, flags)?;
        if let Ok(MainPacket::Eapol(packet)) = decode_main_packet(bytes, None) {
            let proved = packet.frame.eap_packet().is_ok_and(|eap| {
                eap.code == EapCode::Request
                    && EapSrpMessage::from_eap_packet(&eap)
                        .is_ok_and(|message| message.subtype == EapSrpSubtype::ServerValidator)
            });
            // Librist sends its validator after verifying the client's proof.
            if proved {
                self.0.fetch_add(1, Relaxed);
            }
        }
        Ok(sent)
    }
}

#[test]
#[ignore = "pinned librist checks SRP generations every 60 seconds"]
fn pinned_changed_generation_requires_a_new_successful_srp_proof() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    let address = endpoint();
    let mut receiver = Receiver::new(Profile::Main).unwrap();
    let mut sender = Sender::new(Profile::Main).unwrap();
    let listener: PeerHandle = receiver.create_peer(&listen_url(address)).unwrap();
    sender.create_peer(&caller_url(address)).unwrap();
    let state = State::new();
    let proofs = Arc::new(AtomicUsize::new(0));
    receiver
        .set_datagram_transport(Proofs(Arc::clone(&proofs)))
        .unwrap();
    receiver
        .set_peer_srp_verifier_provider(listener, Provider(Arc::clone(&state)))
        .unwrap();
    receiver.start().unwrap();
    sender.start().unwrap();
    receive_media(&receiver, &sender);
    assert!(
        proofs.load(Relaxed) > 0,
        "initial validated proof did not reach the wire"
    );
    let initial_proofs = proofs.load(Relaxed);
    let rotation = Instant::now();
    *state.current.lock().unwrap() = record(2);
    let deadline = rotation + Duration::from_secs(75);
    loop {
        drive(&receiver, &sender);
        let reread = state
            .lookups
            .lock()
            .unwrap()
            .contains(&(SrpVerifierHashVersion::CorrectSha256, 2));
        if reread && proofs.load(Relaxed) > initial_proofs {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "librist did not reauthenticate after generation 2"
        );
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(state
        .queries
        .lock()
        .unwrap()
        .contains(&(SrpVerifierHashVersion::CorrectSha256, 1, 2)));
    receive_media(&receiver, &sender);
    eprintln!(
        "librist requested generation 2 and emitted a new proof after {:?}",
        rotation.elapsed()
    );
}
