#![cfg(unix)]

use rist::{
    pure, DatagramTransport, Profile, Receiver, Sender, SrpVerifier, SrpVerifierGroup,
    SrpVerifierHashVersion, SrpVerifierProvider, SystemDatagramTransport,
};
use rist_core::auth::{EapCode, EapSrpChallenge, EapSrpMessage, EapSrpSubtype};
use rist_core::packet::gre::{decode_main_packet, BufferNegotiation, GreKeepalive, MainPacket};
use rist_core::packet::rtcp::NackMode;
use rist_core::time::ntp_now;
use rist_core::{PskKey, SrpCredentialStore, SrpGroup, SrpHashVersion, SrpUserRecord};
use rist_mio::MainMioReceiver;
use std::ffi::{CStr, CString};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const USERNAME: &str = "explicit-group-test";
const PASSWORD: &str = "loopback-verifier-test";
const PSK: &str = "loopback-explicit-media";
const FLOW_ID: u32 = 0x1122_3344;
const WAIT: Duration = Duration::from_secs(5);

// RFC 5054 Appendix A's 1024-bit group is distinct from the implicit 2048-bit group.
const MODULUS: &str = concat!(
    "EEAF0AB9ADB38DD69C33F80AFA8FC5E86072618775FF3C0B9EA2314C9C256576D674DF7496",
    "EA81D3383B4813D692C6E0E0D5D8E250B98BE48E495C1D6089DAD15DC7D7B46154D6B6CE8E",
    "F4AD69B15D4982559B297BCF1885C529F566660E57EC68EDBC3C05726CC02FD4CBF4976EAA",
    "9AFD5138FE8376435B9FC61D2FC0EB06E3",
);

fn explicit_groups() -> [SrpGroup; 2] {
    [
        SrpGroup::from_hex(MODULUS, "2").unwrap(),
        SrpGroup::default_2048(),
    ]
}

fn record(group: &SrpGroup) -> SrpUserRecord {
    SrpUserRecord::from_password_with_salt(
        USERNAME,
        PASSWORD,
        [0x4a; 16],
        1,
        SrpHashVersion::CorrectSha256,
        group.clone(),
        false,
    )
    .unwrap()
}

struct ExplicitVerifier(SrpVerifier);

impl SrpVerifierProvider for ExplicitVerifier {
    fn lookup(&self, username: &CStr, maximum: SrpVerifierHashVersion) -> Option<SrpVerifier> {
        (username.to_bytes() == USERNAME.as_bytes()
            && maximum == SrpVerifierHashVersion::CorrectSha256)
            .then(|| self.0.clone())
    }
}

#[derive(Default)]
struct Trace {
    challenge: Mutex<Option<Vec<u8>>>,
    proofs: AtomicUsize,
}

struct Capture(Arc<Trace>);

impl DatagramTransport for Capture {
    fn send_to(
        &self,
        fd: RawFd,
        bytes: &[u8],
        destination: Option<SocketAddr>,
        flags: i32,
    ) -> io::Result<usize> {
        let sent = SystemDatagramTransport.send_to(fd, bytes, destination, flags)?;
        if let Ok(MainPacket::Eapol(packet)) = decode_main_packet(bytes, None) {
            if let Ok(eap) = packet.frame.eap_packet() {
                if eap.code == EapCode::Request {
                    if let Ok(message) = EapSrpMessage::from_eap_packet(&eap) {
                        match message.subtype {
                            EapSrpSubtype::Challenge => {
                                self.0.challenge.lock().unwrap().get_or_insert(message.data);
                            }
                            EapSrpSubtype::ServerValidator => {
                                self.0.proofs.fetch_add(1, Relaxed);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        Ok(sent)
    }
}

fn pinned_authenticator(group: &SrpGroup) -> (Sender, SocketAddr, Arc<Trace>) {
    let address = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut sender = Sender::with_flow_id(Profile::Main, FLOW_ID).unwrap();
    let peer = sender.create_peer(&listen_url(address)).unwrap();
    let record = record(group);
    sender
        .set_peer_srp_verifier_provider(
            peer,
            ExplicitVerifier(
                SrpVerifier::new(
                    record.salt.clone(),
                    record.verifier.clone(),
                    SrpVerifierGroup::Explicit {
                        modulus: CString::new(group.n_modulus_ascii()).unwrap(),
                        generator: CString::new(group.generator_ascii()).unwrap(),
                    },
                    SrpVerifierHashVersion::CorrectSha256,
                    record.generation,
                )
                .unwrap(),
            ),
        )
        .unwrap();
    let trace = Arc::new(Trace::default());
    sender
        .set_datagram_transport(Capture(Arc::clone(&trace)))
        .unwrap();
    sender.start().unwrap();
    (sender, address, trace)
}

fn listen_url(address: SocketAddr) -> String {
    format!("rist://@{address}?buffer=80&secret={PSK}&aes-type=128")
}

fn caller_url(address: SocketAddr) -> String {
    format!("rist://{address}?buffer=80&secret={PSK}&aes-type=128&username={USERNAME}&password={PASSWORD}")
}

fn media() -> [u8; 188] {
    let mut bytes = [0x5a; 188];
    bytes[..4].copy_from_slice(&[0x47, 0x01, 0x01, 0x10]);
    bytes
}

fn expect_padded_c_challenge(trace: &Trace, group: &SrpGroup) {
    let actual = trace.challenge.lock().unwrap();
    let actual = actual
        .as_deref()
        .expect("pinned C did not send an explicit challenge");
    let record = record(group);
    let canonical = EapSrpChallenge {
        server_name: Vec::new(),
        salt: record.salt.clone(),
        group: Some(record.group.clone()),
    }
    .encode_message()
    .unwrap()
    .data;
    assert_eq!(actual, [canonical.as_slice(), &[0; 8]].concat());
    let hex: String = actual.iter().map(|byte| format!("{byte:02x}")).collect();
    eprintln!("pinned_challenge_data_hex={hex}");
}

#[test]
fn rust_client_authenticates_to_pinned_explicit_group() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for group in explicit_groups() {
        rust_client_receives_with_explicit_group(&group);
    }
}

fn rust_client_receives_with_explicit_group(group: &SrpGroup) {
    let (sender, address, trace) = pinned_authenticator(group);
    let mut receiver = MainMioReceiver::connect(
        "127.0.0.1:0".parse().unwrap(),
        address,
        FLOW_ID,
        "explicit-group-client",
        NackMode::Range,
    )
    .unwrap();
    receiver.set_tx_key(PskKey::new(128, PSK).unwrap());
    receiver.set_rx_key(PskKey::receiver(128, PSK).unwrap());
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
        assert!(Instant::now() < deadline, "pinned explicit-group handshake");
        thread::sleep(Duration::from_millis(1));
    }
    expect_padded_c_challenge(&trace, group);
    assert!(trace.proofs.load(Relaxed) > 0);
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

    let deadline = Instant::now() + WAIT;
    loop {
        sender.send(&media()).unwrap();
        if let Some((_, received)) = receiver.try_recv_payload(&mut scratch).unwrap() {
            assert_eq!(received.payload, media());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "authenticated pinned-to-Rust media"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn pinned_client_authenticates_to_rust_explicit_group() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for group in explicit_groups() {
        pinned_client_receives_with_explicit_group(&group);
    }
}

fn pinned_client_receives_with_explicit_group(group: &SrpGroup) {
    let mut store = SrpCredentialStore::new();
    store.upsert(record(group));
    let mut sender = pure::Sender::builder(pure::Profile::Main)
        .listen_url(&listen_url("127.0.0.1:0".parse().unwrap()))
        .unwrap()
        .srp_store(store)
        .connect()
        .unwrap();
    let mut receiver = Receiver::new(Profile::Main).unwrap();
    receiver
        .add_peer(&caller_url(sender.local_addr().unwrap()))
        .unwrap();
    receiver.start().unwrap();
    let mut scratch = [0; 2048];
    let deadline = Instant::now() + WAIT;
    while !sender.srp_authenticated() {
        if let Err(error) = sender.recv_main_event(&mut scratch) {
            assert!(
                matches!(
                    error,
                    pure::Error::Io(error)
                        if matches!(
                            error.get_ref().and_then(|source| source.downcast_ref::<rist_core::Error>()),
                            Some(rist_core::Error::ClearPacketWithPsk)
                        )
                ),
                "unexpected native handshake error"
            );
        }
        assert!(Instant::now() < deadline, "Rust explicit-group handshake");
        thread::sleep(Duration::from_millis(1));
    }

    let deadline = Instant::now() + WAIT;
    loop {
        sender.poll_keepalive([1, 2, 3, 4, 5, 6]).unwrap();
        sender.send(&media()).unwrap();
        if let Some(block) = receiver.read(Duration::from_millis(20)).unwrap() {
            assert_eq!(block.payload(), media());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "authenticated Rust-to-pinned media"
        );
    }
}

#[test]
#[ignore = "documents the explicit-group challenge bug in pinned librist 0.2.20"]
fn pinned_explicit_group_c_to_c_baseline() {
    if std::env::var_os("RIST_INTEROP").is_none() {
        return;
    }
    for group in explicit_groups() {
        pinned_explicit_group_has_no_delivery(&group);
    }
}

fn pinned_explicit_group_has_no_delivery(group: &SrpGroup) {
    let (sender, address, trace) = pinned_authenticator(group);
    let mut receiver = Receiver::new(Profile::Main).unwrap();
    receiver.add_peer(&caller_url(address)).unwrap();
    receiver.start().unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        sender.send(&media()).unwrap();
        assert!(receiver.read(Duration::from_millis(20)).unwrap().is_none());
    }
    expect_padded_c_challenge(&trace, group);
    assert_eq!(trace.proofs.load(Relaxed), 0);
}
