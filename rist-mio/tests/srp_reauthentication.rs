use rist_core::auth::{SrpHashVersion, SrpVerifierProvider};
use rist_core::packet::gre::{decode_eapol_payload, encode_eapol_payload};
use rist_core::time::ntp_now;
use rist_core::{
    EapSrpAuthenticatorSession, EapSrpClientSession, EapSrpMessage, EapSrpSubtype, EapolFrame,
    MainSessionConfig, SrpCredentialStore, SrpUserRecord,
};
use rist_mio::{MainMioSender, MainSenderEvent};
use std::io;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RETRY: Duration = Duration::from_millis(500);
const WAIT: Duration = Duration::from_secs(2);

struct RotatingVerifier {
    rotated: Arc<AtomicBool>,
    records: [SrpUserRecord; 2],
}

impl SrpVerifierProvider for RotatingVerifier {
    fn lookup(&self, username: &str, maximum: SrpHashVersion) -> Option<SrpUserRecord> {
        let record = &self.records[usize::from(self.rotated.load(Relaxed))];
        (record.username == username && record.hash_version <= maximum).then(|| record.clone())
    }

    fn current_generation(&self, _: &str, _: SrpHashVersion, _: u64) -> Option<u64> {
        Some(self.records[usize::from(self.rotated.load(Relaxed))].generation)
    }
}

fn deliver_to_sender(
    receiver: &UdpSocket,
    sender: &mut MainMioSender,
    frame: &EapolFrame,
    scratch: &mut [u8],
) {
    let bytes = encode_eapol_payload(2, 0, frame).unwrap();
    receiver.send(&bytes).unwrap();
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(MainSenderEvent::Eapol {
            frame: received, ..
        }) = sender.try_recv_event(scratch).unwrap()
        {
            assert_eq!(&received, frame);
            return;
        }
        assert!(Instant::now() < deadline, "sender did not receive EAP");
        std::thread::yield_now();
    }
}

fn receive_request(receiver: &UdpSocket, scratch: &mut [u8]) -> EapolFrame {
    let deadline = Instant::now() + WAIT;
    loop {
        let size = receiver.recv(scratch).expect("sender did not send EAP");
        if let Ok(packet) = decode_eapol_payload(&scratch[..size]) {
            return packet.frame;
        }
        assert!(Instant::now() < deadline, "sender did not send EAP");
    }
}

#[test]
fn listening_sender_services_the_fresh_proof_after_old_media_permission_expires() {
    let local = "127.0.0.1:0".parse().unwrap();
    let mut sender = MainMioSender::listen(local, 42, 16).unwrap();
    sender.set_session_config(MainSessionConfig {
        keepalive_interval: Duration::from_secs(120),
        session_timeout: Duration::from_secs(180),
    });
    let rotated = Arc::new(AtomicBool::new(false));
    let mut store = SrpCredentialStore::new();
    let records = [(); 2].map(|()| store.stage_password("rist", b"transport-proof").unwrap());
    sender.set_srp_authenticator_session(EapSrpAuthenticatorSession::from_verifier_provider(
        Arc::new(RotatingVerifier {
            rotated: Arc::clone(&rotated),
            records,
        }),
    ));
    let receiver = UdpSocket::bind(local).unwrap();
    receiver.connect(sender.local_addr().unwrap()).unwrap();
    receiver.set_read_timeout(Some(WAIT)).unwrap();
    let mut client = EapSrpClientSession::new("rist", b"transport-proof");
    let mut scratch = [0; 2048];
    deliver_to_sender(&receiver, &mut sender, &client.start(), &mut scratch);
    for _ in 0..4 {
        let request = receive_request(&receiver, &mut scratch);
        let response = client.handle_frame(&request).unwrap().unwrap();
        deliver_to_sender(&receiver, &mut sender, &response, &mut scratch);
    }
    assert!(sender.srp_authenticated());

    rotated.store(true, Relaxed);
    let due = Instant::now() + Duration::from_secs(61);
    assert_eq!(sender.poll_srp_reauthentication(due).unwrap(), 1);
    let identity = receive_request(&receiver, &mut scratch);

    // Leave the first identity request unanswered through the old media
    // authorization deadline, then drive the next wake using service alone.
    let expiry = due + RETRY * 3;
    sender.service(expiry, ntp_now(), &mut scratch).unwrap();
    assert_eq!(receive_request(&receiver, &mut scratch), identity);
    assert!(!sender.srp_authenticated());
    assert_eq!(
        sender
            .send_payload(b"media", ntp_now(), expiry)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let retry = expiry + RETRY;
    assert_eq!(sender.next_timeout(), Some(retry));
    sender.service(retry, ntp_now(), &mut scratch).unwrap();
    assert_eq!(receive_request(&receiver, &mut scratch), identity);

    let mut request = identity;
    for _ in 0..3 {
        let response = client.handle_frame(&request).unwrap().unwrap();
        deliver_to_sender(&receiver, &mut sender, &response, &mut scratch);
        request = receive_request(&receiver, &mut scratch);
    }
    let validator = EapSrpMessage::from_eap_packet(&request.eap_packet().unwrap()).unwrap();
    assert_eq!(validator.subtype, EapSrpSubtype::ServerValidator);
    assert!(!sender.srp_authenticated());
    let next = sender.next_timeout().unwrap();
    sender.service(next, ntp_now(), &mut scratch).unwrap();
    assert_eq!(receive_request(&receiver, &mut scratch), request);

    let ack = client.handle_frame(&request).unwrap().unwrap();
    deliver_to_sender(&receiver, &mut sender, &ack, &mut scratch);
    assert!(sender.srp_authenticated());
    sender
        .send_payload(b"media", ntp_now(), Instant::now())
        .unwrap();
}
