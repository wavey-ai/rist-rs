#![forbid(unsafe_code)]
//! Pure Rust RIST protocol primitives.
//!
//! This crate is deliberately sans-I/O. It owns packet parsing, sequence
//! arithmetic, URL configuration, and recovery state so the C bindings, a Mio
//! transport, and a Tokio transport can all share the same protocol core.

pub mod advanced;
pub mod auth;
pub mod bonding;
pub mod crypto;
pub mod endpoint;
pub mod error;
pub mod main_profile;
pub mod mpegts;
pub mod packet;
pub mod pairing;
pub mod profile;
pub mod recovery;
pub mod rtt;
pub mod sequence;
pub mod simple;
pub mod stats;
pub mod time;

pub use auth::{
    EapCode, EapPacket, EapSrpAuthenticatorSession, EapSrpChallenge, EapSrpClientSession,
    EapSrpMessage, EapSrpSubtype, EapolFrame, PassphraseRollover, SrpAuthenticator, SrpClient,
    SrpCredentialStore, SrpGroup, SrpHashVersion, SrpPassphrase, SrpUserRecord,
};
pub use bonding::{PeerSelection, WeightedPeerSelector};
pub use crypto::{AesKeySize, DecryptVerdict, PskKey, PskReceiveCounters};
pub use endpoint::{
    AdvancedUrlConfig, CongestionControlMode, ConnectionConfig, EncryptionConfig, Endpoint,
    MultiplexMode, PeerConfig, RecoveryConfig, RecoveryMode, RecoveryTuning, SenderHistoryRtt,
    TailProbe, TimingMode, VirtualPorts,
};
pub use error::Error;
pub use main_profile::{
    MainControlPacket, MainFeedbackOutcome, MainOutboundPacket, MainPacketMeta, MainReceiverCore,
    MainReceiverFeedback, MainSenderCore, MainSenderPeerState, MainSessionConfig, MainSessionPoll,
    MainSessionTimers,
};
pub use mpegts::{expand_null_packets, suppress_null_packets, NullPacketSuppression};
pub use packet::gre::{DecodedMainPacket, MainPacket};
pub use pairing::{MergeMode, PayloadPairMerger, SplitMode};
pub use profile::Profile;
pub use recovery::{
    HoleInfo, HoleStatus, MissingTracker, NackRepeat, NackSchedule, OrderedPayloadBuffer,
    OrderedPayloadBufferError, OrderedPush, OrderedStats, OverflowPolicy, ReceiverObservation,
    RecoveredHole, SenderHistory, TrackerCounters, MAX_ADDRESSABLE_HISTORY,
};
pub use rtt::RttEstimator;
pub use sequence::SequenceExtender;
pub use simple::{
    FeedbackOutcome, OutboundPacket, ReceivedPayload, RtcpIntervals, SimpleReceiverCore,
    SimpleSenderCore, SimpleSenderPeerState,
};
pub use stats::{ReceiverStats, SenderStats};

pub type Result<T> = std::result::Result<T, Error>;
