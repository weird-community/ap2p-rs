#![forbid(unsafe_code)]

//! Native async Rust SDK for the white-label AP2P E2E v1 protocol.
//!
//! No vendor defaults are supplied; callers must pass an explicit `NamespaceConfig`.

pub mod crdt;
pub mod custody;
pub mod mailbox;
pub mod media;
pub mod net;
pub mod pins;
pub mod rng;
pub mod room;
pub mod rtc;
pub mod turn;

pub use ap2p_core::identity::{
    encode_invite_fragment, encode_multi_invite_fragment, parse_invite_fragment,
    parse_multi_invite_fragment, scrubbed_url_without_fragment, InviteData,
};
pub use ap2p_core::ip_privacy::{sanitize_and_validate_sdp, scrub_ice_candidate};
pub use ap2p_core::{
    delegation_cert_hash, pairing_safety_number, validate_device_label, verify_delegation_cert,
    verify_device_link_request, verify_revocation_tombstone, CoreError, CoverSchedule,
    CoverTrafficConfig, DelegationCert, DeviceLinkRequest, EntropySource, Fingerprint,
    HybridIdentity, IpPrivacy, MailboxRotation, NamespaceConfig, OpenOutcome, PeerDelegationInfo,
    PeerPublicKeys, PrivateBundle, PublicBundle, RevocationStore, RevocationTombstone, RoomLimits,
    RoomSecret, SealedStateGuard, Session, CAP_ALL, CAP_MAILBOX, CAP_ROOM, CAP_SESSION,
};
pub use crdt::{
    decode_ap2c_frame, decode_segment_body, encode_ap2c_frame, encode_segment_body, is_ap2c_frame,
    Ap2cEngine, Ap2cFrame, Ap2cKind, Ap2cSegment, BlobDescriptor, BlobStore, CrdtDocument,
    CrdtSync, CrdtSyncOptions, LwwMapCrdt, MemoryBlobStore,
};
pub use custody::KeyfileCustody;
pub use mailbox::{
    CustomMailboxTokenProvider, MailboxClient, MailboxEndpoint, MailboxEnvelope,
    MailboxReplayOptions, MailboxReplayPage, MailboxToken, MailboxTokenProvider,
    OpenMintMailboxTokenProvider,
};
pub use media::{
    decode_sframe_header, encode_sframe_header, format_u64_hex, make_sframe_kid, parse_u64_hex,
    split_sframe_kid, DerivedSFrameKey, FrameDecryptor, FrameEncryptor, MediaEpochKey,
    MediaRtcPolicy, SFrameHeader, SFrameReceiver, SFrameSender,
};
pub use net::{http_request, http_request_with_limit, ws_connect, HttpResponse, ProxyConfig};
pub use pins::{BlobReceiver, BlobSender, PinBlobStore, PinClient, PinEndpoint};
pub use rng::{generate_peer_id, OsRng};
pub use room::{
    PeerIdentityInfo, PeerTransport, Room, RoomConnectionStatus, RoomEndpoint, RoomError,
    RoomEvent, RoomOptions,
};
pub use rtc::{LoopbackRtcBackend, LoopbackRtcRegistry, RtcBackend, RtcEvent};
pub use turn::{TurnCredentialsProvider, TurnIceServer};

fn now_unix_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Verifies a room `IdentityAssertion` enforcing wall-clock delegation validity.
pub fn verify_identity_assertion(
    cfg: &NamespaceConfig,
    room_id: &str,
    peer_id: &str,
    rk: &[u8; 1216],
    assertion: &ap2p_core::identity::IdentityAssertion,
    revocations: Option<&RevocationStore>,
) -> Option<Fingerprint> {
    ap2p_core::identity::verify_identity_assertion_at(
        cfg,
        room_id,
        peer_id,
        rk,
        assertion,
        Some(now_unix_s()),
        revocations,
    )
    .map(|(_, _, fp, _)| fp)
}

/// Initiates a 1:1 PQ session enforcing wall-clock delegation validity and optional revocation state.
pub fn begin_session(
    cfg: &NamespaceConfig,
    me: &PrivateBundle,
    my_id: Option<ap2p_core::identity::BundleIdentity>,
    their: &PublicBundle,
    context: &str,
    revocations: Option<&RevocationStore>,
) -> Option<Session> {
    let mut rng = OsRng;
    Session::begin_at(cfg, me, my_id, their, context, Some(now_unix_s()), revocations, &mut rng)
}

/// Accepts a 1:1 PQ session start envelope enforcing wall-clock delegation validity and optional revocation state.
pub fn accept_session(
    cfg: &NamespaceConfig,
    me: &PrivateBundle,
    my_id: Option<ap2p_core::identity::BundleIdentity>,
    envelope: &[u8],
    context: &str,
    revocations: Option<&RevocationStore>,
) -> Option<(Session, Vec<u8>)> {
    Session::accept_at(cfg, me, my_id, envelope, context, Some(now_unix_s()), revocations)
}

/// Seals a 1:1 session message only if bound delegation(s) remain valid at current wall-clock time.
pub fn seal_session(
    session: &mut Session,
    their_bundle_for_pretag: Option<(&PublicBundle, &str)>,
    plaintext: &[u8],
    revocations: Option<&RevocationStore>,
) -> Result<Vec<u8>, CoreError> {
    let mut rng = OsRng;
    session.seal_at(
        their_bundle_for_pretag,
        plaintext,
        Some(now_unix_s()),
        revocations,
        &mut rng,
    )
}

/// Opens a 1:1 session message only if bound delegation(s) remain valid at current wall-clock time.
pub fn open_session(
    session: &mut Session,
    envelope: &[u8],
    revocations: Option<&RevocationStore>,
) -> OpenOutcome {
    let mut rng = OsRng;
    session.open_at(envelope, Some(now_unix_s()), revocations, &mut rng)
}

/// Imports a sealed session only if bound delegation(s) remain valid at current wall-clock time.
pub fn import_sealed_session(
    cfg: &NamespaceConfig,
    storage_key: &[u8; 32],
    blob: &[u8],
    expected: &SealedStateGuard,
    revocations: Option<&RevocationStore>,
) -> Result<(Session, SealedStateGuard), CoreError> {
    Session::import_sealed_at(cfg, storage_key, blob, expected, Some(now_unix_s()), revocations)
}
