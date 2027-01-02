use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::chunking::{
    dc_slice_size, relay_slice_size, split_into_chunks, ChunkEncoding, ChunkMessage,
    ChunkReassembler, ChunkResult, DropReason,
};
use crate::config::{
    CoverSchedule, CoverTrafficConfig, IpPrivacy, NamespaceConfig, RoomLimits, CHAFF_BUCKETS,
    MAX_COVER_INTERVAL_MS, MAX_DC_CHAFF_BUCKET, MIN_COVER_INTERVAL_MS,
};
use crate::derivations::{
    derive_pubsub_topic, derive_room_id, derive_sig_key, is_valid_peer_id, RoomSecret,
};
use crate::envelope::{
    open_control, open_control_with_cn, seal_control, JsonEnvelope, PREFIX_BINARY_DC,
    PREFIX_BINARY_DIRECT,
};
use crate::error::CoreError;
use crate::identity::{
    delegation_cert_hash, verify_delegation_cert, verify_dskey_identity_sig,
    verify_hello_session_sig, verify_identity_assertion_at, verify_revocation_tombstone,
    verify_skey_identity_sig, Fingerprint, HybridIdentity, IdentityAssertion, PeerDelegationInfo,
    PeerPublicKeys, RevocationStore, RevocationTombstone, SkeyIdentitySig, CAP_ROOM,
};
use crate::ip_privacy::{allows_direct_in_mesh, sanitize_and_validate_sdp, scrub_ice_candidate};
use crate::json_guard::check_json_depth;
use crate::media::{
    compute_group_safety_number, compute_peer_safety_number, derive_media_epoch_key,
    member_media_commitment, MediaEpochKey, MemberIdentityBind, MAX_ACTIVE_STREAM_SLOTS,
    MAX_UNENCRYPTED_PREFIX_BYTES,
};
use crate::pq::{EntropySource, ED25519_PUB_LEN, MLDSA65_PUB_LEN, XWING_PUB_LEN};
use crate::replay::{ReplayWindow, Sealer};
use crate::sender_key::{
    extract_binary_iv, extract_json_data_iv, unwrap_direct_skey, unwrap_skey, EphemeralRoomKem,
    InboundSenderKey, OutboundSenderKey, SkeyMessage, MAX_BINARY_DC_PAYLOAD,
    MAX_PRIOR_SKEY_RATCHETS,
};

const RESTART_LADDER_MS: [u64; 3] = [2_000, 5_000, 8_000];
const MAX_PENDING_INBOUND_FRAMES: usize = 64;
const MAX_NEW_PEERS_PER_ROSTER_UPDATE: usize = 64;
const MAX_PENDING_OUTBOUND: usize = 64;
const MAX_DEPARTED_PEERS: usize = 4096;
const MAX_VERIFIED_PEERS: usize = 256;
const MAX_OVERFLOW_REVOCATIONS: usize = 256;
const MAX_MEDIA_SIGNAL_BYTES: usize = 65_536;
const MAX_RETIRED_RKS: usize = 32;
const MAX_RETIRED_KEY_EPOCHS: usize = 64;
const REHELLO_COOLDOWN_MS: u64 = 1_000;
const HELLO_REQ_COOLDOWN_MS: u64 = 1_000;
const HELLO_RETRY_INTERVAL_MS: u64 = 2_000;
const MAX_HELLO_RETRIES: u8 = 4;

fn max_plausible_key_floor(now_ms: u64) -> u64 {
    now_ms
        .saturating_add(1_000)
        .saturating_mul(1_000)
        .min(u64::MAX / 2)
}

fn hash_rk(rk: &[u8; XWING_PUB_LEN]) -> [u8; 32] {
    Sha256::digest(rk).into()
}

fn push_bounded_unique<T: Eq>(q: &mut VecDeque<T>, item: T, cap: usize) {
    if q.contains(&item) {
        return;
    }
    if q.len() >= cap {
        q.pop_front();
    }
    q.push_back(item);
}

fn sanitize_media_signal_payload(payload: &Value, allow_direct: bool) -> Option<Value> {
    let obj = payload.as_object()?;
    if serde_json::to_string(payload).ok()?.len() > MAX_MEDIA_SIGNAL_BYTES {
        return None;
    }
    let kind = obj.get("kind")?.as_str()?;
    match kind {
        "offer" | "answer" => {
            let sdp = obj.get("sdp")?.as_str()?;
            let clean_sdp = sanitize_and_validate_sdp(sdp, allow_direct)?;
            let mut clean_tracks = Vec::new();
            if let Some(tv) = obj.get("tracks") {
                let arr = tv.as_array()?;
                if arr.len() > MAX_ACTIVE_STREAM_SLOTS {
                    return None;
                }
                for item in arr {
                    let to = item.as_object()?;
                    let slot_raw = to.get("slot")?.as_u64()?;
                    let slot = u8::try_from(slot_raw).ok()?;
                    let prefix_raw = to.get("prefix")?.as_u64()?;
                    let prefix = usize::try_from(prefix_raw).ok()?;
                    if prefix > MAX_UNENCRYPTED_PREFIX_BYTES {
                        return None;
                    }
                    let mid = match to.get("mid") {
                        None | Some(Value::Null) => None,
                        Some(Value::String(m)) if m.len() <= 64 => Some(m.clone()),
                        _ => return None,
                    };
                    if let Some(mid_str) = mid {
                        clean_tracks.push(json!({ "slot": slot, "prefix": prefix, "mid": mid_str }));
                    } else {
                        clean_tracks.push(json!({ "slot": slot, "prefix": prefix }));
                    }
                }
            }
            Some(json!({
                "kind": kind,
                "sdp": clean_sdp,
                "tracks": clean_tracks,
            }))
        }
        "ice" => {
            let cand = match obj.get("candidate") {
                None | Some(Value::Null) => Value::Null,
                Some(Value::String(c)) => Value::String(scrub_ice_candidate(c, allow_direct)?),
                _ => return None,
            };
            let sdp_mid = match obj.get("sdpMid") {
                None | Some(Value::Null) => Value::Null,
                Some(Value::String(m)) if m.len() <= 64 => Value::String(m.clone()),
                _ => return None,
            };
            let sdp_mline_index = match obj.get("sdpMLineIndex") {
                None | Some(Value::Null) => Value::Null,
                Some(v) => {
                    let idx = v.as_u64()?;
                    if idx > 64 {
                        return None;
                    }
                    Value::from(idx)
                }
            };
            Some(json!({
                "kind": "ice",
                "candidate": cand,
                "sdpMid": sdp_mid,
                "sdpMLineIndex": sdp_mline_index,
            }))
        }
        _ => None,
    }
}

#[derive(Clone, PartialEq, Eq)]
struct OverflowRevocation {
    root_hex: String,
    revoked_device_hex: Option<String>,
    revoked_serial: Option<u64>,
    min_valid_serial: u64,
}

enum PendingInboundData {
    Json {
        env: JsonEnvelope,
        from_dc: bool,
        raw_len: usize,
        epoch: [u8; 4],
        counter: u32,
    },
    Binary {
        data: Vec<u8>,
        epoch: [u8; 4],
        counter: u32,
    },
}

impl PendingInboundData {
    fn byte_len(&self) -> usize {
        match self {
            Self::Json { raw_len, .. } => *raw_len,
            Self::Binary { data, .. } => data.len(),
        }
    }

    fn epoch(&self) -> [u8; 4] {
        match self {
            Self::Json { epoch, .. } | Self::Binary { epoch, .. } => *epoch,
        }
    }

    fn counter(&self) -> u32 {
        match self {
            Self::Json { counter, .. } | Self::Binary { counter, .. } => *counter,
        }
    }
}

#[inline(never)]
fn push_pending_fifo(
    queue: &mut VecDeque<PendingInboundData>,
    used_bytes: &mut usize,
    max_bytes: usize,
    item: PendingInboundData,
) -> bool {
    let item_bytes = item.byte_len();
    if item_bytes > max_bytes {
        return false;
    }
    while queue.len() >= MAX_PENDING_INBOUND_FRAMES
        || used_bytes.saturating_add(item_bytes) > max_bytes
    {
        if let Some(old) = queue.pop_front() {
            *used_bytes = used_bytes.saturating_sub(old.byte_len());
        } else {
            return false;
        }
    }
    *used_bytes = used_bytes.saturating_add(item_bytes);
    queue.push_back(item);
    true
}

fn peer_knows_skey_epoch(p: &PeerState, ep: &[u8; 4]) -> bool {
    p.inbound_skey.as_ref().is_some_and(|k| k.knows_epoch(ep))
        || p.retired_skey_epochs.contains(ep)
}

fn peer_knows_dskey_epoch(p: &PeerState, ep: &[u8; 4]) -> bool {
    p.inbound_dskey.as_ref().is_some_and(|k| k.knows_epoch(ep))
        || p.retired_dskey_epochs.contains(ep)
}

fn peer_awaits_skey_frame(p: &PeerState, ep: &[u8; 4], ctr: u32) -> bool {
    !p.retired_skey_epochs.contains(ep)
        && p.inbound_skey
            .as_ref()
            .is_none_or(|k| k.awaits_key_for_frame(ep, ctr))
}

fn peer_awaits_dskey_frame(p: &PeerState, ep: &[u8; 4], ctr: u32) -> bool {
    !p.retired_dskey_epochs.contains(ep)
        && p.inbound_dskey
            .as_ref()
            .is_none_or(|k| k.awaits_key_for_frame(ep, ctr))
}

/// Inputs fed into the sans-I/O `RoomEngine`.
#[derive(Clone, Debug)]
pub enum RoomInput {
    RosterUpdate {
        peers: Vec<String>,
    },
    WsSignal {
        from: String,
        payload: String,
    },
    DcText {
        from: String,
        text: String,
    },
    DcBinary {
        from: String,
        data: Vec<u8>,
    },
    DcOpen {
        peer_id: String,
    },
    DcClosed {
        peer_id: String,
    },
    PubsubFrame {
        from: String,
        payload: String,
    },
    LocalOffer {
        peer_id: String,
        sdp: String,
    },
    LocalAnswer {
        peer_id: String,
        sdp: String,
    },
    LocalIceCandidate {
        peer_id: String,
        candidate: Option<String>,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    SendJson {
        payload: Value,
    },
    SendBinary {
        data: Vec<u8>,
    },
    SetPeerDirectTrust {
        peer_id: String,
        trusted: bool,
    },
    SetHasTurnServers {
        available: bool,
    },
    SendRevocation {
        tombstone: RevocationTombstone,
    },
    IngestRevocation {
        tombstone: RevocationTombstone,
    },
    PinRoot {
        root_fingerprint_hex: String,
    },
    ImportRevocations {
        store_json: String,
    },
    EnableMedia {
        enabled: bool,
    },
    SendMediaSignal {
        to: String,
        payload: Value,
    },
    TimerTick,
}

/// Media WebRTC transport policy computed strictly from room `IpPrivacy` and peer trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaRtcPolicy {
    pub allowed: bool,
    pub relay_only: bool,
}

/// Commands emitted by the sans-I/O `RoomEngine` for host adapters to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomCommand {
    SendWsSignal {
        to: String,
        payload: String,
    },
    SendDcText {
        to: String,
        text: String,
    },
    SendDcBinary {
        to: String,
        data: Vec<u8>,
    },
    SendPubsub {
        topic: String,
        payload: String,
    },
    CreatePeerConnection {
        peer_id: String,
        channel_label: String,
        relay_only: bool,
        ice_restart: bool,
    },
    CreateOffer {
        peer_id: String,
    },
    CreateAnswer {
        peer_id: String,
        remote_sdp: String,
    },
    SetRemoteAnswer {
        peer_id: String,
        remote_sdp: String,
    },
    AddIceCandidate {
        peer_id: String,
        candidate: Option<String>,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    ClosePeerConnection {
        peer_id: String,
    },
    EmitPeerVerified {
        peer_id: String,
        identity: Option<Fingerprint>,
        delegation: Option<PeerDelegationInfo>,
    },
    EmitIdentityRevoked {
        root: Fingerprint,
        tombstone: RevocationTombstone,
    },
    EmitSelfDelegationInvalid {
        reason: String,
    },
    EmitPeerLeft {
        peer_id: String,
    },
    EmitMessage {
        from: String,
        payload: Value,
    },
    EmitBinary {
        from: String,
        data: Vec<u8>,
    },
    EmitAssemblyDropped {
        from: String,
        id: String,
        reason: DropReason,
    },
    EmitDirectPolicyChanged {
        peer_id: String,
        allow_direct: bool,
    },
    EmitMediaEpochChanged {
        peer_id: String,
        epoch: String,
        gen: u64,
        purge_prior: bool,
    },
    EmitMediaSignal {
        from: String,
        payload: Value,
    },
}

struct DepartedPeerFloor {
    control_replay: ReplayWindow,
    last_skey_gen: u64,
    retired_skey_epochs: VecDeque<[u8; 4]>,
    last_dskey_gen: u64,
    retired_dskey_epochs: VecDeque<[u8; 4]>,
    prior_identity: Option<Fingerprint>,
    last_rk_hash: Option<[u8; 32]>,
    max_hello_seq_for_rk: u64,
    retired_rks: VecDeque<[u8; 32]>,
}

struct PeerState {
    first_seen_ms: u64,
    verified: bool,
    rk: Option<[u8; XWING_PUB_LEN]>,
    identity: Option<Fingerprint>,
    expected_identity: Option<Fingerprint>,
    delegation: Option<PeerDelegationInfo>,
    delegation_cert_hash: Option<[u8; 32]>,
    identity_keys: Option<([u8; ED25519_PUB_LEN], [u8; MLDSA65_PUB_LEN])>,
    peer_public_keys: Option<PeerPublicKeys>,
    control_replay: ReplayWindow,
    inbound_skey: Option<InboundSenderKey>,
    min_skey_gen: u64,
    retired_skey_epochs: VecDeque<[u8; 4]>,
    outbound_dskey: Option<OutboundSenderKey>,
    dskey_sent_epoch: Option<[u8; 4]>,
    inbound_dskey: Option<InboundSenderKey>,
    min_dskey_gen: u64,
    retired_dskey_epochs: VecDeque<[u8; 4]>,
    pending_inbound: VecDeque<PendingInboundData>,
    pending_inbound_bytes: usize,
    pending_direct_inbound: VecDeque<PendingInboundData>,
    pending_direct_inbound_bytes: usize,
    skey_sent_epoch: Option<[u8; 4]>,
    pending_media_purge: bool,
    reassembler: ChunkReassembler,
    direct_reassembler: ChunkReassembler,
    dc_open: bool,
    dc_created_relay_only: Option<bool>,
    pc_answered_offer: bool,
    trusted_direct: bool,
    direct_trust_resolved: bool,
    rtc_neg_id: u64,
    dropped_offer_neg_id: u64,
    dc_negotiation_started_ms: Option<u64>,
    restart_attempt: usize,
    next_retry_at_ms: Option<u64>,
    last_restart_ask_ms: Option<u64>,
    last_fast_restart_ms: Option<u64>,
    last_key_req_ms: Option<u64>,
    last_key_req_epoch: Option<[u8; 4]>,
    last_key_res_ms: Option<u64>,
    last_key_res_skey_gen: u64,
    max_hello_seq_for_rk: u64,
    retired_rks: VecDeque<[u8; 32]>,
    last_rehello_ms: Option<u64>,
    last_hello_sent_ms: u64,
    hello_retry_count: u8,
    last_hello_req_sent_ms: Option<u64>,
    last_hello_req_reply_ms: Option<u64>,
    applied_skey_floor: bool,
}

enum QueuedOutbound {
    Json { json: String, target: Option<String> },
    Binary { data: Vec<u8>, target: Option<String> },
}

struct PrechunkedItem {
    id: String,
    json: String,
    targets: Vec<String>,
    direct_to: Option<String>,
}

/// Sans-I/O room engine enforcing white-label E2E v1, PQ Sender Keys, `IpPrivacy`,
/// outbound/inbound SDP & ICE firewall, chunking, and XOR-distance mesh caps.
pub struct RoomEngine {
    cfg: NamespaceConfig,
    secret: RoomSecret,
    room_id: String,
    pubsub_topic: String,
    self_peer_id: String,
    identity: Option<HybridIdentity>,
    self_assertion: Option<IdentityAssertion>,
    self_delegation_revoked: bool,
    self_delegation_invalid_emitted: bool,
    revocations: RevocationStore,
    overflow_revocations: VecDeque<OverflowRevocation>,
    ip_privacy: IpPrivacy,
    has_turn_servers: bool,
    limits: RoomLimits,
    ephemeral_kem: EphemeralRoomKem,
    control_sealer: Sealer,
    next_hello_seq: u64,
    next_skey_gen: u64,
    next_dskey_gen: u64,
    outbound_skey: OutboundSenderKey,
    peers: BTreeMap<String, PeerState>,
    departed_peers: BTreeMap<String, DepartedPeerFloor>,
    departed_order: VecDeque<String>,
    unverified_order: VecDeque<String>,
    pending_eviction_cmds: Vec<RoomCommand>,
    pending_outbound: VecDeque<QueuedOutbound>,
    pending_shaped_outbound: VecDeque<QueuedOutbound>,
    pending_shaped_bytes: usize,
    pending_shaped_chunks: VecDeque<PrechunkedItem>,
    next_chaff_at_ms: Option<u64>,
    chaff_not_before_ms: u64,
    media_enabled: bool,
    media_key_exported: bool,
    last_key_req_rotate_ms: Option<u64>,
}

impl fmt::Debug for RoomEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomEngine")
            .field("namespace", &self.cfg.namespace())
            .field("self_peer_id", &self.self_peer_id)
            .field("ip_privacy", &self.ip_privacy)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl RoomEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: NamespaceConfig,
        secret: RoomSecret,
        self_peer_id: String,
        identity: Option<HybridIdentity>,
        ip_privacy: IpPrivacy,
        has_turn_servers: bool,
        limits: RoomLimits,
        now_ms: u64,
        rng: &mut dyn EntropySource,
    ) -> Result<Self, CoreError> {
        if !is_valid_peer_id(&self_peer_id) {
            return Err(CoreError::InvalidPeerId);
        }
        let room_id = derive_room_id(&secret, &cfg);
        let pubsub_topic = derive_pubsub_topic(&secret, &cfg);
        let ephemeral_kem = EphemeralRoomKem::generate(rng);
        let now_unix_s = now_ms / 1000;
        let self_assertion = match identity.as_ref() {
            Some(id) => {
                if let Some(cert) = id.delegation() {
                    if verify_delegation_cert(&cfg, cert, CAP_ROOM, Some(now_unix_s), None)
                        .is_none()
                    {
                        return Err(CoreError::InvalidInput(
                            "invalid or expired room delegation certificate",
                        ));
                    }
                }
                Some(id.assert_for_room(
                    &cfg,
                    &room_id,
                    &self_peer_id,
                    ephemeral_kem.public_bytes(),
                    rng,
                )?)
            }
            None => None,
        };
        let control_sealer = Sealer::from_rng(rng);
        let limits = limits.sanitized();
        let next_chaff_at_ms = if limits.cover_traffic.enabled {
            Some(now_ms.saturating_add(sample_chaff_delay(&limits.cover_traffic, rng)))
        } else {
            None
        };
        let mut revocations = RevocationStore::new();
        if let Some(ref id) = identity {
            let _ = revocations.set_local_root(&id.effective_fingerprint().hex);
        }
        Ok(Self {
            cfg,
            secret,
            room_id,
            pubsub_topic,
            self_peer_id,
            identity,
            self_assertion,
            self_delegation_revoked: false,
            self_delegation_invalid_emitted: false,
            revocations,
            overflow_revocations: VecDeque::new(),
            ip_privacy,
            has_turn_servers,
            limits,
            ephemeral_kem,
            control_sealer,
            next_hello_seq: 0,
            next_skey_gen: 1,
            next_dskey_gen: 0,
            outbound_skey: OutboundSenderKey::generate_with_gen(1, now_ms, rng),
            peers: BTreeMap::new(),
            departed_peers: BTreeMap::new(),
            departed_order: VecDeque::new(),
            unverified_order: VecDeque::new(),
            pending_eviction_cmds: Vec::new(),
            pending_outbound: VecDeque::new(),
            pending_shaped_outbound: VecDeque::new(),
            pending_shaped_bytes: 0,
            pending_shaped_chunks: VecDeque::new(),
            next_chaff_at_ms,
            chaff_not_before_ms: 0,
            media_enabled: false,
            media_key_exported: false,
            last_key_req_rotate_ms: None,
        })
    }

    /// Recommended host `TimerTick` cadence in milliseconds.
    pub fn recommended_tick_ms(&self) -> u64 {
        if !self.limits.cover_traffic.enabled {
            500
        } else {
            (self.limits.cover_traffic.interval_ms / 10).clamp(50, 1_000)
        }
    }

    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    pub fn pubsub_topic(&self) -> &str {
        &self.pubsub_topic
    }

    pub fn self_peer_id(&self) -> &str {
        &self.self_peer_id
    }

    pub fn verified_peers(&self) -> Vec<String> {
        self.peers
            .iter()
            .filter(|(_, p)| p.verified)
            .map(|(id, _)| id.clone())
            .collect()
    }

    pub fn current_skey_epoch(&self) -> [u8; 4] {
        self.outbound_skey.epoch()
    }

    pub fn peer_delegation(&self, peer_id: &str) -> Option<&PeerDelegationInfo> {
        self.peers.get(peer_id).and_then(|p| p.delegation.as_ref())
    }

    pub fn peer_public_keys(&self, peer_id: &str) -> Option<&PeerPublicKeys> {
        self.peers
            .get(peer_id)
            .filter(|p| p.verified)
            .and_then(|p| p.peer_public_keys.as_ref())
    }

    /// Returns the active transport for a verified peer: `"direct_rtc"`, `"relayed_rtc"`,
    /// or `"signaling"`; `None` when the peer is not verified in the room.
    pub fn peer_transport(&self, peer_id: &str) -> Option<&'static str> {
        let peer = self.peers.get(peer_id)?;
        if !peer.verified {
            return None;
        }
        if peer.dc_open {
            if peer.dc_created_relay_only == Some(false) {
                Some("direct_rtc")
            } else {
                Some("relayed_rtc")
            }
        } else {
            Some("signaling")
        }
    }

    pub fn revocations_json(&self) -> String {
        self.revocations
            .to_json()
            .unwrap_or_else(|_| r#"{"v":1,"pinned_roots":[],"tombstones":[]}"#.to_string())
    }

    /// Returns whether the local identity's delegation certificate (if any) is
    /// currently unrevoked and within its validity window at `now_ms`.
    pub fn self_delegation_usable(&self, now_ms: u64) -> bool {
        if self.self_delegation_revoked {
            return false;
        }
        let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) else {
            return true;
        };
        let now_s = now_ms / 1000;
        now_s < cert.expires_at && !self.revocations.is_cert_revoked(&self.cfg, cert)
    }

    fn clear_outbound_queues(&mut self) {
        self.pending_outbound.clear();
        self.pending_shaped_outbound.clear();
        self.pending_shaped_chunks.clear();
        self.pending_shaped_bytes = 0;
    }

    fn check_self_delegation(&mut self, now_ms: u64, cmds: &mut Vec<RoomCommand>) -> bool {
        if let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) {
            if self.revocations.is_cert_revoked(&self.cfg, cert) {
                self.self_delegation_revoked = true;
            }
        }
        if self.self_delegation_usable(now_ms) {
            self.self_delegation_invalid_emitted = false;
            return true;
        }
        self.clear_outbound_queues();
        if !self.self_delegation_invalid_emitted {
            self.self_delegation_invalid_emitted = true;
            let reason = if self.self_delegation_revoked {
                "revoked"
            } else {
                "expired"
            };
            cmds.push(RoomCommand::EmitSelfDelegationInvalid {
                reason: reason.to_string(),
            });
        }
        false
    }

    pub fn revocations(&self) -> &RevocationStore {
        &self.revocations
    }

    pub fn pin_root(&mut self, root_fp_hex: &str) -> Result<(), CoreError> {
        self.revocations.pin_root(root_fp_hex)
    }

    pub fn export_revocations_into(&self, dst: &mut RevocationStore) -> Result<(), CoreError> {
        dst.merge_from(&self.revocations)
    }

    fn active_peer_roots(&self) -> BTreeSet<String> {
        let mut active = BTreeSet::new();
        if let Some(ref id) = self.identity {
            active.insert(id.effective_fingerprint().hex);
        }
        for p in self.peers.values() {
            if p.verified {
                if let Some(ref fp) = p.identity {
                    active.insert(fp.hex.clone());
                }
            }
        }
        active
    }

    /// Merges revocation state from an external validated store without re-verifying signatures.
    pub fn sync_from_revocations(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        store: &RevocationStore,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        let active = self.active_peer_roots();
        self.revocations.merge_from_protecting(store, &active)?;
        let mut cmds = Vec::new();
        if let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) {
            if store.is_cert_revoked(&self.cfg, cert) {
                self.self_delegation_revoked = true;
            }
        }
        let _ = self.check_self_delegation(now_ms, &mut cmds);
        let skipped_bad: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.delegation
                    .as_ref()
                    .is_some_and(|d| store.is_delegation_revoked(d))
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut verified_evicted = false;
        for id in skipped_bad {
            if let Some(p) = self.peers.remove(&id) {
                if p.dc_created_relay_only.is_some() || p.dc_open {
                    cmds.push(RoomCommand::ClosePeerConnection {
                        peer_id: id.clone(),
                    });
                }
                if p.verified {
                    verified_evicted = true;
                    cmds.push(RoomCommand::EmitPeerLeft {
                        peer_id: id.clone(),
                    });
                }
                self.record_departed_floor(id.clone(), p);
            }
            self.unverified_order.retain(|u| u != &id);
        }
        if verified_evicted {
            self.rotate_skey_with_reason(now_ms, rng, true, &mut cmds);
        }
        let _ = self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
        Ok(cmds)
    }

    /// Imports an already-validated `RevocationStore`, rejecting stores that revoke the local identity.
    pub fn import_revocations_from_store(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        store: &RevocationStore,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        if let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) {
            if store.is_cert_revoked(&self.cfg, cert) {
                return Err(CoreError::InvalidInput(
                    "local delegated identity has been revoked",
                ));
            }
        }
        self.sync_from_revocations(now_ms, rng, store)
    }

    /// Verifies, applies locally, and broadcasts a revocation tombstone.
    pub fn send_revocation(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        tombstone: RevocationTombstone,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        let tomb_root = verify_revocation_tombstone(&self.cfg, &tombstone)
            .ok_or(CoreError::InvalidInput("invalid revocation tombstone"))?;
        let is_self_root = self
            .identity
            .as_ref()
            .and_then(|id| id.root_fingerprint())
            .is_some_and(|r| r == tomb_root);
        let mut cmds = Vec::new();
        if !self.self_delegation_usable(now_ms) && !is_self_root {
            return Err(CoreError::InvalidInput(
                "local delegated identity expired or revoked",
            ));
        }
        let inner = json!({ "kind": "revoke", "tombstone": tombstone }).to_string();
        self.apply_revocation(tombstone, false, now_ms, rng, &mut cmds)?;
        if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic {
            self.enqueue_shaped(
                QueuedOutbound::Json {
                    json: inner,
                    target: None,
                },
                &mut cmds,
            );
        } else {
            self.flush_data_json(&inner, now_ms, rng, &mut cmds);
        }
        Ok(cmds)
    }

    /// Verifies and applies a revocation tombstone directly into this room engine.
    pub fn ingest_revocation(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        tombstone: RevocationTombstone,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        let _ = verify_revocation_tombstone(&self.cfg, &tombstone)
            .ok_or(CoreError::InvalidInput("invalid revocation tombstone"))?;
        let mut cmds = Vec::new();
        self.apply_revocation(tombstone, false, now_ms, rng, &mut cmds)?;
        Ok(cmds)
    }

    /// Imports a serialized `RevocationStore` without emitting per-tombstone events.
    /// Rejects malformed stores or stores that revoke the local delegated identity.
    pub fn import_revocations(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        store_json: &str,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        let store = RevocationStore::from_json(&self.cfg, store_json)?;
        self.import_revocations_from_store(now_ms, rng, &store)
    }

    fn is_overflow_revoked(&self, del: &PeerDelegationInfo) -> bool {
        self.overflow_revocations.iter().any(|o| {
            o.root_hex == del.root.hex
                && (del.serial < o.min_valid_serial
                    || o.revoked_serial == Some(del.serial)
                    || o.revoked_device_hex.as_deref() == Some(del.device.hex.as_str()))
        })
    }

    fn record_overflow_revocation(&mut self, root_hex: &str, tombstone: &RevocationTombstone) {
        let entry = OverflowRevocation {
            root_hex: root_hex.to_string(),
            revoked_device_hex: tombstone.revoked_device_hex.clone(),
            revoked_serial: tombstone.revoked_serial,
            min_valid_serial: tombstone.min_valid_serial,
        };
        if self.overflow_revocations.contains(&entry) {
            return;
        }
        if self.overflow_revocations.len() >= MAX_OVERFLOW_REVOCATIONS {
            self.overflow_revocations.pop_front();
        }
        self.overflow_revocations.push_back(entry);
    }

    fn peer_delegation_invalid(&self, peer_id: &str, now_ms: u64) -> bool {
        let now_s = now_ms / 1000;
        self.peers
            .get(peer_id)
            .and_then(|p| p.delegation.as_ref())
            .is_some_and(|d| {
                now_s >= d.expires_at
                    || self.revocations.is_delegation_revoked(d)
                    || self.is_overflow_revoked(d)
                    || !self.revocations.can_record_revocation(&d.root.hex)
            })
    }

    fn evict_invalid_delegated_peers(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        let now_s = now_ms / 1000;
        let bad: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.delegation.as_ref().is_some_and(|d| {
                    now_s >= d.expires_at
                        || self.revocations.is_delegation_revoked(d)
                        || self.is_overflow_revoked(d)
                        || !self.revocations.can_record_revocation(&d.root.hex)
                })
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut verified_evicted = false;
        for id in bad {
            if let Some(p) = self.peers.remove(&id) {
                if p.dc_created_relay_only.is_some() || p.dc_open {
                    cmds.push(RoomCommand::ClosePeerConnection {
                        peer_id: id.clone(),
                    });
                }
                if p.verified {
                    verified_evicted = true;
                    cmds.push(RoomCommand::EmitPeerLeft {
                        peer_id: id.clone(),
                    });
                }
                self.record_departed_floor(id.clone(), p);
            }
            self.unverified_order.retain(|u| u != &id);
        }
        if verified_evicted {
            self.rotate_skey_with_reason(now_ms, rng, true, cmds);
        }
        verified_evicted
    }

    fn tombstone_matches_delegation(
        root_hex: &str,
        tombstone: &RevocationTombstone,
        d: &PeerDelegationInfo,
    ) -> bool {
        if d.root.hex != root_hex {
            return false;
        }
        d.serial < tombstone.min_valid_serial
            || tombstone.revoked_serial == Some(d.serial)
            || tombstone.revoked_device_hex.as_deref() == Some(d.device.hex.as_str())
    }

    fn evict_matching_tombstone_peers(
        &mut self,
        root_hex: &str,
        tombstone: &RevocationTombstone,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        let bad: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.delegation
                    .as_ref()
                    .is_some_and(|d| Self::tombstone_matches_delegation(root_hex, tombstone, d))
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut verified_evicted = false;
        for id in bad {
            if let Some(p) = self.peers.remove(&id) {
                if p.dc_created_relay_only.is_some() || p.dc_open {
                    cmds.push(RoomCommand::ClosePeerConnection {
                        peer_id: id.clone(),
                    });
                }
                if p.verified {
                    verified_evicted = true;
                    cmds.push(RoomCommand::EmitPeerLeft {
                        peer_id: id.clone(),
                    });
                }
                self.record_departed_floor(id.clone(), p);
            }
            self.unverified_order.retain(|u| u != &id);
        }
        if verified_evicted {
            self.rotate_skey_with_reason(now_ms, rng, true, cmds);
        }
        verified_evicted
    }

    fn apply_revocation(
        &mut self,
        tombstone: RevocationTombstone,
        require_tracked: bool,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<bool, CoreError> {
        let active = self.active_peer_roots();
        let root = match self.revocations.ingest_with_root_protecting(
            &self.cfg,
            &tombstone,
            require_tracked,
            &active,
        ) {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(false),
            Err(e) => {
                // Fail closed on live peers and self-delegation even when the store is at capacity,
                // returning Ok(true) whenever commands were produced so callers always dispatch them.
                if matches!(e, CoreError::PayloadTooLarge) {
                    let Some(vroot) = verify_revocation_tombstone(&self.cfg, &tombstone) else {
                        return Err(CoreError::InvalidInput("invalid revocation tombstone"));
                    };
                    if require_tracked && !self.revocations.is_tracked_root_with_active(&vroot.hex, &active) {
                        return Ok(false);
                    }
                    let mut affected_self = false;
                    if !self.self_delegation_revoked {
                        if let Some(cert) = self.identity.as_ref().and_then(|id| id.delegation()) {
                            if let (Ok(red), Ok(rml), Ok(ded), Ok(dml)) = (
                                URL_SAFE_NO_PAD.decode(&cert.root_ed_pub),
                                URL_SAFE_NO_PAD.decode(&cert.root_mldsa_pub),
                                URL_SAFE_NO_PAD.decode(&cert.device_ed_pub),
                                URL_SAFE_NO_PAD.decode(&cert.device_mldsa_pub),
                            ) {
                                if let (Ok(red), Ok(rml), Ok(ded), Ok(dml)) = (
                                    <[u8; ED25519_PUB_LEN]>::try_from(red.as_slice()),
                                    <[u8; MLDSA65_PUB_LEN]>::try_from(rml.as_slice()),
                                    <[u8; ED25519_PUB_LEN]>::try_from(ded.as_slice()),
                                    <[u8; MLDSA65_PUB_LEN]>::try_from(dml.as_slice()),
                                ) {
                                    let rfp = crate::identity::fingerprint(&red, &rml);
                                    let dfp = crate::identity::fingerprint(&ded, &dml);
                                    if rfp.hex == vroot.hex
                                        && (cert.serial < tombstone.min_valid_serial
                                            || tombstone.revoked_serial == Some(cert.serial)
                                            || tombstone.revoked_device_hex.as_deref()
                                                == Some(dfp.hex.as_str()))
                                    {
                                        self.self_delegation_revoked = true;
                                        affected_self = true;
                                    }
                                }
                            }
                        }
                    }
                    let evicted_live = self.evict_matching_tombstone_peers(
                        &vroot.hex, &tombstone, now_ms, rng, cmds,
                    );
                    self.record_overflow_revocation(&vroot.hex, &tombstone);
                    if affected_self || evicted_live {
                        cmds.push(RoomCommand::EmitIdentityRevoked {
                            root: vroot,
                            tombstone,
                        });
                        if affected_self {
                            let _ = self.check_self_delegation(now_ms, cmds);
                        }
                        return Ok(true);
                    }
                }
                return Err(e);
            }
        };
        cmds.push(RoomCommand::EmitIdentityRevoked {
            root: root.clone(),
            tombstone,
        });
        let _ = self.check_self_delegation(now_ms, cmds);
        if self.evict_invalid_delegated_peers(now_ms, rng, cmds) {
            let _ = self.revocations.auto_pin_root(&root.hex);
        }
        Ok(true)
    }

    pub fn peer_allow_direct(&self, peer_id: &str) -> bool {
        let Some(peer) = self.peers.get(peer_id) else {
            return false;
        };
        if !peer.verified {
            return false;
        }
        match self.ip_privacy {
            IpPrivacy::WsOnly | IpPrivacy::TurnOnly => false,
            IpPrivacy::TrustedDirect => peer.trusted_direct,
            IpPrivacy::Direct => true,
        }
    }

    fn peer_can_attempt_webrtc(&self, peer_id: &str) -> bool {
        if !self.peers.get(peer_id).is_some_and(|p| p.verified) {
            return false;
        }
        match self.ip_privacy {
            IpPrivacy::WsOnly => false,
            IpPrivacy::TurnOnly => self.has_turn_servers,
            IpPrivacy::TrustedDirect => self.peer_allow_direct(peer_id) || self.has_turn_servers,
            IpPrivacy::Direct => true,
        }
    }

    fn is_offerer(&self, peer_id: &str) -> bool {
        self.self_peer_id.as_str() < peer_id
    }

    fn seal_control_to(&mut self, to: &str, inner_json: &str) -> Option<RoomCommand> {
        let k_sig = derive_sig_key(&self.secret, &self.cfg, &self.self_peer_id).ok()?;
        let env = seal_control(
            &self.cfg,
            &self.room_id,
            &self.self_peer_id,
            to,
            &k_sig,
            &mut self.control_sealer,
            inner_json,
        )
        .ok()?;
        Some(RoomCommand::SendWsSignal {
            to: to.to_string(),
            payload: env.to_json_string(),
        })
    }

    #[inline(never)]
    fn send_hello_to(
        &mut self,
        to: &str,
        reply: bool,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.next_hello_seq = self.next_hello_seq.saturating_add(1);
        let seq = self.next_hello_seq;
        let cn = *self.control_sealer.conn_nonce();
        let mut obj = serde_json::Map::new();
        obj.insert("kind".to_string(), json!("hello"));
        obj.insert("rk".to_string(), json!(self.ephemeral_kem.public_b64url()));
        obj.insert("seq".to_string(), json!(seq));
        obj.insert("reply".to_string(), json!(reply));
        if let Some(peer_rk) = self.peers.get(to).and_then(|p| p.rk) {
            obj.insert(
                "ack_rk_h".to_string(),
                json!(URL_SAFE_NO_PAD.encode(hash_rk(&peer_rk))),
            );
        }
        let (skey_floor, dskey_floor) = self
            .peers
            .get(to)
            .map(|p| (p.min_skey_gen, p.min_dskey_gen))
            .unwrap_or((0, 0));
        if skey_floor > 0 {
            obj.insert("skey_floor".to_string(), json!(skey_floor));
        }
        if dskey_floor > 0 {
            obj.insert("dskey_floor".to_string(), json!(dskey_floor));
        }
        if let Some(ref assertion) = self.self_assertion {
            obj.insert(
                "id".to_string(),
                serde_json::to_value(assertion).expect("assertion json"),
            );
            if let Some(ref id) = self.identity {
                if let Ok(hsig) = id.sign_hello_session(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    to,
                    self.ephemeral_kem.public_bytes(),
                    &cn,
                    seq,
                    reply,
                    skey_floor,
                    dskey_floor,
                    rng,
                ) {
                    let mut hm = serde_json::Map::new();
                    hm.insert("ed_sig".to_string(), Value::String(hsig.ed_sig));
                    hm.insert("mldsa_sig".to_string(), Value::String(hsig.mldsa_sig));
                    obj.insert("hsig".to_string(), Value::Object(hm));
                }
            }
        }
        let inner = Value::Object(obj).to_string();
        if let Some(cmd) = self.seal_control_to(to, &inner) {
            cmds.push(cmd);
            if let Some(p) = self.peers.get_mut(to) {
                p.last_hello_sent_ms = now_ms;
            }
        }
    }

    #[inline(never)]
    fn maybe_send_hello_req(
        &mut self,
        to: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        let (allowed, send_own_hello) = match self.peers.get(to) {
            Some(p) => (
                p.last_hello_req_sent_ms
                    .is_none_or(|t| now_ms.saturating_sub(t) >= HELLO_REQ_COOLDOWN_MS),
                !p.verified && now_ms > p.last_hello_sent_ms,
            ),
            None => return,
        };
        if !allowed {
            return;
        }
        if send_own_hello {
            self.send_hello_to(to, false, now_ms, rng, cmds);
        }
        let my_rk_h = URL_SAFE_NO_PAD.encode(hash_rk(self.ephemeral_kem.public_bytes()));
        let req_json = json!({ "kind": "hello_req", "rk_h": my_rk_h }).to_string();
        if let Some(cmd) = self.seal_control_to(to, &req_json) {
            if let Some(p) = self.peers.get_mut(to) {
                p.last_hello_req_sent_ms = Some(now_ms);
            }
            cmds.push(cmd);
        }
    }

    #[inline(never)]
    fn reset_verified_peer_session(
        &mut self,
        from: &str,
        new_rk: [u8; XWING_PUB_LEN],
        new_seq: u64,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        let had_pc = self
            .peers
            .get(from)
            .is_some_and(|p| p.dc_created_relay_only.is_some() || p.dc_open);
        if had_pc {
            cmds.push(RoomCommand::ClosePeerConnection {
                peer_id: from.to_string(),
            });
        }
        cmds.push(RoomCommand::EmitPeerLeft {
            peer_id: from.to_string(),
        });
        if let Some(peer) = self.peers.get_mut(from) {
            if let Some(sk) = peer.inbound_skey.take() {
                peer.min_skey_gen = peer.min_skey_gen.max(sk.gen());
                for ep in sk.all_known_epochs() {
                    push_bounded_unique(&mut peer.retired_skey_epochs, ep, MAX_RETIRED_KEY_EPOCHS);
                }
            }
            if let Some(dsk) = peer.inbound_dskey.take() {
                peer.min_dskey_gen = peer.min_dskey_gen.max(dsk.gen());
                for ep in dsk.all_known_epochs() {
                    push_bounded_unique(
                        &mut peer.retired_dskey_epochs,
                        ep,
                        MAX_RETIRED_KEY_EPOCHS,
                    );
                }
            }
            if let Some(old_rk) = peer.rk.take() {
                if old_rk != new_rk {
                    push_bounded_unique(&mut peer.retired_rks, hash_rk(&old_rk), MAX_RETIRED_RKS);
                }
            }
            peer.verified = false;
            peer.outbound_dskey = None;
            peer.dskey_sent_epoch = None;
            peer.skey_sent_epoch = None;
            peer.pending_inbound.clear();
            peer.pending_inbound_bytes = 0;
            peer.pending_direct_inbound.clear();
            peer.pending_direct_inbound_bytes = 0;
            peer.pending_media_purge = false;
            peer.reassembler = ChunkReassembler::new(
                self.limits.max_concurrent_assemblies,
                self.limits.max_assembly_bytes,
                self.limits.max_assembly_age_ms,
            );
            peer.direct_reassembler = ChunkReassembler::new(
                self.limits.max_concurrent_assemblies,
                self.limits.max_assembly_bytes,
                self.limits.max_assembly_age_ms,
            );
            peer.dc_open = false;
            peer.dc_created_relay_only = None;
            peer.pc_answered_offer = false;
            peer.trusted_direct = false;
            peer.direct_trust_resolved = false;
            peer.rtc_neg_id = 0;
            peer.dropped_offer_neg_id = 0;
            peer.dc_negotiation_started_ms = None;
            peer.restart_attempt = 0;
            peer.next_retry_at_ms = None;
            peer.last_restart_ask_ms = None;
            peer.last_fast_restart_ms = None;
            peer.last_key_req_ms = None;
            peer.last_key_req_epoch = None;
            peer.last_key_res_ms = None;
            peer.last_key_res_skey_gen = 0;
            peer.max_hello_seq_for_rk = new_seq;
            peer.last_rehello_ms = Some(now_ms);
            peer.rk = Some(new_rk);
        }
        self.rotate_skey_with_reason(now_ms, rng, true, cmds);
        self.send_hello_to(from, true, now_ms, rng, cmds);
    }

    #[inline(never)]
    fn push_keys_on_dc_open(
        &mut self,
        to: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if !self.self_delegation_usable(now_ms) {
            self.clear_outbound_queues();
            return;
        }
        let (push_skey, push_dskey) = match self.peers.get(to) {
            Some(p) if p.verified && p.dc_open => (
                p.skey_sent_epoch == Some(self.outbound_skey.epoch()),
                p.outbound_dskey
                    .as_ref()
                    .is_some_and(|dsk| p.dskey_sent_epoch == Some(dsk.epoch())),
            ),
            _ => return,
        };
        if push_skey {
            self.send_skey_to_inner(to, false, true, now_ms, rng, cmds);
        }
        if push_dskey {
            let _ = self.send_current_dskey_inner(to, true, rng, cmds);
        }
    }

    #[inline(never)]
    fn record_departed_floor(&mut self, id: String, peer: PeerState) {
        let prior_identity = peer.identity.or(peer.expected_identity);
        if !peer.verified
            && prior_identity.is_none()
            && peer.control_replay.is_empty()
            && peer.inbound_skey.is_none()
            && peer.min_skey_gen == 0
            && peer.retired_skey_epochs.is_empty()
        {
            return;
        }
        let (last_skey_gen, retired_skey_epochs) = match peer.inbound_skey {
            Some(ref sk) => (sk.gen().max(peer.min_skey_gen), sk.all_known_epochs()),
            None => (peer.min_skey_gen, peer.retired_skey_epochs),
        };
        let (last_dskey_gen, retired_dskey_epochs) = match peer.inbound_dskey {
            Some(ref dsk) => (dsk.gen().max(peer.min_dskey_gen), dsk.all_known_epochs()),
            None => (peer.min_dskey_gen, peer.retired_dskey_epochs),
        };
        if !self.departed_peers.contains_key(&id) {
            if self.departed_order.len() >= MAX_DEPARTED_PEERS {
                if let Some(oldest) = self.departed_order.pop_front() {
                    self.departed_peers.remove(&oldest);
                }
            }
            self.departed_order.push_back(id.clone());
        }
        self.departed_peers.insert(
            id,
            DepartedPeerFloor {
                control_replay: peer.control_replay,
                last_skey_gen,
                retired_skey_epochs,
                last_dskey_gen,
                retired_dskey_epochs,
                prior_identity,
                last_rk_hash: peer.rk.as_ref().map(hash_rk),
                max_hello_seq_for_rk: peer.max_hello_seq_for_rk,
                retired_rks: peer.retired_rks,
            },
        );
    }

    #[inline(never)]
    fn seal_key_control_inner(
        &mut self,
        to: &str,
        inner_json: &str,
        dc_only: bool,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        let dc_open = self
            .peers
            .get(to)
            .is_some_and(|p| p.verified && p.dc_open);
        if dc_only && !dc_open {
            return false;
        }
        let Ok(k_sig) = derive_sig_key(&self.secret, &self.cfg, &self.self_peer_id) else {
            return false;
        };
        let Ok(env) = seal_control(
            &self.cfg,
            &self.room_id,
            &self.self_peer_id,
            to,
            &k_sig,
            &mut self.control_sealer,
            inner_json,
        ) else {
            return false;
        };
        let wire = env.to_json_string();
        if dc_only {
            cmds.push(RoomCommand::SendDcText {
                to: to.to_string(),
                text: wire,
            });
            return true;
        }
        if dc_open {
            cmds.push(RoomCommand::SendDcText {
                to: to.to_string(),
                text: wire.clone(),
            });
        }
        cmds.push(RoomCommand::SendWsSignal {
            to: to.to_string(),
            payload: wire,
        });
        true
    }

    fn seal_key_control_to(
        &mut self,
        to: &str,
        inner_json: &str,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        self.seal_key_control_inner(to, inner_json, false, cmds)
    }

    #[inline(never)]
    fn maybe_send_key_req(
        &mut self,
        to: &str,
        direct: Option<bool>,
        epoch: [u8; 4],
        now_ms: u64,
        cmds: &mut Vec<RoomCommand>,
    ) {
        let allowed = {
            let Some(p) = self.peers.get_mut(to) else {
                return;
            };
            if !p.verified {
                return;
            }
            let same_ep = p.last_key_req_epoch == Some(epoch);
            let min_wait = if same_ep { 1_000 } else { 200 };
            if p.last_key_req_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < min_wait)
            {
                return;
            }
            p.last_key_req_ms = Some(now_ms);
            p.last_key_req_epoch = Some(epoch);
            true
        };
        if !allowed {
            return;
        }
        let mut msg = json!({
            "kind": "key_req",
            "epoch": STANDARD.encode(epoch),
        });
        if let Some(d) = direct {
            msg["direct"] = json!(d);
        }
        self.seal_key_control_to(to, &msg.to_string(), cmds);
    }

    fn send_skey_to(
        &mut self,
        to: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        self.send_skey_to_with_purge(to, false, now_ms, rng, cmds)
    }

    fn send_skey_to_with_purge(
        &mut self,
        to: &str,
        purge_prior: bool,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        self.send_skey_to_inner(to, purge_prior, false, now_ms, rng, cmds)
    }

    #[inline(never)]
    fn send_skey_to_inner(
        &mut self,
        to: &str,
        purge_prior: bool,
        dc_only: bool,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> bool {
        if !self.self_delegation_usable(now_ms) {
            self.clear_outbound_queues();
            return false;
        }
        let Some(rk) = self.peers.get(to).and_then(|p| p.rk) else {
            return false;
        };
        let Ok(mut msg) =
            self.outbound_skey
                .wrap_for_peer(&self.cfg, &self.room_id, &self.self_peer_id, to, &rk, rng)
        else {
            return false;
        };
        msg.purge_prior = purge_prior;
        if let Some(ref id) = self.identity {
            let Ok(sig) = id.sign_skey(
                &self.cfg,
                &self.room_id,
                &self.self_peer_id,
                &self.outbound_skey.epoch(),
                self.outbound_skey.gen(),
                self.outbound_skey.counter(),
                self.outbound_skey.spk(),
                rng,
            ) else {
                return false;
            };
            msg.id_sig = Some(sig);
        }
        let Ok(json) = serde_json::to_string(&msg) else {
            return false;
        };
        if self.seal_key_control_inner(to, &json, dc_only, cmds) {
            if let Some(p) = self.peers.get_mut(to) {
                p.skey_sent_epoch = Some(self.outbound_skey.epoch());
            }
            return true;
        }
        false
    }

    #[inline(never)]
    fn ensure_dskey_for_peer(
        &mut self,
        to: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<(), CoreError> {
        let needs_init_or_rotate = {
            let Some(p) = self.peers.get(to) else {
                return Err(CoreError::PeerNotVerified);
            };
            if !p.verified || p.rk.is_none() {
                return Err(CoreError::PeerNotVerified);
            }
            match p.outbound_dskey.as_ref() {
                None => true,
                Some(dsk) => dsk.needs_rotation(
                    now_ms,
                    self.limits.skey_rotate_frames,
                    self.limits.skey_rotate_age_ms,
                ),
            }
        };
        let next_gen = if needs_init_or_rotate {
            self.next_dskey_gen = self.next_dskey_gen.saturating_add(1);
            Some(self.next_dskey_gen)
        } else {
            None
        };
        {
            let p = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
            if let Some(g) = next_gen {
                p.outbound_dskey = Some(OutboundSenderKey::generate_with_gen(g, now_ms, rng));
                p.dskey_sent_epoch = None;
            }
            let dsk = p.outbound_dskey.as_ref().ok_or(CoreError::PeerNotVerified)?;
            if p.dskey_sent_epoch == Some(dsk.epoch()) {
                return Ok(());
            }
        }
        self.send_current_dskey_inner(to, false, rng, cmds)
    }

    #[inline(never)]
    fn send_current_dskey_inner(
        &mut self,
        to: &str,
        dc_only: bool,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<(), CoreError> {
        let (epoch, gen, counter, spk, mut msg) = {
            let p = self.peers.get(to).ok_or(CoreError::PeerNotVerified)?;
            let dsk = p.outbound_dskey.as_ref().ok_or(CoreError::PeerNotVerified)?;
            let rk = p.rk.ok_or(CoreError::PeerNotVerified)?;
            let msg = dsk.wrap_direct_for_peer(
                &self.cfg,
                &self.room_id,
                &self.self_peer_id,
                to,
                &rk,
                rng,
            )?;
            (dsk.epoch(), dsk.gen(), dsk.counter(), *dsk.spk(), msg)
        };
        if let Some(ref id) = self.identity {
            let sig = id.sign_dskey(
                &self.cfg,
                &self.room_id,
                &self.self_peer_id,
                to,
                &epoch,
                gen,
                counter,
                &spk,
                rng,
            )?;
            msg.id_sig = Some(sig);
        }
        let json = serde_json::to_string(&msg)
            .map_err(|_| CoreError::CryptoFailure("failed to serialize dskey"))?;
        if self.seal_key_control_inner(to, &json, dc_only, cmds) {
            if let Some(p) = self.peers.get_mut(to) {
                p.dskey_sent_epoch = Some(epoch);
            }
        }
        Ok(())
    }

    /// Drains any deferred engine commands queued during failed unicast calls (e.g., delegation
    /// eviction and Sender Key rotation commands).
    pub fn drain_pending_commands(&mut self) -> Vec<RoomCommand> {
        std::mem::take(&mut self.pending_eviction_cmds)
    }

    /// Sends a unicast E2E JSON payload strictly to verified peer `to` using a dedicated
    /// pairwise post-quantum Sender Key (`dskey`), leaving other room members' Sender Keys untouched.
    pub fn send_json_to(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        to: &str,
        payload: Value,
    ) -> Result<Vec<RoomCommand>, CoreError> {
        if !self.self_delegation_usable(now_ms) {
            self.clear_outbound_queues();
            return Err(CoreError::InvalidInput(
                "local delegated identity expired or revoked",
            ));
        }
        if !is_valid_peer_id(to) || to == self.self_peer_id {
            return Err(CoreError::InvalidPeerId);
        }
        if self.peer_delegation_invalid(to, now_ms) {
            let mut ev = Vec::new();
            self.evict_invalid_delegated_peers(now_ms, rng, &mut ev);
            self.pending_eviction_cmds.extend(ev);
            return Err(CoreError::PeerNotVerified);
        }
        if !self
            .peers
            .get(to)
            .is_some_and(|p| p.verified && p.rk.is_some())
        {
            return Err(CoreError::PeerNotVerified);
        }
        let mut cmds = self.drain_pending_commands();
        let inner = json!({ "kind": "msg", "payload": payload }).to_string();
        if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic {
            self.enqueue_shaped(
                QueuedOutbound::Json {
                    json: inner,
                    target: Some(to.to_string()),
                },
                &mut cmds,
            );
            return Ok(cmds);
        }
        self.flush_direct_json(to, &inner, now_ms, rng, &mut cmds)?;
        Ok(cmds)
    }

    /// Sends a unicast E2E binary payload strictly to verified peer `to` using a dedicated
    /// pairwise post-quantum Sender Key (`dskey` / `0x03`).
    pub fn send_binary_to(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        to: &str,
        data: &[u8],
    ) -> Result<Vec<RoomCommand>, CoreError> {
        if !self.self_delegation_usable(now_ms) {
            self.clear_outbound_queues();
            return Err(CoreError::InvalidInput(
                "local delegated identity expired or revoked",
            ));
        }
        if !is_valid_peer_id(to) || to == self.self_peer_id {
            return Err(CoreError::InvalidPeerId);
        }
        if self.peer_delegation_invalid(to, now_ms) {
            let mut ev = Vec::new();
            self.evict_invalid_delegated_peers(now_ms, rng, &mut ev);
            self.pending_eviction_cmds.extend(ev);
            return Err(CoreError::PeerNotVerified);
        }
        if !self
            .peers
            .get(to)
            .is_some_and(|p| p.verified && p.rk.is_some())
        {
            return Err(CoreError::PeerNotVerified);
        }
        let mut cmds = self.drain_pending_commands();
        if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic {
            self.enqueue_shaped(
                QueuedOutbound::Binary {
                    data: data.to_vec(),
                    target: Some(to.to_string()),
                },
                &mut cmds,
            );
            return Ok(cmds);
        }
        self.flush_direct_binary(to, data, now_ms, rng, &mut cmds)?;
        Ok(cmds)
    }

    #[inline(never)]
    fn flush_direct_json(
        &mut self,
        to: &str,
        inner_json: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<(), CoreError> {
        self.ensure_dskey_for_peer(to, now_ms, rng, cmds)?;
        let dc_open = self.peers.get(to).ok_or(CoreError::PeerNotVerified)?.dc_open;
        let max_slice = if dc_open {
            dc_slice_size()
        } else {
            relay_slice_size(self.limits.max_frame_bytes)
        };
        let frames: Vec<String> = if inner_json.len() <= max_slice {
            vec![inner_json.to_string()]
        } else {
            split_into_chunks(ChunkEncoding::Json, inner_json.as_bytes(), max_slice)
                .into_iter()
                .filter_map(|c| serde_json::to_string(&c).ok())
                .collect()
        };
        let cfg = self.cfg.clone();
        let room_id = self.room_id.clone();
        let from = self.self_peer_id.clone();
        for f in frames {
            // Rotate mid-loop if a large chunked transfer nears counter or frame thresholds.
            self.ensure_dskey_for_peer(to, now_ms, rng, cmds)?;
            let peer = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
            let dsk = peer
                .outbound_dskey
                .as_mut()
                .ok_or(CoreError::PeerNotVerified)?;
            if let Ok(env) = dsk.seal_direct_json(&cfg, &room_id, &from, to, &f) {
                let wire = env.to_json_string();
                if dc_open {
                    cmds.push(RoomCommand::SendDcText {
                        to: to.to_string(),
                        text: wire,
                    });
                } else {
                    cmds.push(RoomCommand::SendWsSignal {
                        to: to.to_string(),
                        payload: wire,
                    });
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn flush_direct_binary(
        &mut self,
        to: &str,
        data: &[u8],
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Result<(), CoreError> {
        self.ensure_dskey_for_peer(to, now_ms, rng, cmds)?;
        let dc_open = self.peers.get(to).ok_or(CoreError::PeerNotVerified)?.dc_open;
        let cfg = self.cfg.clone();
        let room_id = self.room_id.clone();
        let from = self.self_peer_id.clone();
        if dc_open && data.len() <= MAX_BINARY_DC_PAYLOAD {
            let peer = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
            let dsk = peer
                .outbound_dskey
                .as_mut()
                .ok_or(CoreError::PeerNotVerified)?;
            if let Ok(frame) = dsk.seal_direct_binary(&cfg, &room_id, &from, to, data) {
                cmds.push(RoomCommand::SendDcBinary {
                    to: to.to_string(),
                    data: frame,
                });
            }
            return Ok(());
        }
        let max_slice = if dc_open {
            dc_slice_size()
        } else {
            relay_slice_size(self.limits.max_frame_bytes)
        };
        if !dc_open && data.len() <= max_slice {
            let inner = json!({ "kind": "bin", "d": STANDARD.encode(data) }).to_string();
            let peer = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
            let dsk = peer
                .outbound_dskey
                .as_mut()
                .ok_or(CoreError::PeerNotVerified)?;
            if let Ok(env) = dsk.seal_direct_json(&cfg, &room_id, &from, to, &inner) {
                cmds.push(RoomCommand::SendWsSignal {
                    to: to.to_string(),
                    payload: env.to_json_string(),
                });
            }
            return Ok(());
        }
        let chunks = split_into_chunks(ChunkEncoding::Bin, data, max_slice);
        for c in chunks {
            self.ensure_dskey_for_peer(to, now_ms, rng, cmds)?;
            if let Ok(cj) = serde_json::to_string(&c) {
                let peer = self.peers.get_mut(to).ok_or(CoreError::PeerNotVerified)?;
                let dsk = peer
                    .outbound_dskey
                    .as_mut()
                    .ok_or(CoreError::PeerNotVerified)?;
                if let Ok(env) = dsk.seal_direct_json(&cfg, &room_id, &from, to, &cj) {
                    let wire = env.to_json_string();
                    if dc_open {
                        cmds.push(RoomCommand::SendDcText {
                            to: to.to_string(),
                            text: wire,
                        });
                    } else {
                        cmds.push(RoomCommand::SendWsSignal {
                            to: to.to_string(),
                            payload: wire,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn rotate_skey(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.rotate_skey_with_reason(now_ms, rng, false, cmds);
    }

    #[inline(never)]
    fn rotate_skey_with_reason(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        purge_prior: bool,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.next_skey_gen = self.next_skey_gen.saturating_add(1);
        self.outbound_skey = OutboundSenderKey::generate_with_gen(self.next_skey_gen, now_ms, rng);
        self.media_key_exported = self.media_enabled;
        if purge_prior {
            for p in self.peers.values_mut() {
                p.pending_media_purge = true;
            }
        }
        let recipients: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, p)| p.verified && p.rk.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        for to in recipients {
            self.send_skey_to_with_purge(&to, purge_prior, now_ms, rng, cmds);
        }
        if self.media_enabled && self.self_delegation_usable(now_ms) {
            cmds.push(RoomCommand::EmitMediaEpochChanged {
                peer_id: self.self_peer_id.clone(),
                epoch: STANDARD.encode(self.outbound_skey.epoch()),
                gen: self.outbound_skey.gen(),
                purge_prior,
            });
        }
    }

    pub fn media_enabled(&self) -> bool {
        self.media_enabled
    }

    /// Enables or disables real-time media epoch tracking. Enabling rotates the local Sender Key
    /// if `counter > 0` or a media key was already exported for the current epoch, preventing
    /// nonce reuse and preserving late-joiner forward secrecy.
    pub fn enable_media(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        enabled: bool,
    ) -> Vec<RoomCommand> {
        let mut cmds = Vec::new();
        if !enabled {
            self.media_enabled = false;
            if self.media_key_exported {
                self.rotate_skey_with_reason(now_ms, rng, false, &mut cmds);
            }
            return cmds;
        }
        if !self.check_self_delegation(now_ms, &mut cmds) {
            return cmds;
        }
        self.media_enabled = true;
        if self.outbound_skey.counter() > 0 || self.media_key_exported {
            self.rotate_skey_with_reason(now_ms, rng, false, &mut cmds);
        } else {
            self.media_key_exported = true;
            cmds.push(RoomCommand::EmitMediaEpochChanged {
                peer_id: self.self_peer_id.clone(),
                epoch: STANDARD.encode(self.outbound_skey.epoch()),
                gen: self.outbound_skey.gen(),
                purge_prior: false,
            });
        }
        for (pid, p) in &self.peers {
            if p.verified && p.rk.is_some() && !self.peer_delegation_invalid(pid, now_ms) {
                if let Some(ref sk) = p.inbound_skey {
                    if sk.media_secret().is_some() {
                        cmds.push(RoomCommand::EmitMediaEpochChanged {
                            peer_id: pid.clone(),
                            epoch: STANDARD.encode(sk.epoch()),
                            gen: sk.gen(),
                            purge_prior: false,
                        });
                    }
                }
            }
        }
        cmds
    }

    /// Rotates the local Sender Key and media epoch without purging prior grace windows.
    pub fn rotate_media_epoch(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
    ) -> Vec<RoomCommand> {
        let mut cmds = Vec::new();
        if !self.check_self_delegation(now_ms, &mut cmds) {
            return cmds;
        }
        self.rotate_skey_with_reason(now_ms, rng, false, &mut cmds);
        cmds
    }

    fn local_member_commitment(&self) -> Result<[u8; 32], CoreError> {
        match self.identity.as_ref() {
            Some(id) => {
                let eff_fp = id.effective_fingerprint();
                let cert_hash = match id.delegation() {
                    Some(cert) => Some(
                        delegation_cert_hash(&self.cfg, cert)
                            .ok_or(CoreError::InvalidInput("invalid delegation certificate"))?,
                    ),
                    None => None,
                };
                let bind = MemberIdentityBind {
                    effective_root_fp_hex: &eff_fp.hex,
                    device_ed_pub: id.ed_pub(),
                    device_mldsa_pub: id.mldsa_pub(),
                    cert_hash: cert_hash.as_ref(),
                };
                member_media_commitment(
                    &self.self_peer_id,
                    self.ephemeral_kem.public_bytes(),
                    Some(&bind),
                )
            }
            None => member_media_commitment(
                &self.self_peer_id,
                self.ephemeral_kem.public_bytes(),
                None,
            ),
        }
    }

    fn peer_member_commitment(&self, peer_id: &str) -> Option<[u8; 32]> {
        let peer = self.peers.get(peer_id)?;
        if !peer.verified {
            return None;
        }
        let rk = peer.rk.as_ref()?;
        match (&peer.identity, &peer.identity_keys) {
            (Some(fp), Some((ed, ml))) => {
                let bind = MemberIdentityBind {
                    effective_root_fp_hex: &fp.hex,
                    device_ed_pub: ed,
                    device_mldsa_pub: ml,
                    cert_hash: peer.delegation_cert_hash.as_ref(),
                };
                member_media_commitment(peer_id, rk, Some(&bind)).ok()
            }
            (None, None) => member_media_commitment(peer_id, rk, None).ok(),
            _ => None,
        }
    }

    /// Exports the local sender's current `MediaEpochKey` if local delegation is usable.
    pub fn outbound_media_key(&mut self, now_ms: u64) -> Result<MediaEpochKey, CoreError> {
        if !self.self_delegation_usable(now_ms) {
            return Err(CoreError::InvalidInput(
                "local delegated identity expired or revoked",
            ));
        }
        let commit = self.local_member_commitment()?;
        let key = derive_media_epoch_key(
            &self.cfg,
            &self.room_id,
            &self.self_peer_id,
            self.outbound_skey.epoch(),
            self.outbound_skey.gen(),
            self.outbound_skey.spk(),
            &commit,
            self.outbound_skey.media_secret(),
        )?;
        self.media_key_exported = true;
        Ok(key)
    }

    /// Sends a pairwise E2E-encrypted, firewall-scrubbed media WebRTC signaling payload to `to`.
    pub fn send_media_signal(&mut self, now_ms: u64, to: &str, payload: &Value) -> Vec<RoomCommand> {
        let mut cmds = Vec::new();
        if !is_valid_peer_id(to) || to == self.self_peer_id {
            return cmds;
        }
        if !self.check_self_delegation(now_ms, &mut cmds) {
            return cmds;
        }
        let policy = self.peer_media_rtc_policy(to, now_ms);
        if !policy.allowed {
            return cmds;
        }
        let Some(clean) = sanitize_media_signal_payload(payload, !policy.relay_only) else {
            return cmds;
        };
        let inner = json!({ "kind": "media_sig", "sig": clean }).to_string();
        if let Some(cmd) = self.seal_control_to(to, &inner) {
            cmds.push(cmd);
        }
        cmds
    }

    /// Exports a verified peer's current `MediaEpochKey` if present, unrevoked, and `counter == 0`-originated.
    pub fn inbound_media_key(&self, peer_id: &str, now_ms: u64) -> Option<MediaEpochKey> {
        if !self.self_delegation_usable(now_ms) || self.peer_delegation_invalid(peer_id, now_ms) {
            return None;
        }
        let peer = self.peers.get(peer_id)?;
        if !peer.verified {
            return None;
        }
        let sk = peer.inbound_skey.as_ref()?;
        let media_secret = sk.media_secret()?;
        let commit = self.peer_member_commitment(peer_id)?;
        derive_media_epoch_key(
            &self.cfg,
            &self.room_id,
            peer_id,
            sk.epoch(),
            sk.gen(),
            sk.spk(),
            &commit,
            media_secret,
        )
        .ok()
    }

    /// Returns whether WebRTC media is permitted with `peer_id` and whether it must use `relay`-only ICE.
    pub fn peer_media_rtc_policy(&self, peer_id: &str, now_ms: u64) -> MediaRtcPolicy {
        if !self.self_delegation_usable(now_ms) || self.peer_delegation_invalid(peer_id, now_ms) {
            return MediaRtcPolicy {
                allowed: false,
                relay_only: true,
            };
        }
        let Some(peer) = self.peers.get(peer_id) else {
            return MediaRtcPolicy {
                allowed: false,
                relay_only: true,
            };
        };
        if !peer.verified {
            return MediaRtcPolicy {
                allowed: false,
                relay_only: true,
            };
        }
        let verified = self.verified_peers();
        let allowed = self.peer_can_attempt_webrtc(peer_id)
            && allows_direct_in_mesh(
                &self.self_peer_id,
                peer_id,
                &verified,
                self.limits.max_direct_peers,
            );
        let relay_only = !self.peer_allow_direct(peer_id);
        MediaRtcPolicy { allowed, relay_only }
    }

    /// Returns the 60-digit pairwise media safety number strictly when both peers have valid
    /// non-expired, unrevoked hybrid identities.
    pub fn peer_safety_number(&self, peer_id: &str, now_ms: u64) -> Option<Vec<String>> {
        if self.identity.is_none() || !self.self_delegation_usable(now_ms) {
            return None;
        }
        if self.peer_delegation_invalid(peer_id, now_ms) {
            return None;
        }
        let peer = self.peers.get(peer_id)?;
        if !peer.verified || peer.identity.is_none() || peer.identity_keys.is_none() {
            return None;
        }
        let mine = self.local_member_commitment().ok()?;
        let theirs = self.peer_member_commitment(peer_id)?;
        compute_peer_safety_number(&self.cfg, &self.room_id, &mine, &theirs).ok()
    }

    /// Returns the 60-digit group media safety number strictly when the local peer and every
    /// currently verified peer hold valid, non-expired, unrevoked hybrid identities.
    pub fn media_safety_number(&self, now_ms: u64) -> Option<Vec<String>> {
        if self.identity.is_none() || !self.self_delegation_usable(now_ms) {
            return None;
        }
        let mut commits = vec![self.local_member_commitment().ok()?];
        let verified = self.verified_peers();
        if verified.is_empty() {
            return None;
        }
        for pid in verified {
            if self.peer_delegation_invalid(&pid, now_ms) {
                return None;
            }
            let p = self.peers.get(&pid)?;
            if p.identity.is_none() || p.identity_keys.is_none() {
                return None;
            }
            commits.push(self.peer_member_commitment(&pid)?);
        }
        compute_group_safety_number(&self.cfg, &self.room_id, &commits).ok()
    }

    #[inline(never)]
    fn maybe_initiate_webrtc(
        &mut self,
        peer_id: &str,
        now_ms: u64,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if !self.peer_can_attempt_webrtc(peer_id) {
            return;
        }
        let verified = self.verified_peers();
        if !allows_direct_in_mesh(
            &self.self_peer_id,
            peer_id,
            &verified,
            self.limits.max_direct_peers,
        ) {
            return;
        }
        let allow_direct = self.peer_allow_direct(peer_id);
        let relay_only = !allow_direct;
        let is_offerer = self.is_offerer(peer_id);
        let Some(peer) = self.peers.get_mut(peer_id) else {
            return;
        };
        if !peer.verified || peer.dc_open || peer.dc_created_relay_only.is_some() {
            return;
        }
        if is_offerer {
            peer.rtc_neg_id = peer.rtc_neg_id.wrapping_add(1).max(1);
        }
        peer.dc_created_relay_only = Some(relay_only);
        peer.pc_answered_offer = false;
        peer.dc_negotiation_started_ms = Some(now_ms);
        cmds.push(RoomCommand::CreatePeerConnection {
            peer_id: peer_id.to_string(),
            channel_label: self.cfg.channel_label().to_string(),
            relay_only,
            ice_restart: false,
        });
        if is_offerer {
            cmds.push(RoomCommand::CreateOffer {
                peer_id: peer_id.to_string(),
            });
        }
    }

    fn emit_restart_ask(
        &mut self,
        peer_id: &str,
        desired_relay_only: bool,
        take_dropped: bool,
        cmds: &mut Vec<RoomCommand>,
    ) {
        let (ans_neg_id, dropped_neg_id) = self
            .peers
            .get(peer_id)
            .map(|p| {
                (
                    p.rtc_neg_id,
                    if take_dropped {
                        p.dropped_offer_neg_id
                    } else {
                        0
                    },
                )
            })
            .unwrap_or((0, 0));
        let mut ask_obj = json!({
            "kind": "restart",
            "ask": true,
            "relay_only": desired_relay_only,
            "ans_neg_id": ans_neg_id,
        });
        if dropped_neg_id > 0 {
            ask_obj["dropped_neg_id"] = json!(dropped_neg_id);
        }
        if let Some(cmd) = self.seal_control_to(peer_id, &ask_obj.to_string()) {
            if take_dropped && dropped_neg_id > 0 {
                if let Some(p) = self.peers.get_mut(peer_id) {
                    p.dropped_offer_neg_id = 0;
                }
            }
            cmds.push(cmd);
        }
    }

    fn ensure_skey_for_send(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if self.outbound_skey.needs_rotation(
            now_ms,
            self.limits.skey_rotate_frames,
            self.limits.skey_rotate_age_ms,
        ) {
            self.rotate_skey(now_ms, rng, cmds);
        }
    }

    fn ready_data_recipients(&self) -> Vec<(String, bool)> {
        let cur_epoch = self.outbound_skey.epoch();
        self.peers
            .iter()
            .filter(|(_, p)| p.verified && p.skey_sent_epoch == Some(cur_epoch))
            .map(|(id, p)| (id.clone(), p.dc_open))
            .collect()
    }

    fn flush_data_json(
        &mut self,
        inner_json: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.ensure_skey_for_send(now_ms, rng, cmds);
        let recipients = self.ready_data_recipients();
        if recipients.is_empty() {
            if self.pending_outbound.len() < MAX_PENDING_OUTBOUND {
                self.pending_outbound.push_back(QueuedOutbound::Json {
                    json: inner_json.to_string(),
                    target: None,
                });
            }
            return;
        }
        if self.limits.cover_traffic.enabled
            && self.limits.cover_traffic.suppress_when_active
            && !self.limits.cover_traffic.shape_real_traffic
        {
            self.push_chaff_deadline(now_ms, rng);
        }
        let max_relay = relay_slice_size(self.limits.max_frame_bytes);
        let max_dc = dc_slice_size();
        let any_relay = recipients.iter().any(|(_, dc)| !dc);
        let any_dc = recipients.iter().any(|(_, dc)| *dc);

        // Single-seal fast path when payload fits unchunked on both relay and data channel.
        if inner_json.len() <= max_relay.min(max_dc) {
            if let Ok(env) = self.outbound_skey.seal_data_json(
                &self.cfg,
                &self.room_id,
                &self.self_peer_id,
                inner_json,
            ) {
                let wire = env.to_json_string();
                for (peer_id, dc_open) in &recipients {
                    if *dc_open {
                        cmds.push(RoomCommand::SendDcText {
                            to: peer_id.clone(),
                            text: wire.clone(),
                        });
                    } else {
                        cmds.push(RoomCommand::SendWsSignal {
                            to: peer_id.clone(),
                            payload: wire.clone(),
                        });
                    }
                }
            }
            return;
        }

        if any_relay {
            let chunks = if inner_json.len() > max_relay {
                Some(split_into_chunks(
                    ChunkEncoding::Json,
                    inner_json.as_bytes(),
                    max_relay,
                ))
            } else {
                None
            };
            let frames: Vec<String> = match chunks {
                Some(cs) => cs
                    .into_iter()
                    .filter_map(|c| serde_json::to_string(&c).ok())
                    .collect(),
                None => vec![inner_json.to_string()],
            };
            for f in frames {
                if let Ok(env) = self.outbound_skey.seal_data_json(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    &f,
                ) {
                    let wire = env.to_json_string();
                    for (peer_id, dc_open) in &recipients {
                        if !dc_open {
                            cmds.push(RoomCommand::SendWsSignal {
                                to: peer_id.clone(),
                                payload: wire.clone(),
                            });
                        }
                    }
                }
            }
        }
        if any_dc {
            let chunks = if inner_json.len() > max_dc {
                Some(split_into_chunks(
                    ChunkEncoding::Json,
                    inner_json.as_bytes(),
                    max_dc,
                ))
            } else {
                None
            };
            let frames: Vec<String> = match chunks {
                Some(cs) => cs
                    .into_iter()
                    .filter_map(|c| serde_json::to_string(&c).ok())
                    .collect(),
                None => vec![inner_json.to_string()],
            };
            for f in frames {
                if let Ok(env) = self.outbound_skey.seal_data_json(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    &f,
                ) {
                    let wire = env.to_json_string();
                    for (peer_id, dc_open) in &recipients {
                        if *dc_open {
                            cmds.push(RoomCommand::SendDcText {
                                to: peer_id.clone(),
                                text: wire.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    fn flush_data_binary(
        &mut self,
        data: &[u8],
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        self.ensure_skey_for_send(now_ms, rng, cmds);
        let recipients = self.ready_data_recipients();
        if recipients.is_empty() {
            if self.pending_outbound.len() < MAX_PENDING_OUTBOUND {
                self.pending_outbound.push_back(QueuedOutbound::Binary {
                    data: data.to_vec(),
                    target: None,
                });
            }
            return;
        }
        if self.limits.cover_traffic.enabled
            && self.limits.cover_traffic.suppress_when_active
            && !self.limits.cover_traffic.shape_real_traffic
        {
            self.push_chaff_deadline(now_ms, rng);
        }
        let any_dc = recipients.iter().any(|(_, dc)| *dc);
        let any_relay = recipients.iter().any(|(_, dc)| !dc);

        if any_dc {
            if data.len() <= MAX_BINARY_DC_PAYLOAD {
                if let Ok(frame) = self.outbound_skey.seal_data_binary(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    data,
                ) {
                    for (peer_id, dc_open) in &recipients {
                        if *dc_open {
                            cmds.push(RoomCommand::SendDcBinary {
                                to: peer_id.clone(),
                                data: frame.clone(),
                            });
                        }
                    }
                }
            } else {
                let chunks = split_into_chunks(ChunkEncoding::Bin, data, dc_slice_size());
                for c in chunks {
                    if let Ok(cj) = serde_json::to_string(&c) {
                        if let Ok(env) = self.outbound_skey.seal_data_json(
                            &self.cfg,
                            &self.room_id,
                            &self.self_peer_id,
                            &cj,
                        ) {
                            let wire = env.to_json_string();
                            for (peer_id, dc_open) in &recipients {
                                if *dc_open {
                                    cmds.push(RoomCommand::SendDcText {
                                        to: peer_id.clone(),
                                        text: wire.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        if any_relay {
            let max_relay = relay_slice_size(self.limits.max_frame_bytes);
            if data.len() <= max_relay {
                let inner = json!({ "kind": "bin", "d": STANDARD.encode(data) }).to_string();
                if let Ok(env) = self.outbound_skey.seal_data_json(
                    &self.cfg,
                    &self.room_id,
                    &self.self_peer_id,
                    &inner,
                ) {
                    let wire = env.to_json_string();
                    for (peer_id, dc_open) in &recipients {
                        if !dc_open {
                            cmds.push(RoomCommand::SendWsSignal {
                                to: peer_id.clone(),
                                payload: wire.clone(),
                            });
                        }
                    }
                }
            } else {
                let chunks = split_into_chunks(ChunkEncoding::Bin, data, max_relay);
                for c in chunks {
                    if let Ok(cj) = serde_json::to_string(&c) {
                        if let Ok(env) = self.outbound_skey.seal_data_json(
                            &self.cfg,
                            &self.room_id,
                            &self.self_peer_id,
                            &cj,
                        ) {
                            let wire = env.to_json_string();
                            for (peer_id, dc_open) in &recipients {
                                if !dc_open {
                                    cmds.push(RoomCommand::SendWsSignal {
                                        to: peer_id.clone(),
                                        payload: wire.clone(),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn push_chaff_deadline(&mut self, now_ms: u64, rng: &mut dyn EntropySource) {
        let candidate = now_ms.saturating_add(sample_chaff_delay(&self.limits.cover_traffic, rng));
        let existing = self.next_chaff_at_ms.unwrap_or(0);
        self.next_chaff_at_ms = Some(existing.max(candidate).max(self.chaff_not_before_ms));
    }

    fn enqueue_shaped(&mut self, item: QueuedOutbound, cmds: &mut Vec<RoomCommand>) {
        let len = match item {
            QueuedOutbound::Json { ref json, .. } => json.len(),
            QueuedOutbound::Binary { ref data, .. } => data.len(),
        };
        if self.pending_shaped_outbound.len() >= MAX_PENDING_OUTBOUND
            || self.pending_shaped_bytes.saturating_add(len) > self.limits.max_assembly_bytes
        {
            cmds.push(RoomCommand::EmitAssemblyDropped {
                from: self.self_peer_id.clone(),
                id: "shaped-queue".to_string(),
                reason: DropReason::ByteLimitExceeded,
            });
            return;
        }
        self.pending_shaped_bytes = self.pending_shaped_bytes.saturating_add(len);
        self.pending_shaped_outbound.push_back(item);
    }

    fn emit_shaped_slot(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> usize {
        if !self.check_self_delegation(now_ms, cmds) {
            return 0;
        }
        if !self.peers.values().any(|p| p.verified && p.rk.is_some()) {
            return 0;
        }
        self.ensure_skey_for_send(now_ms, rng, cmds);
        let recipients = self.ready_data_recipients();
        if recipients.is_empty() {
            return 0;
        }
        while let Some(chunk) = self.pending_shaped_chunks.pop_front() {
            if let Some(ref direct_to) = chunk.direct_to {
                if self.peer_delegation_invalid(direct_to, now_ms)
                    || !self
                        .peers
                        .get(direct_to)
                        .is_some_and(|p| p.verified && p.rk.is_some())
                {
                    let dropped_id = chunk.id;
                    self.pending_shaped_chunks
                        .retain(|other| other.id != dropped_id);
                    cmds.push(RoomCommand::EmitAssemblyDropped {
                        from: self.self_peer_id.clone(),
                        id: dropped_id,
                        reason: DropReason::Expired,
                    });
                    continue;
                }
                if let Some(sent) =
                    self.seal_and_send_direct_json(direct_to, &chunk.json, now_ms, rng, cmds)
                {
                    let others: Vec<(String, bool)> = recipients
                        .iter()
                        .filter(|(id, _)| id != direct_to)
                        .cloned()
                        .collect();
                    if !others.is_empty() {
                        if let Some(bucket) = crate::padding::padded_length(64 + chunk.json.len()) {
                            let chaff = build_chaff_inner_json(bucket);
                            return sent.max(self.seal_and_fanout_json(&chaff, &others, cmds));
                        }
                    }
                    return sent;
                }
                continue;
            }
            let active: Vec<(String, bool)> = recipients
                .iter()
                .filter(|(id, _)| chunk.targets.iter().any(|t| t == id))
                .cloned()
                .collect();
            if active.is_empty() {
                let dropped_id = chunk.id;
                self.pending_shaped_chunks
                    .retain(|other| other.id != dropped_id);
                cmds.push(RoomCommand::EmitAssemblyDropped {
                    from: self.self_peer_id.clone(),
                    id: dropped_id,
                    reason: DropReason::Expired,
                });
                continue;
            }
            return self.seal_and_fanout_json(&chunk.json, &active, cmds);
        }
        while let Some(item) = self.pending_shaped_outbound.pop_front() {
            let len = match item {
                QueuedOutbound::Json { ref json, .. } => json.len(),
                QueuedOutbound::Binary { ref data, .. } => data.len(),
            };
            self.pending_shaped_bytes = self.pending_shaped_bytes.saturating_sub(len);
            if let Some(sent) = self.emit_one_shaped_item(item, &recipients, now_ms, rng, cmds) {
                return sent;
            }
        }
        self.emit_chaff_frame(now_ms, rng, cmds)
    }

    fn shaped_chunks_finishable(
        &self,
        chunk_count: usize,
        est_chunk_wire_bytes: usize,
        recipient_count: usize,
    ) -> bool {
        if chunk_count as u64 > crate::chunking::MAX_CHUNK_COUNT as u64 {
            return false;
        }
        let ct = &self.limits.cover_traffic;
        let worst_interval_ms = match ct.schedule {
            CoverSchedule::Steady => ct
                .interval_ms
                .saturating_add(ct.jitter_ms)
                .min(MAX_COVER_INTERVAL_MS),
            CoverSchedule::Poisson => ct.interval_ms.saturating_mul(2).min(MAX_COVER_INTERVAL_MS),
        };
        let rate_floor_ms = ((est_chunk_wire_bytes as u64)
            .saturating_mul(recipient_count as u64)
            .saturating_mul(1000))
            / (ct.max_bytes_per_sec as u64);
        let per_slot_ms = worst_interval_ms.max(rate_floor_ms);
        (chunk_count.saturating_sub(1) as u64).saturating_mul(per_slot_ms)
            < self.limits.max_assembly_age_ms
    }

    fn seal_and_send_direct_json(
        &mut self,
        to: &str,
        inner_json: &str,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Option<usize> {
        self.ensure_dskey_for_peer(to, now_ms, rng, cmds).ok()?;
        let dc_open = self.peers.get(to)?.dc_open;
        let cfg = self.cfg.clone();
        let room_id = self.room_id.clone();
        let from = self.self_peer_id.clone();
        let dsk = self.peers.get_mut(to)?.outbound_dskey.as_mut()?;
        let env = dsk
            .seal_direct_json(&cfg, &room_id, &from, to, inner_json)
            .ok()?;
        let wire = env.to_json_string();
        let wire_len = wire.len();
        if dc_open {
            cmds.push(RoomCommand::SendDcText {
                to: to.to_string(),
                text: wire,
            });
            Some(wire_len)
        } else {
            cmds.push(RoomCommand::SendWsSignal {
                to: to.to_string(),
                payload: wire,
            });
            Some(wire_len.saturating_add(64))
        }
    }

    fn emit_one_shaped_item(
        &mut self,
        item: QueuedOutbound,
        recipients: &[(String, bool)],
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> Option<usize> {
        let common_slice = relay_slice_size(self.limits.max_frame_bytes).min(dc_slice_size());
        let (target_opt, is_bin, payload_bytes) = match item {
            QueuedOutbound::Json { json, target } => (target, false, json.into_bytes()),
            QueuedOutbound::Binary { data, target } => (target, true, data),
        };
        if let Some(direct_to) = target_opt {
            if self.peer_delegation_invalid(&direct_to, now_ms)
                || !self
                    .peers
                    .get(&direct_to)
                    .is_some_and(|p| p.verified && p.rk.is_some())
            {
                return None;
            }
            let dc_open = self.peers.get(&direct_to)?.dc_open;
            let est_wire_bytes = if dc_open { 16_436 } else { 16_500 };
            if payload_bytes.len() <= common_slice {
                let inner_str = if is_bin {
                    json!({ "kind": "bin", "d": STANDARD.encode(&payload_bytes) }).to_string()
                } else {
                    String::from_utf8(payload_bytes).ok()?
                };
                if let Some(sent) = self.seal_and_send_direct_json(
                    &direct_to, &inner_str, now_ms, rng, cmds,
                ) {
                    let others: Vec<(String, bool)> = recipients
                        .iter()
                        .filter(|(id, _)| id != &direct_to)
                        .cloned()
                        .collect();
                    if !others.is_empty() {
                        if let Some(bucket) = crate::padding::padded_length(64 + inner_str.len()) {
                            let chaff = build_chaff_inner_json(bucket);
                            return Some(sent.max(self.seal_and_fanout_json(&chaff, &others, cmds)));
                        }
                    }
                    return Some(sent);
                }
                return None;
            }
            let enc = if is_bin {
                ChunkEncoding::Bin
            } else {
                ChunkEncoding::Json
            };
            let chunks = split_into_chunks(enc, &payload_bytes, common_slice);
            if !self.shaped_chunks_finishable(chunks.len(), est_wire_bytes, 1) {
                let cid = chunks.first().map(|c| c.id.clone()).unwrap_or_default();
                cmds.push(RoomCommand::EmitAssemblyDropped {
                    from: self.self_peer_id.clone(),
                    id: cid,
                    reason: DropReason::Expired,
                });
                return None;
            }
            for c in chunks.into_iter().rev() {
                if let Ok(cj) = serde_json::to_string(&c) {
                    self.pending_shaped_chunks.push_front(PrechunkedItem {
                        id: c.id,
                        json: cj,
                        targets: vec![direct_to.clone()],
                        direct_to: Some(direct_to.clone()),
                    });
                }
            }
            let first = self.pending_shaped_chunks.pop_front()?;
            if let Some(sent) =
                self.seal_and_send_direct_json(&direct_to, &first.json, now_ms, rng, cmds)
            {
                let others: Vec<(String, bool)> = recipients
                    .iter()
                    .filter(|(id, _)| id != &direct_to)
                    .cloned()
                    .collect();
                if !others.is_empty() {
                    if let Some(bucket) = crate::padding::padded_length(64 + first.json.len()) {
                        let chaff = build_chaff_inner_json(bucket);
                        return Some(sent.max(self.seal_and_fanout_json(&chaff, &others, cmds)));
                    }
                }
                return Some(sent);
            }
            return None;
        }

        let targets: Vec<String> = recipients.iter().map(|(id, _)| id.clone()).collect();
        let any_relay = recipients.iter().any(|(_, dc)| !dc);
        let est_wire_bytes = if any_relay { 16_500 } else { 16_436 };
        if !is_bin {
            let inner_json = String::from_utf8(payload_bytes).ok()?;
            if inner_json.len() > common_slice {
                let chunks =
                    split_into_chunks(ChunkEncoding::Json, inner_json.as_bytes(), common_slice);
                if !self.shaped_chunks_finishable(chunks.len(), est_wire_bytes, recipients.len()) {
                    let cid = chunks.first().map(|c| c.id.clone()).unwrap_or_default();
                    cmds.push(RoomCommand::EmitAssemblyDropped {
                        from: self.self_peer_id.clone(),
                        id: cid,
                        reason: DropReason::Expired,
                    });
                    return None;
                }
                for c in chunks.into_iter().rev() {
                    if let Ok(cj) = serde_json::to_string(&c) {
                        self.pending_shaped_chunks.push_front(PrechunkedItem {
                            id: c.id,
                            json: cj,
                            targets: targets.clone(),
                            direct_to: None,
                        });
                    }
                }
                let first = self.pending_shaped_chunks.pop_front()?;
                return Some(self.seal_and_fanout_json(&first.json, recipients, cmds));
            }
            return Some(self.seal_and_fanout_json(&inner_json, recipients, cmds));
        }
        // Always emit shaped binary as base64 JSON envelopes so DC record sizes match chaff.
        if payload_bytes.len() <= common_slice {
            let inner = json!({ "kind": "bin", "d": STANDARD.encode(&payload_bytes) }).to_string();
            return Some(self.seal_and_fanout_json(&inner, recipients, cmds));
        }
        let chunks = split_into_chunks(ChunkEncoding::Bin, &payload_bytes, common_slice);
        if !self.shaped_chunks_finishable(chunks.len(), est_wire_bytes, recipients.len()) {
            let cid = chunks.first().map(|c| c.id.clone()).unwrap_or_default();
            cmds.push(RoomCommand::EmitAssemblyDropped {
                from: self.self_peer_id.clone(),
                id: cid,
                reason: DropReason::Expired,
            });
            return None;
        }
        for c in chunks.into_iter().rev() {
            if let Ok(cj) = serde_json::to_string(&c) {
                self.pending_shaped_chunks.push_front(PrechunkedItem {
                    id: c.id,
                    json: cj,
                    targets: targets.clone(),
                    direct_to: None,
                });
            }
        }
        let first = self.pending_shaped_chunks.pop_front()?;
        Some(self.seal_and_fanout_json(&first.json, recipients, cmds))
    }

    fn seal_and_fanout_json(
        &mut self,
        inner_json: &str,
        recipients: &[(String, bool)],
        cmds: &mut Vec<RoomCommand>,
    ) -> usize {
        let Ok(env) = self.outbound_skey.seal_data_json(
            &self.cfg,
            &self.room_id,
            &self.self_peer_id,
            inner_json,
        ) else {
            return 0;
        };
        let wire = env.to_json_string();
        let mut total_wire_bytes = 0usize;
        for (peer_id, dc_open) in recipients {
            if *dc_open {
                total_wire_bytes = total_wire_bytes.saturating_add(wire.len());
                cmds.push(RoomCommand::SendDcText {
                    to: peer_id.clone(),
                    text: wire.clone(),
                });
            } else {
                total_wire_bytes = total_wire_bytes.saturating_add(wire.len().saturating_add(64));
                cmds.push(RoomCommand::SendWsSignal {
                    to: peer_id.clone(),
                    payload: wire.clone(),
                });
            }
        }
        total_wire_bytes
    }

    fn emit_chaff_frame(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> usize {
        if !self.check_self_delegation(now_ms, cmds) {
            return 0;
        }
        if !self.peers.values().any(|p| p.verified && p.rk.is_some()) {
            return 0;
        }
        self.ensure_skey_for_send(now_ms, rng, cmds);
        let recipients = self.ready_data_recipients();
        if recipients.is_empty() {
            return 0;
        }
        let any_dc = recipients.iter().any(|(_, dc)| *dc);
        let min_b = self.limits.cover_traffic.min_pad_bytes;
        let max_b = if any_dc {
            self.limits.cover_traffic.max_pad_bytes.min(MAX_DC_CHAFF_BUCKET)
        } else {
            self.limits.cover_traffic.max_pad_bytes
        };
        let mut eligible = [0usize; 8];
        let mut count = 0usize;
        for &b in &CHAFF_BUCKETS {
            if b >= min_b && b <= max_b {
                eligible[count] = b;
                count += 1;
            }
        }
        let target_bucket = if count == 0 {
            CHAFF_BUCKETS
                .iter()
                .copied()
                .filter(|&b| b <= max_b)
                .max()
                .unwrap_or(CHAFF_BUCKETS[0])
        } else {
            let pick = sample_uniform_u64(rng, count as u64) as usize;
            eligible[pick]
        };
        let inner_json = build_chaff_inner_json(target_bucket);
        self.seal_and_fanout_json(&inner_json, &recipients, cmds)
    }

    fn drain_pending_outbound(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if !self.check_self_delegation(now_ms, cmds) {
            return;
        }
        if self.ready_data_recipients().is_empty() {
            return;
        }
        let queued: Vec<QueuedOutbound> = self.pending_outbound.drain(..).collect();
        for item in queued {
            match item {
                QueuedOutbound::Json { json, target: None } => {
                    self.flush_data_json(&json, now_ms, rng, cmds)
                }
                QueuedOutbound::Binary { data, target: None } => {
                    self.flush_data_binary(&data, now_ms, rng, cmds)
                }
                QueuedOutbound::Json {
                    json,
                    target: Some(to),
                } => {
                    let _ = self.flush_direct_json(&to, &json, now_ms, rng, cmds);
                }
                QueuedOutbound::Binary {
                    data,
                    target: Some(to),
                } => {
                    let _ = self.flush_direct_binary(&to, &data, now_ms, rng, cmds);
                }
            }
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn drain_epoch_queue(
        &mut self,
        from: &str,
        installed_epoch: [u8; 4],
        is_direct: bool,
        pending: VecDeque<PendingInboundData>,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) -> (VecDeque<PendingInboundData>, usize) {
        let mut remaining = VecDeque::new();
        let mut remaining_bytes = 0usize;
        for item in pending {
            let item_ep = item.epoch();
            let item_ctr = item.counter();
            if item_ep == installed_epoch {
                match item {
                    PendingInboundData::Json {
                        env,
                        from_dc,
                        raw_len,
                        epoch,
                        counter,
                    } => {
                        let inner_opt = self.peers.get_mut(from).and_then(|p| {
                            if is_direct {
                                p.inbound_dskey.as_mut().and_then(|dsk| {
                                    dsk.open_direct_json(
                                        &self.cfg,
                                        &self.room_id,
                                        from,
                                        &self.self_peer_id,
                                        &env,
                                    )
                                })
                            } else {
                                p.inbound_skey.as_mut().and_then(|sk| {
                                    sk.open_data_json(&self.cfg, &self.room_id, from, &env)
                                })
                            }
                        });
                        if let Some(inner) = inner_opt {
                            self.handle_inner_data(
                                from, &inner, from_dc, is_direct, now_ms, rng, cmds,
                            );
                        } else {
                            let keep = self.peers.get(from).is_some_and(|p| {
                                if is_direct {
                                    peer_awaits_dskey_frame(p, &installed_epoch, item_ctr)
                                } else {
                                    peer_awaits_skey_frame(p, &installed_epoch, item_ctr)
                                }
                            });
                            if keep {
                                remaining_bytes = remaining_bytes.saturating_add(raw_len);
                                remaining.push_back(PendingInboundData::Json {
                                    env,
                                    from_dc,
                                    raw_len,
                                    epoch,
                                    counter,
                                });
                            }
                        }
                    }
                    PendingInboundData::Binary {
                        data,
                        epoch,
                        counter,
                    } => {
                        let plain_opt = self.peers.get_mut(from).and_then(|p| {
                            if is_direct {
                                p.inbound_dskey.as_mut().and_then(|dsk| {
                                    dsk.open_direct_binary(
                                        &self.cfg,
                                        &self.room_id,
                                        from,
                                        &self.self_peer_id,
                                        &data,
                                    )
                                })
                            } else {
                                p.inbound_skey.as_mut().and_then(|sk| {
                                    sk.open_data_binary(&self.cfg, &self.room_id, from, &data)
                                })
                            }
                        });
                        if let Some(plain) = plain_opt {
                            cmds.push(RoomCommand::EmitBinary {
                                from: from.to_string(),
                                data: plain.to_vec(),
                            });
                        } else {
                            let keep = self.peers.get(from).is_some_and(|p| {
                                if is_direct {
                                    peer_awaits_dskey_frame(p, &installed_epoch, item_ctr)
                                } else {
                                    peer_awaits_skey_frame(p, &installed_epoch, item_ctr)
                                }
                            });
                            if keep {
                                remaining_bytes = remaining_bytes.saturating_add(data.len());
                                remaining.push_back(PendingInboundData::Binary {
                                    data,
                                    epoch,
                                    counter,
                                });
                            }
                        }
                    }
                }
            } else {
                let keep = self.peers.get(from).is_some_and(|p| {
                    if is_direct {
                        peer_awaits_dskey_frame(p, &item_ep, item_ctr)
                    } else {
                        peer_awaits_skey_frame(p, &item_ep, item_ctr)
                    }
                });
                if keep {
                    remaining_bytes = remaining_bytes.saturating_add(item.byte_len());
                    remaining.push_back(item);
                }
            }
        }
        (remaining, remaining_bytes)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn handle_verified_key_control(
        &mut self,
        from: &str,
        val: Value,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if self.peer_delegation_invalid(from, now_ms) {
            self.evict_invalid_delegated_peers(now_ms, rng, cmds);
            return;
        }
        let Some(kind) = val.get("kind").and_then(Value::as_str) else {
            return;
        };
        match kind {
            "skey" => {
                let Ok(skey_msg) = serde_json::from_value::<SkeyMessage>(val) else {
                    return;
                };
                let Some(p) = self.peers.get(from) else {
                    return;
                };
                let (min_gen, retired_epochs, id_keys) = (
                    p.min_skey_gen,
                    p.retired_skey_epochs.clone(),
                    p.identity_keys,
                );
                if skey_msg.gen <= min_gen {
                    return;
                }
                if let Some(incoming) = unwrap_skey(
                    &self.cfg,
                    &self.room_id,
                    from,
                    &self.self_peer_id,
                    &self.ephemeral_kem,
                    &skey_msg,
                ) {
                    if retired_epochs.contains(&incoming.epoch()) {
                        return;
                    }
                    let Some(spk) = incoming_spk(&skey_msg) else {
                        return;
                    };
                    match (id_keys, &skey_msg.id_sig) {
                        (Some((ed_pub, mldsa_pub)), Some(sig)) => {
                            if !verify_skey_identity_sig(
                                &self.cfg,
                                &self.room_id,
                                from,
                                &incoming.epoch(),
                                skey_msg.gen,
                                skey_msg.counter,
                                &spk,
                                &ed_pub,
                                &mldsa_pub,
                                sig,
                            ) {
                                return;
                            }
                        }
                        (None, None) => {}
                        _ => return,
                    }
                    let (installed_epoch, has_media, purge_notify, pending) = {
                        let peer = self.peers.get_mut(from).expect("exists");
                        let has_media = incoming.media_secret().is_some();
                        let ep = incoming.epoch();
                        let had_media_before = peer
                            .inbound_skey
                            .as_ref()
                            .and_then(|k| k.media_secret())
                            .is_some();
                        let is_same_epoch_backfill = peer
                            .inbound_skey
                            .as_ref()
                            .is_some_and(|k| k.epoch() == ep);
                        let Some(became_current) = (match peer.inbound_skey {
                            Some(ref mut existing) => {
                                existing.install_update_with_policy(incoming, skey_msg.purge_prior)
                            }
                            None => {
                                peer.inbound_skey = Some(
                                    incoming.with_retired_epochs(peer.retired_skey_epochs.clone()),
                                );
                                Some(true)
                            }
                        }) else {
                            return;
                        };
                        if skey_msg.purge_prior {
                            peer.min_skey_gen = peer.min_skey_gen.max(skey_msg.gen);
                        } else {
                            peer.min_skey_gen = peer
                                .min_skey_gen
                                .max(skey_msg.gen.saturating_sub(MAX_PRIOR_SKEY_RATCHETS as u64));
                        }
                        let now_has_media = peer
                            .inbound_skey
                            .as_ref()
                            .and_then(|k| k.media_secret())
                            .is_some();
                        let purge_notify = if became_current {
                            if is_same_epoch_backfill {
                                let gained_media = !had_media_before && now_has_media;
                                let purge = if now_has_media {
                                    skey_msg.purge_prior
                                        || std::mem::take(&mut peer.pending_media_purge)
                                } else {
                                    peer.pending_media_purge |= skey_msg.purge_prior;
                                    false
                                };
                                if self.media_enabled
                                    && (gained_media || (skey_msg.purge_prior && now_has_media))
                                {
                                    Some((ep, skey_msg.gen, purge))
                                } else {
                                    None
                                }
                            } else {
                                let purge = if has_media {
                                    skey_msg.purge_prior
                                        || std::mem::take(&mut peer.pending_media_purge)
                                } else {
                                    peer.pending_media_purge |= skey_msg.purge_prior;
                                    false
                                };
                                if self.media_enabled && has_media {
                                    Some((ep, skey_msg.gen, purge))
                                } else {
                                    None
                                }
                            }
                        } else if skey_msg.purge_prior {
                            if let Some(cur) = peer
                                .inbound_skey
                                .as_ref()
                                .filter(|sk| self.media_enabled && sk.media_secret().is_some())
                            {
                                Some((cur.epoch(), cur.gen(), true))
                            } else {
                                peer.pending_media_purge = true;
                                None
                            }
                        } else {
                            None
                        };
                        peer.pending_inbound_bytes = 0;
                        (
                            ep,
                            has_media,
                            purge_notify,
                            std::mem::take(&mut peer.pending_inbound),
                        )
                    };
                    let _ = has_media;
                    if let Some((notify_ep, notify_gen, purge_prior)) = purge_notify {
                        cmds.push(RoomCommand::EmitMediaEpochChanged {
                            peer_id: from.to_string(),
                            epoch: STANDARD.encode(notify_ep),
                            gen: notify_gen,
                            purge_prior,
                        });
                    }
                    let (remaining, remaining_bytes) = self.drain_epoch_queue(
                        from,
                        installed_epoch,
                        false,
                        pending,
                        now_ms,
                        rng,
                        cmds,
                    );
                    if let Some(p) = self.peers.get_mut(from) {
                        p.pending_inbound = remaining;
                        p.pending_inbound_bytes = remaining_bytes;
                    }
                } else {
                    self.maybe_send_hello_req(from, now_ms, rng, cmds);
                }
            }
            "dskey" => {
                let Ok(dskey_msg) = serde_json::from_value::<SkeyMessage>(val) else {
                    return;
                };
                let Some(p) = self.peers.get(from) else {
                    return;
                };
                let (min_gen, retired_epochs, id_keys) = (
                    p.min_dskey_gen,
                    p.retired_dskey_epochs.clone(),
                    p.identity_keys,
                );
                if dskey_msg.gen <= min_gen {
                    return;
                }
                if let Some(incoming) = unwrap_direct_skey(
                    &self.cfg,
                    &self.room_id,
                    from,
                    &self.self_peer_id,
                    &self.ephemeral_kem,
                    &dskey_msg,
                ) {
                    if retired_epochs.contains(&incoming.epoch()) {
                        return;
                    }
                    let Some(spk) = incoming_spk(&dskey_msg) else {
                        return;
                    };
                    match (id_keys, &dskey_msg.id_sig) {
                        (Some((ed_pub, mldsa_pub)), Some(sig)) => {
                            if !verify_dskey_identity_sig(
                                &self.cfg,
                                &self.room_id,
                                from,
                                &self.self_peer_id,
                                &incoming.epoch(),
                                dskey_msg.gen,
                                dskey_msg.counter,
                                &spk,
                                &ed_pub,
                                &mldsa_pub,
                                sig,
                            ) {
                                return;
                            }
                        }
                        (None, None) => {}
                        _ => return,
                    }
                    let (installed_epoch, pending_direct, pending_mixed) = {
                        let peer = self.peers.get_mut(from).expect("exists");
                        let ep = incoming.epoch();
                        let Some(_became_current) = (match peer.inbound_dskey {
                            Some(ref mut existing) => {
                                existing.install_update_with_policy(incoming, dskey_msg.purge_prior)
                            }
                            None => {
                                peer.inbound_dskey = Some(
                                    incoming.with_retired_epochs(peer.retired_dskey_epochs.clone()),
                                );
                                Some(true)
                            }
                        }) else {
                            return;
                        };
                        if dskey_msg.purge_prior {
                            peer.min_dskey_gen = peer.min_dskey_gen.max(dskey_msg.gen);
                        } else {
                            peer.min_dskey_gen = peer
                                .min_dskey_gen
                                .max(dskey_msg.gen.saturating_sub(MAX_PRIOR_SKEY_RATCHETS as u64));
                        }
                        peer.pending_direct_inbound_bytes = 0;
                        peer.pending_inbound_bytes = 0;
                        (
                            ep,
                            std::mem::take(&mut peer.pending_direct_inbound),
                            std::mem::take(&mut peer.pending_inbound),
                        )
                    };
                    let mut remaining_mixed = VecDeque::new();
                    let mut remaining_mixed_bytes = 0usize;
                    for item in pending_mixed {
                        match item {
                            PendingInboundData::Json {
                                env,
                                from_dc,
                                raw_len,
                                epoch,
                                counter,
                            } if epoch == installed_epoch => {
                                let inner_opt = self.peers.get_mut(from).and_then(|p| {
                                    p.inbound_dskey.as_mut().and_then(|dsk| {
                                        dsk.open_direct_json(
                                            &self.cfg,
                                            &self.room_id,
                                            from,
                                            &self.self_peer_id,
                                            &env,
                                        )
                                    })
                                });
                                if let Some(inner) = inner_opt {
                                    self.handle_inner_data(
                                        from, &inner, from_dc, true, now_ms, rng, cmds,
                                    );
                                } else {
                                    let keep = self.peers.get(from).is_some_and(|p| {
                                        peer_awaits_dskey_frame(p, &epoch, counter)
                                            || (!peer_knows_dskey_epoch(p, &epoch)
                                                && peer_awaits_skey_frame(p, &epoch, counter))
                                    });
                                    if keep {
                                        remaining_mixed_bytes =
                                            remaining_mixed_bytes.saturating_add(raw_len);
                                        remaining_mixed.push_back(PendingInboundData::Json {
                                            env,
                                            from_dc,
                                            raw_len,
                                            epoch,
                                            counter,
                                        });
                                    }
                                }
                            }
                            other => {
                                remaining_mixed_bytes =
                                    remaining_mixed_bytes.saturating_add(other.byte_len());
                                remaining_mixed.push_back(other);
                            }
                        }
                    }
                    if let Some(p) = self.peers.get_mut(from) {
                        p.pending_inbound = remaining_mixed;
                        p.pending_inbound_bytes = remaining_mixed_bytes;
                    }
                    let (remaining_direct, remaining_direct_bytes) = self.drain_epoch_queue(
                        from,
                        installed_epoch,
                        true,
                        pending_direct,
                        now_ms,
                        rng,
                        cmds,
                    );
                    if let Some(p) = self.peers.get_mut(from) {
                        p.pending_direct_inbound = remaining_direct;
                        p.pending_direct_inbound_bytes = remaining_direct_bytes;
                    }
                } else {
                    self.maybe_send_hello_req(from, now_ms, rng, cmds);
                }
            }
            "key_req" => {
                if !self.check_self_delegation(now_ms, cmds) {
                    return;
                }
                let prev_res_skey_gen = {
                    let Some(p) = self.peers.get(from) else {
                        return;
                    };
                    if p.last_key_res_ms
                        .is_some_and(|t| now_ms.saturating_sub(t) < 200)
                    {
                        return;
                    }
                    p.last_key_res_skey_gen
                };
                let want_ep: Option<[u8; 4]> = val
                    .get("epoch")
                    .and_then(Value::as_str)
                    .and_then(|s| STANDARD.decode(s).ok())
                    .and_then(|b| b.try_into().ok());
                let direct_opt = val.get("direct").and_then(Value::as_bool);
                let mut sent_any = false;
                if direct_opt != Some(true)
                    && want_ep.is_none_or(|ep| ep == self.outbound_skey.epoch())
                {
                    let global_rotate_ok = self
                        .last_key_req_rotate_ms
                        .is_none_or(|t| now_ms.saturating_sub(t) >= 1_000);
                    if self.media_enabled
                        && self.outbound_skey.counter() > 0
                        && prev_res_skey_gen < self.outbound_skey.gen()
                        && global_rotate_ok
                    {
                        self.last_key_req_rotate_ms = Some(now_ms);
                        self.rotate_skey_with_reason(now_ms, rng, false, cmds);
                        if let Some(p) = self.peers.get_mut(from) {
                            p.last_key_res_skey_gen = self.outbound_skey.gen();
                        }
                        sent_any = true;
                    } else if self.send_skey_to_with_purge(from, false, now_ms, rng, cmds) {
                        sent_any = true;
                    }
                }
                if direct_opt != Some(false) {
                    let match_dskey = self
                        .peers
                        .get(from)
                        .and_then(|p| p.outbound_dskey.as_ref())
                        .is_some_and(|dsk| want_ep.is_none_or(|ep| ep == dsk.epoch()));
                    if match_dskey {
                        if let Some(p) = self.peers.get_mut(from) {
                            p.dskey_sent_epoch = None;
                        }
                        if self.ensure_dskey_for_peer(from, now_ms, rng, cmds).is_ok() {
                            sent_any = true;
                        }
                    }
                }
                if sent_any {
                    if let Some(p) = self.peers.get_mut(from) {
                        p.last_key_res_ms = Some(now_ms);
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_inner_data(
        &mut self,
        from: &str,
        inner_bytes: &[u8],
        from_dc: bool,
        is_direct: bool,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        cmds: &mut Vec<RoomCommand>,
    ) {
        if !check_json_depth(inner_bytes, self.limits.max_json_depth) {
            return;
        }
        let Ok(val) = serde_json::from_slice::<Value>(inner_bytes) else {
            return;
        };
        let Some(kind) = val.get("kind").and_then(Value::as_str) else {
            return;
        };
        match kind {
            "msg" => {
                if let Some(payload) = val.get("payload").cloned() {
                    cmds.push(RoomCommand::EmitMessage {
                        from: from.to_string(),
                        payload,
                    });
                }
            }
            "bin" => {
                if let Some(d) = val.get("d").and_then(Value::as_str) {
                    if let Ok(bytes) = STANDARD.decode(d) {
                        cmds.push(RoomCommand::EmitBinary {
                            from: from.to_string(),
                            data: bytes,
                        });
                    }
                }
            }
            "chunk" => {
                let Ok(chunk) = serde_json::from_value::<ChunkMessage>(val) else {
                    return;
                };
                let Some(peer) = self.peers.get_mut(from) else {
                    return;
                };
                let res = if is_direct {
                    peer.direct_reassembler.push(now_ms, &chunk)
                } else {
                    peer.reassembler.push(now_ms, &chunk)
                };
                match res {
                    ChunkResult::Pending | ChunkResult::DuplicateIgnored => {}
                    ChunkResult::Dropped { id, reason } => {
                        cmds.push(RoomCommand::EmitAssemblyDropped {
                            from: from.to_string(),
                            id,
                            reason,
                        });
                    }
                    ChunkResult::Complete { enc, payload, .. } => match enc {
                        ChunkEncoding::Bin => cmds.push(RoomCommand::EmitBinary {
                            from: from.to_string(),
                            data: payload,
                        }),
                        ChunkEncoding::Json => {
                            if check_json_depth(&payload, self.limits.max_json_depth) {
                                if let Ok(v) = serde_json::from_slice::<Value>(&payload) {
                                    match v.get("kind").and_then(Value::as_str) {
                                        Some("msg") => {
                                            if let Some(p) = v.get("payload").cloned() {
                                                cmds.push(RoomCommand::EmitMessage {
                                                    from: from.to_string(),
                                                    payload: p,
                                                });
                                            }
                                        }
                                        Some("revoke") => {
                                            if let Some(t) = v
                                                .get("tombstone")
                                                .and_then(RevocationTombstone::from_value)
                                            {
                                                let _ = self.apply_revocation(t, true, now_ms, rng, cmds);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    },
                }
            }
            "revoke" => {
                if let Some(t) = val
                    .get("tombstone")
                    .and_then(RevocationTombstone::from_value)
                {
                    let _ = self.apply_revocation(t, true, now_ms, rng, cmds);
                }
            }
            "chaff" => {}
            "ping" if from_dc => {}
            _ => {}
        }
    }

    pub fn handle_input(
        &mut self,
        now_ms: u64,
        rng: &mut dyn EntropySource,
        input: RoomInput,
    ) -> Vec<RoomCommand> {
        let mut cmds = self.drain_pending_commands();
        match input {
            RoomInput::RosterUpdate { peers } => {
                let live: BTreeSet<String> = peers
                    .into_iter()
                    .filter(|p| is_valid_peer_id(p) && p != &self.self_peer_id)
                    .collect();

                let departed: Vec<String> = self
                    .peers
                    .keys()
                    .filter(|id| !live.contains(*id))
                    .cloned()
                    .collect();
                let mut verified_left = false;
                for id in departed {
                    if let Some(p) = self.peers.remove(&id) {
                        if p.dc_created_relay_only.is_some() || p.dc_open {
                            cmds.push(RoomCommand::ClosePeerConnection {
                                peer_id: id.clone(),
                            });
                        }
                        if p.verified {
                            verified_left = true;
                            cmds.push(RoomCommand::EmitPeerLeft {
                                peer_id: id.clone(),
                            });
                        }
                        self.record_departed_floor(id.clone(), p);
                    }
                    self.unverified_order.retain(|u| u != &id);
                }

                let mut added = 0usize;
                for id in live {
                    if self.peers.contains_key(&id) {
                        continue;
                    }
                    if added >= MAX_NEW_PEERS_PER_ROSTER_UPDATE
                        || self.unverified_order.len() >= self.limits.max_unverified_peers
                    {
                        break;
                    }
                    added += 1;
                    let floor = self.departed_peers.remove(&id);
                    if floor.is_some() {
                        self.departed_order.retain(|x| x != &id);
                    }
                    let (
                        control_replay,
                        min_skey_gen,
                        retired_skey_epochs,
                        min_dskey_gen,
                        retired_dskey_epochs,
                        expected_identity,
                        retired_rks,
                        _last_rk_hash,
                        _max_hello_seq_for_rk,
                    ) = match floor {
                        Some(f) => (
                            f.control_replay,
                            f.last_skey_gen,
                            f.retired_skey_epochs,
                            f.last_dskey_gen,
                            f.retired_dskey_epochs,
                            f.prior_identity,
                            f.retired_rks,
                            f.last_rk_hash,
                            f.max_hello_seq_for_rk,
                        ),
                        None => (
                            ReplayWindow::new(),
                            0,
                            VecDeque::new(),
                            0,
                            VecDeque::new(),
                            None,
                            VecDeque::new(),
                            None,
                            0,
                        ),
                    };
                    self.unverified_order.push_back(id.clone());
                    self.peers.insert(
                        id.clone(),
                        PeerState {
                            first_seen_ms: now_ms,
                            verified: false,
                            rk: None,
                            identity: None,
                            expected_identity,
                            delegation: None,
                            delegation_cert_hash: None,
                            identity_keys: None,
                            peer_public_keys: None,
                            control_replay,
                            inbound_skey: None,
                            min_skey_gen,
                            retired_skey_epochs,
                            outbound_dskey: None,
                            dskey_sent_epoch: None,
                            inbound_dskey: None,
                            min_dskey_gen,
                            retired_dskey_epochs,
                            pending_inbound: VecDeque::new(),
                            pending_inbound_bytes: 0,
                            pending_direct_inbound: VecDeque::new(),
                            pending_direct_inbound_bytes: 0,
                            skey_sent_epoch: None,
                            pending_media_purge: false,
                            reassembler: ChunkReassembler::new(
                                self.limits.max_concurrent_assemblies,
                                self.limits.max_assembly_bytes,
                                self.limits.max_assembly_age_ms,
                            ),
                            direct_reassembler: ChunkReassembler::new(
                                self.limits.max_concurrent_assemblies,
                                self.limits.max_assembly_bytes,
                                self.limits.max_assembly_age_ms,
                            ),
                            dc_open: false,
                            dc_created_relay_only: None,
                            pc_answered_offer: false,
                            trusted_direct: false,
                            direct_trust_resolved: false,
                            rtc_neg_id: 0,
                            dropped_offer_neg_id: 0,
                            dc_negotiation_started_ms: None,
                            restart_attempt: 0,
                            next_retry_at_ms: None,
                            last_restart_ask_ms: None,
                            last_fast_restart_ms: None,
                            last_key_req_ms: None,
                            last_key_req_epoch: None,
                            last_key_res_ms: None,
                            last_key_res_skey_gen: 0,
                            max_hello_seq_for_rk: 0,
                            retired_rks,
                            last_rehello_ms: None,
                            last_hello_sent_ms: now_ms,
                            hello_retry_count: 0,
                            last_hello_req_sent_ms: None,
                            last_hello_req_reply_ms: None,
                            applied_skey_floor: false,
                        },
                    );
                    self.send_hello_to(&id, false, now_ms, rng, &mut cmds);
                }

                if verified_left {
                    self.rotate_skey_with_reason(now_ms, rng, true, &mut cmds);
                }
            }

            RoomInput::WsSignal { from, payload } => {
                if !is_valid_peer_id(&from) || from == self.self_peer_id {
                    return cmds;
                }
                if !self.peers.contains_key(&from) {
                    return cmds;
                }
                let Some(env) = JsonEnvelope::from_json_str(&payload) else {
                    return cmds;
                };

                // Try control path (K_sig(from)) first.
                let k_sig = match derive_sig_key(&self.secret, &self.cfg, &from) {
                    Ok(k) => k,
                    Err(_) => return cmds,
                };
                let ctrl_val = {
                    let peer = self.peers.get_mut(&from).expect("exists");
                    open_control_with_cn(
                        &self.cfg,
                        &self.room_id,
                        &from,
                        &self.self_peer_id,
                        &k_sig,
                        &env,
                        &mut peer.control_replay,
                        self.limits.max_json_depth,
                    )
                };
                if let Some((val, ctrl_cn)) = ctrl_val {
                    let Some(was_verified) = self.peers.get(&from).map(|p| p.verified) else {
                        return cmds;
                    };
                    let kind = val.get("kind").and_then(Value::as_str).unwrap_or("");
                    match kind {
                        "hello_req" => {
                            let req_rk_h: Option<[u8; 32]> = match val.get("rk_h") {
                                Some(v) if !v.is_null() => {
                                    let Some(h) = v
                                        .as_str()
                                        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                                        .and_then(|b| <[u8; 32]>::try_from(b).ok())
                                    else {
                                        return cmds;
                                    };
                                    Some(h)
                                }
                                _ => None,
                            };
                            let allowed = self.peers.get(&from).is_some_and(|p| {
                                p.last_hello_req_reply_ms.is_none_or(|t| {
                                    now_ms.saturating_sub(t) >= HELLO_REQ_COOLDOWN_MS
                                })
                            });
                            if !allowed {
                                return cmds;
                            }
                            if let Some(p) = self.peers.get_mut(&from) {
                                p.last_hello_req_reply_ms = Some(now_ms);
                            }
                            let rk_mismatch = was_verified
                                && req_rk_h.is_some_and(|h| {
                                    self.peers
                                        .get(&from)
                                        .and_then(|p| p.rk)
                                        .map(|r| hash_rk(&r))
                                        != Some(h)
                                });
                            if rk_mismatch {
                                let my_rk_h = URL_SAFE_NO_PAD
                                    .encode(hash_rk(self.ephemeral_kem.public_bytes()));
                                let req_json =
                                    json!({ "kind": "hello_req", "rk_h": my_rk_h }).to_string();
                                if let Some(cmd) = self.seal_control_to(&from, &req_json) {
                                    cmds.push(cmd);
                                }
                            } else {
                                self.send_hello_to(&from, true, now_ms, rng, &mut cmds);
                                if was_verified {
                                    self.send_skey_to(&from, now_ms, rng, &mut cmds);
                                }
                            }
                        }
                        "hello" => {
                            let is_reply = val
                                .get("reply")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let seq = val.get("seq").and_then(Value::as_u64);
                            let Some(rk): Option<[u8; XWING_PUB_LEN]> = val
                                .get("rk")
                                .and_then(Value::as_str)
                                .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                                .and_then(|v| v.try_into().ok())
                            else {
                                return cmds;
                            };
                            if let Some(ack_v) = val.get("ack_rk_h").filter(|v| !v.is_null()) {
                                let Some(ack_h) = ack_v
                                    .as_str()
                                    .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
                                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                                else {
                                    return cmds;
                                };
                                if ack_h != hash_rk(self.ephemeral_kem.public_bytes()) {
                                    if !was_verified {
                                        self.maybe_send_hello_req(&from, now_ms, rng, &mut cmds);
                                    }
                                    return cmds;
                                }
                            }
                            let rk_hash = hash_rk(&rk);
                            if self
                                .peers
                                .get(&from)
                                .is_some_and(|p| p.retired_rks.contains(&rk_hash))
                            {
                                return cmds;
                            }
                            let mut floor_only_update = false;
                            if was_verified {
                                let Some(s) = seq else {
                                    return cmds;
                                };
                                let max_floor = max_plausible_key_floor(now_ms);
                                let cur_skey_gen = self.outbound_skey.gen();
                                let cur_dskey_gen = self.next_dskey_gen;
                                let precheck_ok = self.peers.get(&from).is_some_and(|p| {
                                    if is_reply && p.rk == Some(rk) {
                                        let want_floor = !p.applied_skey_floor
                                            && s > p.max_hello_seq_for_rk
                                            && p.last_rehello_ms.is_none_or(|t| {
                                                now_ms.saturating_sub(t) >= REHELLO_COOLDOWN_MS
                                            })
                                            && (val
                                                .get("skey_floor")
                                                .and_then(Value::as_u64)
                                                .is_some_and(|fs| fs >= cur_skey_gen && fs <= max_floor)
                                                || val
                                                    .get("dskey_floor")
                                                    .and_then(Value::as_u64)
                                                    .is_some_and(|fd| {
                                                        fd <= max_floor
                                                            && (fd > cur_dskey_gen
                                                                || p.outbound_dskey
                                                                    .as_ref()
                                                                    .is_some_and(|d| d.gen() <= fd))
                                                    }));
                                        if want_floor {
                                            floor_only_update = true;
                                            return true;
                                        }
                                        return false;
                                    }
                                    if p.last_rehello_ms.is_some_and(|t| {
                                        now_ms.saturating_sub(t) < REHELLO_COOLDOWN_MS
                                    }) {
                                        return false;
                                    }
                                    if p.rk == Some(rk) {
                                        s > p.max_hello_seq_for_rk
                                    } else {
                                        s >= 1
                                    }
                                });
                                if !precheck_ok {
                                    return cmds;
                                }
                            }
                            let (id_keys, id_fp, del_info, del_cert_hash, pub_keys) = match val.get("id") {
                                Some(v) if !v.is_null() => {
                                    let Ok(a) =
                                        serde_json::from_value::<IdentityAssertion>(v.clone())
                                    else {
                                        return cmds;
                                    };
                                    let Some((ed_pub, mldsa_pub, fp, del)) =
                                        verify_identity_assertion_at(
                                            &self.cfg,
                                            &self.room_id,
                                            &from,
                                            &rk,
                                            &a,
                                            Some(now_ms / 1000),
                                            Some(&self.revocations),
                                        )
                                    else {
                                        return cmds;
                                    };
                                    if del.as_ref().is_some_and(|d| {
                                        self.is_overflow_revoked(d)
                                            || !self.revocations.can_record_revocation(&d.root.hex)
                                    }) {
                                        return cmds;
                                    }
                                    let ch = match a.delegation.as_ref() {
                                        Some(cert) => delegation_cert_hash(&self.cfg, cert),
                                        None => None,
                                    };
                                    let pk = PeerPublicKeys {
                                        ed_pub: a.ed_pub.clone(),
                                        mldsa_pub: a.mldsa_pub.clone(),
                                        root_ed_pub: a
                                            .delegation
                                            .as_ref()
                                            .map(|c| c.root_ed_pub.clone()),
                                        root_mldsa_pub: a
                                            .delegation
                                            .as_ref()
                                            .map(|c| c.root_mldsa_pub.clone()),
                                    };
                                    (Some((ed_pub, mldsa_pub)), Some(fp), del, ch, Some(pk))
                                }
                                _ => (None, None, None, None, None),
                            };
                            let raw_floor_skey = val.get("skey_floor").and_then(Value::as_u64);
                            let raw_floor_dskey = val.get("dskey_floor").and_then(Value::as_u64);
                            let mut hsig_verified = false;
                            if let Some(hsig_val) = val.get("hsig").filter(|v| !v.is_null()) {
                                let (Some((ed_pub, mldsa_pub)), Some(s)) = (id_keys, seq) else {
                                    return cmds;
                                };
                                let (Some(ed_sig), Some(mldsa_sig)) = (
                                    hsig_val.get("ed_sig").and_then(Value::as_str),
                                    hsig_val.get("mldsa_sig").and_then(Value::as_str),
                                ) else {
                                    return cmds;
                                };
                                let hsig = SkeyIdentitySig {
                                    ed_sig: ed_sig.to_string(),
                                    mldsa_sig: mldsa_sig.to_string(),
                                };
                                if !verify_hello_session_sig(
                                    &self.cfg,
                                    &self.room_id,
                                    &from,
                                    &self.self_peer_id,
                                    &rk,
                                    &ctrl_cn,
                                    s,
                                    is_reply,
                                    raw_floor_skey.unwrap_or(0),
                                    raw_floor_dskey.unwrap_or(0),
                                    &ed_pub,
                                    &mldsa_pub,
                                    &hsig,
                                ) {
                                    return cmds;
                                }
                                hsig_verified = true;
                            } else if was_verified && id_fp.is_some() {
                                return cmds;
                            }
                            if was_verified {
                                let Some(s) = seq else {
                                    return cmds;
                                };
                                if floor_only_update {
                                    let max_floor = max_plausible_key_floor(now_ms);
                                    let same_id = self
                                        .peers
                                        .get(&from)
                                        .is_some_and(|p| {
                                            p.identity == id_fp
                                                && p.rk == Some(rk)
                                                && !p.applied_skey_floor
                                        });
                                    if !same_id || (id_fp.is_some() && !hsig_verified) {
                                        return cmds;
                                    }
                                    let mut need_rot = false;
                                    if let Some(peer) = self.peers.get_mut(&from) {
                                        peer.applied_skey_floor = true;
                                        peer.last_rehello_ms = Some(now_ms);
                                        peer.max_hello_seq_for_rk =
                                            peer.max_hello_seq_for_rk.max(s);
                                        if let Some(fd) = raw_floor_dskey {
                                            if fd <= max_floor {
                                                self.next_dskey_gen = self.next_dskey_gen.max(fd);
                                                if peer
                                                    .outbound_dskey
                                                    .as_ref()
                                                    .is_some_and(|d| d.gen() <= fd)
                                                {
                                                    peer.outbound_dskey = None;
                                                    peer.dskey_sent_epoch = None;
                                                }
                                            }
                                        }
                                        if let Some(fs) = raw_floor_skey {
                                            let cur_gen = self.outbound_skey.gen();
                                            if fs >= cur_gen && fs <= max_floor {
                                                self.next_skey_gen = self.next_skey_gen.max(fs);
                                                need_rot = true;
                                            }
                                        }
                                    }
                                    if need_rot {
                                        self.rotate_skey_with_reason(now_ms, rng, true, &mut cmds);
                                    }
                                    return cmds;
                                }
                                let ok_reset = self.peers.get(&from).is_some_and(|p| {
                                    if p.identity != id_fp {
                                        return false;
                                    }
                                    if p.last_rehello_ms.is_some_and(|t| {
                                        now_ms.saturating_sub(t) < REHELLO_COOLDOWN_MS
                                    }) {
                                        return false;
                                    }
                                    if p.rk == Some(rk) {
                                        s > p.max_hello_seq_for_rk
                                    } else {
                                        s >= 1 && !p.retired_rks.contains(&rk_hash)
                                    }
                                });
                                if !ok_reset {
                                    return cmds;
                                }
                                if let Some(ref fp) = id_fp {
                                    let mut active = self.active_peer_roots();
                                    active.insert(fp.hex.clone());
                                    if !matches!(
                                        self.revocations.observe_root_protecting(&fp.hex, &active),
                                        Ok(true)
                                    ) {
                                        return cmds;
                                    }
                                }
                                self.reset_verified_peer_session(
                                    &from, rk, s, now_ms, rng, &mut cmds,
                                );
                            } else {
                                let Some(peer_expected) =
                                    self.peers.get(&from).map(|p| p.expected_identity.clone())
                                else {
                                    return cmds;
                                };
                                if let Some(ref expected) = peer_expected {
                                    if id_fp.as_ref() != Some(expected) {
                                        return cmds;
                                    }
                                }
                                let victim_id =
                                    if self.peers.values().filter(|p| p.verified).count()
                                        >= MAX_VERIFIED_PEERS
                                    {
                                        let trusted_newcomer = id_fp.as_ref().is_some_and(|fp| {
                                            self.revocations.is_pinned_or_local(&fp.hex)
                                                || peer_expected.as_ref() == Some(fp)
                                        });
                                        if !trusted_newcomer {
                                            return cmds;
                                        }
                                        let victim = self
                                            .peers
                                            .iter()
                                            .filter(|(pid, p)| {
                                                pid.as_str() != from.as_str()
                                                    && p.verified
                                                    && p.identity.is_none()
                                            })
                                            .min_by_key(|(_, p)| (p.dc_open, p.first_seen_ms))
                                            .map(|(pid, _)| pid.clone())
                                            .or_else(|| {
                                                self.peers
                                                    .iter()
                                                    .filter(|(pid, p)| {
                                                        pid.as_str() != from.as_str()
                                                            && p.verified
                                                            && !p.identity.as_ref().is_some_and(
                                                                |fp| {
                                                                    self.revocations
                                                                        .is_pinned_or_local(&fp.hex)
                                                                },
                                                            )
                                                            && p.expected_identity.is_none()
                                                    })
                                                    .min_by_key(|(_, p)| {
                                                        (p.dc_open, p.first_seen_ms)
                                                    })
                                                    .map(|(pid, _)| pid.clone())
                                            });
                                        if victim.is_none() {
                                            return cmds;
                                        }
                                        victim
                                    } else {
                                        None
                                    };
                                if let Some(ref fp) = id_fp {
                                    let mut active = self.active_peer_roots();
                                    active.insert(fp.hex.clone());
                                    if !matches!(
                                        self.revocations.observe_root_protecting(&fp.hex, &active),
                                        Ok(true)
                                    ) {
                                        return cmds;
                                    }
                                }
                                if let Some(vid) = victim_id {
                                    if let Some(vp) = self.peers.remove(&vid) {
                                        if vp.dc_created_relay_only.is_some() || vp.dc_open {
                                            cmds.push(RoomCommand::ClosePeerConnection {
                                                peer_id: vid.clone(),
                                            });
                                        }
                                        cmds.push(RoomCommand::EmitPeerLeft {
                                            peer_id: vid.clone(),
                                        });
                                        self.record_departed_floor(vid.clone(), vp);
                                    }
                                    self.unverified_order.retain(|u| u != &vid);
                                    self.rotate_skey_with_reason(now_ms, rng, true, &mut cmds);
                                }
                            }
                            let (floor_skey, floor_dskey) =
                                if id_fp.is_some() && !hsig_verified {
                                    (None, None)
                                } else {
                                    (raw_floor_skey, raw_floor_dskey)
                                };
                            let Some(peer) = self.peers.get_mut(&from) else {
                                return cmds;
                            };
                            peer.verified = true;
                            if id_fp.is_none() || hsig_verified {
                                if let Some(s) = seq {
                                    if peer.rk == Some(rk) {
                                        peer.max_hello_seq_for_rk =
                                            peer.max_hello_seq_for_rk.max(s);
                                    } else {
                                        peer.max_hello_seq_for_rk = s;
                                    }
                                }
                            }
                            peer.rk = Some(rk);
                            peer.identity_keys = id_keys;
                            peer.peer_public_keys = pub_keys;
                            peer.identity = id_fp.clone();
                            peer.delegation = del_info.clone();
                            peer.delegation_cert_hash = del_cert_hash;
                            let need_floor_rotate = if !peer.applied_skey_floor {
                                let has_floor = floor_skey.unwrap_or(0) > 0
                                    || floor_dskey.unwrap_or(0) > 0;
                                if has_floor {
                                    peer.applied_skey_floor = true;
                                }
                                let max_floor = max_plausible_key_floor(now_ms);
                                if let Some(fd) = floor_dskey {
                                    if fd <= max_floor {
                                        self.next_dskey_gen = self.next_dskey_gen.max(fd);
                                        if peer
                                            .outbound_dskey
                                            .as_ref()
                                            .is_some_and(|d| d.gen() <= fd)
                                        {
                                            peer.outbound_dskey = None;
                                            peer.dskey_sent_epoch = None;
                                        }
                                    }
                                }
                                if let Some(fs) = floor_skey {
                                    let cur_gen = self.outbound_skey.gen();
                                    if fs >= cur_gen && fs <= max_floor {
                                        self.next_skey_gen = self.next_skey_gen.max(fs);
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            self.unverified_order.retain(|u| u != &from);
                            cmds.push(RoomCommand::EmitPeerVerified {
                                peer_id: from.clone(),
                                identity: id_fp,
                                delegation: del_info,
                            });
                            if need_floor_rotate {
                                self.rotate_skey_with_reason(now_ms, rng, true, &mut cmds);
                            } else if self.media_key_exported
                                || (self.media_enabled && self.outbound_skey.counter() > 0)
                            {
                                self.rotate_skey_with_reason(now_ms, rng, false, &mut cmds);
                            } else {
                                self.send_skey_to(&from, now_ms, rng, &mut cmds);
                            }
                            if self.limits.cover_traffic.enabled
                                && self.limits.cover_traffic.shape_real_traffic
                            {
                                let _ = self.ensure_dskey_for_peer(&from, now_ms, rng, &mut cmds);
                            }
                            if self.ip_privacy != IpPrivacy::TrustedDirect
                                || self
                                    .peers
                                    .get(&from)
                                    .is_some_and(|p| p.direct_trust_resolved)
                            {
                                self.maybe_initiate_webrtc(&from, now_ms, &mut cmds);
                            }
                            self.drain_pending_outbound(now_ms, rng, &mut cmds);
                        }
                        "skey" | "dskey" | "key_req" => {
                            if !was_verified {
                                self.maybe_send_hello_req(&from, now_ms, rng, &mut cmds);
                                return cmds;
                            }
                            self.handle_verified_key_control(&from, val, now_ms, rng, &mut cmds);
                        }
                        "offer" => {
                            if !was_verified {
                                self.maybe_send_hello_req(&from, now_ms, rng, &mut cmds);
                                return cmds;
                            }
                            if self.is_offerer(&from) {
                                return cmds;
                            }
                            let offer_neg_id = val.get("neg_id").and_then(Value::as_u64);
                            if !self.peer_can_attempt_webrtc(&from) {
                                if let Some(nid) = offer_neg_id.filter(|&n| n > 0) {
                                    if let Some(p) = self.peers.get_mut(&from) {
                                        if nid > p.rtc_neg_id {
                                            p.dropped_offer_neg_id =
                                                p.dropped_offer_neg_id.max(nid);
                                        }
                                    }
                                }
                                return cmds;
                            }
                            let verified = self.verified_peers();
                            if !allows_direct_in_mesh(
                                &self.self_peer_id,
                                &from,
                                &verified,
                                self.limits.max_direct_peers,
                            ) {
                                if let Some(cmd) =
                                    self.seal_control_to(&from, r#"{"kind":"restart"}"#)
                                {
                                    cmds.push(cmd);
                                }
                                return cmds;
                            }
                            let Some(sdp) = val.get("sdp").and_then(Value::as_str) else {
                                return cmds;
                            };
                            let allow_direct = self.peer_allow_direct(&from);
                            let Some(clean_sdp) = sanitize_and_validate_sdp(sdp, allow_direct)
                            else {
                                if let Some(nid) = offer_neg_id.filter(|&n| n > 0) {
                                    if let Some(p) = self.peers.get_mut(&from) {
                                        if nid > p.rtc_neg_id {
                                            p.dropped_offer_neg_id =
                                                p.dropped_offer_neg_id.max(nid);
                                        }
                                    }
                                }
                                return cmds;
                            };
                            let relay_only = !allow_direct;
                            let peer = self.peers.get_mut(&from).expect("exists");
                            let need_new_pc = if let Some(nid) = offer_neg_id {
                                if nid == 0 || nid <= peer.rtc_neg_id {
                                    return cmds;
                                }
                                let need = peer.dc_created_relay_only != Some(relay_only)
                                    || peer.pc_answered_offer;
                                peer.rtc_neg_id = nid;
                                need
                            } else {
                                peer.dc_created_relay_only != Some(relay_only)
                            };
                            if need_new_pc {
                                if peer.dc_created_relay_only.is_some() || peer.dc_open {
                                    cmds.push(RoomCommand::ClosePeerConnection {
                                        peer_id: from.clone(),
                                    });
                                }
                                peer.dc_open = false;
                                peer.dc_created_relay_only = Some(relay_only);
                                cmds.push(RoomCommand::CreatePeerConnection {
                                    peer_id: from.clone(),
                                    channel_label: self.cfg.channel_label().to_string(),
                                    relay_only,
                                    ice_restart: false,
                                });
                            }
                            peer.dropped_offer_neg_id = 0;
                            peer.pc_answered_offer = true;
                            peer.dc_negotiation_started_ms = Some(now_ms);
                            cmds.push(RoomCommand::CreateAnswer {
                                peer_id: from,
                                remote_sdp: clean_sdp,
                            });
                        }
                        "answer" => {
                            if !was_verified {
                                self.maybe_send_hello_req(&from, now_ms, rng, &mut cmds);
                                return cmds;
                            }
                            if !self.peer_can_attempt_webrtc(&from) || !self.is_offerer(&from) {
                                return cmds;
                            }
                            let Some(sdp) = val.get("sdp").and_then(Value::as_str) else {
                                return cmds;
                            };
                            let allow_direct = self.peer_allow_direct(&from);
                            let Some(clean_sdp) = sanitize_and_validate_sdp(sdp, allow_direct)
                            else {
                                return cmds;
                            };
                            let ans_neg_id = val.get("neg_id").and_then(Value::as_u64);
                            let Some(peer) = self.peers.get_mut(&from) else {
                                return cmds;
                            };
                            if peer.dc_created_relay_only.is_none()
                                || peer.dc_open
                                || peer.pc_answered_offer
                            {
                                return cmds;
                            }
                            if let Some(nid) = ans_neg_id {
                                if nid != peer.rtc_neg_id {
                                    return cmds;
                                }
                            }
                            peer.pc_answered_offer = true;
                            cmds.push(RoomCommand::SetRemoteAnswer {
                                peer_id: from,
                                remote_sdp: clean_sdp,
                            });
                        }
                        "ice" => {
                            if !was_verified {
                                self.maybe_send_hello_req(&from, now_ms, rng, &mut cmds);
                                return cmds;
                            }
                            if !self.peer_can_attempt_webrtc(&from) {
                                return cmds;
                            }
                            let ice_neg_id = val.get("neg_id").and_then(Value::as_u64);
                            let Some(peer) = self.peers.get(&from) else {
                                return cmds;
                            };
                            if peer.dc_created_relay_only.is_none() {
                                return cmds;
                            }
                            if let Some(nid) = ice_neg_id {
                                if peer.rtc_neg_id > 0 && nid != peer.rtc_neg_id {
                                    return cmds;
                                }
                            }
                            let allow_direct = self.peer_allow_direct(&from);
                            let cand = match val.get("candidate") {
                                Some(Value::String(c)) => {
                                    match scrub_ice_candidate(c, allow_direct) {
                                        Some(scrubbed) => Some(scrubbed),
                                        None => return cmds,
                                    }
                                }
                                Some(Value::Null) | None => None,
                                _ => return cmds,
                            };
                            let sdp_mid = val
                                .get("sdpMid")
                                .and_then(Value::as_str)
                                .map(ToString::to_string);
                            let sdp_mline_index = val
                                .get("sdpMLineIndex")
                                .and_then(Value::as_u64)
                                .and_then(|n| u32::try_from(n).ok());
                            cmds.push(RoomCommand::AddIceCandidate {
                                peer_id: from,
                                candidate: cand,
                                sdp_mid,
                                sdp_mline_index,
                            });
                        }
                        "media_sig" => {
                            if !was_verified {
                                self.maybe_send_hello_req(&from, now_ms, rng, &mut cmds);
                                return cmds;
                            }
                            let policy = self.peer_media_rtc_policy(&from, now_ms);
                            if !policy.allowed {
                                return cmds;
                            }
                            let Some(sig) = val.get("sig") else {
                                return cmds;
                            };
                            let Some(clean) =
                                sanitize_media_signal_payload(sig, !policy.relay_only)
                            else {
                                return cmds;
                            };
                            cmds.push(RoomCommand::EmitMediaSignal {
                                from,
                                payload: clean,
                            });
                        }
                        "restart" => {
                            if !was_verified {
                                self.maybe_send_hello_req(&from, now_ms, rng, &mut cmds);
                                return cmds;
                            }
                            let ask = val.get("ask").and_then(Value::as_bool).unwrap_or(false);
                            let is_offerer = self.is_offerer(&from);
                            if ask && is_offerer {
                                let asked_relay = val.get("relay_only").and_then(Value::as_bool);
                                let ask_ans_neg_id =
                                    val.get("ans_neg_id").and_then(Value::as_u64);
                                let dropped_neg_id =
                                    val.get("dropped_neg_id").and_then(Value::as_u64);
                                let desired_relay = !self.peer_allow_direct(&from);
                                let (
                                    cur_relay,
                                    last_opt,
                                    last_fast_opt,
                                    dc_open,
                                    pc_answered_offer,
                                    offerer_neg_id,
                                    restart_attempt,
                                    pending_retry_ms,
                                ) = {
                                    let Some(p) = self.peers.get(&from) else {
                                        return cmds;
                                    };
                                    (
                                        p.dc_created_relay_only,
                                        p.last_restart_ask_ms,
                                        p.last_fast_restart_ms,
                                        p.dc_open,
                                        p.pc_answered_offer,
                                        p.rtc_neg_id,
                                        p.restart_attempt,
                                        p.next_retry_at_ms,
                                    )
                                };
                                // Ignore multi-socket reordered asks generated before the answerer
                                // answered the current negotiation.
                                if !dc_open
                                    && pc_answered_offer
                                    && ask_ans_neg_id.is_some_and(|a| a < offerer_neg_id)
                                {
                                    return cmds;
                                }
                                let peer_dropped_current =
                                    offerer_neg_id > 0 && dropped_neg_id == Some(offerer_neg_id);
                                // Ignore redundant restart asks during an in-flight unanswered negotiation on
                                // the matching policy unless the answerer explicitly reports having dropped
                                // this exact neg_id before granting trust.
                                if asked_relay == Some(desired_relay)
                                    && cur_relay == Some(desired_relay)
                                    && !dc_open
                                    && !pc_answered_offer
                                    && !peer_dropped_current
                                {
                                    return cmds;
                                }
                                let has_no_pc = cur_relay.is_none() && !dc_open;
                                let policy_mismatch =
                                    cur_relay.is_some() && cur_relay != Some(desired_relay);
                                let in_backoff = restart_attempt > 0 && pending_retry_ms.is_some();
                                let fast_window_available = last_fast_opt.is_none_or(|t| {
                                    now_ms.saturating_sub(t) >= self.limits.restart_cooldown_ms
                                });
                                // Allow at most one 500 ms fast convergence per restart_cooldown_ms window
                                // (and never preempt an active DcClosed/timeout backoff ladder on a rate-limited ask).
                                let fast_eligible = fast_window_available
                                    && !in_backoff
                                    && (has_no_pc
                                        || policy_mismatch
                                        || ((dc_open || pc_answered_offer)
                                            && asked_relay == Some(desired_relay)));
                                let cooldown = if fast_eligible {
                                    500.min(self.limits.restart_cooldown_ms)
                                } else {
                                    self.limits.restart_cooldown_ms
                                };
                                let allowed = match last_opt {
                                    None => true,
                                    Some(last) => now_ms.saturating_sub(last) >= cooldown,
                                };
                                let will_initiate =
                                    !(asked_relay == Some(true) && !self.has_turn_servers);
                                if allowed {
                                    let peer = self.peers.get_mut(&from).expect("exists");
                                    let had_pc =
                                        peer.dc_created_relay_only.is_some() || peer.dc_open;
                                    if !had_pc && !will_initiate {
                                        if peer.restart_attempt == 0 {
                                            peer.next_retry_at_ms = None;
                                        }
                                        return cmds;
                                    }
                                    if last_opt.is_some_and(|l| {
                                        now_ms.saturating_sub(l) < self.limits.restart_cooldown_ms
                                    }) {
                                        peer.last_fast_restart_ms = Some(now_ms);
                                    }
                                    peer.last_restart_ask_ms = Some(now_ms);
                                    peer.restart_attempt = 0;
                                    peer.next_retry_at_ms = None;
                                    peer.dc_open = false;
                                    peer.dc_created_relay_only = None;
                                    peer.pc_answered_offer = false;
                                    peer.dc_negotiation_started_ms = None;
                                    if had_pc {
                                        cmds.push(RoomCommand::ClosePeerConnection {
                                            peer_id: from.clone(),
                                        });
                                    }
                                    if will_initiate {
                                        self.maybe_initiate_webrtc(&from, now_ms, &mut cmds);
                                    }
                                } else {
                                    let pc_is_dead = !has_no_pc
                                        && (dc_open || pc_answered_offer || peer_dropped_current);
                                    if has_no_pc || pc_is_dead {
                                        let peer = self.peers.get_mut(&from).expect("exists");
                                        let was_dc_open = peer.dc_open;
                                        let prev_started = peer.dc_negotiation_started_ms;
                                        if pc_is_dead {
                                            cmds.push(RoomCommand::ClosePeerConnection {
                                                peer_id: from.clone(),
                                            });
                                            peer.dc_open = false;
                                            peer.dc_created_relay_only = None;
                                            peer.pc_answered_offer = false;
                                            peer.dc_negotiation_started_ms = None;
                                        }
                                        if !will_initiate {
                                            if peer.restart_attempt == 0 {
                                                peer.next_retry_at_ms = None;
                                            }
                                            if peer
                                                .last_fast_restart_ms
                                                .is_some_and(|t| t > now_ms)
                                            {
                                                peer.last_fast_restart_ms = None;
                                            }
                                        } else if !in_backoff {
                                            if let Some(last) = last_opt {
                                                let mut retry_at = last.saturating_add(cooldown);
                                                if pc_is_dead && !was_dc_open {
                                                    if let Some(started) = prev_started {
                                                        retry_at = retry_at.min(
                                                            started.saturating_add(
                                                                self.limits.dc_open_timeout_ms,
                                                            ),
                                                        );
                                                    }
                                                }
                                                if peer
                                                    .next_retry_at_ms
                                                    .is_none_or(|cur| retry_at < cur)
                                                {
                                                    peer.next_retry_at_ms = Some(retry_at);
                                                    if fast_eligible {
                                                        peer.last_fast_restart_ms = Some(retry_at);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    return cmds;
                }

                // Control envelopes (cn.is_some()) must never fall through to the data path.
                if env.cn.is_some() {
                    return cmds;
                }

                // Otherwise try data path (group Sender Key, then pairwise direct Sender Key).
                if self.peer_delegation_invalid(&from, now_ms) {
                    self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                    return cmds;
                }
                let opened_opt = {
                    let peer = self.peers.get_mut(&from).expect("exists");
                    let group = peer
                        .inbound_skey
                        .as_mut()
                        .and_then(|sk| sk.open_data_json(&self.cfg, &self.room_id, &from, &env))
                        .map(|inner| (inner, false));
                    if group.is_some() {
                        group
                    } else {
                        peer.inbound_dskey
                            .as_mut()
                            .and_then(|dsk| {
                                dsk.open_direct_json(
                                    &self.cfg,
                                    &self.room_id,
                                    &from,
                                    &self.self_peer_id,
                                    &env,
                                )
                            })
                            .map(|inner| (inner, true))
                    }
                };
                if let Some((inner, is_direct)) = opened_opt {
                    self.handle_inner_data(&from, &inner, false, is_direct, now_ms, rng, &mut cmds);
                } else if let Some((ep, ctr)) = extract_json_data_iv(&env) {
                    let req_ep = {
                        let peer = self.peers.get_mut(&from).expect("exists");
                        if peer.verified && peer_awaits_skey_frame(peer, &ep, ctr) {
                            let raw_len = payload.len();
                            push_pending_fifo(
                                &mut peer.pending_inbound,
                                &mut peer.pending_inbound_bytes,
                                self.limits.max_assembly_bytes,
                                PendingInboundData::Json {
                                    env,
                                    from_dc: false,
                                    raw_len,
                                    epoch: ep,
                                    counter: ctr,
                                },
                            );
                            if !peer_knows_skey_epoch(peer, &ep)
                                && !peer_knows_dskey_epoch(peer, &ep)
                            {
                                Some(ep)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    };
                    if let Some(missing_ep) = req_ep {
                        self.maybe_send_key_req(&from, None, missing_ep, now_ms, &mut cmds);
                    }
                }
            }

            RoomInput::DcText { from, text } => {
                if !is_valid_peer_id(&from) {
                    return cmds;
                }
                if self.peer_delegation_invalid(&from, now_ms) {
                    self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                    return cmds;
                }
                let Some(env) = JsonEnvelope::from_json_str(&text) else {
                    return cmds;
                };
                // Key-rotation control envelopes travel on DC ahead of data frames and share
                // the same conn_nonce + IV replay window as WS signaling.
                if env.cn.is_some() {
                    if !self.peers.get(&from).is_some_and(|p| p.verified) {
                        return cmds;
                    }
                    let Ok(k_sig) = derive_sig_key(&self.secret, &self.cfg, &from) else {
                        return cmds;
                    };
                    let ctrl_val = self.peers.get_mut(&from).and_then(|peer| {
                        open_control(
                            &self.cfg,
                            &self.room_id,
                            &from,
                            &self.self_peer_id,
                            &k_sig,
                            &env,
                            &mut peer.control_replay,
                            self.limits.max_json_depth,
                        )
                    });
                    if let Some(val) = ctrl_val {
                        if val
                            .get("kind")
                            .and_then(Value::as_str)
                            .is_some_and(|k| matches!(k, "skey" | "dskey" | "key_req"))
                        {
                            self.handle_verified_key_control(&from, val, now_ms, rng, &mut cmds);
                        }
                    }
                    return cmds;
                }
                let opened_opt = match self.peers.get_mut(&from) {
                    Some(p) => {
                        let group = p
                            .inbound_skey
                            .as_mut()
                            .and_then(|sk| sk.open_data_json(&self.cfg, &self.room_id, &from, &env))
                            .map(|inner| (inner, false));
                        if group.is_some() {
                            group
                        } else {
                            p.inbound_dskey
                                .as_mut()
                                .and_then(|dsk| {
                                    dsk.open_direct_json(
                                        &self.cfg,
                                        &self.room_id,
                                        &from,
                                        &self.self_peer_id,
                                        &env,
                                    )
                                })
                                .map(|inner| (inner, true))
                        }
                    }
                    None => return cmds,
                };
                if let Some((inner, is_direct)) = opened_opt {
                    self.handle_inner_data(&from, &inner, true, is_direct, now_ms, rng, &mut cmds);
                } else if let Some((ep, ctr)) = extract_json_data_iv(&env) {
                    let req_ep = self.peers.get_mut(&from).and_then(|p| {
                        if !p.verified {
                            return None;
                        }
                        let unknown_both =
                            !peer_knows_skey_epoch(p, &ep) && !peer_knows_dskey_epoch(p, &ep);
                        let backfill_skey = p
                            .inbound_skey
                            .as_ref()
                            .is_some_and(|k| k.knows_epoch(&ep) && k.awaits_key_for_frame(&ep, ctr));
                        let backfill_dskey = p
                            .inbound_dskey
                            .as_ref()
                            .is_some_and(|k| k.knows_epoch(&ep) && k.awaits_key_for_frame(&ep, ctr));
                        if unknown_both || backfill_skey || backfill_dskey {
                            let raw_len = text.len();
                            push_pending_fifo(
                                &mut p.pending_inbound,
                                &mut p.pending_inbound_bytes,
                                self.limits.max_assembly_bytes,
                                PendingInboundData::Json {
                                    env,
                                    from_dc: true,
                                    raw_len,
                                    epoch: ep,
                                    counter: ctr,
                                },
                            );
                            if unknown_both {
                                Some(ep)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    });
                    if let Some(missing_ep) = req_ep {
                        self.maybe_send_key_req(&from, None, missing_ep, now_ms, &mut cmds);
                    }
                }
            }

            RoomInput::DcBinary { from, data } => {
                if !is_valid_peer_id(&from) {
                    return cmds;
                }
                if self.peer_delegation_invalid(&from, now_ms) {
                    self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                    return cmds;
                }
                if data.first() == Some(&PREFIX_BINARY_DIRECT) {
                    let plain_opt = self.peers.get_mut(&from).and_then(|p| {
                        p.inbound_dskey.as_mut().and_then(|dsk| {
                            dsk.open_direct_binary(
                                &self.cfg,
                                &self.room_id,
                                &from,
                                &self.self_peer_id,
                                &data,
                            )
                        })
                    });
                    if let Some(plain) = plain_opt {
                        cmds.push(RoomCommand::EmitBinary {
                            from,
                            data: plain.to_vec(),
                        });
                    } else if let Some((ep, ctr)) = extract_binary_iv(&data, PREFIX_BINARY_DIRECT) {
                        let req_ep = self.peers.get_mut(&from).and_then(|p| {
                            if p.verified && peer_awaits_dskey_frame(p, &ep, ctr) {
                                push_pending_fifo(
                                    &mut p.pending_direct_inbound,
                                    &mut p.pending_direct_inbound_bytes,
                                    self.limits.max_assembly_bytes,
                                    PendingInboundData::Binary {
                                        data,
                                        epoch: ep,
                                        counter: ctr,
                                    },
                                );
                                if !peer_knows_dskey_epoch(p, &ep) {
                                    Some(ep)
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        });
                        if let Some(missing_ep) = req_ep {
                            self.maybe_send_key_req(
                                &from,
                                Some(true),
                                missing_ep,
                                now_ms,
                                &mut cmds,
                            );
                        }
                    }
                    return cmds;
                }
                let plain_opt = self.peers.get_mut(&from).and_then(|p| {
                    p.inbound_skey
                        .as_mut()
                        .and_then(|sk| sk.open_data_binary(&self.cfg, &self.room_id, &from, &data))
                });
                if let Some(plain) = plain_opt {
                    cmds.push(RoomCommand::EmitBinary {
                        from,
                        data: plain.to_vec(),
                    });
                } else if let Some((ep, ctr)) = extract_binary_iv(&data, PREFIX_BINARY_DC) {
                    let req_ep = self.peers.get_mut(&from).and_then(|p| {
                        if p.verified && peer_awaits_skey_frame(p, &ep, ctr) {
                            push_pending_fifo(
                                &mut p.pending_inbound,
                                &mut p.pending_inbound_bytes,
                                self.limits.max_assembly_bytes,
                                PendingInboundData::Binary {
                                    data,
                                    epoch: ep,
                                    counter: ctr,
                                },
                            );
                            if !peer_knows_skey_epoch(p, &ep) {
                                Some(ep)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    });
                    if let Some(missing_ep) = req_ep {
                        self.maybe_send_key_req(&from, Some(false), missing_ep, now_ms, &mut cmds);
                    }
                }
            }

            RoomInput::DcOpen { peer_id } => {
                let mut should_push_keys = false;
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    let was_open = peer.dc_open;
                    peer.dc_open = true;
                    peer.dc_negotiation_started_ms = None;
                    peer.restart_attempt = 0;
                    peer.next_retry_at_ms = None;
                    should_push_keys = peer.verified && !was_open;
                }
                if should_push_keys {
                    self.push_keys_on_dc_open(&peer_id, now_ms, rng, &mut cmds);
                }
            }

            RoomInput::DcClosed { peer_id } => {
                let is_offerer = self.is_offerer(&peer_id);
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.dc_open = false;
                    peer.dc_created_relay_only = None;
                    peer.pc_answered_offer = false;
                    peer.dc_negotiation_started_ms = None;
                    if is_offerer && peer.restart_attempt < RESTART_LADDER_MS.len() {
                        peer.next_retry_at_ms =
                            Some(now_ms + RESTART_LADDER_MS[peer.restart_attempt]);
                        peer.restart_attempt += 1;
                    }
                }
            }

            RoomInput::PubsubFrame { from, payload } => {
                if !is_valid_peer_id(&from) || from == self.self_peer_id {
                    return cmds;
                }
                if self.peer_delegation_invalid(&from, now_ms) {
                    self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                    return cmds;
                }
                let Some(env) = JsonEnvelope::from_json_str(&payload) else {
                    return cmds;
                };
                let inner_opt = self.peers.get_mut(&from).and_then(|p| {
                    p.inbound_skey
                        .as_mut()
                        .and_then(|sk| sk.open_data_json(&self.cfg, &self.room_id, &from, &env))
                });
                if let Some(inner) = inner_opt {
                    self.handle_inner_data(&from, &inner, false, false, now_ms, rng, &mut cmds);
                }
            }

            RoomInput::LocalOffer { peer_id, sdp } => {
                if !self.is_offerer(&peer_id) || !self.peer_can_attempt_webrtc(&peer_id) {
                    return cmds;
                }
                let Some(neg_id) = self
                    .peers
                    .get(&peer_id)
                    .filter(|p| p.dc_created_relay_only.is_some())
                    .map(|p| p.rtc_neg_id)
                else {
                    return cmds;
                };
                let allow_direct = self.peer_allow_direct(&peer_id);
                let Some(clean_sdp) = sanitize_and_validate_sdp(&sdp, allow_direct) else {
                    return cmds;
                };
                let inner = json!({ "kind": "offer", "sdp": clean_sdp, "neg_id": neg_id }).to_string();
                if let Some(cmd) = self.seal_control_to(&peer_id, &inner) {
                    cmds.push(cmd);
                }
            }

            RoomInput::LocalAnswer { peer_id, sdp } => {
                if self.is_offerer(&peer_id) || !self.peer_can_attempt_webrtc(&peer_id) {
                    return cmds;
                }
                let Some(neg_id) = self
                    .peers
                    .get(&peer_id)
                    .filter(|p| p.dc_created_relay_only.is_some())
                    .map(|p| p.rtc_neg_id)
                else {
                    return cmds;
                };
                let allow_direct = self.peer_allow_direct(&peer_id);
                let Some(clean_sdp) = sanitize_and_validate_sdp(&sdp, allow_direct) else {
                    return cmds;
                };
                let inner = if neg_id > 0 {
                    json!({ "kind": "answer", "sdp": clean_sdp, "neg_id": neg_id }).to_string()
                } else {
                    json!({ "kind": "answer", "sdp": clean_sdp }).to_string()
                };
                if let Some(cmd) = self.seal_control_to(&peer_id, &inner) {
                    cmds.push(cmd);
                }
            }

            RoomInput::LocalIceCandidate {
                peer_id,
                candidate,
                sdp_mid,
                sdp_mline_index,
            } => {
                if !self.peer_can_attempt_webrtc(&peer_id) {
                    return cmds;
                }
                let Some(neg_id) = self
                    .peers
                    .get(&peer_id)
                    .filter(|p| p.dc_created_relay_only.is_some())
                    .map(|p| p.rtc_neg_id)
                else {
                    return cmds;
                };
                let allow_direct = self.peer_allow_direct(&peer_id);
                let filtered = match candidate {
                    Some(c) => match scrub_ice_candidate(&c, allow_direct) {
                        Some(scrubbed) => Value::String(scrubbed),
                        None => return cmds, // dropped by firewall
                    },
                    None => Value::Null,
                };
                let mut msg = json!({
                    "kind": "ice",
                    "candidate": filtered,
                    "sdpMid": sdp_mid,
                    "sdpMLineIndex": sdp_mline_index,
                });
                if neg_id > 0 {
                    msg["neg_id"] = json!(neg_id);
                }
                let inner = msg.to_string();
                if let Some(cmd) = self.seal_control_to(&peer_id, &inner) {
                    cmds.push(cmd);
                }
            }

            RoomInput::SendJson { payload } => {
                if !self.check_self_delegation(now_ms, &mut cmds) {
                    return cmds;
                }
                let inner = json!({ "kind": "msg", "payload": payload }).to_string();
                if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic
                {
                    self.enqueue_shaped(
                        QueuedOutbound::Json {
                            json: inner,
                            target: None,
                        },
                        &mut cmds,
                    );
                } else {
                    self.flush_data_json(&inner, now_ms, rng, &mut cmds);
                }
            }

            RoomInput::SendBinary { data } => {
                if !self.check_self_delegation(now_ms, &mut cmds) {
                    return cmds;
                }
                if self.limits.cover_traffic.enabled && self.limits.cover_traffic.shape_real_traffic
                {
                    self.enqueue_shaped(
                        QueuedOutbound::Binary {
                            data,
                            target: None,
                        },
                        &mut cmds,
                    );
                } else {
                    self.flush_data_binary(&data, now_ms, rng, &mut cmds);
                }
            }

            RoomInput::SendRevocation { tombstone } => {
                if let Ok(rcmds) = self.send_revocation(now_ms, rng, tombstone) {
                    cmds.extend(rcmds);
                } else {
                    let _ = self.check_self_delegation(now_ms, &mut cmds);
                }
            }

            RoomInput::IngestRevocation { tombstone } => {
                let _ = self.apply_revocation(tombstone, false, now_ms, rng, &mut cmds);
            }

            RoomInput::PinRoot {
                root_fingerprint_hex,
            } => {
                let _ = self.revocations.pin_root(&root_fingerprint_hex);
            }

            RoomInput::ImportRevocations { store_json } => {
                if let Ok(imp_cmds) = self.import_revocations(now_ms, rng, &store_json) {
                    cmds.extend(imp_cmds);
                }
            }

            RoomInput::EnableMedia { enabled } => {
                cmds.extend(self.enable_media(now_ms, rng, enabled));
            }

            RoomInput::SendMediaSignal { to, payload } => {
                cmds.extend(self.send_media_signal(now_ms, &to, &payload));
            }

            RoomInput::SetPeerDirectTrust { peer_id, trusted } => {
                let (was_resolved, changed, verified) = {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        return cmds;
                    };
                    let wr = peer.direct_trust_resolved;
                    peer.direct_trust_resolved = true;
                    let ch = peer.trusted_direct != trusted;
                    peer.trusted_direct = trusted;
                    (wr, ch, peer.verified)
                };
                if !changed && was_resolved {
                    return cmds;
                }
                let allow_direct = self.peer_allow_direct(&peer_id);
                if changed {
                    cmds.push(RoomCommand::EmitDirectPolicyChanged {
                        peer_id: peer_id.clone(),
                        allow_direct,
                    });
                }
                if self.ip_privacy == IpPrivacy::TrustedDirect && verified {
                    let desired_relay_only = !allow_direct;
                    let (had_pc, cur_relay) = self
                        .peers
                        .get(&peer_id)
                        .map(|p| (p.dc_created_relay_only.is_some() || p.dc_open, p.dc_created_relay_only))
                        .unwrap_or((false, None));
                    let is_offerer = self.is_offerer(&peer_id);
                    if had_pc && cur_relay != Some(desired_relay_only) {
                        let peer = self.peers.get_mut(&peer_id).expect("exists");
                        cmds.push(RoomCommand::ClosePeerConnection {
                            peer_id: peer_id.clone(),
                        });
                        peer.dc_open = false;
                        peer.dc_created_relay_only = None;
                        peer.pc_answered_offer = false;
                        peer.dc_negotiation_started_ms = None;
                        peer.restart_attempt = 0;
                        peer.next_retry_at_ms = None;
                        if peer.last_fast_restart_ms.is_some_and(|t| t > now_ms) {
                            peer.last_fast_restart_ms = None;
                        }
                        if is_offerer {
                            self.maybe_initiate_webrtc(&peer_id, now_ms, &mut cmds);
                        } else {
                            self.emit_restart_ask(
                                &peer_id,
                                desired_relay_only,
                                allow_direct || self.has_turn_servers,
                                &mut cmds,
                            );
                            self.maybe_initiate_webrtc(&peer_id, now_ms, &mut cmds);
                        }
                    } else if !had_pc {
                        if is_offerer && !allow_direct && !self.has_turn_servers {
                            if let Some(peer) = self.peers.get_mut(&peer_id) {
                                if peer.restart_attempt == 0 {
                                    peer.next_retry_at_ms = None;
                                }
                                if peer.last_fast_restart_ms.is_some_and(|t| t > now_ms) {
                                    peer.last_fast_restart_ms = None;
                                }
                            }
                        }
                        let pending_dropped = if !is_offerer && allow_direct {
                            self.peers
                                .get(&peer_id)
                                .map(|p| p.dropped_offer_neg_id)
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        if !is_offerer
                            && allow_direct
                            && (pending_dropped > 0 || (was_resolved && changed))
                        {
                            self.emit_restart_ask(&peer_id, desired_relay_only, true, &mut cmds);
                        }
                        self.maybe_initiate_webrtc(&peer_id, now_ms, &mut cmds);
                    }
                }
            }

            RoomInput::SetHasTurnServers { available } => {
                let became_available = available && !self.has_turn_servers;
                self.has_turn_servers = available;
                if available {
                    let peer_ids: Vec<String> = self.verified_peers();
                    for id in peer_ids.iter().cloned() {
                        if !self.is_offerer(&id)
                            && self.peer_can_attempt_webrtc(&id)
                            && allows_direct_in_mesh(
                                &self.self_peer_id,
                                &id,
                                &peer_ids,
                                self.limits.max_direct_peers,
                            )
                        {
                            let should_ask = self.peers.get(&id).is_some_and(|p| {
                                !p.dc_open
                                    && p.dc_created_relay_only.is_none()
                                    && (p.dropped_offer_neg_id > 0 || became_available)
                            });
                            if should_ask {
                                let desired_relay_only = !self.peer_allow_direct(&id);
                                self.emit_restart_ask(&id, desired_relay_only, true, &mut cmds);
                            }
                        }
                        self.maybe_initiate_webrtc(&id, now_ms, &mut cmds);
                    }
                }
            }

            RoomInput::TimerTick => {
                let _ = self.check_self_delegation(now_ms, &mut cmds);
                self.evict_invalid_delegated_peers(now_ms, rng, &mut cmds);
                let timed_out: Vec<String> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| {
                        !p.verified
                            && now_ms.saturating_sub(p.first_seen_ms)
                                >= self.limits.hello_timeout_ms
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in timed_out {
                    if let Some(p) = self.peers.remove(&id) {
                        self.record_departed_floor(id.clone(), p);
                    }
                    self.unverified_order.retain(|u| u != &id);
                }

                let retry_hellos: Vec<String> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| {
                        !p.verified
                            && p.hello_retry_count < MAX_HELLO_RETRIES
                            && now_ms.saturating_sub(p.last_hello_sent_ms)
                                >= HELLO_RETRY_INTERVAL_MS
                    })
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in retry_hellos {
                    if let Some(p) = self.peers.get_mut(&id) {
                        p.hello_retry_count = p.hello_retry_count.saturating_add(1);
                    }
                    self.send_hello_to(&id, true, now_ms, rng, &mut cmds);
                    self.maybe_send_hello_req(&id, now_ms, rng, &mut cmds);
                }

                let peer_ids: Vec<String> = self.peers.keys().cloned().collect();
                for id in peer_ids {
                    let (dropped, dropped_direct) = {
                        let p = self.peers.get_mut(&id).expect("exists");
                        (
                            p.reassembler.expire(now_ms),
                            p.direct_reassembler.expire(now_ms),
                        )
                    };
                    for (cid, reason) in dropped.into_iter().chain(dropped_direct) {
                        cmds.push(RoomCommand::EmitAssemblyDropped {
                            from: id.clone(),
                            id: cid,
                            reason,
                        });
                    }
                    let unresolved_direct = self.ip_privacy == IpPrivacy::TrustedDirect
                        && self
                            .peers
                            .get(&id)
                            .is_some_and(|p| p.verified && !p.direct_trust_resolved);
                    if unresolved_direct {
                        if let Some(p) = self.peers.get_mut(&id) {
                            p.direct_trust_resolved = true;
                        }
                        self.maybe_initiate_webrtc(&id, now_ms, &mut cmds);
                    }
                    let dc_timed_out = self.peers.get(&id).is_some_and(|p| {
                        !p.dc_open
                            && p.dc_created_relay_only.is_some()
                            && p.dc_negotiation_started_ms.is_some_and(|started| {
                                now_ms.saturating_sub(started) >= self.limits.dc_open_timeout_ms
                            })
                    });
                    if dc_timed_out {
                        let is_offerer = self.is_offerer(&id);
                        cmds.push(RoomCommand::ClosePeerConnection {
                            peer_id: id.clone(),
                        });
                        if let Some(p) = self.peers.get_mut(&id) {
                            p.dc_created_relay_only = None;
                            p.pc_answered_offer = false;
                            p.dc_negotiation_started_ms = None;
                            if is_offerer {
                                if p.restart_attempt == 0 {
                                    p.restart_attempt = 1;
                                    p.next_retry_at_ms = Some(now_ms);
                                } else if p.restart_attempt < RESTART_LADDER_MS.len() {
                                    p.next_retry_at_ms =
                                        Some(now_ms + RESTART_LADDER_MS[p.restart_attempt]);
                                    p.restart_attempt += 1;
                                }
                            }
                        }
                    }
                    let due = self
                        .peers
                        .get(&id)
                        .and_then(|p| p.next_retry_at_ms)
                        .is_some_and(|t| now_ms >= t);
                    if due {
                        if let Some(p) = self.peers.get_mut(&id) {
                            p.next_retry_at_ms = None;
                        }
                        self.maybe_initiate_webrtc(&id, now_ms, &mut cmds);
                    }
                }

                if self.outbound_skey.needs_rotation(
                    now_ms,
                    self.limits.skey_rotate_frames,
                    self.limits.skey_rotate_age_ms,
                ) {
                    self.rotate_skey(now_ms, rng, &mut cmds);
                }

                if self.limits.cover_traffic.enabled
                    && self.next_chaff_at_ms.is_none_or(|t| now_ms >= t)
                {
                    let sent_bytes = if self.limits.cover_traffic.shape_real_traffic {
                        self.emit_shaped_slot(now_ms, rng, &mut cmds)
                    } else {
                        self.emit_chaff_frame(now_ms, rng, &mut cmds)
                    };
                    let sampled = sample_chaff_delay(&self.limits.cover_traffic, rng);
                    let rate_floor_ms = ((sent_bytes as u64).saturating_mul(1000))
                        / (self.limits.cover_traffic.max_bytes_per_sec as u64);
                    let floor_deadline = now_ms.saturating_add(rate_floor_ms);
                    self.chaff_not_before_ms = self.chaff_not_before_ms.max(floor_deadline);
                    self.next_chaff_at_ms = Some(
                        now_ms
                            .saturating_add(sampled)
                            .max(self.chaff_not_before_ms),
                    );
                }
            }
        }
        cmds
    }
}

fn next_u64(rng: &mut dyn EntropySource) -> u64 {
    let mut buf = [0u8; 8];
    rng.fill_bytes(&mut buf);
    u64::from_le_bytes(buf)
}

fn sample_uniform_u64(rng: &mut dyn EntropySource, bound: u64) -> u64 {
    if bound <= 1 {
        return 0;
    }
    let rem = (0u64.wrapping_sub(bound)) % bound;
    loop {
        let v = next_u64(rng);
        if v >= rem {
            return v % bound;
        }
    }
}

fn sample_chaff_delay(cfg: &CoverTrafficConfig, rng: &mut dyn EntropySource) -> u64 {
    match cfg.schedule {
        CoverSchedule::Steady => {
            if cfg.jitter_ms == 0 {
                return cfg.interval_ms;
            }
            let lo = cfg
                .interval_ms
                .saturating_sub(cfg.jitter_ms)
                .max(MIN_COVER_INTERVAL_MS);
            let hi = cfg
                .interval_ms
                .saturating_add(cfg.jitter_ms)
                .min(MAX_COVER_INTERVAL_MS)
                .max(lo);
            let span = hi - lo + 1;
            lo + sample_uniform_u64(rng, span)
        }
        CoverSchedule::Poisson => {
            let u = next_u64(rng);
            let u_unit = ((u >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
            let mean_tail = cfg.interval_ms.saturating_sub(MIN_COVER_INTERVAL_MS);
            let max_delay = cfg.interval_ms.saturating_mul(8).min(MAX_COVER_INTERVAL_MS);
            if mean_tail == 0 {
                return MIN_COVER_INTERVAL_MS;
            }
            let tail = (-u_unit.ln() * (mean_tail as f64)).round() as u64;
            MIN_COVER_INTERVAL_MS
                .saturating_add(tail)
                .min(max_delay)
        }
    }
}

fn build_chaff_inner_json(target_bucket: usize) -> String {
    const PREFIX: &str = r#"{"kind":"chaff","p":""#;
    const SUFFIX: &str = r#""}"#;
    const OVERHEAD: usize = PREFIX.len() + SUFFIX.len() + 64 + 1; // 21 + 2 + Ed25519 sig + 0x80
    let filler_len = target_bucket.saturating_sub(OVERHEAD);
    let mut s = String::with_capacity(PREFIX.len() + filler_len + SUFFIX.len());
    s.push_str(PREFIX);
    s.extend(std::iter::repeat_n('A', filler_len));
    s.push_str(SUFFIX);
    debug_assert_eq!(crate::padding::padded_length(64 + s.len()), Some(target_bucket));
    s
}

fn incoming_spk(msg: &SkeyMessage) -> Option<[u8; ED25519_PUB_LEN]> {
    URL_SAFE_NO_PAD.decode(&msg.spk).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestRng(u64);

    impl EntropySource for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for b in dest.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 33) as u8;
            }
        }
    }

    #[test]
    fn early_dc_frames_before_skey_are_buffered_for_verified_peer_only() {
        let cfg = NamespaceConfig::new("test-ns").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x42u8; 32]).unwrap();
        let mut rng_a = TestRng(1);
        let mut rng_b = TestRng(2);
        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            None,
            IpPrivacy::TrustedDirect,
            false,
            RoomLimits::default(),
            1000,
            &mut rng_a,
        )
        .unwrap();
        let mut b = RoomEngine::new(
            cfg,
            secret,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            None,
            IpPrivacy::TrustedDirect,
            false,
            RoomLimits::default(),
            1000,
            &mut rng_b,
        )
        .unwrap();

        let cmds_a_roster = a.handle_input(
            1000,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()],
            },
        );
        let cmds_b_roster = b.handle_input(
            1000,
            &mut rng_b,
            RoomInput::RosterUpdate {
                peers: vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()],
            },
        );

        let a_hello = cmds_a_roster
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("a hello");
        let b_hello = cmds_b_roster
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("b hello");

        // Feed B's hello to A so A sends its skey to B.
        let a_after_b_hello = a.handle_input(
            1001,
            &mut rng_a,
            RoomInput::WsSignal {
                from: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                payload: b_hello,
            },
        );
        let a_skey = a_after_b_hello
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("a skey");

        // Mark DC open on both sides and send a JSON msg + binary payload from A -> B.
        a.handle_input(
            1002,
            &mut rng_a,
            RoomInput::DcOpen {
                peer_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
        );
        let a_msg_cmds = a.handle_input(
            1002,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "kind": "early" }),
            },
        );
        let dc_text = a_msg_cmds
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendDcText { text, .. } => Some(text.clone()),
                _ => None,
            })
            .expect("dc text");
        let a_bin_cmds = a.handle_input(
            1002,
            &mut rng_a,
            RoomInput::SendBinary {
                data: vec![1, 2, 3, 4],
            },
        );
        let dc_bin = a_bin_cmds
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendDcBinary { data, .. } => Some(data.clone()),
                _ => None,
            })
            .expect("dc bin");

        // While B has NOT verified A yet, early DC frames must be dropped (not buffered).
        let unverified_cmds = b.handle_input(
            1003,
            &mut rng_b,
            RoomInput::DcText {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                text: dc_text.clone(),
            },
        );
        assert!(unverified_cmds.is_empty());
        assert!(b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            .pending_inbound
            .is_empty());

        // Now verify A via hello (no skey yet).
        b.handle_input(
            1004,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: a_hello,
            },
        );
        assert!(b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].verified);
        assert!(b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            .inbound_skey
            .is_none());

        // Early DC text + binary arrive before A's skey -> buffered (no data emitted yet; rate-limited key_req sent once).
        let early_txt_cmds = b.handle_input(
            1005,
            &mut rng_b,
            RoomInput::DcText {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                text: dc_text,
            },
        );
        assert!(!early_txt_cmds.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { .. } | RoomCommand::EmitBinary { .. }
        )));
        assert!(early_txt_cmds
            .iter()
            .any(|c| matches!(c, RoomCommand::SendWsSignal { .. })));
        let early_bin_cmds = b.handle_input(
            1005,
            &mut rng_b,
            RoomInput::DcBinary {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                data: dc_bin,
            },
        );
        assert!(
            early_bin_cmds.is_empty(),
            "same-epoch key_req within cooldown must be rate-limited"
        );
        assert_eq!(
            b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
                .pending_inbound
                .len(),
            2
        );

        // Once A's skey arrives, both buffered frames are drained and emitted in FIFO order.
        let flushed = b.handle_input(
            1006,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: a_skey,
            },
        );
        assert!(b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
            .pending_inbound
            .is_empty());
        assert_eq!(
            b.peers["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].pending_inbound_bytes,
            0
        );
        assert!(flushed.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload }
                if from == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" && payload == &json!({ "kind": "early" })
        )));
        assert!(flushed.iter().any(|c| matches!(
            c,
            RoomCommand::EmitBinary { from, data }
                if from == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" && data == &vec![1, 2, 3, 4]
        )));
    }

    fn connect_pair_with_limits(
        limits_a: RoomLimits,
        limits_b: RoomLimits,
        start_ms: u64,
    ) -> (RoomEngine, RoomEngine, TestRng, TestRng) {
        let cfg = NamespaceConfig::new("cover-ns/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x51u8; 32]).unwrap();
        let mut rng_a = TestRng(101);
        let mut rng_b = TestRng(202);
        let id_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let id_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            id_a.to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            limits_a,
            start_ms,
            &mut rng_a,
        )
        .unwrap();
        let mut b = RoomEngine::new(
            cfg,
            secret,
            id_b.to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            limits_b,
            start_ms,
            &mut rng_b,
        )
        .unwrap();

        let a_hello = a
            .handle_input(
                start_ms,
                &mut rng_a,
                RoomInput::RosterUpdate {
                    peers: vec![id_b.to_string()],
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        let b_hello = b
            .handle_input(
                start_ms,
                &mut rng_b,
                RoomInput::RosterUpdate {
                    peers: vec![id_a.to_string()],
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();

        let a_skey = a
            .handle_input(
                start_ms + 1,
                &mut rng_a,
                RoomInput::WsSignal {
                    from: id_b.to_string(),
                    payload: b_hello,
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        let b_skey = b
            .handle_input(
                start_ms + 1,
                &mut rng_b,
                RoomInput::WsSignal {
                    from: id_a.to_string(),
                    payload: a_hello,
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        a.handle_input(
            start_ms + 2,
            &mut rng_a,
            RoomInput::WsSignal {
                from: id_b.to_string(),
                payload: b_skey,
            },
        );
        b.handle_input(
            start_ms + 2,
            &mut rng_b,
            RoomInput::WsSignal {
                from: id_a.to_string(),
                payload: a_skey,
            },
        );
        (a, b, rng_a, rng_b)
    }

    #[test]
    fn chaff_buckets_exact_and_wire_indistinguishable_with_zero_emits() {
        for &b in &CHAFF_BUCKETS {
            let inner = build_chaff_inner_json(b);
            assert_eq!(crate::padding::padded_length(64 + inner.len()), Some(b));
        }

        let limits_a = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 500,
                jitter_ms: 0,
                min_pad_bytes: 512,
                max_pad_bytes: 512,
                max_bytes_per_sec: 262_144,
                suppress_when_active: false,
                shape_real_traffic: false,
            },
            ..RoomLimits::default()
        };
        let (mut a, mut b, mut rng_a, mut rng_b) =
            connect_pair_with_limits(limits_a, RoomLimits::default(), 1_000);
        assert_eq!(a.recommended_tick_ms(), 50);
        assert_eq!(b.recommended_tick_ms(), 500);

        // Chaff frame emitted at t = 1_500.
        let chaff_cmds = a.handle_input(1_500, &mut rng_a, RoomInput::TimerTick);
        let chaff_wire = chaff_cmds
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("chaff frame emitted");

        // Compare wire length against a real msg that lands in the same 512B bucket.
        let real_cmds = a.handle_input(
            1_510,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "text": "a".repeat(250) }),
            },
        );
        let real_wire = real_cmds
            .iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
                _ => None,
            })
            .expect("real frame emitted");
        assert_eq!(chaff_wire.len(), real_wire.len());

        // Deliver out of order: real first, then chaff -> real emitted, chaff silently discarded.
        let real_out = b.handle_input(
            1_520,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: real_wire,
            },
        );
        assert!(real_out
            .iter()
            .any(|c| matches!(c, RoomCommand::EmitMessage { .. })));
        let chaff_out = b.handle_input(
            1_521,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: chaff_wire,
            },
        );
        assert!(chaff_out.is_empty());

        // Interleaved follow-up message after chaff still verifies cleanly.
        let real_cmds_2 = a.handle_input(
            1_530,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "seq": 2 }),
            },
        );
        let real_wire_2 = real_cmds_2
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        let out2 = b.handle_input(
            1_540,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: real_wire_2,
            },
        );
        assert!(out2.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { payload, .. } if payload == &json!({ "seq": 2 })
        )));
    }

    #[test]
    fn chaff_empty_room_noop_anti_burst_and_suppress_when_active() {
        let cfg = NamespaceConfig::new("cover-empty/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x52u8; 32]).unwrap();
        let mut rng = TestRng(303);
        let limits = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 200,
                jitter_ms: 0,
                min_pad_bytes: 256,
                max_pad_bytes: 1_024,
                max_bytes_per_sec: 4_096,
                suppress_when_active: true,
                shape_real_traffic: false,
            },
            ..RoomLimits::default()
        };
        let mut empty = RoomEngine::new(
            cfg,
            secret,
            "cccccccccccccccccccccccccccccccc".to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            limits.clone(),
            1_000,
            &mut rng,
        )
        .unwrap();
        assert!(empty
            .handle_input(60_000, &mut rng, RoomInput::TimerTick)
            .is_empty());
        assert!(empty.pending_outbound.is_empty());

        // Wake-from-sleep anti-burst emits at most 1 frame after a 60s gap.
        let (mut a, _b, mut rng_a, _rng_b) =
            connect_pair_with_limits(limits, RoomLimits::default(), 1_000);
        let burst_cmds = a.handle_input(61_000, &mut rng_a, RoomInput::TimerTick);
        let chaff_count = burst_cmds
            .iter()
            .filter(|c| matches!(c, RoomCommand::SendWsSignal { .. }))
            .count();
        assert_eq!(chaff_count, 1);

        // Next tick 10ms later must NOT emit (paced by interval + rate_floor).
        assert!(a
            .handle_input(61_010, &mut rng_a, RoomInput::TimerTick)
            .is_empty());

        // Sending real data resets deadline when suppress_when_active is true.
        let _ = a.handle_input(
            61_150,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "active": true }),
            },
        );
        assert!(a
            .handle_input(61_300, &mut rng_a, RoomInput::TimerTick)
            .is_empty());
    }

    #[test]
    fn cover_traffic_rate_floor_poisson_clamping_and_partial_json() {
        // Multi-peer fan-out obeys max_bytes_per_sec pacing floor.
        let cfg = NamespaceConfig::new("cover-rate/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x53u8; 32]).unwrap();
        let mut rng_a = TestRng(404);
        let limits = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 100,
                jitter_ms: 0,
                min_pad_bytes: 16_384,
                max_pad_bytes: 16_384,
                max_bytes_per_sec: 4_096,
                suppress_when_active: true,
                shape_real_traffic: false,
            },
            ..RoomLimits::default()
        };
        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            "11111111111111111111111111111111".to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            limits,
            1_000,
            &mut rng_a,
        )
        .unwrap();
        let mut b_rng = TestRng(405);
        let mut b = RoomEngine::new(
            cfg,
            secret,
            "22222222222222222222222222222222".to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut b_rng,
        )
        .unwrap();
        let b_hello = b
            .handle_input(
                1_000,
                &mut b_rng,
                RoomInput::RosterUpdate {
                    peers: vec!["11111111111111111111111111111111".to_string()],
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        a.handle_input(
            1_000,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec!["22222222222222222222222222222222".to_string()],
            },
        );
        a.handle_input(
            1_001,
            &mut rng_a,
            RoomInput::WsSignal {
                from: "22222222222222222222222222222222".to_string(),
                payload: b_hello,
            },
        );
        let first = a.handle_input(1_200, &mut rng_a, RoomInput::TimerTick);
        assert!(first
            .iter()
            .any(|c| matches!(c, RoomCommand::SendWsSignal { .. })));
        // 16 KiB bucket => >21 KB wire / 4096 B/s => >5s pacing floor even though interval_ms = 100.
        // Real send with suppress_when_active MUST NOT overwrite chaff_not_before_ms!
        let _ = a.handle_input(
            1_250,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "ping": 1 }),
            },
        );
        assert!(a
            .handle_input(2_000, &mut rng_a, RoomInput::TimerTick)
            .is_empty());
        assert!(!a
            .handle_input(7_000, &mut rng_a, RoomInput::TimerTick)
            .is_empty());

        // Poisson bounds and max_frame_bytes = 1024 clamping.
        let clamped = RoomLimits {
            max_frame_bytes: 1_024,
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Poisson,
                interval_ms: 10,
                jitter_ms: 999_999,
                min_pad_bytes: 16_384,
                max_pad_bytes: 65_536,
                max_bytes_per_sec: 1,
                suppress_when_active: false,
                shape_real_traffic: true,
            },
            ..RoomLimits::default()
        }
        .sanitized();
        assert_eq!(clamped.cover_traffic.interval_ms, MIN_COVER_INTERVAL_MS);
        assert_eq!(clamped.cover_traffic.jitter_ms, MAX_COVER_INTERVAL_MS);
        // 160 + (512 + 16).div_ceil(3) * 4 = 864 <= 1024, whereas 1024B bucket needs 1548B.
        assert_eq!(clamped.cover_traffic.min_pad_bytes, 512);
        assert_eq!(clamped.cover_traffic.max_pad_bytes, 512);
        assert_eq!(clamped.cover_traffic.max_bytes_per_sec, 4_096);
        for _ in 0..200 {
            let d = sample_chaff_delay(&clamped.cover_traffic, &mut rng_a);
            assert!((MIN_COVER_INTERVAL_MS..=800).contains(&d));
        }

        // Partial RoomLimits JSON deserialization fills defaults cleanly.
        let partial: RoomLimits = serde_json::from_str(r#"{"max_unverified_peers":12}"#).unwrap();
        assert_eq!(partial.max_unverified_peers, 12);
        assert!(!partial.cover_traffic.enabled);
        assert_eq!(partial.cover_traffic.schedule, CoverSchedule::Poisson);
        let partial_ct: RoomLimits =
            serde_json::from_str(r#"{"cover_traffic":{"enabled":true,"schedule":"steady"}}"#)
                .unwrap();
        assert!(partial_ct.cover_traffic.enabled);
        assert_eq!(partial_ct.cover_traffic.schedule, CoverSchedule::Steady);
        assert_eq!(partial_ct.cover_traffic.interval_ms, 2_000);
        assert!(partial_ct.cover_traffic.shape_real_traffic);
    }

    #[test]
    fn shaping_mode_holds_real_frames_until_slot_and_caps_dc_chaff() {
        let limits = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 500,
                jitter_ms: 0,
                min_pad_bytes: 256,
                max_pad_bytes: 16_384,
                max_bytes_per_sec: 262_144,
                suppress_when_active: false,
                shape_real_traffic: true,
            },
            ..RoomLimits::default()
        };
        let (mut a, mut b, mut rng_a, mut rng_b) =
            connect_pair_with_limits(limits, RoomLimits::default(), 1_000);
        assert_eq!(a.recommended_tick_ms(), 50);

        // In shaping mode, SendJson must NOT emit immediately off-grid.
        let immediate = a.handle_input(
            1_050,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "shaped": 1 }),
            },
        );
        assert!(immediate.is_empty());

        // Still before slot deadline (1_500): nothing leaves.
        assert!(a
            .handle_input(1_400, &mut rng_a, RoomInput::TimerTick)
            .is_empty());

        // Slot fires at 1_500: real frame replaces chaff (exactly 1 wire frame).
        let slot = a.handle_input(1_500, &mut rng_a, RoomInput::TimerTick);
        let wires: Vec<String> = slot
            .into_iter()
            .filter_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .collect();
        assert_eq!(wires.len(), 1);
        let out = b.handle_input(
            1_510,
            &mut rng_b,
            RoomInput::WsSignal {
                from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                payload: wires[0].clone(),
            },
        );
        assert!(out.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { payload, .. } if payload == &json!({ "shaped": 1 })
        )));

        // Open DC and verify chaff frames never exceed the 12,288B bucket (so base64 ct fits).
        a.handle_input(
            1_520,
            &mut rng_a,
            RoomInput::DcOpen {
                peer_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
        );
        let mut t = 2_000u64;
        for _ in 0..30 {
            let cmds = a.handle_input(t, &mut rng_a, RoomInput::TimerTick);
            for c in cmds {
                if let RoomCommand::SendDcText { text, .. } = c {
                    let v: Value = serde_json::from_str(&text).unwrap();
                    let ct_len = STANDARD.decode(v["ct"].as_str().unwrap()).unwrap().len();
                    assert!(ct_len <= MAX_DC_CHAFF_BUCKET + 16);
                }
            }
            t += 600;
        }
        // Long interval scales tick cadence up to 1000ms.
        let slow_cfg = NamespaceConfig::new("cover-slow/v1").unwrap();
        let slow_sec = RoomSecret::from_bytes(vec![0x54u8; 32]).unwrap();
        let slow = RoomEngine::new(
            slow_cfg,
            slow_sec,
            "dddddddddddddddddddddddddddddddd".to_string(),
            None,
            IpPrivacy::WsOnly,
            false,
            RoomLimits {
                cover_traffic: CoverTrafficConfig {
                    enabled: true,
                    interval_ms: 300_000,
                    ..CoverTrafficConfig::default()
                },
                ..RoomLimits::default()
            },
            1_000,
            &mut rng_a,
        )
        .unwrap();
        assert_eq!(slow.recommended_tick_ms(), 1_000);
    }

    #[test]
    fn shaped_mode_delivers_100kb_json_and_binary_without_rechunking_and_pins_targets() {
        let limits = RoomLimits {
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 100,
                jitter_ms: 0,
                min_pad_bytes: 16_384,
                max_pad_bytes: 16_384,
                max_bytes_per_sec: 1_048_576,
                suppress_when_active: false,
                shape_real_traffic: true,
            },
            ..RoomLimits::default()
        };
        let (mut a, mut b, mut rng_a, mut rng_b) =
            connect_pair_with_limits(limits, RoomLimits::default(), 1_000);

        // 1) 100 KB JSON over /ws relay in shaped mode.
        let big_str = "z".repeat(100_000);
        let send_cmds = a.handle_input(
            1_010,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "big": big_str }),
            },
        );
        assert!(send_cmds.is_empty());
        let mut got_json = false;
        let mut t = 1_100u64;
        for _ in 0..40 {
            let cmds = a.handle_input(t, &mut rng_a, RoomInput::TimerTick);
            let wires: Vec<String> = cmds
                .into_iter()
                .filter_map(|c| match c {
                    RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                    _ => None,
                })
                .collect();
            assert!(wires.len() <= 1, "at most 1 frame per slot");
            for w in wires {
                let out = b.handle_input(
                    t + 1,
                    &mut rng_b,
                    RoomInput::WsSignal {
                        from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                        payload: w,
                    },
                );
                for ev in out {
                    match ev {
                        RoomCommand::EmitMessage { payload, .. } => {
                            assert_eq!(payload["big"].as_str().unwrap().len(), 100_000);
                            got_json = true;
                        }
                        RoomCommand::EmitAssemblyDropped { reason, .. } => {
                            panic!("unexpected assembly drop: {reason:?}");
                        }
                        _ => {}
                    }
                }
            }
            if got_json {
                break;
            }
            t += 150;
        }
        assert!(got_json, "100 KB shaped JSON was not delivered");

        // 2) 100 KB binary over open DataChannel in shaped mode (also verifies min_pad=16384 -> 12288 fallback).
        a.handle_input(
            t + 5,
            &mut rng_a,
            RoomInput::DcOpen {
                peer_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
        );
        let big_bin: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        let bin_cmds = a.handle_input(
            t + 10,
            &mut rng_a,
            RoomInput::SendBinary {
                data: big_bin.clone(),
            },
        );
        assert!(bin_cmds.is_empty());
        let mut got_bin = false;
        let mut saw_chaff_after = false;
        t += 200;
        for _ in 0..45 {
            let cmds = a.handle_input(t, &mut rng_a, RoomInput::TimerTick);
            let dc_texts: Vec<String> = cmds
                .into_iter()
                .filter_map(|c| match c {
                    RoomCommand::SendDcText { text, .. } => Some(text),
                    _ => None,
                })
                .collect();
            assert!(dc_texts.len() <= 1, "at most 1 frame per slot");
            for txt in dc_texts {
                let v: Value = serde_json::from_str(&txt).unwrap();
                let ct_len = STANDARD.decode(v["ct"].as_str().unwrap()).unwrap().len();
                if got_bin {
                    assert_eq!(ct_len, MAX_DC_CHAFF_BUCKET + 16, "DC chaff fallback must be 12,288B");
                    saw_chaff_after = true;
                } else {
                    assert!(ct_len <= MAX_DC_CHAFF_BUCKET + 16);
                }
                let out = b.handle_input(
                    t + 1,
                    &mut rng_b,
                    RoomInput::DcText {
                        from: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                        text: txt,
                    },
                );
                for ev in out {
                    match ev {
                        RoomCommand::EmitBinary { data, .. } => {
                            assert_eq!(data, big_bin);
                            got_bin = true;
                        }
                        RoomCommand::EmitAssemblyDropped { reason, .. } => {
                            panic!("unexpected assembly drop: {reason:?}");
                        }
                        _ => {}
                    }
                }
            }
            if got_bin && saw_chaff_after {
                break;
            }
            t += 150;
        }
        assert!(got_bin, "100 KB shaped binary over DC was not delivered");
        assert!(saw_chaff_after, "expected 12,288B chaff fallback on DC");

        // 3) Queue overflow emits explicit EmitAssemblyDropped (ByteLimitExceeded).
        let mut overflow_seen = false;
        for i in 0..70 {
            let cs = a.handle_input(
                t + i,
                &mut rng_a,
                RoomInput::SendJson {
                    payload: json!({ "n": i }),
                },
            );
            if cs.iter().any(|c| {
                matches!(
                    c,
                    RoomCommand::EmitAssemblyDropped { reason: DropReason::ByteLimitExceeded, .. }
                )
            }) {
                overflow_seen = true;
            }
        }
        assert!(overflow_seen, "expected overflow signal when shaped queue fills");

        // 4) Unfinishable multi-chunk message at slow interval emits Expired.
        let slow_limits = RoomLimits {
            max_assembly_age_ms: 500,
            cover_traffic: CoverTrafficConfig {
                enabled: true,
                schedule: CoverSchedule::Steady,
                interval_ms: 200,
                jitter_ms: 0,
                min_pad_bytes: 256,
                max_pad_bytes: 512,
                max_bytes_per_sec: 1_048_576,
                suppress_when_active: false,
                shape_real_traffic: true,
            },
            ..RoomLimits::default()
        };
        let (mut s_a, _s_b, mut sr_a, _sr_b) =
            connect_pair_with_limits(slow_limits, RoomLimits::default(), 1_000);
        s_a.handle_input(
            1_010,
            &mut sr_a,
            RoomInput::SendBinary {
                data: vec![9u8; 40_000],
            },
        );
        let dropped = s_a.handle_input(1_200, &mut sr_a, RoomInput::TimerTick);
        assert!(dropped.iter().any(|c| matches!(
            c,
            RoomCommand::EmitAssemblyDropped { reason: DropReason::Expired, .. }
        )));
        // Slot still emits a cover chaff frame instead of leaving an empty gap.
        assert!(dropped.iter().any(|c| matches!(
            c,
            RoomCommand::SendWsSignal { .. }
        )));

        // Small binary (< 16 KB) on open DC in shaped mode MUST go out as SendDcText, never SendDcBinary.
        s_a.handle_input(
            1_210,
            &mut sr_a,
            RoomInput::DcOpen {
                peer_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
        );
        s_a.handle_input(
            1_220,
            &mut sr_a,
            RoomInput::SendBinary {
                data: vec![7u8; 4_000],
            },
        );
        let dc_bin_slot = s_a.handle_input(1_600, &mut sr_a, RoomInput::TimerTick);
        assert!(dc_bin_slot.iter().any(|c| matches!(c, RoomCommand::SendDcText { .. })));
        assert!(!dc_bin_slot.iter().any(|c| matches!(c, RoomCommand::SendDcBinary { .. })));
    }

    #[test]
    fn key_rotation_over_dc_buffers_unknown_epoch_and_recovers_via_key_req() {
        let pid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let pid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let limits = RoomLimits {
            skey_rotate_frames: 2,
            ..RoomLimits::default()
        };
        let (mut a, mut b, mut rng_a, mut rng_b) =
            connect_pair_with_limits(limits.clone(), limits, 1_000);

        // Open DC on both sides.
        a.handle_input(1_010, &mut rng_a, RoomInput::DcOpen { peer_id: pid_b.clone() });
        b.handle_input(1_010, &mut rng_b, RoomInput::DcOpen { peer_id: pid_a.clone() });

        // Case 1: dskey dual-path delivery (SendDcText carries dskey ahead of SendDcBinary)
        // succeeds across 5 rotations (10 frames) even when WS signals are completely dropped!
        let mut received_bins = Vec::new();
        for i in 0..10u8 {
            let payload = vec![i; 16];
            let cmds = a.send_binary_to(1_020 + u64::from(i), &mut rng_a, &pid_b, &payload).unwrap();
            for cmd in cmds {
                match cmd {
                    RoomCommand::SendDcText { to, text } if to == pid_b => {
                        for ev in b.handle_input(
                            1_021 + u64::from(i),
                            &mut rng_b,
                            RoomInput::DcText { from: pid_a.clone(), text },
                        ) {
                            if let RoomCommand::EmitBinary { data, .. } = ev {
                                received_bins.push(data);
                            }
                        }
                    }
                    RoomCommand::SendDcBinary { to, data } if to == pid_b => {
                        for ev in b.handle_input(
                            1_021 + u64::from(i),
                            &mut rng_b,
                            RoomInput::DcBinary { from: pid_a.clone(), data },
                        ) {
                            if let RoomCommand::EmitBinary { data, .. } = ev {
                                received_bins.push(data);
                            }
                        }
                    }
                    // Intentionally drop all WS signals!
                    RoomCommand::SendWsSignal { .. } => {}
                    _ => {}
                }
            }
        }
        assert_eq!(received_bins.len(), 10);
        for (i, d) in received_bins.iter().enumerate() {
            assert_eq!(d, &vec![i as u8; 16]);
        }
        assert!(b.peers[&pid_a].inbound_dskey.is_some());

        // Case 2: Withhold BOTH DC and WS rotated dskey while B already has an older inbound_dskey.
        // Frames 10, 11 (epoch N+1) and 12 (epoch N+2) arrive at B before their keys!
        let mut withheld_keys: Vec<String> = Vec::new();
        let mut key_req_wires: Vec<String> = Vec::new();
        let mut early_events = Vec::new();
        for (step, val) in [(0u64, 0xA1u8), (1, 0xA2), (2, 0xA3)] {
            let cmds = if step == 2 {
                a.send_json_to(3_000 + step * 10, &mut rng_a, &pid_b, json!({ "v": val })).unwrap()
            } else {
                a.send_binary_to(3_000 + step * 10, &mut rng_a, &pid_b, &vec![val; 12]).unwrap()
            };
            for cmd in cmds {
                match cmd {
                    RoomCommand::SendDcText { to, text } if to == pid_b => {
                        let env = JsonEnvelope::from_json_str(&text).unwrap();
                        if env.cn.is_some() {
                            withheld_keys.push(text);
                        } else {
                            for ev in b.handle_input(
                                3_005 + step * 10,
                                &mut rng_b,
                                RoomInput::DcText { from: pid_a.clone(), text },
                            ) {
                                match ev {
                                    RoomCommand::SendWsSignal { payload, .. } => key_req_wires.push(payload),
                                    other => early_events.push(other),
                                }
                            }
                        }
                    }
                    RoomCommand::SendDcBinary { to, data } if to == pid_b => {
                        for ev in b.handle_input(
                            3_005 + step * 10,
                            &mut rng_b,
                            RoomInput::DcBinary { from: pid_a.clone(), data },
                        ) {
                            match ev {
                                RoomCommand::SendWsSignal { payload, .. } => key_req_wires.push(payload),
                                other => early_events.push(other),
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        assert!(!withheld_keys.is_empty(), "expected rotated dskey control frame");
        assert!(!key_req_wires.is_empty(), "expected key_req for unknown epoch");
        assert!(!early_events.iter().any(|c| matches!(
            c,
            RoomCommand::EmitBinary { .. } | RoomCommand::EmitMessage { .. }
        )));

        // Deliver withheld keys; all 3 buffered frames must drain and decrypt!
        let mut drained_bins = Vec::new();
        let mut drained_msgs = Vec::new();
        for (i, k) in withheld_keys.into_iter().enumerate() {
            for ev in b.handle_input(
                3_100 + i as u64,
                &mut rng_b,
                RoomInput::WsSignal { from: pid_a.clone(), payload: k },
            ) {
                match ev {
                    RoomCommand::EmitBinary { data, .. } => drained_bins.push(data),
                    RoomCommand::EmitMessage { payload, .. } => drained_msgs.push(payload),
                    _ => {}
                }
            }
        }
        assert_eq!(drained_bins, vec![vec![0xA1u8; 12], vec![0xA2u8; 12]]);
        assert_eq!(drained_msgs, vec![json!({ "v": 0xA3u8 })]);

        // Case 3: Tampered frame on a KNOWN epoch must NOT be buffered and must NOT emit key_req.
        let mut known_ep_frame = vec![PREFIX_BINARY_DIRECT];
        let known_ep = b.peers[&pid_a].inbound_dskey.as_ref().unwrap().epoch();
        known_ep_frame.extend_from_slice(&known_ep);
        known_ep_frame.extend_from_slice(&99u64.to_be_bytes());
        known_ep_frame.extend_from_slice(&vec![0xEEu8; 280]);
        let before_pending = b.peers[&pid_a].pending_direct_inbound.len();
        let bad_cmds = b.handle_input(
            5_000,
            &mut rng_b,
            RoomInput::DcBinary { from: pid_a.clone(), data: known_ep_frame },
        );
        assert!(bad_cmds.is_empty());
        assert_eq!(b.peers[&pid_a].pending_direct_inbound.len(), before_pending);

        // Case 4: Dropped skey over WS-only relay is recovered via key_req!
        a.handle_input(5_010, &mut rng_a, RoomInput::DcClosed { peer_id: pid_b.clone() });
        b.handle_input(5_010, &mut rng_b, RoomInput::DcClosed { peer_id: pid_a.clone() });
        // Trigger skey rotation (skey_rotate_frames = 2) and drop the rotated skey!
        let _ = a.handle_input(5_020, &mut rng_a, RoomInput::SendJson { payload: json!({"g": 1}) });
        let _ = a.handle_input(5_021, &mut rng_a, RoomInput::SendJson { payload: json!({"g": 2}) });
        let rot_cmds = a.handle_input(5_022, &mut rng_a, RoomInput::SendJson { payload: json!({"g": 3}) });
        let mut g3_data_wire = None;
        for c in rot_cmds {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                if to == pid_b {
                    let env = JsonEnvelope::from_json_str(&payload).unwrap();
                    if env.cn.is_none() {
                        g3_data_wire = Some(payload);
                    }
                }
            }
        }
        let g3_wire = g3_data_wire.expect("expected rotated skey data frame");
        let b_req_cmds = b.handle_input(
            6_000,
            &mut rng_b,
            RoomInput::WsSignal { from: pid_a.clone(), payload: g3_wire },
        );
        let req_wire = b_req_cmds
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { to, payload } if to == pid_a => Some(payload),
                _ => None,
            })
            .expect("expected key_req from B");
        let a_res_cmds = a.handle_input(
            6_010,
            &mut rng_a,
            RoomInput::WsSignal { from: pid_b.clone(), payload: req_wire },
        );
        for c in a_res_cmds {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                if to == pid_b {
                    let _ = b.handle_input(
                        6_020,
                        &mut rng_b,
                        RoomInput::WsSignal { from: pid_a.clone(), payload },
                    );
                }
            }
        }
        // Ratcheted forward secrecy preserves counter=1; subsequent frame g:4 recovers immediately!
        let g4_cmds = a.handle_input(6_030, &mut rng_a, RoomInput::SendJson { payload: json!({"g": 4}) });
        let mut recovered = Vec::new();
        for c in g4_cmds {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                if to == pid_b {
                    for ev in b.handle_input(
                        6_040,
                        &mut rng_b,
                        RoomInput::WsSignal { from: pid_a.clone(), payload },
                    ) {
                        if let RoomCommand::EmitMessage { payload, .. } = ev {
                            recovered.push(payload);
                        }
                    }
                }
            }
        }
        assert_eq!(recovered, vec![json!({"g": 4})]);
    }

    #[test]
    fn dual_path_out_of_order_dskey_and_purge_prior_floor() {
        let pid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let pid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let limits = RoomLimits {
            skey_rotate_frames: 2,
            ..RoomLimits::default()
        };
        let (mut a, mut b, mut rng_a, mut rng_b) =
            connect_pair_with_limits(limits.clone(), limits, 1_000);
        a.handle_input(1_010, &mut rng_a, RoomInput::DcOpen { peer_id: pid_b.clone() });
        b.handle_input(1_010, &mut rng_b, RoomInput::DcOpen { peer_id: pid_a.clone() });

        // Capture 8 frames across 4 dskey generations (2 frames per gen).
        let mut ws_keys = Vec::new();
        let mut dc_stream = Vec::new();
        for i in 0..8u8 {
            let cmds = a.send_binary_to(1_020 + u64::from(i), &mut rng_a, &pid_b, &[i; 10]).unwrap();
            for c in cmds {
                match c {
                    RoomCommand::SendWsSignal { to, payload } if to == pid_b => ws_keys.push(payload),
                    RoomCommand::SendDcText { to, text } if to == pid_b => dc_stream.push((true, text, Vec::new())),
                    RoomCommand::SendDcBinary { to, data } if to == pid_b => dc_stream.push((false, String::new(), data)),
                    _ => {}
                }
            }
        }
        assert_eq!(ws_keys.len(), 4);
        // Simulate WS overtaking DC: deliver gen=2 (idx 1) and gen=4 (idx 3) first over WS.
        let _ = b.handle_input(1_050, &mut rng_b, RoomInput::WsSignal { from: pid_a.clone(), payload: ws_keys[1].clone() });
        let _ = b.handle_input(1_051, &mut rng_b, RoomInput::WsSignal { from: pid_a.clone(), payload: ws_keys[3].clone() });
        // Now replay full DC stream (gen=1,2,3,4 keys + 8 binary frames) — all 8/8 must decrypt in order!
        let mut got = Vec::new();
        for (idx, (is_txt, txt, bin)) in dc_stream.into_iter().enumerate() {
            let inp = if is_txt {
                RoomInput::DcText { from: pid_a.clone(), text: txt }
            } else {
                RoomInput::DcBinary { from: pid_a.clone(), data: bin }
            };
            for ev in b.handle_input(1_060 + idx as u64, &mut rng_b, inp) {
                if let RoomCommand::EmitBinary { data, .. } = ev {
                    got.push(data[0]);
                }
            }
        }
        assert_eq!(got, (0..8u8).collect::<Vec<_>>());

        // Case 2: purge_prior = true wipes prior_ratchets and rejects late pre-purge skey & data.
        let _ = a.handle_input(2_000, &mut rng_a, RoomInput::DcClosed { peer_id: pid_b.clone() });
        let _ = b.handle_input(2_000, &mut rng_b, RoomInput::DcClosed { peer_id: pid_a.clone() });
        let mut skeys_pre = Vec::new();
        let mut pre_data = Vec::new();
        for i in 0..4u8 {
            let cmds = a.handle_input(2_010 + u64::from(i), &mut rng_a, RoomInput::SendJson { payload: json!({ "pre": i }) });
            for c in cmds {
                if let RoomCommand::SendWsSignal { to, payload } = c {
                    if to == pid_b {
                        let env = JsonEnvelope::from_json_str(&payload).unwrap();
                        if env.cn.is_some() { skeys_pre.push(payload); } else { pre_data.push(payload); }
                    }
                }
            }
        }
        // Trigger a purge_prior rotation on A (as done on eviction/revocation).
        let mut purge_cmds = Vec::new();
        a.rotate_skey_with_reason(2_050, &mut rng_a, true, &mut purge_cmds);
        let purge_skey = purge_cmds
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { to, payload } if to == pid_b => Some(payload),
                _ => None,
            })
            .expect("purge_prior skey");
        let _ = b.handle_input(2_060, &mut rng_b, RoomInput::WsSignal { from: pid_a.clone(), payload: purge_skey });
        // Late pre-purge skey and pre-purge data must all be rejected!
        for (i, w) in skeys_pre.into_iter().chain(pre_data.into_iter()).enumerate() {
            let evs = b.handle_input(2_070 + i as u64, &mut rng_b, RoomInput::WsSignal { from: pid_a.clone(), payload: w });
            assert!(!evs.iter().any(|e| matches!(e, RoomCommand::EmitMessage { .. })));
        }
    }

    #[test]
    fn dc_open_pushes_keys_and_earlier_counter_skey_backfills_frame0() {
        let make_verified_without_a_skey = || {
            let cfg = NamespaceConfig::new("cover-ns/v1").unwrap();
            let secret = RoomSecret::from_bytes(vec![0x51u8; 32]).unwrap();
            let mut rng_a = TestRng(101);
            let mut rng_b = TestRng(202);
            let pid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
            let pid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
            let mut a = RoomEngine::new(
                cfg.clone(),
                secret.clone(),
                pid_a.clone(),
                None,
                IpPrivacy::WsOnly,
                false,
                RoomLimits::default(),
                1_000,
                &mut rng_a,
            )
            .unwrap();
            let mut b = RoomEngine::new(
                cfg,
                secret,
                pid_b.clone(),
                None,
                IpPrivacy::WsOnly,
                false,
                RoomLimits::default(),
                1_000,
                &mut rng_b,
            )
            .unwrap();
            let hello_a = a
                .handle_input(
                    1_001,
                    &mut rng_a,
                    RoomInput::RosterUpdate { peers: vec![pid_b.clone()] },
                )
                .into_iter()
                .find_map(|c| match c {
                    RoomCommand::SendWsSignal { to, payload } if to == pid_b => Some(payload),
                    _ => None,
                })
                .expect("hello_a");
            let hello_b = b
                .handle_input(
                    1_001,
                    &mut rng_b,
                    RoomInput::RosterUpdate { peers: vec![pid_a.clone()] },
                )
                .into_iter()
                .find_map(|c| match c {
                    RoomCommand::SendWsSignal { to, payload } if to == pid_a => Some(payload),
                    _ => None,
                })
                .expect("hello_b");
            let _ = a.handle_input(
                1_002,
                &mut rng_a,
                RoomInput::WsSignal { from: pid_b.clone(), payload: hello_b },
            );
            // Deliver hello_a to b (so b verifies a), holding back a's skey(counter=0) WS message!
            let _ = b.handle_input(
                1_002,
                &mut rng_b,
                RoomInput::WsSignal { from: pid_a.clone(), payload: hello_a },
            );
            assert!(b.peers[&pid_a].verified && b.peers[&pid_a].inbound_skey.is_none());

            // DcOpen immediately pushes current skey(counter=0) over SendDcText only.
            let dc_open_cmds = a.handle_input(
                1_010,
                &mut rng_a,
                RoomInput::DcOpen { peer_id: pid_b.clone() },
            );
            let skey_0_dc = dc_open_cmds
                .iter()
                .find_map(|c| match c {
                    RoomCommand::SendDcText { to, text } if *to == pid_b => Some(text.clone()),
                    _ => None,
                })
                .expect("DcOpen must emit SendDcText carrying skey");
            assert!(
                !dc_open_cmds
                    .iter()
                    .any(|c| matches!(c, RoomCommand::SendWsSignal { .. })),
                "DcOpen key push must stay on DC only"
            );
            let _ = b.handle_input(
                1_010,
                &mut rng_b,
                RoomInput::DcOpen { peer_id: pid_a.clone() },
            );
            let frame0_dc = a
                .handle_input(
                    1_020,
                    &mut rng_a,
                    RoomInput::SendJson { payload: json!({ "n": 0 }) },
                )
                .into_iter()
                .find_map(|c| match c {
                    RoomCommand::SendDcText { to, text } if to == pid_b => Some(text),
                    _ => None,
                })
                .expect("frame 0 over DC");
            let ep_b64 = STANDARD.encode(a.outbound_skey.epoch());
            let mut req_cmds = Vec::new();
            a.handle_verified_key_control(
                &pid_b,
                json!({ "kind": "key_req", "epoch": ep_b64 }),
                1_025,
                &mut rng_a,
                &mut req_cmds,
            );
            let skey_1_dc = req_cmds
                .into_iter()
                .find_map(|c| match c {
                    RoomCommand::SendDcText { to, text } if to == pid_b => Some(text),
                    _ => None,
                })
                .expect("skey(counter=1) over DC");
            (b, rng_b, pid_a, skey_0_dc, frame0_dc, skey_1_dc)
        };

        // Order A: frame0 arrives BEFORE skey(1), then skey(0) arrives last.
        let (mut b, mut rng_b, pid_a, skey_0_dc, frame0_dc, skey_1_dc) =
            make_verified_without_a_skey();
        let ev_early = b.handle_input(
            1_030,
            &mut rng_b,
            RoomInput::DcText { from: pid_a.clone(), text: frame0_dc.clone() },
        );
        assert!(ev_early.iter().all(|e| !matches!(e, RoomCommand::EmitMessage { .. })));
        let ev_s1 = b.handle_input(
            1_031,
            &mut rng_b,
            RoomInput::DcText { from: pid_a.clone(), text: skey_1_dc },
        );
        assert!(ev_s1.iter().all(|e| !matches!(e, RoomCommand::EmitMessage { .. })));
        let ev_s0 = b.handle_input(
            1_032,
            &mut rng_b,
            RoomInput::WsSignal { from: pid_a.clone(), payload: skey_0_dc },
        );
        assert!(ev_s0.iter().any(|e| match e {
            RoomCommand::EmitMessage { payload, .. } => payload == &json!({ "n": 0 }),
            _ => false,
        }));
        // Replay of frame 0 must now be rejected.
        let ev_replay = b.handle_input(
            1_033,
            &mut rng_b,
            RoomInput::DcText { from: pid_a, text: frame0_dc },
        );
        assert!(ev_replay.iter().all(|e| !matches!(e, RoomCommand::EmitMessage { .. })));

        // Order B: skey(1) arrives first, then frame0 arrives, then skey(0) arrives last.
        let (mut b2, mut rng_b2, pid_a2, skey_0_2, frame0_2, skey_1_2) =
            make_verified_without_a_skey();
        let _ = b2.handle_input(
            1_030,
            &mut rng_b2,
            RoomInput::DcText { from: pid_a2.clone(), text: skey_1_2 },
        );
        let _ = b2.handle_input(
            1_031,
            &mut rng_b2,
            RoomInput::DcText { from: pid_a2.clone(), text: frame0_2 },
        );
        let evs2 = b2.handle_input(
            1_032,
            &mut rng_b2,
            RoomInput::WsSignal { from: pid_a2, payload: skey_0_2 },
        );
        assert!(evs2.iter().any(|e| match e {
            RoomCommand::EmitMessage { payload, .. } => payload == &json!({ "n": 0 }),
            _ => false,
        }));
    }

    fn deliver_ws(
        cmds: Vec<RoomCommand>,
        from_id: &str,
        target: &mut RoomEngine,
        now_ms: u64,
        rng: &mut dyn EntropySource,
    ) -> Vec<RoomCommand> {
        let mut out = Vec::new();
        for c in cmds {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                if to == target.self_peer_id {
                    out.extend(target.handle_input(
                        now_ms,
                        rng,
                        RoomInput::WsSignal {
                            from: from_id.to_string(),
                            payload,
                        },
                    ));
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn silent_reconnect_same_peer_id_resets_session_and_recovers_both_directions() {
        let cfg = NamespaceConfig::new("cover-ns/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x51u8; 32]).unwrap();
        let mut rng_a = TestRng(0x111);
        let mut rng_b = TestRng(0x222);
        let pid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let pid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let id_a_seed = [0x33u8; 32];
        let id_b_seed = [0x44u8; 32];
        let id_a1 = HybridIdentity::from_seed(&id_a_seed, &cfg);
        let id_b = HybridIdentity::from_seed(&id_b_seed, &cfg);

        let mut a1 = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(id_a1),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_a,
        )
        .unwrap();
        let mut b = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_b.clone(),
            Some(id_b),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_b,
        )
        .unwrap();

        let ca = a1.handle_input(
            1_000,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec![pid_b.clone()],
            },
        );
        let cb = b.handle_input(
            1_000,
            &mut rng_b,
            RoomInput::RosterUpdate {
                peers: vec![pid_a.clone()],
            },
        );
        let b_out1 = deliver_ws(ca, &pid_a, &mut b, 1_010, &mut rng_b);
        let a_out1 = deliver_ws(cb, &pid_b, &mut a1, 1_010, &mut rng_a);
        let _ = deliver_ws(b_out1, &pid_b, &mut a1, 1_020, &mut rng_a);
        let _ = deliver_ws(a_out1, &pid_a, &mut b, 1_020, &mut rng_b);
        assert!(b.verified_peers().contains(&pid_a));
        assert!(a1.verified_peers().contains(&pid_b));
        // Part A: Same-RoomEngine silent reconnect (A1 loses socket, sees empty roster then B again,
        // keeping the same rk with higher seq; B sees NO peer-left).
        let old_b_epoch_a1 = b.outbound_skey.epoch();
        let _ = a1.handle_input(
            1_500,
            &mut rng_a,
            RoomInput::RosterUpdate { peers: vec![] },
        );
        let a1_rejoin = a1.handle_input(
            1_510,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec![pid_b.clone()],
            },
        );
        let b_reset_a1 = deliver_ws(a1_rejoin, &pid_a, &mut b, 1_520, &mut rng_b);
        assert!(b_reset_a1
            .iter()
            .any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == &pid_a)));
        assert!(b_reset_a1
            .iter()
            .any(|c| matches!(c, RoomCommand::EmitPeerVerified { peer_id, .. } if peer_id == &pid_a)));
        assert_ne!(b.outbound_skey.epoch(), old_b_epoch_a1);
        let a1_after = deliver_ws(b_reset_a1, &pid_b, &mut a1, 1_530, &mut rng_a);
        assert!(a1.verified_peers().contains(&pid_b));
        let _ = deliver_ws(a1_after, &pid_a, &mut b, 1_540, &mut rng_b);

        let a1_msg = a1.handle_input(
            1_550,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "dir": "a1->b" }),
            },
        );
        let b_got_a1 = deliver_ws(a1_msg, &pid_a, &mut b, 1_560, &mut rng_b);
        assert!(b_got_a1.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload } if from == &pid_a && payload == &json!({ "dir": "a1->b" })
        )));
        let b_msg_a1 = b.handle_input(
            1_570,
            &mut rng_b,
            RoomInput::SendJson {
                payload: json!({ "dir": "b->a1" }),
            },
        );
        let a1_got_b = deliver_ws(b_msg_a1, &pid_b, &mut a1, 1_580, &mut rng_a);
        assert!(a1_got_b.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload } if from == &pid_b && payload == &json!({ "dir": "b->a1" })
        )));

        // Seed direct sender-key state (dskey) before fresh-RoomEngine reconnect.
        let _ = a1
            .send_binary_to(1_600, &mut rng_a, &pid_b, b"pre-reset-a1")
            .unwrap();
        let b_pre_dskey = b
            .send_binary_to(1_600, &mut rng_b, &pid_a, b"pre-reset-b")
            .unwrap();
        let _ = deliver_ws(b_pre_dskey, &pid_b, &mut a1, 1_610, &mut rng_a);

        // Part B: A silently loses its socket and reconnects with a fresh RoomEngine under the same peer_id and identity.
        // B receives NO peer-left from the relay (past REHELLO_COOLDOWN_MS from Part A).
        let old_b_epoch = b.outbound_skey.epoch();
        let id_a2 = HybridIdentity::from_seed(&id_a_seed, &cfg);
        let mut a2 = RoomEngine::new(
            cfg,
            secret,
            pid_a.clone(),
            Some(id_a2),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            3_000,
            &mut rng_a,
        )
        .unwrap();
        let a2_join = a2.handle_input(
            3_000,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec![pid_b.clone()],
            },
        );
        let b_reset_cmds = deliver_ws(a2_join, &pid_a, &mut b, 3_010, &mut rng_b);
        assert!(b_reset_cmds
            .iter()
            .any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == &pid_a)));
        assert!(b_reset_cmds
            .iter()
            .any(|c| matches!(c, RoomCommand::EmitPeerVerified { peer_id, .. } if peer_id == &pid_a)));
        // B must rotate outbound_skey with purge_prior on session reset.
        assert_ne!(b.outbound_skey.epoch(), old_b_epoch);

        // Drain B's hello reply + skey into A2, then A2's skey into B.
        let a2_after = deliver_ws(b_reset_cmds, &pid_b, &mut a2, 3_020, &mut rng_a);
        assert!(a2.verified_peers().contains(&pid_b));
        let _ = deliver_ws(a2_after, &pid_a, &mut b, 3_030, &mut rng_b);

        // Bidirectional messages must flow cleanly.
        let msg_ab = a2.handle_input(
            3_040,
            &mut rng_a,
            RoomInput::SendJson {
                payload: json!({ "dir": "a->b" }),
            },
        );
        let recv_b = deliver_ws(msg_ab, &pid_a, &mut b, 3_050, &mut rng_b);
        assert!(recv_b.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload } if from == &pid_a && payload == &json!({ "dir": "a->b" })
        )));

        let msg_ba = b.handle_input(
            3_060,
            &mut rng_b,
            RoomInput::SendJson {
                payload: json!({ "dir": "b->a" }),
            },
        );
        let recv_a = deliver_ws(msg_ba, &pid_b, &mut a2, 3_070, &mut rng_a);
        assert!(recv_a.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload } if from == &pid_b && payload == &json!({ "dir": "b->a" })
        )));

        // Direct binary (dskey) must also recover across silent reconnect (delivering control dskey + dc payload).
        let _ = a2.handle_input(
            3_080,
            &mut rng_a,
            RoomInput::DcOpen {
                peer_id: pid_b.clone(),
            },
        );
        let _ = b.handle_input(
            3_080,
            &mut rng_b,
            RoomInput::DcOpen {
                peer_id: pid_a.clone(),
            },
        );
        let d_ab = a2
            .send_binary_to(3_090, &mut rng_a, &pid_b, b"direct-a2->b")
            .unwrap();
        let mut b_dc_events = Vec::new();
        for c in d_ab {
            match c {
                RoomCommand::SendWsSignal { to, payload } if to == pid_b => {
                    b_dc_events.extend(b.handle_input(
                        3_100,
                        &mut rng_b,
                        RoomInput::WsSignal {
                            from: pid_a.clone(),
                            payload,
                        },
                    ));
                }
                RoomCommand::SendDcBinary { to, data } if to == pid_b => {
                    b_dc_events.extend(b.handle_input(
                        3_100,
                        &mut rng_b,
                        RoomInput::DcBinary {
                            from: pid_a.clone(),
                            data,
                        },
                    ));
                }
                _ => {}
            }
        }
        assert!(b_dc_events.iter().any(|c| matches!(
            c,
            RoomCommand::EmitBinary { from, data } if from == &pid_a && data == b"direct-a2->b"
        )));
    }

    #[test]
    fn silent_reconnect_rehello_rejects_replay_wrong_id_and_reply_flag() {
        let cfg = NamespaceConfig::new("cover-ns/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x61u8; 32]).unwrap();
        let mut rng_a = TestRng(0x311);
        let mut rng_b = TestRng(0x422);
        let pid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let pid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let pid_m = "cccccccccccccccccccccccccccccccc".to_string();
        let id_a_seed = [0x53u8; 32];
        let id_b_seed = [0x64u8; 32];
        let id_evil_seed = [0x75u8; 32];

        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(HybridIdentity::from_seed(&id_a_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_a,
        )
        .unwrap();
        let mut b = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_b.clone(),
            Some(HybridIdentity::from_seed(&id_b_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_b,
        )
        .unwrap();

        let ca_to_b = a.handle_input(
            1_000,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec![pid_b.clone(), pid_m.clone()],
            },
        );
        let cb_to_a = b.handle_input(
            1_000,
            &mut rng_b,
            RoomInput::RosterUpdate {
                peers: vec![pid_a.clone()],
            },
        );
        let mut a_hello_for_m = None;
        for c in &ca_to_b {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                if to == &pid_m {
                    a_hello_for_m = Some(payload.clone());
                }
            }
        }
        let b_out = deliver_ws(ca_to_b, &pid_a, &mut b, 1_010, &mut rng_b);
        let _ = deliver_ws(cb_to_a, &pid_b, &mut a, 1_010, &mut rng_a);
        let _ = deliver_ws(b_out, &pid_b, &mut a, 1_020, &mut rng_a);
        assert!(b.verified_peers().contains(&pid_a));

        // 1) Insider M decrypts A's hello addressed to M and re-wraps it to B in a fresh conn_nonce.
        let k_sig_a = derive_sig_key(&secret, &cfg, &pid_a).unwrap();
        let env_m = JsonEnvelope::from_json_str(&a_hello_for_m.unwrap()).unwrap();
        let mut replay_m = ReplayWindow::new();
        let val_m = open_control(&cfg, &b.room_id, &pid_a, &pid_m, &k_sig_a, &env_m, &mut replay_m, 16).unwrap();
        let mut evil_sealer = Sealer::from_rng(&mut rng_a);
        let forged_to_b = seal_control(
            &cfg,
            &b.room_id,
            &pid_a,
            &pid_b,
            &k_sig_a,
            &mut evil_sealer,
            &val_m.to_string(),
        )
        .unwrap()
        .to_json_string();
        let evs1 = b.handle_input(
            1_500,
            &mut rng_b,
            RoomInput::WsSignal {
                from: pid_a.clone(),
                payload: forged_to_b,
            },
        );
        assert!(evs1.iter().all(|c| !matches!(c, RoomCommand::EmitPeerLeft { .. })));

        // 2) Wrong identity (evil seed) trying to reset A on B must be rejected.
        let mut evil_a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(HybridIdentity::from_seed(&id_evil_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_600,
            &mut rng_a,
        )
        .unwrap();
        let evil_join = evil_a.handle_input(
            1_600,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec![pid_b.clone()],
            },
        );
        let evs2 = deliver_ws(evil_join, &pid_a, &mut b, 1_610, &mut rng_b);
        assert!(evs2.iter().all(|c| !matches!(c, RoomCommand::EmitPeerLeft { .. })));

        // 3) Anonymous hello trying to downgrade identity-bound verified peer A must be rejected.
        let mut anon_a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            None,
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_700,
            &mut rng_a,
        )
        .unwrap();
        let anon_join = anon_a.handle_input(
            1_700,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec![pid_b.clone()],
            },
        );
        let evs3 = deliver_ws(anon_join, &pid_a, &mut b, 1_710, &mut rng_b);
        assert!(evs3.iter().all(|c| !matches!(c, RoomCommand::EmitPeerLeft { .. })));

        // 4) Re-wrapped reply:true hello must never reset already-verified peer A.
        let mut reply_cmds = Vec::new();
        a.send_hello_to(&pid_b, true, 1_800, &mut rng_a, &mut reply_cmds);
        let evs4 = deliver_ws(reply_cmds, &pid_a, &mut b, 1_810, &mut rng_b);
        assert!(evs4.iter().all(|c| !matches!(c, RoomCommand::EmitPeerLeft { .. })));

        // 5) Re-wrapped fresh hello from same rk with stale seq (seq=1 <= max) must be rejected.
        let mut stale_obj: serde_json::Map<String, Value> = serde_json::Map::new();
        stale_obj.insert("kind".to_string(), json!("hello"));
        stale_obj.insert("rk".to_string(), json!(a.ephemeral_kem.public_b64url()));
        stale_obj.insert("seq".to_string(), json!(1));
        stale_obj.insert("reply".to_string(), json!(false));
        let assertion = a.self_assertion.as_ref().unwrap().clone();
        stale_obj.insert("id".to_string(), serde_json::to_value(&assertion).unwrap());
        let cn = *evil_sealer.conn_nonce();
        let hsig = a
            .identity
            .as_ref()
            .unwrap()
            .sign_hello_session(
                &cfg,
                &b.room_id,
                &pid_a,
                &pid_b,
                a.ephemeral_kem.public_bytes(),
                &cn,
                1,
                false,
                0,
                0,
                &mut rng_a,
            )
            .unwrap();
        stale_obj.insert("hsig".to_string(), serde_json::to_value(&hsig).unwrap());
        let stale_env = seal_control(
            &cfg,
            &b.room_id,
            &pid_a,
            &pid_b,
            &k_sig_a,
            &mut evil_sealer,
            &Value::Object(stale_obj).to_string(),
        )
        .unwrap()
        .to_json_string();
        let evs5 = b.handle_input(
            1_900,
            &mut rng_b,
            RoomInput::WsSignal {
                from: pid_a,
                payload: stale_env,
            },
        );
        assert!(evs5.iter().all(|c| !matches!(c, RoomCommand::EmitPeerLeft { .. })));
    }

    #[test]
    fn zombie_join_hello_req_recovers_handshake() {
        let cfg = NamespaceConfig::new("cover-ns/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x71u8; 32]).unwrap();
        let mut rng_a = TestRng(0x511);
        let mut rng_b = TestRng(0x622);
        let pid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let pid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(HybridIdentity::from_seed(&[0x72u8; 32], &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_a,
        )
        .unwrap();
        let id_b = HybridIdentity::from_seed(&[0x73u8; 32], &cfg);
        let mut b = RoomEngine::new(
            cfg,
            secret,
            pid_b.clone(),
            Some(id_b),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_b,
        )
        .unwrap();

        // A knows B and sends hello; B joins while A is temporarily dead, so B's initial hello is dropped.
        let ca = a.handle_input(
            1_000,
            &mut rng_a,
            RoomInput::RosterUpdate {
                peers: vec![pid_b.clone()],
            },
        );
        let _cb_dropped = b.handle_input(
            1_000,
            &mut rng_b,
            RoomInput::RosterUpdate {
                peers: vec![pid_a.clone()],
            },
        );
        let b_out = deliver_ws(ca, &pid_a, &mut b, 1_010, &mut rng_b);
        assert!(b.verified_peers().contains(&pid_a));
        assert!(!a.verified_peers().contains(&pid_b));
        // Drop B's skey so A is still unverified after 2s, then TimerTick on A triggers retry + hello_req.
        let _ = b_out;
        let a_tick = a.handle_input(3_500, &mut rng_a, RoomInput::TimerTick);
        let b_reply = deliver_ws(a_tick, &pid_a, &mut b, 3_510, &mut rng_b);
        let a_after = deliver_ws(b_reply, &pid_b, &mut a, 3_520, &mut rng_a);
        assert!(a.verified_peers().contains(&pid_b));
        let _ = deliver_ws(a_after, &pid_a, &mut b, 3_530, &mut rng_b);

        let msg_ba = b.handle_input(
            3_600,
            &mut rng_b,
            RoomInput::SendJson {
                payload: json!({ "ok": "zombie-recovered" }),
            },
        );
        let recv_a = deliver_ws(msg_ba, &pid_b, &mut a, 3_610, &mut rng_a);
        assert!(recv_a.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload } if from == &pid_b && payload == &json!({ "ok": "zombie-recovered" })
        )));
    }

    #[test]
    fn rehello_reply_with_new_rk_recovers_and_unsigned_seq_does_not_poison() {
        let cfg = NamespaceConfig::new("cover-ns/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x63u8; 32]).unwrap();
        let mut rng_a = TestRng(0x511);
        let mut rng_b = TestRng(0x622);
        let mut rng_a2 = TestRng(0x733);
        let pid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let pid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let id_a_seed = [0x81u8; 32];
        let id_b_seed = [0x82u8; 32];

        let mut a = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(HybridIdentity::from_seed(&id_a_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_a,
        )
        .unwrap();
        let mut b = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_b.clone(),
            Some(HybridIdentity::from_seed(&id_b_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_b,
        )
        .unwrap();

        let ca = a.handle_input(1_000, &mut rng_a, RoomInput::RosterUpdate { peers: vec![pid_b.clone()] });
        let cb = b.handle_input(1_000, &mut rng_b, RoomInput::RosterUpdate { peers: vec![pid_a.clone()] });
        let b_out = deliver_ws(ca, &pid_a, &mut b, 1_010, &mut rng_b);
        let a_out = deliver_ws(cb, &pid_b, &mut a, 1_010, &mut rng_a);
        let _ = deliver_ws(b_out, &pid_b, &mut a, 1_020, &mut rng_a);
        let _ = deliver_ws(a_out, &pid_a, &mut b, 1_020, &mut rng_b);
        assert!(b.verified_peers().contains(&pid_a));

        // 1) Unsigned hello with seq = u64::MAX must NOT poison max_hello_seq_for_rk.
        let mut a_unv = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(HybridIdentity::from_seed(&id_a_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_a2,
        )
        .unwrap();
        let mut b2 = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_b.clone(),
            Some(HybridIdentity::from_seed(&id_b_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_b,
        )
        .unwrap();
        b2.handle_input(1_000, &mut rng_b, RoomInput::RosterUpdate { peers: vec![pid_a.clone()] });
        let a_unsigned = a_unv.handle_input(1_000, &mut rng_a2, RoomInput::RosterUpdate { peers: vec![pid_b.clone()] });
        let k_sig_a = derive_sig_key(&secret, &cfg, &pid_a).unwrap();
        let mut poisoned_cmds = Vec::new();
        for c in a_unsigned {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                let env = JsonEnvelope::from_json_str(&payload).unwrap();
                let mut rw = ReplayWindow::new();
                if let Some(mut v) = open_control(&cfg, &b2.room_id, &pid_a, &to, &k_sig_a, &env, &mut rw, 16) {
                    if v.get("kind").and_then(Value::as_str) == Some("hello") {
                        v["seq"] = json!(u64::MAX);
                        if let Some(obj) = v.as_object_mut() {
                            obj.remove("hsig");
                        }
                        let mut sealer = Sealer::new([0x33u8; 4]);
                        let sealed = seal_control(&cfg, &b2.room_id, &pid_a, &to, &k_sig_a, &mut sealer, &v.to_string()).unwrap();
                        poisoned_cmds.push(RoomCommand::SendWsSignal { to, payload: sealed.to_json_string() });
                    }
                }
            }
        }
        assert!(!poisoned_cmds.is_empty());
        let _ = deliver_ws(poisoned_cmds, &pid_a, &mut b2, 2_510, &mut rng_b);
        assert!(b2.peers.get(&pid_a).is_some_and(|p| p.verified && p.max_hello_seq_for_rk < u64::MAX));

        // 2) Fresh engine A2 (new rk, same peer_id + identity) loses its reply:false hello,
        //    so B only receives A2's reply:true retry hello with the new rk.
        let mut a2 = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(HybridIdentity::from_seed(&id_a_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            3_000,
            &mut rng_a2,
        )
        .unwrap();
        let _dropped_initial = a2.handle_input(
            3_000,
            &mut rng_a2,
            RoomInput::RosterUpdate { peers: vec![pid_b.clone()] },
        );
        let a2_retry = a2.handle_input(5_500, &mut rng_a2, RoomInput::TimerTick);
        // Keep only the retry hello (reply:true), drop any hello_req so we test the reply:true path directly.
        let mut reply_hellos = Vec::new();
        for c in a2_retry {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                let env = JsonEnvelope::from_json_str(&payload).unwrap();
                let mut rw = ReplayWindow::new();
                if let Some(v) = open_control(&cfg, &b.room_id, &pid_a, &to, &k_sig_a, &env, &mut rw, 16) {
                    if v.get("kind").and_then(Value::as_str) == Some("hello")
                        && v.get("reply").and_then(Value::as_bool) == Some(true)
                    {
                        reply_hellos.push(RoomCommand::SendWsSignal { to, payload });
                    }
                }
            }
        }
        assert!(!reply_hellos.is_empty());
        let b_after = deliver_ws(reply_hellos, &pid_a, &mut b, 5_510, &mut rng_b);
        assert!(b_after.iter().any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == &pid_a)));
        assert!(b_after.iter().any(|c| matches!(c, RoomCommand::EmitPeerVerified { peer_id, .. } if peer_id == &pid_a)));
        let _ = deliver_ws(b_after, &pid_b, &mut a2, 5_520, &mut rng_a2);

        let ba = b.handle_input(5_600, &mut rng_b, RoomInput::SendJson { payload: json!({ "ok": "reply-rk-reset" }) });
        let recv_a2 = deliver_ws(ba, &pid_b, &mut a2, 5_610, &mut rng_a2);
        assert!(recv_a2.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload } if from == &pid_b && payload == &json!({ "ok": "reply-rk-reset" })
        )));
    }

    #[test]
    fn hello_req_with_stale_rk_forces_rehello_and_syncs_floor_both_directions() {
        let cfg = NamespaceConfig::new("cover-ns/v1").unwrap();
        let secret = RoomSecret::from_bytes(vec![0x64u8; 32]).unwrap();
        let mut rng_a = TestRng(0x711);
        let mut rng_b = TestRng(0x822);
        let mut rng_a2 = TestRng(0x933);
        let pid_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let pid_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
        let id_a_seed = [0x91u8; 32];
        let id_b_seed = [0x92u8; 32];

        let mut a1 = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(HybridIdentity::from_seed(&id_a_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_a,
        )
        .unwrap();
        let mut b = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_b.clone(),
            Some(HybridIdentity::from_seed(&id_b_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            1_000,
            &mut rng_b,
        )
        .unwrap();

        let ca = a1.handle_input(1_000, &mut rng_a, RoomInput::RosterUpdate { peers: vec![pid_b.clone()] });
        let cb = b.handle_input(1_000, &mut rng_b, RoomInput::RosterUpdate { peers: vec![pid_a.clone()] });
        let b_out = deliver_ws(ca, &pid_a, &mut b, 1_010, &mut rng_b);
        let a_out = deliver_ws(cb, &pid_b, &mut a1, 1_010, &mut rng_a);
        let _ = deliver_ws(b_out, &pid_b, &mut a1, 1_020, &mut rng_a);
        let _ = deliver_ws(a_out, &pid_a, &mut b, 1_020, &mut rng_b);
        assert!(b.verified_peers().contains(&pid_a));

        // Advance A1's skey generation so B holds a non-zero min_skey_gen floor.
        for g in 0..3 {
            let rot = a1.handle_input(1_100 + g * 10, &mut rng_a, RoomInput::SendJson { payload: json!({ "n": g }) });
            let _ = deliver_ws(rot, &pid_a, &mut b, 1_105 + g * 10, &mut rng_b);
        }

        // Fresh A2 (same peer_id + identity, new rk2) loses its initial hello(reply:false).
        let mut a2 = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            pid_a.clone(),
            Some(HybridIdentity::from_seed(&id_a_seed, &cfg)),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            2_500,
            &mut rng_a2,
        )
        .unwrap();
        let _dropped = a2.handle_input(2_500, &mut rng_a2, RoomInput::RosterUpdate { peers: vec![pid_b.clone()] });

        // B sends a control frame (skey rotation) to A2 before A2's 2s retry tick -> A2 sends hello + hello_req(rk_h=rk2).
        let mut b_skey = Vec::new();
        b.rotate_skey_with_reason(2_600, &mut rng_b, false, &mut b_skey);
        let a2_req = deliver_ws(b_skey, &pid_b, &mut a2, 2_610, &mut rng_a2);
        // Simulate B receiving hello_req ONLY (drop A2's bundled hello first).
        let k_sig_a = derive_sig_key(&secret, &cfg, &pid_a).unwrap();
        let mut only_req = Vec::new();
        for c in &a2_req {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                let env = JsonEnvelope::from_json_str(payload).unwrap();
                let mut rw = ReplayWindow::new();
                if let Some(v) = open_control(&cfg, &b.room_id, &pid_a, to, &k_sig_a, &env, &mut rw, 16) {
                    if v.get("kind").and_then(Value::as_str) == Some("hello_req") {
                        only_req.push(c.clone());
                    }
                }
            }
        }
        assert!(!only_req.is_empty());
        let b_resp = deliver_ws(only_req, &pid_a, &mut b, 2_620, &mut rng_b);
        let a2_after_req = deliver_ws(b_resp, &pid_b, &mut a2, 2_630, &mut rng_a2);
        // A2 must NOT have prematurely verified B on the mismatched rk_h!
        assert!(!a2.verified_peers().contains(&pid_b));
        let _ = a2_after_req;

        // Now A2's retry tick fires after cooldown; both sides converge with rk2 and post-reset floor.
        let a2_retry = a2.handle_input(5_000, &mut rng_a2, RoomInput::TimerTick);
        let b_after = deliver_ws(a2_retry, &pid_a, &mut b, 5_010, &mut rng_b);
        let a2_final = deliver_ws(b_after, &pid_b, &mut a2, 5_020, &mut rng_a2);
        let _ = deliver_ws(a2_final, &pid_a, &mut b, 5_030, &mut rng_b);
        assert!(b.verified_peers().contains(&pid_a));
        assert!(a2.verified_peers().contains(&pid_b));

        // Verify BOTH B -> A2 AND A2 -> B decrypt cleanly (including post-reset skey floor).
        let ba = b.handle_input(5_100, &mut rng_b, RoomInput::SendJson { payload: json!({ "dir": "b->a2" }) });
        let recv_a2 = deliver_ws(ba, &pid_b, &mut a2, 5_110, &mut rng_a2);
        assert!(recv_a2.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload } if from == &pid_b && payload == &json!({ "dir": "b->a2" })
        )));
        let ab = a2.handle_input(5_120, &mut rng_a2, RoomInput::SendJson { payload: json!({ "dir": "a2->b" }) });
        let recv_b = deliver_ws(ab, &pid_a, &mut b, 5_130, &mut rng_b);
        assert!(recv_b.iter().any(|c| matches!(
            c,
            RoomCommand::EmitMessage { from, payload } if from == &pid_a && payload == &json!({ "dir": "a2->b" })
        )));

        // Forged undecryptable skey from an insider must NOT emit EmitPeerLeft on either peer.
        let k_sig_b = derive_sig_key(&secret, &cfg, &pid_b).unwrap();
        let mut bad_sealer = Sealer::new([0x44u8; 4]);
        let forged_skey = json!({
            "kind": "skey",
            "gen": 999,
            "counter": 0,
            "purge_prior": false,
            "kem_ct": URL_SAFE_NO_PAD.encode([0xabu8; 32]),
            "wrapped_key": URL_SAFE_NO_PAD.encode([0xcdu8; 32]),
            "epoch": STANDARD.encode([1u8, 2, 3, 4]),
        });
        let forged_env = seal_control(&cfg, &b.room_id, &pid_b, &pid_a, &k_sig_b, &mut bad_sealer, &forged_skey.to_string()).unwrap();
        let a2_on_forged = deliver_ws(
            vec![RoomCommand::SendWsSignal { to: pid_a.clone(), payload: forged_env.to_json_string() }],
            &pid_b,
            &mut a2,
            6_500,
            &mut rng_a2,
        );
        assert!(!a2_on_forged.iter().any(|c| matches!(c, RoomCommand::EmitPeerLeft { .. })));
        let b_on_forged_reply = deliver_ws(a2_on_forged, &pid_a, &mut b, 6_510, &mut rng_b);
        assert!(!b_on_forged_reply.iter().any(|c| matches!(c, RoomCommand::EmitPeerLeft { .. })));
    }
}
