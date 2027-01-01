//! `AP2C` v1 local-first CRDT sync framing, zero-lock-in document traits,
//! a built-in `LwwMapCrdt`, and an async sync driver over `Room` and `MailboxClient`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, Mutex as AsyncMutex};

use crate::mailbox::MailboxClient;
use crate::room::{Room, RoomEvent};

pub const AP2C_MAGIC: [u8; 4] = [0x41, 0x50, 0x32, 0x43]; // "AP2C"
pub const AP2C_VERSION: u8 = 0x01;
const FLAG_HAS_TARGET_PEER: u8 = 0x01;
const MIN_HEADER_LEN: usize = 10;
const SEGMENT_HEADER_LEN: usize = 12;
const MAX_DOC_ID_BYTES: usize = 255;
pub const DEFAULT_MAX_INLINE_BYTES: usize = 45_056;
pub const DEFAULT_COMPACT_EVERY_UPDATES: usize = 32;
pub const DEFAULT_MAX_SNAPSHOT_SEGMENTS: usize = 16;
const DEFAULT_MAX_CONCURRENT_SNAPSHOTS: usize = 8;
const DEFAULT_SNAPSHOT_TTL_MS: u64 = 300_000;
const DEFAULT_MAX_SEEN_DIGESTS: usize = 4096;
const DEFAULT_MAX_PENDING_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_MAX_LWW_ENTRIES: usize = 16_384;
const DEFAULT_MAX_LWW_CLOCK_SKEW_MS: u64 = 86_400_000;
const DEFAULT_MAX_LWW_KEY_BYTES: usize = 1024;
const DEFAULT_MAX_LWW_ACTOR_BYTES: usize = 128;
const SYNC_STEP1_COOLDOWN_MS: u64 = 500;
const MAX_SEGMENTS_HARD: usize = u16::MAX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Ap2cEngine {
    Yjs = 0x01,
    Automerge = 0x02,
    Custom = 0x03,
}

impl Ap2cEngine {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Yjs),
            0x02 => Some(Self::Automerge),
            0x03 => Some(Self::Custom),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Ap2cKind {
    SyncStep1 = 0x01,
    SyncStep2 = 0x02,
    LiveUpdate = 0x03,
    Awareness = 0x04,
    MailboxDelta = 0x10,
    MailboxSnapshotInline = 0x11,
    MailboxSnapshotSegment = 0x12,
    MailboxSnapshotBlobRef = 0x13,
}

impl Ap2cKind {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::SyncStep1),
            0x02 => Some(Self::SyncStep2),
            0x03 => Some(Self::LiveUpdate),
            0x04 => Some(Self::Awareness),
            0x10 => Some(Self::MailboxDelta),
            0x11 => Some(Self::MailboxSnapshotInline),
            0x12 => Some(Self::MailboxSnapshotSegment),
            0x13 => Some(Self::MailboxSnapshotBlobRef),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Ap2cFrame {
    pub engine: Ap2cEngine,
    pub kind: Ap2cKind,
    pub doc_id: String,
    pub target_peer: Option<String>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for Ap2cFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ap2cFrame")
            .field("engine", &self.engine)
            .field("kind", &self.kind)
            .field("doc_id", &self.doc_id)
            .field("target_peer", &self.target_peer)
            .field("body_len", &self.body.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Ap2cSegment {
    pub snap_id: [u8; 8],
    pub seg_index: u16,
    pub seg_total: u16,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for Ap2cSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ap2cSegment")
            .field("seg_index", &self.seg_index)
            .field("seg_total", &self.seg_total)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// Content-addressed descriptor carried inside `0x13` frames for external blob offload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobDescriptor {
    pub v: u32,
    pub cid: String,
    pub key: String,
    pub size: u64,
    pub merkle_root: String,
    pub chunk_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl std::fmt::Debug for BlobDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobDescriptor")
            .field("v", &self.v)
            .field("cid", &self.cid)
            .field("key", &"<redacted>")
            .field("size", &self.size)
            .field("merkle_root", &self.merkle_root)
            .field("chunk_size", &self.chunk_size)
            .field("url", &self.url.as_ref().map(|_| "<present>"))
            .finish()
    }
}

fn validate_blob_url(raw: &str) -> bool {
    raw.len() <= 512 && ap2p_core::blob::validate_blob_url(raw)
}

fn validate_blob_descriptor(desc: &BlobDescriptor, max_bytes: u64) -> bool {
    if desc.v != 1
        || desc.cid.is_empty()
        || desc.cid.len() > 256
        || desc.key.is_empty()
        || desc.key.len() > 256
        || desc.merkle_root.is_empty()
        || desc.merkle_root.len() > 256
        || desc.size == 0
        || desc.size > max_bytes
        || desc.chunk_size == 0
        || desc.chunk_size > max_bytes
    {
        return false;
    }
    if let Some(ref u) = desc.url {
        if !validate_blob_url(u) {
            return false;
        }
    }
    true
}

fn verify_blob_bytes(desc: &BlobDescriptor, data: &[u8]) -> bool {
    if (data.len() as u64) != desc.size {
        return false;
    }
    let root = URL_SAFE_NO_PAD.encode(Sha256::digest(data));
    if root == desc.merkle_root {
        return true;
    }
    if desc.cid.starts_with("bafkrei") {
        let Ok(v) = u8::try_from(desc.v) else { return false; };
        let Ok(chunk_size) = u32::try_from(desc.chunk_size) else { return false; };
        let core_desc = ap2p_core::blob::BlobDescriptor {
            v,
            cid: desc.cid.clone(),
            key: desc.key.clone(),
            size: desc.size,
            merkle_root: desc.merkle_root.clone(),
            chunk_size,
            url: desc.url.clone(),
        };
        return ap2p_core::blob::verify_blob_plaintext(&core_desc, data);
    }
    false
}

pub trait BlobStore: Send + Sync {
    fn put(
        &self,
        data: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = io::Result<BlobDescriptor>> + Send + '_>>;
    fn get(
        &self,
        desc: &BlobDescriptor,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + '_>>;
}

/// Simple in-memory `BlobStore` useful for tests and custom adapters.
#[derive(Default)]
pub struct MemoryBlobStore {
    inner: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemoryBlobStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl BlobStore for MemoryBlobStore {
    fn put(
        &self,
        data: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = io::Result<BlobDescriptor>> + Send + '_>> {
        let digest = Sha256::digest(&data);
        let hex_prefix = to_hex(&digest[..8]);
        let cid = format!("bafk-{hex_prefix}");
        let merkle_root = URL_SAFE_NO_PAD.encode(digest);
        let size = data.len() as u64;
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(cid.clone(), data);
        let desc = BlobDescriptor {
            v: 1,
            cid,
            key: URL_SAFE_NO_PAD.encode([0u8; 32]),
            size,
            merkle_root,
            chunk_size: 16_384,
            url: None,
        };
        Box::pin(async move { Ok(desc) })
    }

    fn get(
        &self,
        desc: &BlobDescriptor,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + '_>> {
        let found = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&desc.cid)
            .cloned();
        let desc = desc.clone();
        Box::pin(async move {
            let data = found.ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("missing {}", desc.cid))
            })?;
            if !verify_blob_bytes(&desc, &data) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "blob integrity check failed",
                ));
            }
            Ok(data)
        })
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn parse_peer_id_16(hex: &str) -> io::Result<[u8; 16]> {
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid target_peer: expected 32 lowercase hex characters",
        ));
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid target_peer hex"))?;
    }
    Ok(out)
}

fn namespaced_digest16(tag: &[u8], bytes: &[u8]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(bytes);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn digest8(bytes: &[u8]) -> [u8; 8] {
    let d = Sha256::digest(bytes);
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn is_ap2c_frame(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == AP2C_MAGIC
}

pub fn encode_ap2c_frame(frame: &Ap2cFrame) -> io::Result<Vec<u8>> {
    let doc_bytes = frame.doc_id.as_bytes();
    if doc_bytes.is_empty() || doc_bytes.len() > MAX_DOC_ID_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "doc_id must be 1..=255 UTF-8 bytes",
        ));
    }
    let target = match frame.target_peer.as_deref() {
        Some(p) if !p.is_empty() => Some(parse_peer_id_16(p)?),
        _ => None,
    };
    let cap = MIN_HEADER_LEN + doc_bytes.len() + if target.is_some() { 16 } else { 0 } + frame.body.len();
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&AP2C_MAGIC);
    out.push(AP2C_VERSION);
    out.push(frame.engine as u8);
    out.push(frame.kind as u8);
    out.push(if target.is_some() { FLAG_HAS_TARGET_PEER } else { 0 });
    out.extend_from_slice(&(doc_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(doc_bytes);
    if let Some(t) = target {
        out.extend_from_slice(&t);
    }
    out.extend_from_slice(&frame.body);
    Ok(out)
}

pub fn decode_ap2c_frame(bytes: &[u8]) -> Option<Ap2cFrame> {
    if bytes.len() < MIN_HEADER_LEN || !is_ap2c_frame(bytes) {
        return None;
    }
    if bytes[4] != AP2C_VERSION {
        return None;
    }
    let engine = Ap2cEngine::from_byte(bytes[5])?;
    let kind = Ap2cKind::from_byte(bytes[6])?;
    let flags = bytes[7];
    if (flags & !FLAG_HAS_TARGET_PEER) != 0 {
        return None;
    }
    let has_target = (flags & FLAG_HAS_TARGET_PEER) != 0;
    let doc_len = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    if doc_len == 0 || doc_len > MAX_DOC_ID_BYTES {
        return None;
    }
    let doc_end = 10 + doc_len;
    if bytes.len() < doc_end {
        return None;
    }
    let doc_id = std::str::from_utf8(&bytes[10..doc_end]).ok()?.to_string();
    let mut offset = doc_end;
    let target_peer = if has_target {
        if bytes.len() < offset + 16 {
            return None;
        }
        let hex = to_hex(&bytes[offset..offset + 16]);
        offset += 16;
        Some(hex)
    } else {
        None
    };
    Some(Ap2cFrame {
        engine,
        kind,
        doc_id,
        target_peer,
        body: bytes[offset..].to_vec(),
    })
}

pub fn encode_segment_body(seg: &Ap2cSegment) -> io::Result<Vec<u8>> {
    if seg.seg_total == 0 || seg.seg_index >= seg.seg_total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid segment index/total",
        ));
    }
    let mut out = Vec::with_capacity(SEGMENT_HEADER_LEN + seg.data.len());
    out.extend_from_slice(&seg.snap_id);
    out.extend_from_slice(&seg.seg_index.to_be_bytes());
    out.extend_from_slice(&seg.seg_total.to_be_bytes());
    out.extend_from_slice(&seg.data);
    Ok(out)
}

pub fn decode_segment_body(body: &[u8], max_segments: usize) -> Option<Ap2cSegment> {
    if body.len() < SEGMENT_HEADER_LEN {
        return None;
    }
    let mut snap_id = [0u8; 8];
    snap_id.copy_from_slice(&body[..8]);
    let seg_index = u16::from_be_bytes([body[8], body[9]]);
    let seg_total = u16::from_be_bytes([body[10], body[11]]);
    if seg_total == 0 || (seg_total as usize) > max_segments || seg_index >= seg_total {
        return None;
    }
    Some(Ap2cSegment {
        snap_id,
        seg_index,
        seg_total,
        data: body[SEGMENT_HEADER_LEN..].to_vec(),
    })
}

pub struct SeenDigests {
    max: usize,
    set: HashSet<[u8; 16]>,
    order: VecDeque<[u8; 16]>,
}

impl SeenDigests {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    pub fn contains(&self, digest: &[u8; 16]) -> bool {
        self.set.contains(digest)
    }

    pub fn insert(&mut self, digest: [u8; 16]) -> bool {
        if !self.set.insert(digest) {
            return false;
        }
        self.order.push_back(digest);
        while self.order.len() > self.max {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

struct PendingSnapshot {
    snap_id: [u8; 8],
    seg_total: u16,
    created_at_ms: u64,
    total_bytes: usize,
    parts: BTreeMap<u16, Vec<u8>>,
}

pub struct SnapshotReassembler {
    max_segments: usize,
    max_total_bytes: usize,
    buffered_bytes: usize,
    pending: BTreeMap<[u8; 8], PendingSnapshot>,
}

impl SnapshotReassembler {
    pub fn new(max_segments: usize) -> Self {
        Self {
            max_segments: max_segments.min(MAX_SEGMENTS_HARD),
            max_total_bytes: DEFAULT_MAX_PENDING_SNAPSHOT_BYTES,
            buffered_bytes: 0,
            pending: BTreeMap::new(),
        }
    }

    pub fn push(&mut self, body: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        let mut expired = Vec::new();
        for (k, p) in &self.pending {
            if now_ms.saturating_sub(p.created_at_ms) > DEFAULT_SNAPSHOT_TTL_MS {
                expired.push(*k);
            }
        }
        for k in expired {
            if let Some(old) = self.pending.remove(&k) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(old.total_bytes);
            }
        }
        let seg = decode_segment_body(body, self.max_segments)?;
        if !self.pending.contains_key(&seg.snap_id) {
            if self.pending.len() >= DEFAULT_MAX_CONCURRENT_SNAPSHOTS {
                if let Some(oldest_key) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, p)| p.created_at_ms)
                    .map(|(k, _)| *k)
                {
                    if let Some(old) = self.pending.remove(&oldest_key) {
                        self.buffered_bytes = self.buffered_bytes.saturating_sub(old.total_bytes);
                    }
                }
            }
            self.pending.insert(
                seg.snap_id,
                PendingSnapshot {
                    snap_id: seg.snap_id,
                    seg_total: seg.seg_total,
                    created_at_ms: now_ms,
                    total_bytes: 0,
                    parts: BTreeMap::new(),
                },
            );
        }
        let entry = self.pending.get_mut(&seg.snap_id)?;
        if entry.seg_total != seg.seg_total {
            return None;
        }
        if !entry.parts.contains_key(&seg.seg_index) {
            if self.buffered_bytes.saturating_add(seg.data.len()) > self.max_total_bytes {
                return None;
            }
            let added = seg.data.len();
            entry.total_bytes = entry.total_bytes.saturating_add(added);
            self.buffered_bytes = self.buffered_bytes.saturating_add(added);
            entry.parts.insert(seg.seg_index, seg.data);
        }
        if entry.parts.len() < (entry.seg_total as usize) {
            return None;
        }
        let entry = self.pending.remove(&seg.snap_id)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(entry.total_bytes);
        let mut full = Vec::with_capacity(entry.total_bytes);
        for i in 0..entry.seg_total {
            full.extend_from_slice(entry.parts.get(&i)?);
        }
        if digest8(&full) != entry.snap_id {
            return None;
        }
        Some(full)
    }
}

/// Zero-lock-in CRDT document trait implemented by caller CRDTs (or `LwwMapCrdt`).
pub trait CrdtDocument: Send {
    fn engine(&self) -> Ap2cEngine;
    fn encode_state_vector(&self) -> Vec<u8>;
    fn encode_diff(&self, remote_state_vector: &[u8]) -> Vec<u8>;
    fn encode_full_snapshot(&self) -> Vec<u8>;
    fn apply_update(&mut self, update: &[u8]) -> Result<bool, String>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LwwEntry {
    ts: u64,
    actor: String,
    value: Value,
}

/// Built-in Last-Write-Wins Map CRDT (`Ap2cEngine::Custom`) with deterministic
/// `(ts, actor)` ordering and state-vector delta sync.
#[derive(Clone, Debug)]
pub struct LwwMapCrdt {
    actor: String,
    clock: u64,
    entries: BTreeMap<String, LwwEntry>,
}

fn is_valid_lww_actor(actor: &str) -> bool {
    !actor.is_empty()
        && actor.len() <= DEFAULT_MAX_LWW_ACTOR_BYTES
        && actor.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl LwwMapCrdt {
    pub fn new(actor: impl Into<String>) -> Self {
        let raw = actor.into();
        let sanitized: String = raw
            .bytes()
            .filter(|b| (0x21..=0x7e).contains(b))
            .take(DEFAULT_MAX_LWW_ACTOR_BYTES)
            .map(char::from)
            .collect();
        let actor = if sanitized.is_empty() {
            "peer".to_string()
        } else {
            sanitized
        };
        Self {
            actor,
            clock: 0,
            entries: BTreeMap::new(),
        }
    }

    pub fn set(&mut self, key: impl Into<String>, value: Value) -> Vec<u8> {
        let k = key.into();
        if k.len() > DEFAULT_MAX_LWW_KEY_BYTES
            || (!self.entries.contains_key(&k) && self.entries.len() >= DEFAULT_MAX_LWW_ENTRIES)
        {
            return b"{}".to_vec();
        }
        let ts = self.clock.saturating_add(1).max(now_ms());
        self.clock = ts;
        let entry = LwwEntry {
            ts,
            actor: self.actor.clone(),
            value,
        };
        let mut delta = BTreeMap::new();
        delta.insert(k.clone(), entry.clone());
        self.entries.insert(k, entry);
        serde_json::to_vec(&delta).expect("lww delta serialization")
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.get(key).map(|e| &e.value)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl CrdtDocument for LwwMapCrdt {
    fn engine(&self) -> Ap2cEngine {
        Ap2cEngine::Custom
    }

    fn encode_state_vector(&self) -> Vec<u8> {
        let sv: BTreeMap<&str, (&u64, &str)> = self
            .entries
            .iter()
            .map(|(k, e)| (k.as_str(), (&e.ts, e.actor.as_str())))
            .collect();
        serde_json::to_vec(&sv).expect("lww sv serialization")
    }

    fn encode_diff(&self, remote_state_vector: &[u8]) -> Vec<u8> {
        let remote: BTreeMap<String, (u64, String)> =
            serde_json::from_slice(remote_state_vector).unwrap_or_default();
        let mut diff = BTreeMap::new();
        for (k, e) in &self.entries {
            let dominated = remote
                .get(k)
                .is_some_and(|(rts, ractor)| (e.ts, e.actor.as_str()) <= (*rts, ractor.as_str()));
            if !dominated {
                diff.insert(k.clone(), e.clone());
            }
        }
        serde_json::to_vec(&diff).expect("lww diff serialization")
    }

    fn encode_full_snapshot(&self) -> Vec<u8> {
        serde_json::to_vec(&self.entries).expect("lww snapshot serialization")
    }

    fn apply_update(&mut self, update: &[u8]) -> Result<bool, String> {
        let incoming: BTreeMap<String, LwwEntry> =
            serde_json::from_slice(update).map_err(|e| e.to_string())?;
        let max_allowed_ts = now_ms().saturating_add(DEFAULT_MAX_LWW_CLOCK_SKEW_MS);
        let mut changed = false;
        for (k, e) in incoming {
            if k.len() > DEFAULT_MAX_LWW_KEY_BYTES || !is_valid_lww_actor(&e.actor) {
                continue;
            }
            if e.ts == u64::MAX || e.ts > max_allowed_ts {
                continue;
            }
            if !self.entries.contains_key(&k) && self.entries.len() >= DEFAULT_MAX_LWW_ENTRIES {
                continue;
            }
            if e.ts > self.clock {
                self.clock = e.ts;
            }
            let replace = match self.entries.get(&k) {
                None => true,
                Some(cur) => (e.ts, e.actor.as_str()) > (cur.ts, cur.actor.as_str()),
            };
            if replace {
                self.entries.insert(k, e);
                changed = true;
            }
        }
        Ok(changed)
    }
}

pub struct CrdtSyncOptions {
    pub doc_id: String,
    pub max_inline_bytes: usize,
    pub compact_every_updates: usize,
    pub max_snapshot_segments: usize,
    pub blob_store: Option<Arc<dyn BlobStore>>,
    /// When `false` (default), `BlobDescriptor::url` from the wire is stripped before
    /// invoking `BlobStore::get` so untrusted descriptors cannot redirect fetches.
    pub allow_wire_blob_urls: bool,
}

impl CrdtSyncOptions {
    pub fn new(doc_id: impl Into<String>) -> Self {
        Self {
            doc_id: doc_id.into(),
            max_inline_bytes: DEFAULT_MAX_INLINE_BYTES,
            compact_every_updates: DEFAULT_COMPACT_EVERY_UPDATES,
            max_snapshot_segments: DEFAULT_MAX_SNAPSHOT_SEGMENTS,
            blob_store: None,
            allow_wire_blob_urls: false,
        }
    }
}

struct SyncInner<D: CrdtDocument> {
    doc: D,
    seen: SeenDigests,
    reassembler: SnapshotReassembler,
    pending_updates: Vec<Vec<u8>>,
    updates_since_compact: usize,
    remote_awareness: HashMap<String, Value>,
    sync_step1_cooldown: HashMap<String, u64>,
}

/// Async CRDT sync driver attached to a `Room` and/or `MailboxClient`.
pub struct CrdtSync<D: CrdtDocument> {
    doc_id: String,
    engine_kind: Ap2cEngine,
    max_inline_bytes: usize,
    compact_every_updates: usize,
    max_snapshot_segments: usize,
    blob_store: Option<Arc<dyn BlobStore>>,
    allow_wire_blob_urls: bool,
    room: Option<Arc<Room>>,
    mailbox: Option<AsyncMutex<MailboxClient>>,
    inner: Mutex<SyncInner<D>>,
}

impl<D: CrdtDocument + 'static> CrdtSync<D> {
    pub fn new(
        doc: D,
        room: Option<Arc<Room>>,
        mailbox: Option<MailboxClient>,
        opts: CrdtSyncOptions,
    ) -> Arc<Self> {
        let engine_kind = doc.engine();
        let max_segs = opts.max_snapshot_segments.clamp(1, MAX_SEGMENTS_HARD);
        Arc::new(Self {
            doc_id: opts.doc_id,
            engine_kind,
            max_inline_bytes: opts.max_inline_bytes,
            compact_every_updates: opts.compact_every_updates.max(1),
            max_snapshot_segments: max_segs,
            blob_store: opts.blob_store,
            allow_wire_blob_urls: opts.allow_wire_blob_urls,
            room,
            mailbox: mailbox.map(AsyncMutex::new),
            inner: Mutex::new(SyncInner {
                doc,
                seen: SeenDigests::new(DEFAULT_MAX_SEEN_DIGESTS),
                reassembler: SnapshotReassembler::new(max_segs),
                pending_updates: Vec::new(),
                updates_since_compact: 0,
                remote_awareness: HashMap::new(),
                sync_step1_cooldown: HashMap::new(),
            }),
        })
    }

    /// Spawns a background task forwarding `RoomEvent`s while transparently handling `AP2C` frames.
    /// Uses non-blocking `try_send` on the returned channel so a slow or dropped consumer never
    /// stalls the underlying room event loop.
    pub fn attach_room_events(
        self: &Arc<Self>,
        mut rx: mpsc::Receiver<RoomEvent>,
    ) -> mpsc::Receiver<RoomEvent> {
        let (fwd_tx, fwd_rx) = mpsc::channel(512);
        let me = self.clone();
        tokio::spawn(async move {
            let mut fwd_open = true;
            while let Some(ev) = rx.recv().await {
                me.handle_room_event(&ev);
                if fwd_open {
                    if let Err(mpsc::error::TrySendError::Closed(_)) = fwd_tx.try_send(ev) {
                        fwd_open = false;
                    }
                }
            }
        });
        fwd_rx
    }

    pub fn with_doc<R>(&self, f: impl FnOnce(&D) -> R) -> R {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&g.doc)
    }

    pub fn mutate_doc<R>(&self, f: impl FnOnce(&mut D) -> R) -> R {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g.doc)
    }

    pub fn remote_awareness(&self) -> HashMap<String, Value> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remote_awareness
            .clone()
    }

    /// Applies a local mutation producing an incremental update, broadcasts it live,
    /// and queues it for mailbox flushing.
    pub fn record_local_update(&self, update: Vec<u8>) -> io::Result<()> {
        let live_d = namespaced_digest16(b"live:", &update);
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = g.doc.apply_update(&update) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
            g.seen.insert(live_d);
            if self.mailbox.is_some() {
                g.pending_updates.push(update.clone());
            }
        }
        if let Some(ref r) = self.room {
            let frame = encode_ap2c_frame(&Ap2cFrame {
                engine: self.engine_kind,
                kind: Ap2cKind::LiveUpdate,
                doc_id: self.doc_id.clone(),
                target_peer: None,
                body: update,
            })?;
            r.send_binary(frame)?;
        }
        Ok(())
    }

    pub fn set_awareness(&self, state: &Value) -> io::Result<()> {
        if let Some(ref r) = self.room {
            let body = serde_json::to_vec(state).map_err(io::Error::other)?;
            let frame = encode_ap2c_frame(&Ap2cFrame {
                engine: self.engine_kind,
                kind: Ap2cKind::Awareness,
                doc_id: self.doc_id.clone(),
                target_peer: None,
                body,
            })?;
            r.send_binary(frame)?;
        }
        Ok(())
    }

    pub fn handle_room_event(&self, ev: &RoomEvent) {
        let Some(ref r) = self.room else {
            return;
        };
        match ev {
            RoomEvent::PeerVerified { peer_id, .. } => {
                let sv = self
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .doc
                    .encode_state_vector();
                if let Ok(frame) = encode_ap2c_frame(&Ap2cFrame {
                    engine: self.engine_kind,
                    kind: Ap2cKind::SyncStep1,
                    doc_id: self.doc_id.clone(),
                    target_peer: Some(peer_id.clone()),
                    body: sv,
                }) {
                    let _ = r.send_binary(frame);
                }
            }
            RoomEvent::PeerLeft { peer_id } => {
                self.inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remote_awareness
                    .remove(peer_id);
            }
            RoomEvent::Binary { from, data } => {
                if !is_ap2c_frame(data) {
                    return;
                }
                let Some(frame) = decode_ap2c_frame(data) else {
                    return;
                };
                if frame.engine != self.engine_kind || frame.doc_id != self.doc_id {
                    return;
                }
                if let Some(ref target) = frame.target_peer {
                    if target != r.peer_id() {
                        return;
                    }
                }
                match frame.kind {
                    Ap2cKind::SyncStep1 => {
                        if frame.target_peer.as_deref() != Some(r.peer_id()) {
                            return;
                        }
                        let diff = {
                            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                            let t = now_ms();
                            if let Some(&last) = g.sync_step1_cooldown.get(from) {
                                if t.saturating_sub(last) < SYNC_STEP1_COOLDOWN_MS {
                                    return;
                                }
                            }
                            if g.sync_step1_cooldown.len() >= 1024 {
                                g.sync_step1_cooldown
                                    .retain(|_, ts| t.saturating_sub(*ts) < SYNC_STEP1_COOLDOWN_MS);
                            }
                            g.sync_step1_cooldown.insert(from.clone(), t);
                            g.doc.encode_diff(&frame.body)
                        };
                        if let Ok(reply) = encode_ap2c_frame(&Ap2cFrame {
                            engine: self.engine_kind,
                            kind: Ap2cKind::SyncStep2,
                            doc_id: self.doc_id.clone(),
                            target_peer: Some(from.clone()),
                            body: diff,
                        }) {
                            let _ = r.send_binary(reply);
                        }
                    }
                    Ap2cKind::SyncStep2 => {
                        let d = namespaced_digest16(b"live:", &frame.body);
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if g.doc.apply_update(&frame.body).is_ok() {
                            g.seen.insert(d);
                        }
                    }
                    Ap2cKind::LiveUpdate => {
                        let d = namespaced_digest16(b"live:", &frame.body);
                        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if !g.seen.contains(&d) && g.doc.apply_update(&frame.body).is_ok() {
                            g.seen.insert(d);
                        }
                    }
                    Ap2cKind::Awareness => {
                        if let Ok(val) = serde_json::from_slice::<Value>(&frame.body) {
                            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                            if val.is_null() {
                                g.remote_awareness.remove(from);
                            } else {
                                g.remote_awareness.insert(from.clone(), val);
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    pub async fn flush_mailbox(&self) -> io::Result<()> {
        let Some(ref mbx_lock) = self.mailbox else {
            return Ok(());
        };
        let header_overhead = MIN_HEADER_LEN + self.doc_id.len();
        let body_cap = self.max_inline_bytes.saturating_sub(header_overhead).max(1);
        let (batch, should_compact, snapshot) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.pending_updates.is_empty() {
                return Ok(());
            }
            let batch: Vec<Vec<u8>> = g.pending_updates.drain(..).collect();
            let projected = g.updates_since_compact + batch.len();
            let compact = batch.len() > 1
                || projected >= self.compact_every_updates
                || batch[0].len() > body_cap;
            if compact {
                (batch, true, Some(g.doc.encode_full_snapshot()))
            } else {
                (batch, false, None)
            }
        };

        let restore_batch = |batch: Vec<Vec<u8>>| {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut merged = batch;
            merged.append(&mut g.pending_updates);
            g.pending_updates = merged;
        };

        if !should_compact {
            let delta = &batch[0];
            let frame = match encode_ap2c_frame(&Ap2cFrame {
                engine: self.engine_kind,
                kind: Ap2cKind::MailboxDelta,
                doc_id: self.doc_id.clone(),
                target_peer: None,
                body: delta.clone(),
            }) {
                Ok(f) => f,
                Err(e) => {
                    restore_batch(batch);
                    return Err(e);
                }
            };
            let res = {
                let mut mbx = mbx_lock.lock().await;
                mbx.deposit_binary(&frame).await
            };
            if let Err(e) = res {
                restore_batch(batch);
                return Err(e);
            }
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.updates_since_compact += batch.len();
            g.seen.insert(namespaced_digest16(b"mbx:", delta));
            return Ok(());
        }

        let snap = snapshot.expect("snapshot present when compacting");
        if snap.len() <= body_cap {
            let frame = match encode_ap2c_frame(&Ap2cFrame {
                engine: self.engine_kind,
                kind: Ap2cKind::MailboxSnapshotInline,
                doc_id: self.doc_id.clone(),
                target_peer: None,
                body: snap.clone(),
            }) {
                Ok(f) => f,
                Err(e) => {
                    restore_batch(batch);
                    return Err(e);
                }
            };
            let res = {
                let mut mbx = mbx_lock.lock().await;
                mbx.deposit_binary(&frame).await
            };
            if let Err(e) = res {
                restore_batch(batch);
                return Err(e);
            }
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.updates_since_compact = 0;
            g.seen.insert(namespaced_digest16(b"mbx:", &snap));
            return Ok(());
        }

        if let Some(ref store) = self.blob_store {
            if (snap.len() as u64) > DEFAULT_MAX_BLOB_BYTES {
                restore_batch(batch);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot exceeds maximum blob size",
                ));
            }
            let put_timeout = Duration::from_secs((snap.len().div_ceil(1024) as u64).saturating_add(30).clamp(45, 600));
            let desc = match tokio::time::timeout(
                put_timeout,
                store.put(snap.clone()),
            )
            .await
            {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    restore_batch(batch);
                    return Err(e);
                }
                Err(_) => {
                    restore_batch(batch);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "blob store put timed out",
                    ));
                }
            };
            if !validate_blob_descriptor(&desc, DEFAULT_MAX_BLOB_BYTES)
                || !verify_blob_bytes(&desc, &snap)
            {
                restore_batch(batch);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "blob store returned descriptor failing validation",
                ));
            }
            let desc_bytes = match serde_json::to_vec(&desc).map_err(io::Error::other) {
                Ok(b) => b,
                Err(e) => {
                    restore_batch(batch);
                    return Err(e);
                }
            };
            let frame = match encode_ap2c_frame(&Ap2cFrame {
                engine: self.engine_kind,
                kind: Ap2cKind::MailboxSnapshotBlobRef,
                doc_id: self.doc_id.clone(),
                target_peer: None,
                body: desc_bytes,
            }) {
                Ok(f) => f,
                Err(e) => {
                    restore_batch(batch);
                    return Err(e);
                }
            };
            let res = {
                let mut mbx = mbx_lock.lock().await;
                mbx.deposit_binary(&frame).await
            };
            if let Err(e) = res {
                restore_batch(batch);
                return Err(e);
            }
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.updates_since_compact = 0;
            g.seen.insert(namespaced_digest16(b"mbx:", &snap));
            g.seen
                .insert(namespaced_digest16(b"blob-ok:", desc.cid.as_bytes()));
            return Ok(());
        }

        let cap = body_cap.saturating_sub(SEGMENT_HEADER_LEN).max(1);
        let seg_total = snap.len().div_ceil(cap);
        if seg_total > self.max_snapshot_segments || seg_total > MAX_SEGMENTS_HARD {
            restore_batch(batch);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "snapshot ({} bytes) requires {seg_total} segments, exceeding max_snapshot_segments ({})",
                    snap.len(),
                    self.max_snapshot_segments
                ),
            ));
        }
        let snap_id = digest8(&snap);
        let mut mbx = mbx_lock.lock().await;
        for (i, chunk) in snap.chunks(cap).enumerate() {
            let body = match encode_segment_body(&Ap2cSegment {
                snap_id,
                seg_index: i as u16,
                seg_total: seg_total as u16,
                data: chunk.to_vec(),
            }) {
                Ok(b) => b,
                Err(e) => {
                    restore_batch(batch);
                    return Err(e);
                }
            };
            let frame = match encode_ap2c_frame(&Ap2cFrame {
                engine: self.engine_kind,
                kind: Ap2cKind::MailboxSnapshotSegment,
                doc_id: self.doc_id.clone(),
                target_peer: None,
                body,
            }) {
                Ok(f) => f,
                Err(e) => {
                    restore_batch(batch);
                    return Err(e);
                }
            };
            if let Err(e) = mbx.deposit_binary(&frame).await {
                restore_batch(batch);
                return Err(e);
            }
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.updates_since_compact = 0;
        g.seen.insert(namespaced_digest16(b"mbx:", &snap));
        Ok(())
    }

    pub async fn sync_mailbox(&self) -> io::Result<usize> {
        let Some(ref mbx_lock) = self.mailbox else {
            return Ok(0);
        };
        let (msgs, poll_err) = {
            let mut mbx = mbx_lock.lock().await;
            mbx.poll_partial().await
        };
        let mut applied = 0usize;
        for m in msgs {
            if m.get("kind").and_then(Value::as_str) != Some("bin") {
                continue;
            }
            let Some(b64) = m.get("d").and_then(Value::as_str) else {
                continue;
            };
            let Ok(bin) = STANDARD.decode(b64) else {
                continue;
            };
            if !is_ap2c_frame(&bin) {
                continue;
            }
            let Some(frame) = decode_ap2c_frame(&bin) else {
                continue;
            };
            if frame.engine != self.engine_kind || frame.doc_id != self.doc_id {
                continue;
            }
            match frame.kind {
                Ap2cKind::MailboxDelta | Ap2cKind::MailboxSnapshotInline => {
                    let d = namespaced_digest16(b"mbx:", &frame.body);
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !g.seen.contains(&d) && g.doc.apply_update(&frame.body).is_ok() {
                        g.seen.insert(d);
                        applied += 1;
                    }
                }
                Ap2cKind::MailboxSnapshotSegment => {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(full) = g.reassembler.push(&frame.body, now_ms()) {
                        let d = namespaced_digest16(b"mbx:", &full);
                        if !g.seen.contains(&d) && g.doc.apply_update(&full).is_ok() {
                            g.seen.insert(d);
                            applied += 1;
                        }
                    }
                }
                Ap2cKind::MailboxSnapshotBlobRef => {
                    let Some(ref store) = self.blob_store else {
                        continue;
                    };
                    let Ok(mut desc) = serde_json::from_slice::<BlobDescriptor>(&frame.body) else {
                        continue;
                    };
                    if !validate_blob_descriptor(&desc, DEFAULT_MAX_BLOB_BYTES) {
                        continue;
                    }
                    if !self.allow_wire_blob_urls {
                        desc.url = None;
                    }
                    let cid_d = namespaced_digest16(b"blob-ok:", desc.cid.as_bytes());
                    let bad_key = format!("{}:{}", desc.cid, desc.merkle_root);
                    let bad_d = namespaced_digest16(b"blob-bad:", bad_key.as_bytes());
                    {
                        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if g.seen.contains(&cid_d) || g.seen.contains(&bad_d) {
                            continue;
                        }
                    }
                    let get_timeout = Duration::from_secs(((desc.size as usize).div_ceil(1024) as u64).saturating_add(30).clamp(45, 600));
                    let Ok(Ok(full)) =
                        tokio::time::timeout(get_timeout, store.get(&desc)).await
                    else {
                        continue;
                    };
                    if !verify_blob_bytes(&desc, &full) {
                        self.inner
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .seen
                            .insert(bad_d);
                        continue;
                    }
                    let d = namespaced_digest16(b"mbx:", &full);
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if !g.seen.contains(&d) && g.doc.apply_update(&full).is_ok() {
                        g.seen.insert(d);
                        g.seen.insert(cid_d);
                        applied += 1;
                    }
                }
                _ => {}
            }
        }
        if applied == 0 {
            if let Some(err) = poll_err {
                return Err(err);
            }
        }
        Ok(applied)
    }
}
