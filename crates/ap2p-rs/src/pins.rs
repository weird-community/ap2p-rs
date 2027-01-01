//! App-scoped encrypted IPFS CIDv1/CARv1 pinning client (`PinClient`),
//! CRDT `PinBlobStore` adapter, and resumable live `AP2F` v1 DataChannel streaming.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ap2p_core::blob::{
    canonical_manifest_cid, cidv1_from_base32, cidv1_raw_from_bytes, cidv1_to_base32,
    cidv1_verify_bytes, decode_ap2f_frame, decode_merkle_proof, decrypt_chunk, encode_ap2f_frame,
    encode_merkle_proof, encrypt_chunk, expected_chunk_count, merkle_proof, merkle_root,
    pack_encrypted_blob_to_car, unpack_and_decrypt_car, validate_blob_descriptor_json,
    validate_blob_url, verify_merkle_proof, Ap2fFrame, Ap2fKind, BlobDescriptor as CoreDesc,
    BlobKey, BLOB_COMBINED_KEY_LEN, DEFAULT_CHUNK_SIZE, MAX_CAR_BYTES,
};
use ap2p_core::EntropySource;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::crdt::{BlobDescriptor, BlobStore};
use crate::net::{http_request_with_limit, http_request_with_timeouts, is_onion_url, ProxyConfig};
use crate::rng::OsRng;

pub const DEFAULT_MAX_STREAM_BLOB_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_BLOB_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_BLOB_CHUNKS: usize = 16_384;
pub const MAX_BLOCK_RESPONSE_BYTES: usize = 1_052_672;
pub const DEFAULT_STREAM_WINDOW_CHUNKS: usize = 8;
pub const DEFAULT_MAX_CONCURRENT_TRANSFERS: usize = 8;
pub const DEFAULT_CHUNKED_CONCURRENCY: usize = 4;
const MIN_BLOB_CHUNK_SIZE: u32 = 4096;
const MAX_BLOB_CHUNK_SIZE: u32 = 1_048_576;
const MIN_PIN_TRANSFER_TIMEOUT: Duration = Duration::from_secs(30);
const PIN_CALL_HEADROOM: Duration = Duration::from_secs(15);
const PIN_CAR_MIN_BYTES_PER_SEC: usize = 65_536;
const PIN_BLOCK_MIN_BYTES_PER_SEC: usize = 1024;

/// Scales CAR HTTP transfer deadlines to `max(30s, ceil(bytes / 65536) * 1s) + 15s`.
pub(crate) fn pin_transfer_timeout(bytes: usize) -> Duration {
    Duration::from_secs(bytes.div_ceil(PIN_CAR_MIN_BYTES_PER_SEC).max(30) as u64) + PIN_CALL_HEADROOM
}

/// Scales single-block and manifest deadlines to `max(30s, ceil(bytes / 1024) * 1s) + 15s`.
pub(crate) fn pin_block_timeout(bytes: usize) -> Duration {
    Duration::from_secs(bytes.div_ceil(PIN_BLOCK_MIN_BYTES_PER_SEC).max(30) as u64) + PIN_CALL_HEADROOM
}

fn estimated_car_bytes(size: u64, chunk_size: u32) -> u64 {
    let cs = (chunk_size.max(MIN_BLOB_CHUNK_SIZE)) as u64;
    let n = if size == 0 { 1 } else { size.div_ceil(cs) };
    // header (~60) + manifest (~128 + 65*n) + chunks (size + 56*n)
    size.saturating_add(n.saturating_mul(128))
        .saturating_add(256)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn is_car_fallback_status(status: u16) -> bool {
    matches!(status, 408 | 413 | 502 | 503 | 504)
}

fn is_transient_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn pin_retry_backoff(status: Option<u16>, attempt: usize) -> Duration {
    let secs = if status == Some(429) {
        (1u64 << attempt.min(5)).min(32)
    } else {
        (1u64 << attempt.min(2)).min(4)
    };
    Duration::from_secs(secs)
}

fn is_transient_io_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::NotConnected
    ) || e.to_string().to_ascii_lowercase().contains("timed out")
}

/// Transfer strategy for `PinClient::put_blob_with_options` and `get_blob_with_options`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PinTransferMode {
    #[default]
    Auto,
    Car,
    Chunked,
}

/// Options controlling adaptive CAR / resumable block-by-block pin transfers.
#[derive(Clone, Debug)]
pub struct PinTransferOptions {
    pub chunk_size: Option<u32>,
    pub transfer_mode: PinTransferMode,
    pub concurrency: usize,
    /// Resume-only blob key (44-byte base64url). MUST only be reused when
    /// retrying or resuming the exact same plaintext; reusing a key across
    /// different plaintexts breaks ChaCha20-Poly1305 nonce uniqueness.
    pub key_b64url: Option<String>,
    pub max_bytes: Option<usize>,
}

impl Default for PinTransferOptions {
    fn default() -> Self {
        Self {
            chunk_size: None,
            transfer_mode: PinTransferMode::Auto,
            concurrency: DEFAULT_CHUNKED_CONCURRENCY,
            key_b64url: None,
            max_bytes: None,
        }
    }
}

#[derive(Clone, Debug)]
struct PinStatusError {
    status: u16,
    msg: String,
    missing: Vec<String>,
}

impl PinStatusError {
    fn from_status(op: &str, status: u16, body: &[u8]) -> io::Error {
        let mut missing = Vec::new();
        let mut code = String::new();
        if let Ok(v) = serde_json::from_slice::<Value>(body) {
            if let Some(c) = v.get("error").and_then(Value::as_str) {
                code = c.to_string();
            }
            if let Some(arr) = v.get("missing").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        missing.push(s.to_string());
                    }
                }
            }
        }
        let msg = if code.is_empty() {
            format!("{op} returned status {status}")
        } else {
            format!("{op} returned status {status} ({code})")
        };
        let err = Self { status, msg, missing };
        io::Error::other(serde_json::to_string(&serde_json::json!({
            "pin_status": err.status,
            "code": code,
            "msg": err.msg,
            "missing": err.missing,
        })).unwrap_or(err.msg))
    }
}

fn parse_pin_status_error(e: &io::Error) -> Option<(u16, String, Vec<String>)> {
    let v: Value = serde_json::from_str(&e.to_string()).ok()?;
    let status = u16::try_from(v.get("pin_status")?.as_u64()?).ok()?;
    let code = v.get("code").and_then(Value::as_str).unwrap_or("").to_string();
    let missing = v
        .get("missing")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_default();
    Some((status, code, missing))
}

fn build_canonical_manifest_json(
    chunk_size: u32,
    total_size: u64,
    merkle_root_b64u: &str,
    chunk_cids: &[String],
) -> io::Result<Vec<u8>> {
    let expected = canonical_manifest_cid(chunk_size, total_size, merkle_root_b64u, chunk_cids)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let mut s = String::with_capacity(96 + chunk_cids.len() * 62);
    s.push_str("{\"v\":1,\"chunk_size\":");
    s.push_str(&chunk_size.to_string());
    s.push_str(",\"size\":");
    s.push_str(&total_size.to_string());
    s.push_str(",\"merkle_root\":\"");
    s.push_str(merkle_root_b64u);
    s.push_str("\",\"chunks\":[");
    for (i, c) in chunk_cids.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('"');
        s.push_str(c);
        s.push('"');
    }
    s.push_str("]}");
    let raw = s.into_bytes();
    let actual = cidv1_to_base32(&cidv1_raw_from_bytes(&raw));
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "manifest canonical CID mismatch",
        ));
    }
    Ok(raw)
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn core_to_crdt_desc(d: CoreDesc) -> BlobDescriptor {
    BlobDescriptor {
        v: d.v as u32,
        cid: d.cid,
        key: d.key,
        size: d.size,
        merkle_root: d.merkle_root,
        chunk_size: d.chunk_size as u64,
        url: d.url,
    }
}

fn crdt_to_core_desc(d: &BlobDescriptor, allow_url: bool) -> io::Result<CoreDesc> {
    let v = u8::try_from(d.v)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid descriptor version"))?;
    let chunk_size = u32::try_from(d.chunk_size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid descriptor chunk_size"))?;
    Ok(CoreDesc {
        v,
        cid: d.cid.clone(),
        key: d.key.clone(),
        size: d.size,
        merkle_root: d.merkle_root.clone(),
        chunk_size,
        url: if allow_url { d.url.clone() } else { None },
    })
}

/// Configuration for a single app-scoped pinning endpoint.
#[derive(Clone)]
pub struct PinEndpoint {
    pub base_url: String,
    pub host_header: Option<String>,
    pub origin_header: Option<String>,
    pub proxy: Option<ProxyConfig>,
    pub token: Option<String>,
}

impl std::fmt::Debug for PinEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinEndpoint")
            .field("base_url", &self.base_url)
            .field("host_header", &self.host_header)
            .field("origin_header", &self.origin_header)
            .field("proxy", &self.proxy.as_ref().map(|_| "<redacted>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl PinEndpoint {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            host_header: None,
            origin_header: None,
            proxy: None,
            token: None,
        }
    }

    pub fn with_host_header(mut self, host: impl Into<String>) -> Self {
        self.host_header = Some(host.into());
        self
    }

    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origin_header = Some(origin.into());
        self
    }

    pub fn with_proxy(mut self, proxy: ProxyConfig) -> Self {
        self.proxy = Some(proxy);
        self
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }
}

struct PinEndpointState {
    base_url: String,
    host_header: Option<String>,
    origin_header: Option<String>,
    proxy: Option<ProxyConfig>,
    token_state: tokio::sync::Mutex<(Option<String>, u64)>,
}

impl PinEndpointState {
    fn from_endpoint(ep: PinEndpoint) -> Self {
        let base_url = ep.base_url.trim_end_matches('/').to_string();
        let token_expires_unix_s = if ep.token.as_deref().is_some_and(|t| !t.trim().is_empty()) {
            u64::MAX
        } else {
            0
        };
        Self {
            base_url,
            host_header: ep.host_header,
            origin_header: ep.origin_header,
            proxy: ep.proxy,
            token_state: tokio::sync::Mutex::new((ep.token, token_expires_unix_s)),
        }
    }

    async fn ensure_token(&self) -> io::Result<String> {
        let now = now_unix_s();
        {
            let guard = self.token_state.lock().await;
            if let Some(ref t) = guard.0 {
                if now.saturating_add(30) < guard.1 {
                    return Ok(t.clone());
                }
            }
        }
        let url = format!("{}/pin-credentials", self.base_url);
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if let Some(ref h) = self.host_header {
            hdrs.push(("Host", h.as_str()));
        }
        if let Some(ref o) = self.origin_header {
            hdrs.push(("Origin", o.as_str()));
        }
        let resp = http_request_with_limit("GET", &url, &hdrs, None, self.proxy.as_ref(), 65_536)
            .await?;
        if resp.status != 200 {
            return Err(io::Error::other(format!(
                "pin-credentials returned status {}",
                resp.status
            )));
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let tok = val
            .get("token")
            .and_then(Value::as_str)
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing or empty token"))?
            .to_string();
        let ttl = val
            .get("ttl")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .unwrap_or(3600);
        let mut guard = self.token_state.lock().await;
        guard.0 = Some(tok.clone());
        guard.1 = now.saturating_add(ttl);
        Ok(tok)
    }

    async fn invalidate_token(&self, used: &str) -> bool {
        let mut guard = self.token_state.lock().await;
        if guard.1 == u64::MAX {
            return false;
        }
        if guard.0.as_deref() == Some(used) {
            guard.0 = None;
            guard.1 = 0;
        }
        true
    }
}

/// Multi-endpoint client for app-scoped encrypted CIDv1/CARv1 pinning sidekicks.
pub struct PinClient {
    endpoints: Vec<PinEndpointState>,
    allow_wire_url: bool,
}

impl std::fmt::Debug for PinClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinClient(<redacted>)")
    }
}

impl PinClient {
    pub fn new(endpoint: PinEndpoint) -> io::Result<Self> {
        Self::new_multi(vec![endpoint])
    }

    pub fn new_multi(endpoints: Vec<PinEndpoint>) -> io::Result<Self> {
        if endpoints.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one pin endpoint is required",
            ));
        }
        let any_proxy = endpoints.iter().any(|e| e.proxy.is_some());
        for ep in &endpoints {
            if ep.base_url.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pin endpoint base_url must not be empty",
                ));
            }
            if !validate_blob_url(&ep.base_url) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "pin endpoint base_url must be https:// (or http:// for .onion or loopback) without userinfo",
                ));
            }
            if is_onion_url(&ep.base_url) && ep.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    ".onion pin endpoint requires a proxy",
                ));
            }
            if any_proxy && ep.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot mix proxied and direct pin endpoints",
                ));
            }
        }
        let states = endpoints
            .into_iter()
            .map(PinEndpointState::from_endpoint)
            .collect();
        Ok(Self {
            endpoints: states,
            allow_wire_url: false,
        })
    }

    pub fn with_allow_wire_url(mut self, allow: bool) -> Self {
        self.allow_wire_url = allow;
        self
    }

    /// Encrypts `plaintext` into `AP2B` chunks and uploads via fast single-shot CARv1
    /// (for bundles `<= 64 MiB`), automatically falling back to resumable block-by-block
    /// upload + atomic manifest commit (`POST /pins/v1/pins/<root-cid>`) when larger
    /// (up to `256 MiB`) or when the CAR upload times out / fails with a retryable status.
    pub async fn put_blob(
        &self,
        plaintext: &[u8],
        chunk_size: Option<u32>,
    ) -> io::Result<BlobDescriptor> {
        self.put_blob_with_options(
            plaintext,
            PinTransferOptions {
                chunk_size,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn put_blob_chunked(
        &self,
        plaintext: &[u8],
        opts: PinTransferOptions,
    ) -> io::Result<BlobDescriptor> {
        self.put_blob_with_options(
            plaintext,
            PinTransferOptions {
                transfer_mode: PinTransferMode::Chunked,
                ..opts
            },
        )
        .await
    }

    pub async fn put_blob_with_options(
        &self,
        plaintext: &[u8],
        opts: PinTransferOptions,
    ) -> io::Result<BlobDescriptor> {
        if plaintext.len() > MAX_BLOB_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "blob exceeds 256 MiB limit",
            ));
        }
        let cs = opts.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        if !(MIN_BLOB_CHUNK_SIZE..=MAX_BLOB_CHUNK_SIZE).contains(&cs) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "chunk_size must be between 4096 and 1048576",
            ));
        }
        let chunk_count = expected_chunk_count(plaintext.len() as u64, cs)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        if chunk_count > MAX_BLOB_CHUNKS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "blob exceeds maximum chunk count (16384); increase chunk_size",
            ));
        }
        let key_opt = opts.key_b64url.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let caller_key = key_opt.is_some();
        let raw_key = match key_opt {
            Some(k) => {
                let decoded = URL_SAFE_NO_PAD
                    .decode(k)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                if decoded.len() != BLOB_COMBINED_KEY_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "blob key must decode to 44 bytes",
                    ));
                }
                let mut arr = Zeroizing::new([0u8; BLOB_COMBINED_KEY_LEN]);
                arr.copy_from_slice(&decoded);
                arr
            }
            None => {
                let mut arr = Zeroizing::new([0u8; BLOB_COMBINED_KEY_LEN]);
                OsRng.fill_bytes(&mut *arr);
                arr
            }
        };
        let key = BlobKey::from_combined(&*raw_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        let est_car = estimated_car_bytes(plaintext.len() as u64, cs);
        let try_car = match opts.transfer_mode {
            PinTransferMode::Car => true,
            PinTransferMode::Chunked => false,
            PinTransferMode::Auto => est_car <= MAX_CAR_BYTES as u64,
        };

        let mut prepared_chunked: Option<(CoreDesc, Vec<u8>, Vec<(String, Vec<u8>)>)> = None;
        let car_pack = if try_car {
            match pack_encrypted_blob_to_car(plaintext, &key, cs) {
                Ok((d, car)) if car.len() <= MAX_CAR_BYTES => Some((d, car)),
                Ok(_) if opts.transfer_mode == PinTransferMode::Auto => None,
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "CAR exceeds 64 MiB limit",
                    ))
                }
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
            }
        } else {
            None
        };

        let mut ok_count = 0usize;
        let mut last_err: Option<io::Error> = None;
        for ep in &self.endpoints {
            let mut ep_done = false;
            let mut ep_fallback = false;
            if let Some((_, ref car_bytes)) = car_pack {
                match Self::upload_car_to(ep, car_bytes).await {
                    Ok(()) => {
                        ok_count += 1;
                        ep_done = true;
                    }
                    Err(e) => {
                        let can_fallback = opts.transfer_mode == PinTransferMode::Auto
                            && match parse_pin_status_error(&e) {
                                Some((st, _, _)) => is_car_fallback_status(st),
                                None => is_transient_io_err(&e),
                            };
                        if can_fallback {
                            ep_fallback = true;
                        } else {
                            last_err = Some(e);
                            ep_done = true;
                        }
                    }
                }
            }
            if ep_done {
                continue;
            }
            if prepared_chunked.is_none() {
                prepared_chunked = Some(Self::prepare_chunked(plaintext, &key, cs)?);
            }
            let (ref desc, ref manifest_bytes, ref chunks) = prepared_chunked.as_ref().unwrap();
            let conc = if ep_fallback {
                1
            } else {
                opts.concurrency.clamp(1, 8)
            };
            match Self::upload_chunked_to(
                ep,
                &desc.cid,
                manifest_bytes,
                chunks,
                conc,
                ep_fallback || caller_key,
            )
            .await
            {
                Ok(()) => ok_count += 1,
                Err(e) => last_err = Some(e),
            }
        }
        if ok_count == 0 {
            return Err(last_err.unwrap_or_else(|| io::Error::other("all pin endpoints failed")));
        }
        if let Some((desc, _, _)) = prepared_chunked {
            Ok(core_to_crdt_desc(desc))
        } else {
            Ok(core_to_crdt_desc(car_pack.unwrap().0))
        }
    }

    fn prepare_chunked(
        plaintext: &[u8],
        key: &BlobKey,
        cs: u32,
    ) -> io::Result<(CoreDesc, Vec<u8>, Vec<(String, Vec<u8>)>)> {
        let total_size = plaintext.len() as u64;
        let count = expected_chunk_count(total_size, cs)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut chunks = Vec::with_capacity(count);
        let mut enc_only = Vec::with_capacity(count);
        let mut chunk_cids = Vec::with_capacity(count);
        for i in 0..count {
            let is_last = i + 1 == count;
            let slice = if total_size == 0 {
                &[][..]
            } else {
                let start = i * cs as usize;
                let end = (start + cs as usize).min(plaintext.len());
                &plaintext[start..end]
            };
            let ct = encrypt_chunk(key, cs, total_size, i as u32, is_last, slice)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let cid = cidv1_to_base32(&cidv1_raw_from_bytes(&ct));
            chunk_cids.push(cid.clone());
            enc_only.push(ct.clone());
            chunks.push((cid, ct));
        }
        let root_hash = merkle_root(&enc_only);
        let root_b64u = URL_SAFE_NO_PAD.encode(root_hash);
        let manifest_bytes = build_canonical_manifest_json(cs, total_size, &root_b64u, &chunk_cids)?;
        let manifest_cid = cidv1_to_base32(&cidv1_raw_from_bytes(&manifest_bytes));
        let desc = CoreDesc {
            v: 1,
            cid: manifest_cid,
            key: key.to_b64url(),
            size: total_size,
            merkle_root: root_b64u,
            chunk_size: cs,
            url: None,
        };
        Ok((desc, manifest_bytes, chunks))
    }

    async fn upload_car_to(ep: &PinEndpointState, car_bytes: &[u8]) -> io::Result<()> {
        for refreshed in 0..=1 {
            let token = ep.ensure_token().await?;
            let url = format!("{}/pins/v1/car", ep.base_url);
            let auth = format!("Bearer {token}");
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/vnd.ipld.car"),
            ];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            let resp = http_request_with_timeouts(
                "POST",
                &url,
                &hdrs,
                Some(car_bytes),
                ep.proxy.as_ref(),
                1024 * 1024,
                pin_transfer_timeout(car_bytes.len()),
                MIN_PIN_TRANSFER_TIMEOUT,
            )
            .await?;
            if resp.status == 200 || resp.status == 201 {
                return Ok(());
            }
            if resp.status == 401 && refreshed == 0 && ep.invalidate_token(&token).await {
                continue;
            }
            return Err(PinStatusError::from_status("POST /pins/v1/car", resp.status, &resp.body));
        }
        Err(io::Error::other("POST /pins/v1/car failed"))
    }

    async fn has_block_on(ep: &PinEndpointState, cid_str: &str) -> bool {
        let Ok(token) = ep.ensure_token().await else {
            return false;
        };
        let url = format!("{}/pins/v1/blocks/{cid_str}", ep.base_url);
        let auth = format!("Bearer {token}");
        let mut hdrs: Vec<(&str, &str)> = vec![("Authorization", auth.as_str())];
        if let Some(ref h) = ep.host_header {
            hdrs.push(("Host", h.as_str()));
        }
        if let Some(ref o) = ep.origin_header {
            hdrs.push(("Origin", o.as_str()));
        }
        http_request_with_timeouts(
            "HEAD",
            &url,
            &hdrs,
            None,
            ep.proxy.as_ref(),
            4096,
            MIN_PIN_TRANSFER_TIMEOUT,
            MIN_PIN_TRANSFER_TIMEOUT,
        )
        .await
        .is_ok_and(|r| r.status == 200)
    }

    async fn put_block_on(
        ep: &PinEndpointState,
        cid_str: &str,
        data: &[u8],
    ) -> io::Result<()> {
        let url = format!("{}/pins/v1/blocks/{cid_str}", ep.base_url);
        let mut last_err: Option<io::Error> = None;
        let mut refreshed = false;
        let mut attempt = 0usize;
        while attempt < 7 {
            let token = ep.ensure_token().await?;
            let auth = format!("Bearer {token}");
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/octet-stream"),
            ];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            match http_request_with_timeouts(
                "PUT",
                &url,
                &hdrs,
                Some(data),
                ep.proxy.as_ref(),
                65_536,
                pin_block_timeout(data.len()),
                MIN_PIN_TRANSFER_TIMEOUT,
            )
            .await
            {
                Ok(r) if r.status == 200 || r.status == 201 => return Ok(()),
                Ok(r) if r.status == 401 && !refreshed && ep.invalidate_token(&token).await => {
                    refreshed = true;
                    continue;
                }
                Ok(r) if r.status == 429 && attempt < 6 => {
                    last_err = Some(PinStatusError::from_status("PUT /pins/v1/blocks", r.status, &r.body));
                    tokio::time::sleep(pin_retry_backoff(Some(429), attempt)).await;
                    attempt += 1;
                }
                Ok(r) if is_transient_http_status(r.status) && attempt < 2 => {
                    last_err = Some(PinStatusError::from_status("PUT /pins/v1/blocks", r.status, &r.body));
                    tokio::time::sleep(pin_retry_backoff(Some(r.status), attempt)).await;
                    attempt += 1;
                }
                Ok(r) => return Err(PinStatusError::from_status("PUT /pins/v1/blocks", r.status, &r.body)),
                Err(e) if is_transient_io_err(&e) && attempt < 2 => {
                    last_err = Some(e);
                    tokio::time::sleep(pin_retry_backoff(None, attempt)).await;
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("PUT /pins/v1/blocks failed")))
    }

    async fn commit_manifest_on(
        ep: &PinEndpointState,
        root_cid: &str,
        manifest_bytes: &[u8],
    ) -> io::Result<()> {
        let url = format!("{}/pins/v1/pins/{root_cid}", ep.base_url);
        let mut last_err: Option<io::Error> = None;
        let mut refreshed = false;
        let mut attempt = 0usize;
        while attempt < 7 {
            let token = ep.ensure_token().await?;
            let auth = format!("Bearer {token}");
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/octet-stream"),
            ];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            match http_request_with_timeouts(
                "POST",
                &url,
                &hdrs,
                Some(manifest_bytes),
                ep.proxy.as_ref(),
                262_144,
                pin_block_timeout(manifest_bytes.len()),
                MIN_PIN_TRANSFER_TIMEOUT,
            )
            .await
            {
                Ok(resp) if resp.status == 200 || resp.status == 201 => return Ok(()),
                Ok(resp) if resp.status == 401 && !refreshed && ep.invalidate_token(&token).await => {
                    refreshed = true;
                    continue;
                }
                Ok(resp) if resp.status == 429 && attempt < 6 => {
                    last_err = Some(PinStatusError::from_status("POST /pins/v1/pins", resp.status, &resp.body));
                    tokio::time::sleep(pin_retry_backoff(Some(429), attempt)).await;
                    attempt += 1;
                }
                Ok(resp) => {
                    return Err(PinStatusError::from_status("POST /pins/v1/pins", resp.status, &resp.body));
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("POST /pins/v1/pins failed")))
    }

    async fn upload_chunked_to(
        ep: &PinEndpointState,
        root_cid: &str,
        manifest_bytes: &[u8],
        chunks: &[(String, Vec<u8>)],
        concurrency: usize,
        probe_first: bool,
    ) -> io::Result<()> {
        let mut unique: Vec<&(String, Vec<u8>)> = Vec::with_capacity(chunks.len());
        let mut seen = std::collections::HashSet::new();
        for entry in chunks {
            if seen.insert(entry.0.as_str()) {
                unique.push(entry);
            }
        }
        let mut confirmed = std::collections::HashSet::new();
        for repair in 0..=1 {
            let todo: Vec<&(String, Vec<u8>)> = unique
                .iter()
                .copied()
                .filter(|(c, _)| !confirmed.contains(c.as_str()))
                .collect();
            let do_probe = probe_first || repair > 0;
            let mut batch_start = 0usize;
            while batch_start < todo.len() {
                let batch_end = (batch_start + concurrency.max(1)).min(todo.len());
                let slice = &todo[batch_start..batch_end];
                let futs = slice.iter().map(|(cid, data)| async move {
                    if do_probe && Self::has_block_on(ep, cid).await {
                        return Ok::<&str, io::Error>(cid.as_str());
                    }
                    Self::put_block_on(ep, cid, data).await?;
                    Ok(cid.as_str())
                });
                let results = futures_util::future::join_all(futs).await;
                for r in results {
                    confirmed.insert(r?.to_string());
                }
                batch_start = batch_end;
            }
            match Self::commit_manifest_on(ep, root_cid, manifest_bytes).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if repair == 0 {
                        if let Some((400, code, missing)) = parse_pin_status_error(&e) {
                            if code == "missing_blocks" {
                                if missing.is_empty() {
                                    confirmed.clear();
                                } else {
                                    for m in missing {
                                        confirmed.remove(&m);
                                    }
                                }
                                continue;
                            }
                        }
                    }
                    return Err(e);
                }
            }
        }
        Err(io::Error::other("manifest commit failed after repair"))
    }

    pub async fn commit_manifest(&self, root_cid: &str, manifest_bytes: &[u8]) -> io::Result<()> {
        let expected = cidv1_from_base32(root_cid)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        if !cidv1_verify_bytes(&expected, manifest_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "manifest bytes do not match root_cid",
            ));
        }
        let mut ok = 0usize;
        let mut last_err: Option<io::Error> = None;
        for ep in &self.endpoints {
            match Self::commit_manifest_on(ep, root_cid, manifest_bytes).await {
                Ok(()) => ok += 1,
                Err(e) => last_err = Some(e),
            }
        }
        if ok > 0 {
            Ok(())
        } else {
            Err(last_err.unwrap_or_else(|| io::Error::other("commit_manifest failed")))
        }
    }

    /// Downloads a blob across configured endpoints, using single-shot CARv1 when it fits
    /// within `64 MiB` and automatically falling back to block-by-block fetch with fail-closed
    /// Merkle verification before decryption when larger (up to `256 MiB`) or on transient CAR error.
    pub async fn get_blob(
        &self,
        desc: &BlobDescriptor,
        max_car_bytes: Option<usize>,
    ) -> io::Result<Vec<u8>> {
        self.get_blob_with_options(
            desc,
            PinTransferOptions {
                max_bytes: max_car_bytes,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn get_blob_chunked(
        &self,
        desc: &BlobDescriptor,
        opts: PinTransferOptions,
    ) -> io::Result<Vec<u8>> {
        self.get_blob_with_options(
            desc,
            PinTransferOptions {
                transfer_mode: PinTransferMode::Chunked,
                ..opts
            },
        )
        .await
    }

    pub async fn get_blob_with_options(
        &self,
        desc: &BlobDescriptor,
        opts: PinTransferOptions,
    ) -> io::Result<Vec<u8>> {
        let core_desc = crdt_to_core_desc(desc, self.allow_wire_url)?;
        core_desc
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let eff_max = opts.max_bytes.unwrap_or(MAX_BLOB_BYTES).min(MAX_BLOB_BYTES);
        if core_desc.size > eff_max as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blob descriptor size exceeds max_bytes limit",
            ));
        }
        let car_cap = eff_max.min(MAX_CAR_BYTES);
        let est_car = estimated_car_bytes(core_desc.size, core_desc.chunk_size);
        let try_car = match opts.transfer_mode {
            PinTransferMode::Car => true,
            PinTransferMode::Chunked => false,
            PinTransferMode::Auto => est_car <= car_cap as u64,
        };
        let car_timeout_bytes = (est_car.saturating_add(65_536) as usize).min(car_cap);

        let mut last_err: Option<io::Error> = None;
        for ep in &self.endpoints {
            let mut ep_fallback = false;
            let mut ep_handled = false;
            if try_car {
                let url = format!("{}/pins/v1/car/{}", ep.base_url, core_desc.cid);
                let mut refreshed = false;
                loop {
                    let token = match ep.ensure_token().await {
                        Ok(t) => t,
                        Err(e) => {
                            last_err = Some(e);
                            ep_handled = true;
                            break;
                        }
                    };
                    let auth = format!("Bearer {token}");
                    let mut hdrs: Vec<(&str, &str)> = vec![("Authorization", auth.as_str())];
                    if let Some(ref h) = ep.host_header {
                        hdrs.push(("Host", h.as_str()));
                    }
                    if let Some(ref o) = ep.origin_header {
                        hdrs.push(("Origin", o.as_str()));
                    }
                    match http_request_with_timeouts(
                        "GET",
                        &url,
                        &hdrs,
                        None,
                        ep.proxy.as_ref(),
                        car_cap,
                        MIN_PIN_TRANSFER_TIMEOUT,
                        pin_transfer_timeout(car_timeout_bytes),
                    )
                    .await
                    {
                        Ok(resp) if resp.status == 200 => {
                            match unpack_and_decrypt_car(&resp.body, &core_desc, car_cap) {
                                Ok(pt) => return Ok(pt),
                                Err(e) => {
                                    last_err = Some(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
                                    ep_handled = true;
                                    break;
                                }
                            }
                        }
                        Ok(resp) if resp.status == 401 && !refreshed && ep.invalidate_token(&token).await => {
                            refreshed = true;
                            continue;
                        }
                        Ok(resp) => {
                            let e = PinStatusError::from_status("GET /pins/v1/car", resp.status, &resp.body);
                            if opts.transfer_mode == PinTransferMode::Auto && is_car_fallback_status(resp.status) {
                                ep_fallback = true;
                            } else {
                                last_err = Some(e);
                                ep_handled = true;
                            }
                            break;
                        }
                        Err(e) => {
                            if opts.transfer_mode == PinTransferMode::Auto && is_transient_io_err(&e) {
                                ep_fallback = true;
                            } else {
                                last_err = Some(e);
                                ep_handled = true;
                            }
                            break;
                        }
                    }
                }
            }
            if ep_handled || (!ep_fallback && opts.transfer_mode == PinTransferMode::Car) {
                continue;
            }
            let conc = if ep_fallback {
                1
            } else {
                opts.concurrency.clamp(1, 8)
            };
            match Self::download_chunked_from(ep, &core_desc, conc).await {
                Ok(pt) => return Ok(pt),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("blob not found on any pin endpoint")))
    }

    async fn get_block_on(
        ep: &PinEndpointState,
        cid_str: &str,
        max_bytes: usize,
    ) -> io::Result<Vec<u8>> {
        let expected_cid = cidv1_from_base32(cid_str)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let url = format!("{}/pins/v1/blocks/{cid_str}", ep.base_url);
        let mut last_err: Option<io::Error> = None;
        let mut refreshed = false;
        let mut attempt = 0usize;
        while attempt < 7 {
            let token = ep.ensure_token().await?;
            let auth = format!("Bearer {token}");
            let mut hdrs: Vec<(&str, &str)> = vec![("Authorization", auth.as_str())];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            match http_request_with_timeouts(
                "GET",
                &url,
                &hdrs,
                None,
                ep.proxy.as_ref(),
                max_bytes,
                MIN_PIN_TRANSFER_TIMEOUT,
                pin_block_timeout(max_bytes),
            )
            .await
            {
                Ok(r) if r.status == 200 => {
                    if !cidv1_verify_bytes(&expected_cid, &r.body) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "block digest does not match requested CID",
                        ));
                    }
                    return Ok(r.body);
                }
                Ok(r) if r.status == 401 && !refreshed && ep.invalidate_token(&token).await => {
                    refreshed = true;
                    continue;
                }
                Ok(r) if r.status == 429 && attempt < 6 => {
                    last_err = Some(PinStatusError::from_status("GET /pins/v1/blocks", r.status, &r.body));
                    tokio::time::sleep(pin_retry_backoff(Some(429), attempt)).await;
                    attempt += 1;
                }
                Ok(r) if is_transient_http_status(r.status) && attempt < 2 => {
                    last_err = Some(PinStatusError::from_status("GET /pins/v1/blocks", r.status, &r.body));
                    tokio::time::sleep(pin_retry_backoff(Some(r.status), attempt)).await;
                    attempt += 1;
                }
                Ok(r) => return Err(PinStatusError::from_status("GET /pins/v1/blocks", r.status, &r.body)),
                Err(e) if is_transient_io_err(&e) && attempt < 2 => {
                    last_err = Some(e);
                    tokio::time::sleep(pin_retry_backoff(None, attempt)).await;
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("GET /pins/v1/blocks failed")))
    }

    async fn download_chunked_from(
        ep: &PinEndpointState,
        desc: &CoreDesc,
        concurrency: usize,
    ) -> io::Result<Vec<u8>> {
        let manifest_bytes =
            Self::get_block_on(ep, &desc.cid, MAX_BLOCK_RESPONSE_BYTES).await?;
        let manifest_val: Value = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let v = manifest_val.get("v").and_then(Value::as_u64);
        let cs = manifest_val.get("chunk_size").and_then(Value::as_u64);
        let sz = manifest_val.get("size").and_then(Value::as_u64);
        let mr = manifest_val.get("merkle_root").and_then(Value::as_str);
        let chunks_arr = manifest_val
            .get("chunks")
            .and_then(Value::as_array)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "manifest missing chunks"))?;
        if v != Some(1)
            || cs != Some(desc.chunk_size as u64)
            || sz != Some(desc.size)
            || mr != Some(desc.merkle_root.as_str())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest fields do not match descriptor",
            ));
        }
        let expected_cnt = expected_chunk_count(desc.size, desc.chunk_size)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if chunks_arr.len() != expected_cnt {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest chunk count mismatch",
            ));
        }
        let mut chunk_cids = Vec::with_capacity(expected_cnt);
        for item in chunks_arr {
            let s = item
                .as_str()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "non-string chunk CID"))?;
            chunk_cids.push(s.to_string());
        }
        let canon_cid = canonical_manifest_cid(
            desc.chunk_size,
            desc.size,
            &desc.merkle_root,
            &chunk_cids,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if canon_cid != desc.cid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest CID does not match descriptor",
            ));
        }
        let max_chunk_bytes = (desc.chunk_size as usize).saturating_add(16);
        let mut enc_chunks: Vec<Vec<u8>> = Vec::with_capacity(expected_cnt);
        let mut batch_start = 0usize;
        while batch_start < chunk_cids.len() {
            let batch_end = (batch_start + concurrency.max(1)).min(chunk_cids.len());
            let futs = chunk_cids[batch_start..batch_end]
                .iter()
                .map(|cid| Self::get_block_on(ep, cid, max_chunk_bytes));
            let res = futures_util::future::join_all(futs).await;
            for r in res {
                enc_chunks.push(r?);
            }
            batch_start = batch_end;
        }
        // Fail-closed: verify full Merkle root BEFORE decrypting any chunk.
        let expected_root = URL_SAFE_NO_PAD
            .decode(&desc.merkle_root)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let computed_root = merkle_root(&enc_chunks);
        if !ct_eq_32(&computed_root, &expected_root) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blob merkle_root mismatch",
            ));
        }
        let key = BlobKey::from_b64url(&desc.key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut out = Vec::with_capacity(desc.size as usize);
        for (i, ct) in enc_chunks.iter().enumerate() {
            let is_last = i + 1 == expected_cnt;
            let pt = decrypt_chunk(&key, desc.chunk_size, desc.size, i as u32, is_last, ct)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk decryption failed"))?;
            out.extend_from_slice(&pt);
        }
        if out.len() as u64 != desc.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decrypted blob size mismatch",
            ));
        }
        Ok(out)
    }

    pub async fn put_block(&self, data: &[u8]) -> io::Result<String> {
        let cid = cidv1_raw_from_bytes(data);
        let cid_str = cidv1_to_base32(&cid);
        let mut ok_count = 0usize;
        let mut last_err: Option<io::Error> = None;
        for ep in &self.endpoints {
            let token = match ep.ensure_token().await {
                Ok(t) => t,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let url = format!("{}/pins/v1/blocks/{cid_str}", ep.base_url);
            let auth = format!("Bearer {token}");
            let mut hdrs: Vec<(&str, &str)> = vec![
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/octet-stream"),
            ];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            match http_request_with_timeouts(
                "PUT",
                &url,
                &hdrs,
                Some(data),
                ep.proxy.as_ref(),
                65_536,
                pin_block_timeout(data.len()),
                MIN_PIN_TRANSFER_TIMEOUT,
            )
            .await
            {
                Ok(r) if r.status == 200 || r.status == 201 => ok_count += 1,
                Ok(r) => {
                    last_err = Some(io::Error::other(format!(
                        "PUT /pins/v1/blocks returned status {}",
                        r.status
                    )))
                }
                Err(e) => last_err = Some(e),
            }
        }
        if ok_count == 0 {
            return Err(last_err.unwrap_or_else(|| io::Error::other("all pin endpoints failed")));
        }
        Ok(cid_str)
    }

    pub async fn get_block(&self, cid_str: &str) -> io::Result<Vec<u8>> {
        let expected_cid = cidv1_from_base32(cid_str)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut last_err: Option<io::Error> = None;
        for ep in &self.endpoints {
            let token = match ep.ensure_token().await {
                Ok(t) => t,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let url = format!("{}/pins/v1/blocks/{cid_str}", ep.base_url);
            let auth = format!("Bearer {token}");
            let mut hdrs: Vec<(&str, &str)> = vec![("Authorization", auth.as_str())];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            match http_request_with_timeouts(
                "GET",
                &url,
                &hdrs,
                None,
                ep.proxy.as_ref(),
                MAX_BLOCK_RESPONSE_BYTES,
                MIN_PIN_TRANSFER_TIMEOUT,
                pin_block_timeout(MAX_BLOCK_RESPONSE_BYTES),
            )
            .await
            {
                Ok(r) if r.status == 200 => {
                    if !cidv1_verify_bytes(&expected_cid, &r.body) {
                        last_err = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "block digest does not match requested CID",
                        ));
                        continue;
                    }
                    return Ok(r.body);
                }
                Ok(r) => {
                    last_err = Some(io::Error::other(format!(
                        "GET /pins/v1/blocks returned status {}",
                        r.status
                    )))
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("block not found on any pin endpoint")))
    }

    pub async fn has_block(&self, cid_str: &str) -> io::Result<bool> {
        cidv1_from_base32(cid_str)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        for ep in &self.endpoints {
            let Ok(token) = ep.ensure_token().await else {
                continue;
            };
            let url = format!("{}/pins/v1/blocks/{cid_str}", ep.base_url);
            let auth = format!("Bearer {token}");
            let mut hdrs: Vec<(&str, &str)> = vec![("Authorization", auth.as_str())];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            if let Ok(r) =
                http_request_with_limit("HEAD", &url, &hdrs, None, ep.proxy.as_ref(), 4096).await
            {
                if r.status == 200 {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub async fn delete_pin(&self, cid_str: &str) -> io::Result<()> {
        cidv1_from_base32(cid_str)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut ok = false;
        let mut last_err: Option<io::Error> = None;
        for ep in &self.endpoints {
            let token = match ep.ensure_token().await {
                Ok(t) => t,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let url = format!("{}/pins/v1/pins/{cid_str}", ep.base_url);
            let auth = format!("Bearer {token}");
            let mut hdrs: Vec<(&str, &str)> = vec![("Authorization", auth.as_str())];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            match http_request_with_limit("DELETE", &url, &hdrs, None, ep.proxy.as_ref(), 65_536)
                .await
            {
                Ok(r) if r.status == 200 || r.status == 204 => ok = true,
                Ok(r) => {
                    last_err = Some(io::Error::other(format!(
                        "DELETE /pins/v1/pins returned status {}",
                        r.status
                    )))
                }
                Err(e) => last_err = Some(e),
            }
        }
        if ok {
            Ok(())
        } else {
            Err(last_err.unwrap_or_else(|| io::Error::other("delete_pin failed")))
        }
    }
}

/// Adapts a `PinClient` into the CRDT `BlobStore` trait.
pub struct PinBlobStore {
    client: Arc<PinClient>,
    chunk_size: u32,
}

impl PinBlobStore {
    pub fn new(client: Arc<PinClient>) -> Self {
        Self {
            client,
            chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }

    pub fn with_chunk_size(mut self, chunk_size: u32) -> Self {
        self.chunk_size = chunk_size;
        self
    }
}

impl BlobStore for PinBlobStore {
    fn put(
        &self,
        data: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = io::Result<BlobDescriptor>> + Send + '_>> {
        let client = Arc::clone(&self.client);
        let cs = self.chunk_size;
        Box::pin(async move { client.put_blob(&data, Some(cs)).await })
    }

    fn get(
        &self,
        desc: &BlobDescriptor,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + '_>> {
        let client = Arc::clone(&self.client);
        let d = desc.clone();
        Box::pin(async move { client.get_blob(&d, None).await })
    }
}

// ---------------------------------------------------------------------------
// Resumable live P2P DataChannel streaming (AP2F v1)
// ---------------------------------------------------------------------------

/// Stateful sender for a single `AP2F` v1 encrypted Merkle transfer.
pub struct BlobSender {
    pub transfer_id: [u8; 16],
    pub target_peer: String,
    pub descriptor: BlobDescriptor,
    enc_chunks: Vec<Vec<u8>>,
    proofs: Vec<Vec<u8>>,
    window_chunks: usize,
    next_to_send: u32,
    range_end: u32,
    acked_contiguous: u32,
    high_water_sent: u32,
    range_requests: usize,
    max_range_requests: usize,
}

impl std::fmt::Debug for BlobSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobSender")
            .field("cid", &self.descriptor.cid)
            .field("chunks", &self.enc_chunks.len())
            .field("acked", &self.acked_contiguous)
            .finish()
    }
}

impl BlobSender {
    pub fn new(
        target_peer: impl Into<String>,
        plaintext: &[u8],
        chunk_size: Option<u32>,
    ) -> io::Result<Self> {
        let target_peer = target_peer.into();
        let cs = chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        let total_size = plaintext.len() as u64;
        let count = expected_chunk_count(total_size, cs)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let mut raw_key = Zeroizing::new([0u8; BLOB_COMBINED_KEY_LEN]);
        OsRng.fill_bytes(&mut *raw_key);
        let key = BlobKey::from_combined(&*raw_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut transfer_id = [0u8; 16];
        OsRng.fill_bytes(&mut transfer_id);

        let mut enc_chunks = Vec::with_capacity(count);
        let mut chunk_cids = Vec::with_capacity(count);
        for i in 0..count {
            let is_last = i + 1 == count;
            let slice = if total_size == 0 {
                &[][..]
            } else {
                let start = i * cs as usize;
                let end = (start + cs as usize).min(plaintext.len());
                &plaintext[start..end]
            };
            let ct = encrypt_chunk(&key, cs, total_size, i as u32, is_last, slice)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            chunk_cids.push(cidv1_to_base32(&cidv1_raw_from_bytes(&ct)));
            enc_chunks.push(ct);
        }
        let root_hash = merkle_root(&enc_chunks);
        let root_b64 = URL_SAFE_NO_PAD.encode(root_hash);
        let manifest_cid = canonical_manifest_cid(cs, total_size, &root_b64, &chunk_cids)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut proofs = Vec::with_capacity(count);
        for i in 0..count {
            let p = merkle_proof(&enc_chunks, i)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let pb = encode_merkle_proof(&p)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            proofs.push(pb);
        }

        Ok(Self {
            transfer_id,
            target_peer,
            descriptor: BlobDescriptor {
                v: 1,
                cid: manifest_cid,
                key: key.to_b64url(),
                size: total_size,
                merkle_root: root_b64,
                chunk_size: cs as u64,
                url: None,
            },
            enc_chunks,
            proofs,
            window_chunks: DEFAULT_STREAM_WINDOW_CHUNKS,
            next_to_send: 0,
            range_end: count as u32,
            acked_contiguous: 0,
            high_water_sent: 0,
            range_requests: 0,
            max_range_requests: (count * 2).max(16),
        })
    }

    pub fn with_window_chunks(mut self, window: usize) -> Self {
        self.window_chunks = window.max(1);
        self
    }

    pub fn offer_frame(&self) -> io::Result<Vec<u8>> {
        let body = serde_json::to_vec(&self.descriptor)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        encode_ap2f_frame(&Ap2fFrame {
            kind: Ap2fKind::Offer,
            transfer_id: self.transfer_id,
            index: 0,
            total: self.enc_chunks.len() as u32,
            target_peer: Some(self.target_peer.clone()),
            body,
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn handle_frame(&mut self, from_peer: &str, raw: &[u8]) -> Vec<Vec<u8>> {
        if from_peer != self.target_peer {
            return Vec::new();
        }
        let Some(frame) = decode_ap2f_frame(raw) else {
            return Vec::new();
        };
        if frame.transfer_id != self.transfer_id {
            return Vec::new();
        }
        match frame.target_peer.as_deref() {
            Some(tp) if !tp.is_empty() && tp != self.target_peer => {}
            _ => return Vec::new(),
        }
        match frame.kind {
            Ap2fKind::RangeRequest => {
                if frame.body.len() != 8 || self.range_requests >= self.max_range_requests {
                    return Vec::new();
                }
                let start = u32::from_be_bytes(frame.body[0..4].try_into().unwrap());
                let end = u32::from_be_bytes(frame.body[4..8].try_into().unwrap())
                    .min(self.enc_chunks.len() as u32);
                if start >= end {
                    return Vec::new();
                }
                self.range_requests += 1;
                self.next_to_send = start;
                self.range_end = end;
                self.acked_contiguous = start;
                self.high_water_sent = self.high_water_sent.max(start);
                self.drain_window()
            }
            Ap2fKind::Ack => {
                if frame.body.len() != 4 {
                    return Vec::new();
                }
                let total = self.enc_chunks.len() as u32;
                let next_needed = u32::from_be_bytes(frame.body[0..4].try_into().unwrap());
                if next_needed > self.high_water_sent || next_needed <= self.acked_contiguous {
                    return Vec::new();
                }
                self.acked_contiguous = next_needed;
                if self.acked_contiguous == total && self.high_water_sent == total {
                    if let Ok(done) = encode_ap2f_frame(&Ap2fFrame {
                        kind: Ap2fKind::Complete,
                        transfer_id: self.transfer_id,
                        index: total,
                        total,
                        target_peer: Some(self.target_peer.clone()),
                        body: Vec::new(),
                    }) {
                        return vec![done];
                    }
                    return Vec::new();
                }
                self.drain_window()
            }
            _ => Vec::new(),
        }
    }

    pub fn drain_window(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let total = self.enc_chunks.len() as u32;
        while self.next_to_send < self.range_end
            && self.next_to_send >= self.acked_contiguous
            && (self.next_to_send - self.acked_contiguous) < self.window_chunks as u32
            && out.len() < self.window_chunks
        {
            let i = self.next_to_send as usize;
            let proof = &self.proofs[i];
            let ct = &self.enc_chunks[i];
            let mut body = Vec::with_capacity(2 + proof.len() + ct.len());
            body.extend_from_slice(&(proof.len() as u16).to_be_bytes());
            body.extend_from_slice(proof);
            body.extend_from_slice(ct);
            if let Ok(encoded) = encode_ap2f_frame(&Ap2fFrame {
                kind: Ap2fKind::Chunk,
                transfer_id: self.transfer_id,
                index: self.next_to_send,
                total,
                target_peer: Some(self.target_peer.clone()),
                body,
            }) {
                out.push(encoded);
            }
            self.next_to_send += 1;
            self.high_water_sent = self.high_water_sent.max(self.next_to_send);
        }
        out
    }
}

struct IncomingTransfer {
    from_peer: String,
    transfer_id: [u8; 16],
    descriptor: CoreDesc,
    key: BlobKey,
    expected_root: [u8; 32],
    total_chunks: u32,
    verified_chunks: BTreeMap<u32, (String, Vec<u8>)>,
    complete: bool,
    seq: u64,
}

impl IncomingTransfer {
    fn next_contiguous(&self) -> u32 {
        let mut n = 0u32;
        while self.verified_chunks.contains_key(&n) {
            n += 1;
        }
        n
    }
}

/// Multi-transfer receiver for `AP2F` v1 encrypted Merkle streaming.
/// Binds each transfer to `(from_peer, transfer_id)`, verifies Merkle proof,
/// AEAD tag, and canonical manifest CID before accepting completion.
pub struct BlobReceiver {
    self_peer: String,
    max_blob_bytes: u64,
    max_concurrent: usize,
    next_seq: Mutex<u64>,
    transfers: Mutex<HashMap<(String, [u8; 16]), IncomingTransfer>>,
}

impl BlobReceiver {
    pub fn new(self_peer: impl Into<String>) -> Self {
        Self {
            self_peer: self_peer.into(),
            max_blob_bytes: DEFAULT_MAX_STREAM_BLOB_BYTES,
            max_concurrent: DEFAULT_MAX_CONCURRENT_TRANSFERS,
            next_seq: Mutex::new(0),
            transfers: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_max_blob_bytes(mut self, max_bytes: u64) -> Self {
        self.max_blob_bytes = max_bytes;
        self
    }

    pub fn with_max_concurrent(mut self, max_concurrent: usize) -> Self {
        self.max_concurrent = max_concurrent.max(1);
        self
    }

    pub fn resume_request(&self, transfer_id: [u8; 16]) -> Option<Vec<u8>> {
        let g = self.transfers.lock().unwrap_or_else(|e| e.into_inner());
        let tr = g
            .values()
            .filter(|t| t.transfer_id == transfer_id && !t.complete)
            .max_by_key(|t| t.seq)?;
        let start = tr.next_contiguous();
        let mut body = Vec::with_capacity(8);
        body.extend_from_slice(&start.to_be_bytes());
        body.extend_from_slice(&tr.total_chunks.to_be_bytes());
        encode_ap2f_frame(&Ap2fFrame {
            kind: Ap2fKind::RangeRequest,
            transfer_id,
            index: start,
            total: tr.total_chunks,
            target_peer: Some(tr.from_peer.clone()),
            body,
        })
        .ok()
    }

    pub fn take_completed(&self, transfer_id: [u8; 16]) -> Option<Vec<u8>> {
        let mut g = self.transfers.lock().unwrap_or_else(|e| e.into_inner());
        let key = g
            .iter()
            .filter(|((_, tid), t)| *tid == transfer_id && t.complete)
            .max_by_key(|(_, t)| t.seq)
            .map(|(k, _)| k.clone())?;
        let tr = g.remove(&key)?;
        let mut out = Vec::with_capacity(tr.descriptor.size as usize);
        for i in 0..tr.total_chunks {
            out.extend_from_slice(&tr.verified_chunks.get(&i)?.1);
        }
        if out.len() as u64 != tr.descriptor.size {
            return None;
        }
        Some(out)
    }

    fn evict_one_for_peer(
        g: &mut HashMap<(String, [u8; 16]), IncomingTransfer>,
        peer: &str,
        per_peer_cap: usize,
    ) {
        let peer_cnt = g.keys().filter(|(p, _)| p == peer).count();
        if peer_cnt >= per_peer_cap {
            if let Some(evict_key) = g
                .iter()
                .filter(|((p, _), t)| p == peer && !t.complete)
                .min_by_key(|(_, t)| t.seq)
                .or_else(|| {
                    g.iter()
                        .filter(|((p, _), _)| p == peer)
                        .min_by_key(|(_, t)| t.seq)
                })
                .map(|(k, _)| k.clone())
            {
                g.remove(&evict_key);
                return;
            }
        }
        let global_cap = per_peer_cap.saturating_mul(8);
        if g.len() >= global_cap {
            let mut counts: HashMap<&str, usize> = HashMap::new();
            for (p, _) in g.keys() {
                *counts.entry(p.as_str()).or_insert(0) += 1;
            }
            if let Some(heavy_peer) = counts
                .into_iter()
                .max_by_key(|(_, c)| *c)
                .map(|(p, _)| p.to_string())
            {
                if let Some(evict_key) = g
                    .iter()
                    .filter(|((p, _), t)| p == &heavy_peer && !t.complete)
                    .min_by_key(|(_, t)| t.seq)
                    .or_else(|| {
                        g.iter()
                            .filter(|((p, _), _)| p == &heavy_peer)
                            .min_by_key(|(_, t)| t.seq)
                    })
                    .map(|(k, _)| k.clone())
                {
                    g.remove(&evict_key);
                }
            }
        }
    }

    /// Processes an inbound `AP2F` frame from `from_peer`.
    /// Returns `(outbound_reply_frames, completed_transfer_id)`.
    pub fn handle_frame(&self, from_peer: &str, raw: &[u8]) -> (Vec<Vec<u8>>, Option<[u8; 16]>) {
        if from_peer.is_empty() || from_peer == self.self_peer {
            return (Vec::new(), None);
        }
        let Some(frame) = decode_ap2f_frame(raw) else {
            return (Vec::new(), None);
        };
        if frame.target_peer.as_deref() != Some(self.self_peer.as_str()) {
            return (Vec::new(), None);
        }
        let slot_key = (from_peer.to_string(), frame.transfer_id);
        match frame.kind {
            Ap2fKind::Offer => {
                let Ok(desc) = validate_blob_descriptor_json(&frame.body, self.max_blob_bytes, false)
                else {
                    return (Vec::new(), None);
                };
                let Ok(key) = BlobKey::from_b64url(&desc.key) else {
                    return (Vec::new(), None);
                };
                let Ok(root_vec) = URL_SAFE_NO_PAD.decode(&desc.merkle_root) else {
                    return (Vec::new(), None);
                };
                let Ok(expected_root): Result<[u8; 32], _> = root_vec.try_into() else {
                    return (Vec::new(), None);
                };
                let Ok(total_chunks) = expected_chunk_count(desc.size, desc.chunk_size) else {
                    return (Vec::new(), None);
                };
                let mut g = self.transfers.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = g.get(&slot_key) {
                    if existing.complete {
                        return (Vec::new(), None);
                    }
                    let start = existing.next_contiguous();
                    let mut body = Vec::with_capacity(8);
                    body.extend_from_slice(&start.to_be_bytes());
                    body.extend_from_slice(&existing.total_chunks.to_be_bytes());
                    let reply = encode_ap2f_frame(&Ap2fFrame {
                        kind: Ap2fKind::RangeRequest,
                        transfer_id: frame.transfer_id,
                        index: start,
                        total: existing.total_chunks,
                        target_peer: Some(from_peer.to_string()),
                        body,
                    })
                    .into_iter()
                    .collect();
                    return (reply, None);
                }
                Self::evict_one_for_peer(&mut g, from_peer, self.max_concurrent);
                let seq = {
                    let mut sg = self.next_seq.lock().unwrap_or_else(|e| e.into_inner());
                    *sg = sg.wrapping_add(1);
                    *sg
                };
                let total_u32 = total_chunks as u32;
                g.insert(
                    slot_key,
                    IncomingTransfer {
                        from_peer: from_peer.to_string(),
                        transfer_id: frame.transfer_id,
                        descriptor: desc,
                        key,
                        expected_root,
                        total_chunks: total_u32,
                        verified_chunks: BTreeMap::new(),
                        complete: false,
                        seq,
                    },
                );
                let mut body = Vec::with_capacity(8);
                body.extend_from_slice(&0u32.to_be_bytes());
                body.extend_from_slice(&total_u32.to_be_bytes());
                let reply = encode_ap2f_frame(&Ap2fFrame {
                    kind: Ap2fKind::RangeRequest,
                    transfer_id: frame.transfer_id,
                    index: 0,
                    total: total_u32,
                    target_peer: Some(from_peer.to_string()),
                    body,
                })
                .into_iter()
                .collect();
                (reply, None)
            }
            Ap2fKind::Chunk => {
                if frame.body.len() < 2 {
                    return (Vec::new(), None);
                }
                let proof_len = u16::from_be_bytes([frame.body[0], frame.body[1]]) as usize;
                if frame.body.len() < 2 + proof_len {
                    return (Vec::new(), None);
                }
                let proof_bytes = &frame.body[2..2 + proof_len];
                let ct = &frame.body[2 + proof_len..];
                let Some(proof) = decode_merkle_proof(proof_bytes) else {
                    return (Vec::new(), None);
                };

                let mut g = self.transfers.lock().unwrap_or_else(|e| e.into_inner());
                let Some(tr) = g.get_mut(&slot_key) else {
                    return (Vec::new(), None);
                };
                if tr.complete || frame.index >= tr.total_chunks {
                    return (Vec::new(), None);
                }
                if !verify_merkle_proof(ct, &proof, &tr.expected_root) {
                    return (Vec::new(), None);
                }
                let is_last = frame.index + 1 == tr.total_chunks;
                let Some(pt) = decrypt_chunk(
                    &tr.key,
                    tr.descriptor.chunk_size,
                    tr.descriptor.size,
                    frame.index,
                    is_last,
                    ct,
                ) else {
                    return (Vec::new(), None);
                };
                let cid_b32 = cidv1_to_base32(&cidv1_raw_from_bytes(ct));
                tr.verified_chunks
                    .entry(frame.index)
                    .or_insert((cid_b32, pt));
                let next = tr.next_contiguous();
                let total_chunks = tr.total_chunks;
                let completed = if next == total_chunks {
                    let chunk_cids: Vec<String> = (0..total_chunks)
                        .filter_map(|i| tr.verified_chunks.get(&i).map(|(c, _)| c.clone()))
                        .collect();
                    let ok = canonical_manifest_cid(
                        tr.descriptor.chunk_size,
                        tr.descriptor.size,
                        &tr.descriptor.merkle_root,
                        &chunk_cids,
                    )
                    .is_ok_and(|cid| cid == tr.descriptor.cid);
                    if !ok {
                        g.remove(&slot_key);
                        return (Vec::new(), None);
                    }
                    tr.complete = true;
                    Some(frame.transfer_id)
                } else {
                    None
                };
                let ack = encode_ap2f_frame(&Ap2fFrame {
                    kind: Ap2fKind::Ack,
                    transfer_id: frame.transfer_id,
                    index: next,
                    total: total_chunks,
                    target_peer: Some(from_peer.to_string()),
                    body: next.to_be_bytes().to_vec(),
                })
                .into_iter()
                .collect();
                (ack, completed)
            }
            Ap2fKind::Cancel => {
                let mut g = self.transfers.lock().unwrap_or_else(|e| e.into_inner());
                g.remove(&slot_key);
                (Vec::new(), None)
            }
            _ => (Vec::new(), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_transfer_timeout_scales_by_64kib_floor() {
        assert_eq!(pin_transfer_timeout(0), Duration::from_secs(45));
        assert_eq!(pin_transfer_timeout(1), Duration::from_secs(45));
        assert_eq!(pin_transfer_timeout(30 * 65_536), Duration::from_secs(45));
        assert_eq!(
            pin_transfer_timeout(30 * 65_536 + 1),
            Duration::from_secs(46)
        );
        assert_eq!(
            pin_transfer_timeout(32 * 1024 * 1024),
            Duration::from_secs(527)
        );
        assert_eq!(
            pin_transfer_timeout(64 * 1024 * 1024),
            Duration::from_secs(1039)
        );
        assert_eq!(pin_block_timeout(0), Duration::from_secs(45));
        assert_eq!(pin_block_timeout(65_536), Duration::from_secs(79));
    }
}
