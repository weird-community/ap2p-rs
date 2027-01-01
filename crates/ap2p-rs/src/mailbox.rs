use std::cmp::Ordering;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ap2p_core::{
    MailboxEngine, MailboxRotation, NamespaceConfig, RevocationStore, RevocationTombstone,
    RoomSecret,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::net::{http_request_with_timeouts, is_onion_url, ProxyConfig};
use crate::rng::OsRng;

const MAILBOX_META_TIMEOUT: Duration = Duration::from_secs(30);
const MAILBOX_POLL_TIMEOUT: Duration = Duration::from_secs(60);
const MAILBOX_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAILBOX_DEFAULT_PAGE_LIMIT: usize = 50;
const MAILBOX_SLOW_PAGE_LIMIT: usize = 5;
const MAILBOX_MAX_PAGES_PER_BUCKET: usize = 64;

fn mailbox_deposit_timeout(bytes: usize) -> Duration {
    Duration::from_secs(bytes.div_ceil(1024).max(30) as u64 + 15)
}

fn is_timeout_or_gateway_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) || e.to_string().to_ascii_lowercase().contains("timed out")
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn compare_decimal_seq(a: &str, b: &str) -> Option<Ordering> {
    let da = a.trim();
    let db = b.trim();
    if da.is_empty() || db.is_empty() || !da.bytes().all(|c| c.is_ascii_digit()) || !db.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let sa = da.trim_start_matches('0');
    let sb = db.trim_start_matches('0');
    Some(sa.len().cmp(&sb.len()).then_with(|| sa.cmp(sb)))
}

fn increment_decimal_seq(s: &str) -> Option<String> {
    let d = s.trim();
    if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let mut bytes = d.as_bytes().to_vec();
    let mut carry = 1u8;
    for b in bytes.iter_mut().rev() {
        if carry == 0 {
            break;
        }
        let v = (*b - b'0') + carry;
        *b = b'0' + (v % 10);
        carry = v / 10;
    }
    if carry > 0 {
        bytes.insert(0, b'1');
    }
    let out = String::from_utf8(bytes).ok()?;
    let trimmed = out.trim_start_matches('0');
    Some(if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() })
}

fn validate_decimal_seq(s: &str, label: &str) -> io::Result<String> {
    let d = s.trim();
    if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} must be an unsigned decimal integer string"),
        ));
    }
    let trimmed = d.trim_start_matches('0');
    Ok(if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() })
}

/// Short-lived mailbox bearer token with expiry metadata (redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct MailboxToken {
    pub token: String,
    pub expires_at_unix_s: u64,
    pub room: Option<String>,
}

impl std::fmt::Debug for MailboxToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxToken")
            .field("token", &"<redacted>")
            .field("expires_at_unix_s", &self.expires_at_unix_s)
            .field("room", &self.room)
            .finish()
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Supplies and caches bearer tokens across multiple `MailboxClient` rooms.
pub trait MailboxTokenProvider: Send + Sync {
    fn token<'a>(
        &'a self,
        base_url: &'a str,
        room: Option<&'a str>,
    ) -> BoxFuture<'a, io::Result<MailboxToken>>;

    fn invalidate<'a>(
        &'a self,
        base_url: &'a str,
        room: Option<&'a str>,
        failed_token: Option<&'a str>,
    ) -> BoxFuture<'a, ()>;

    fn configured_proxy(&self) -> Option<Option<&ProxyConfig>> {
        None
    }
}

#[derive(Default)]
struct CoalesceState {
    cache: HashMap<String, MailboxToken>,
    inflight: HashMap<String, Arc<Notify>>,
    last_err: HashMap<String, String>,
}

struct InflightGuard {
    state: Arc<Mutex<CoalesceState>>,
    key: String,
    notify: Arc<Notify>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.inflight.get(&self.key).is_some_and(|n| Arc::ptr_eq(n, &self.notify)) {
            st.inflight.remove(&self.key);
        }
        drop(st);
        self.notify.notify_waiters();
    }
}

/// Shared provider that mints tokens at `GET <base_url>/mailbox-credentials`,
/// sending `Origin` when configured, coalescing concurrent mints across rooms,
/// refreshing before expiry, and compare-and-clearing on HTTP 401.
pub struct OpenMintMailboxTokenProvider {
    origin_header: Option<String>,
    host_header: Option<String>,
    proxy: Option<ProxyConfig>,
    ttl_seconds: Option<u64>,
    scope_to_room: bool,
    renew_before_s: u64,
    now_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: Arc<Mutex<CoalesceState>>,
}

impl std::fmt::Debug for OpenMintMailboxTokenProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenMintMailboxTokenProvider")
            .field("origin_header", &self.origin_header)
            .field("host_header", &self.host_header)
            .field("proxy", &self.proxy.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl OpenMintMailboxTokenProvider {
    pub fn new() -> Self {
        Self {
            origin_header: None,
            host_header: None,
            proxy: None,
            ttl_seconds: None,
            scope_to_room: false,
            renew_before_s: 300,
            now_fn: Arc::new(now_unix_s),
            state: Arc::new(Mutex::new(CoalesceState::default())),
        }
    }

    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origin_header = Some(origin.into());
        self
    }

    pub fn with_host_header(mut self, host: impl Into<String>) -> Self {
        self.host_header = Some(host.into());
        self
    }

    pub fn with_proxy(mut self, proxy: ProxyConfig) -> Self {
        self.proxy = Some(proxy);
        self
    }

    pub fn with_ttl_seconds(mut self, ttl: u64) -> Self {
        self.ttl_seconds = Some(ttl);
        self
    }

    pub fn with_scope_to_room(mut self, scope: bool) -> Self {
        self.scope_to_room = scope;
        self
    }

    pub fn with_renew_before(mut self, renew_before: Duration) -> Self {
        self.renew_before_s = renew_before.as_secs();
        self
    }

    fn cache_key(&self, base_url: &str, room: Option<&str>) -> String {
        let norm = base_url.trim_end_matches('/');
        if self.scope_to_room {
            if let Some(r) = room.filter(|r| !r.is_empty()) {
                return format!("{norm}|{r}");
            }
        }
        format!("{norm}|*")
    }
}

impl Default for OpenMintMailboxTokenProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MailboxTokenProvider for OpenMintMailboxTokenProvider {
    fn configured_proxy(&self) -> Option<Option<&ProxyConfig>> {
        Some(self.proxy.as_ref())
    }

    fn token<'a>(
        &'a self,
        base_url: &'a str,
        room: Option<&'a str>,
    ) -> BoxFuture<'a, io::Result<MailboxToken>> {
        Box::pin(async move {
            let norm = base_url.trim_end_matches('/');
            if is_onion_url(norm) && self.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    ".onion mailbox-credentials endpoint requires a proxy",
                ));
            }
            let key = self.cache_key(norm, room);
            let notified = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = (self.now_fn)();
                if let Some(tok) = st.cache.get(&key) {
                    if tok.expires_at_unix_s > now.saturating_add(self.renew_before_s) {
                        return Ok(tok.clone());
                    }
                }
                if let Some(existing) = st.inflight.get(&key).cloned() {
                    existing.notified_owned()
                } else {
                    let n = Arc::new(Notify::new());
                    st.last_err.remove(&key);
                    st.inflight.insert(key.clone(), n.clone());
                    let fut_notify = n.clone().notified_owned();

                    let mut url = format!("{norm}/mailbox-credentials");
                    let mut query: Vec<String> = Vec::new();
                    if self.scope_to_room {
                        if let Some(r) = room.filter(|r| !r.is_empty()) {
                            query.push(format!("room={}", pct_encode(r)));
                        }
                    }
                    if let Some(ttl) = self.ttl_seconds {
                        query.push(format!("ttl={ttl}"));
                    }
                    if !query.is_empty() {
                        url.push('?');
                        url.push_str(&query.join("&"));
                    }
                    let host_header = self.host_header.clone();
                    let origin_header = self.origin_header.clone();
                    let proxy = self.proxy.clone();
                    let now_fn = self.now_fn.clone();
                    let state = self.state.clone();
                    let key_task = key.clone();
                    tokio::spawn(async move {
                        let _guard = InflightGuard {
                            state: state.clone(),
                            key: key_task.clone(),
                            notify: n,
                        };
                        let res = async {
                            let mut hdrs: Vec<(&str, &str)> = Vec::new();
                            if let Some(ref h) = host_header {
                                hdrs.push(("Host", h.as_str()));
                            }
                            if let Some(ref o) = origin_header {
                                hdrs.push(("Origin", o.as_str()));
                            }
                            let resp = http_request_with_timeouts(
                                "GET",
                                &url,
                                &hdrs,
                                None,
                                proxy.as_ref(),
                                65_536,
                                MAILBOX_META_TIMEOUT,
                                MAILBOX_META_TIMEOUT,
                            )
                            .await?;
                            if !(200..300).contains(&resp.status) {
                                return Err(io::Error::other(format!(
                                    "mailbox-credentials returned status {}",
                                    resp.status
                                )));
                            }
                            let val: Value = serde_json::from_slice(&resp.body)
                                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                            let tok = val
                                .get("token")
                                .and_then(Value::as_str)
                                .filter(|t| !t.trim().is_empty() && !t.bytes().any(|b| b < 0x20 || b == 0x7f))
                                .ok_or_else(|| {
                                    io::Error::new(io::ErrorKind::InvalidData, "missing or invalid token")
                                })?
                                .to_string();
                            let now = (now_fn)();
                            let expires_at_unix_s = if let Some(exp) = val.get("expires_at").and_then(Value::as_u64) {
                                exp
                            } else {
                                let ttl = val
                                    .get("ttl")
                                    .or_else(|| val.get("ttl_s"))
                                    .and_then(Value::as_u64)
                                    .unwrap_or(3600)
                                    .min(86_400);
                                now.saturating_add(ttl)
                            };
                            Ok::<MailboxToken, io::Error>(MailboxToken {
                                token: tok,
                                expires_at_unix_s,
                                room: val.get("room").and_then(Value::as_str).map(String::from),
                            })
                        }
                        .await;
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        match res {
                            Ok(minted) => {
                                st.last_err.remove(&key_task);
                                st.cache.insert(key_task, minted);
                            }
                            Err(e) => {
                                st.last_err.insert(key_task, e.to_string());
                            }
                        }
                    });
                    fut_notify
                }
            };
            notified.await;
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tok) = st.cache.get(&key) {
                if tok.expires_at_unix_s > (self.now_fn)().saturating_add(self.renew_before_s) {
                    return Ok(tok.clone());
                }
            }
            let msg = st
                .last_err
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "mailbox token mint failed".to_string());
            Err(io::Error::other(msg))
        })
    }

    fn invalidate<'a>(
        &'a self,
        base_url: &'a str,
        room: Option<&'a str>,
        failed_token: Option<&'a str>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let key = self.cache_key(base_url, room);
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let (Some(ft), Some(cur)) = (failed_token, st.cache.get(&key)) {
                if cur.token != ft {
                    return;
                }
            }
            st.cache.remove(&key);
        })
    }
}

type CustomTokenFetcher =
    dyn Fn(String, Option<String>) -> BoxFuture<'static, io::Result<MailboxToken>> + Send + Sync;

/// Shared provider wrapping a caller-supplied async token fetcher with caching,
/// concurrent coalescing, and compare-and-clear HTTP 401 invalidation.
pub struct CustomMailboxTokenProvider {
    fetcher: Arc<CustomTokenFetcher>,
    renew_before_s: u64,
    scope_to_room: bool,
    now_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
    state: Arc<Mutex<CoalesceState>>,
}

impl CustomMailboxTokenProvider {
    pub fn new<F, Fut>(fetcher: F) -> Self
    where
        F: Fn(String, Option<String>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<MailboxToken>> + Send + 'static,
    {
        Self {
            fetcher: Arc::new(move |url, room| Box::pin(fetcher(url, room))),
            renew_before_s: 30,
            scope_to_room: false,
            now_fn: Arc::new(now_unix_s),
            state: Arc::new(Mutex::new(CoalesceState::default())),
        }
    }

    pub fn with_scope_to_room(mut self, scope: bool) -> Self {
        self.scope_to_room = scope;
        self
    }

    pub fn with_renew_before(mut self, renew_before: Duration) -> Self {
        self.renew_before_s = renew_before.as_secs();
        self
    }

    fn cache_key(&self, base_url: &str, room: Option<&str>) -> String {
        let norm = base_url.trim_end_matches('/');
        if self.scope_to_room {
            if let Some(r) = room.filter(|r| !r.is_empty()) {
                return format!("{norm}|{r}");
            }
        }
        format!("{norm}|*")
    }
}

impl MailboxTokenProvider for CustomMailboxTokenProvider {
    fn token<'a>(
        &'a self,
        base_url: &'a str,
        room: Option<&'a str>,
    ) -> BoxFuture<'a, io::Result<MailboxToken>> {
        Box::pin(async move {
            let norm = base_url.trim_end_matches('/');
            let key = self.cache_key(norm, room);
            let notified = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = (self.now_fn)();
                if let Some(tok) = st.cache.get(&key) {
                    if tok.expires_at_unix_s > now.saturating_add(self.renew_before_s) {
                        return Ok(tok.clone());
                    }
                }
                if let Some(existing) = st.inflight.get(&key).cloned() {
                    existing.notified_owned()
                } else {
                    let n = Arc::new(Notify::new());
                    st.last_err.remove(&key);
                    st.inflight.insert(key.clone(), n.clone());
                    let fut_notify = n.clone().notified_owned();
                    let req_room = if self.scope_to_room {
                        room.map(String::from)
                    } else {
                        None
                    };
                    let fetcher = self.fetcher.clone();
                    let state = self.state.clone();
                    let norm_owned = norm.to_string();
                    let key_task = key.clone();
                    tokio::spawn(async move {
                        let _guard = InflightGuard {
                            state: state.clone(),
                            key: key_task.clone(),
                            notify: n,
                        };
                        let res = (fetcher)(norm_owned, req_room).await;
                        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                        match res {
                            Ok(minted) => {
                                st.last_err.remove(&key_task);
                                st.cache.insert(key_task, minted);
                            }
                            Err(e) => {
                                st.last_err.insert(key_task, e.to_string());
                            }
                        }
                    });
                    fut_notify
                }
            };
            notified.await;
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tok) = st.cache.get(&key) {
                if tok.expires_at_unix_s > (self.now_fn)().saturating_add(self.renew_before_s) {
                    return Ok(tok.clone());
                }
            }
            let msg = st
                .last_err
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "mailbox token mint failed".to_string());
            Err(io::Error::other(msg))
        })
    }

    fn invalidate<'a>(
        &'a self,
        base_url: &'a str,
        room: Option<&'a str>,
        failed_token: Option<&'a str>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let key = self.cache_key(base_url, room);
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let (Some(ft), Some(cur)) = (failed_token, st.cache.get(&key)) {
                if cur.token != ft {
                    return;
                }
            }
            st.cache.remove(&key);
        })
    }
}

/// Decrypted mailbox message with persistence metadata (`bucket` and decimal `seq`).
#[derive(Clone, Debug, PartialEq)]
pub struct MailboxEnvelope {
    pub endpoint_index: usize,
    pub bucket: String,
    pub seq: String,
    pub id: Option<String>,
    pub timestamp_ms: Option<u64>,
    pub kind: String,
    pub payload: Value,
    pub binary_data: Option<Vec<u8>>,
}

/// Parameters for paged `MailboxClient::replay`.
#[derive(Clone, Debug, Default)]
pub struct MailboxReplayOptions {
    pub bucket: Option<String>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub limit: Option<usize>,
    pub endpoint_index: usize,
}

/// Page returned by `MailboxClient::replay` (does NOT advance `poll` cursors).
#[derive(Clone, Debug, PartialEq)]
pub struct MailboxReplayPage {
    pub items: Vec<MailboxEnvelope>,
    pub has_more: bool,
    pub oldest_seq: Option<String>,
    pub latest_seq: Option<String>,
    pub gap: bool,
}

fn value_to_envelope(endpoint_index: usize, bucket: String, seq: String, value: Value) -> MailboxEnvelope {
    let id = value.get("id").and_then(Value::as_str).map(String::from);
    let timestamp_ms = value.get("ts").or_else(|| value.get("timestamp_ms")).and_then(Value::as_u64);
    let kind = value
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("msg")
        .to_string();
    let binary_data = if kind == "bin" {
        value
            .get("d")
            .and_then(Value::as_str)
            .and_then(|s| STANDARD.decode(s).ok())
    } else {
        None
    };
    MailboxEnvelope {
        endpoint_index,
        bucket,
        seq,
        id,
        timestamp_ms,
        kind,
        payload: value,
        binary_data,
    }
}

/// Configuration for a single offline mailbox operator endpoint.
#[derive(Clone)]
pub struct MailboxEndpoint {
    pub base_url: String,
    pub host_header: Option<String>,
    pub origin_header: Option<String>,
    pub proxy: Option<ProxyConfig>,
    pub token: Option<String>,
    pub token_provider: Option<Arc<dyn MailboxTokenProvider>>,
}

impl std::fmt::Debug for MailboxEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxEndpoint")
            .field("base_url", &self.base_url)
            .field("host_header", &self.host_header)
            .field("origin_header", &self.origin_header)
            .field("proxy", &self.proxy.as_ref().map(|_| "<redacted>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("has_token_provider", &self.token_provider.is_some())
            .finish()
    }
}

impl MailboxEndpoint {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            host_header: None,
            origin_header: None,
            proxy: None,
            token: None,
            token_provider: None,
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

    pub fn with_token_provider(mut self, provider: Arc<dyn MailboxTokenProvider>) -> Self {
        self.token_provider = Some(provider);
        self
    }
}

struct EndpointState {
    index: usize,
    id: String,
    base_url: String,
    host_header: Option<String>,
    origin_header: Option<String>,
    proxy: Option<ProxyConfig>,
    token: Option<String>,
    token_expires_unix_s: u64,
    token_provider: Option<Arc<dyn MailboxTokenProvider>>,
    page_limit: usize,
}

impl EndpointState {
    fn from_endpoint(idx: usize, ep: MailboxEndpoint) -> Self {
        let base_url = ep.base_url.trim_end_matches('/').to_string();
        let token_expires_unix_s = if ep
            .token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
        {
            u64::MAX
        } else {
            0
        };
        Self {
            index: idx,
            id: format!("{idx}:{base_url}"),
            base_url,
            host_header: ep.host_header,
            origin_header: ep.origin_header,
            proxy: ep.proxy,
            token: ep.token,
            token_expires_unix_s,
            token_provider: ep.token_provider,
            page_limit: MAILBOX_DEFAULT_PAGE_LIMIT,
        }
    }

    async fn ensure_token(&mut self, room: Option<&str>) -> io::Result<String> {
        if let Some(ref provider) = self.token_provider {
            return Ok(provider.token(&self.base_url, room).await?.token);
        }
        let now = now_unix_s();
        if let Some(ref t) = self.token {
            if now.saturating_add(30) < self.token_expires_unix_s {
                return Ok(t.clone());
            }
        }
        let url = format!("{}/mailbox-credentials", self.base_url);
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if let Some(ref h) = self.host_header {
            hdrs.push(("Host", h.as_str()));
        }
        if let Some(ref o) = self.origin_header {
            hdrs.push(("Origin", o.as_str()));
        }
        let resp = http_request_with_timeouts(
            "GET",
            &url,
            &hdrs,
            None,
            self.proxy.as_ref(),
            65_536,
            MAILBOX_META_TIMEOUT,
            MAILBOX_META_TIMEOUT,
        )
        .await?;
        if resp.status != 200 {
            return Err(io::Error::other(format!(
                "mailbox-credentials returned status {}",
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
            .or_else(|| val.get("ttl_s"))
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .unwrap_or(3600);
        self.token = Some(tok.clone());
        self.token_expires_unix_s = now.saturating_add(ttl);
        Ok(tok)
    }

    async fn invalidate_token(&mut self, room: Option<&str>, failed_token: &str) {
        if let Some(ref provider) = self.token_provider {
            provider
                .invalidate(&self.base_url, room, Some(failed_token))
                .await;
            return;
        }
        if self.token.as_deref() == Some(failed_token) && self.token_expires_unix_s != u64::MAX {
            self.token = None;
            self.token_expires_unix_s = 0;
        }
    }
}

/// Async offline mailbox client wrapping `ap2p_core::MailboxEngine` with `daily_utc`
/// rotation, optional SOCKS5 / HTTP CONNECT proxy support, and multi-operator striping.
pub struct MailboxClient {
    cfg: NamespaceConfig,
    endpoints: Vec<EndpointState>,
    engine: MailboxEngine,
    revocations: Option<Arc<Mutex<RevocationStore>>>,
    poll_timeout: Duration,
}

impl std::fmt::Debug for MailboxClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxClient")
            .field("endpoint_count", &self.endpoints.len())
            .field("token", &"<redacted>")
            .finish()
    }
}

impl MailboxClient {
    pub fn new(
        base_url: impl Into<String>,
        cfg: NamespaceConfig,
        secret: RoomSecret,
        rotation: MailboxRotation,
        proxy: Option<ProxyConfig>,
    ) -> Self {
        let ep = MailboxEndpoint {
            base_url: base_url.into(),
            host_header: None,
            origin_header: None,
            proxy,
            token: None,
            token_provider: None,
        };
        Self {
            cfg: cfg.clone(),
            endpoints: vec![EndpointState::from_endpoint(0, ep)],
            engine: MailboxEngine::new(cfg, secret, rotation),
            revocations: None,
            poll_timeout: MAILBOX_POLL_TIMEOUT,
        }
    }

    pub fn new_multi(
        endpoints: Vec<MailboxEndpoint>,
        cfg: NamespaceConfig,
        secret: RoomSecret,
        rotation: MailboxRotation,
    ) -> io::Result<Self> {
        if endpoints.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one mailbox endpoint is required",
            ));
        }
        let any_proxy = endpoints.iter().any(|ep| ep.proxy.is_some());
        for ep in &endpoints {
            if ep.base_url.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mailbox endpoint base_url must not be empty",
                ));
            }
            if is_onion_url(&ep.base_url) && ep.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    ".onion mailbox endpoint requires a proxy",
                ));
            }
            if any_proxy && ep.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot mix proxied and direct mailbox endpoints",
                ));
            }
            if let Some(ref prov) = ep.token_provider {
                if let Some(prov_proxy) = prov.configured_proxy() {
                    if prov_proxy != ep.proxy.as_ref() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "token provider proxy configuration must match mailbox endpoint proxy",
                        ));
                    }
                }
            }
        }
        let states = endpoints
            .into_iter()
            .enumerate()
            .map(|(i, ep)| EndpointState::from_endpoint(i, ep))
            .collect();
        Ok(Self {
            cfg: cfg.clone(),
            endpoints: states,
            engine: MailboxEngine::new(cfg, secret, rotation),
            revocations: None,
            poll_timeout: MAILBOX_POLL_TIMEOUT,
        })
    }

    pub fn with_poll_timeout(mut self, timeout: Duration) -> Self {
        self.poll_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    pub fn with_revocations(mut self, store: Arc<Mutex<RevocationStore>>) -> Self {
        self.revocations = Some(store);
        self
    }

    pub fn with_host_header(mut self, host: impl Into<String>) -> Self {
        if self.endpoints.len() == 1 {
            self.endpoints[0].host_header = Some(host.into());
        }
        self
    }

    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        let o = origin.into();
        for ep in &mut self.endpoints {
            if ep.origin_header.is_none() {
                ep.origin_header = Some(o.clone());
            }
        }
        self
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        if self.endpoints.len() == 1 {
            self.endpoints[0].token = Some(token.into());
            self.endpoints[0].token_expires_unix_s = u64::MAX;
        }
        self
    }

    pub fn with_token_provider(mut self, provider: Arc<dyn MailboxTokenProvider>) -> io::Result<Self> {
        for ep in &mut self.endpoints {
            if let Some(prov_proxy) = provider.configured_proxy() {
                if prov_proxy != ep.proxy.as_ref() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "token provider proxy configuration must match mailbox endpoint proxy",
                    ));
                }
            }
            ep.token_provider = Some(provider.clone());
        }
        Ok(self)
    }

    pub fn with_cursors_json(mut self, cursors_json: &str) -> io::Result<Self> {
        self.import_cursors_json(cursors_json)?;
        Ok(self)
    }

    pub fn export_cursors_json(&self) -> io::Result<String> {
        self.engine
            .export_cursors_json()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn import_cursors_json(&mut self, cursors_json: &str) -> io::Result<()> {
        self.engine
            .import_cursors_json(cursors_json)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    pub fn set_cursor(
        &mut self,
        bucket: &str,
        seq_decimal: &str,
        endpoint_index: Option<usize>,
    ) -> io::Result<()> {
        let idx = endpoint_index.unwrap_or(0);
        let ep_id = self
            .endpoints
            .get(idx)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid endpoint index"))?
            .id
            .clone();
        self.engine
            .set_cursor_for(&ep_id, bucket, seq_decimal)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
    }

    pub fn active_buckets(
        &self,
        now_unix_s_opt: Option<u64>,
        endpoint_index: Option<usize>,
    ) -> io::Result<Vec<String>> {
        let idx = endpoint_index.unwrap_or(0);
        let ep_id = self
            .endpoints
            .get(idx)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid endpoint index"))?
            .id
            .clone();
        let now_s = now_unix_s_opt.unwrap_or_else(now_unix_s);
        Ok(self
            .engine
            .poll_targets_for(&ep_id, now_s)
            .into_iter()
            .map(|t| t.bucket)
            .collect())
    }

    /// Deposits a JSON message as a `0x02` encrypted blob across all configured endpoints.
    pub async fn deposit_json(&mut self, payload: &Value) -> io::Result<(String, String)> {
        let inner = serde_json::to_string(&json!({ "kind": "msg", "payload": payload }))
            .map_err(io::Error::other)?;
        self.deposit_inner(&inner).await
    }

    /// Deposits raw binary bytes as a `0x02` encrypted `bin` blob across all configured endpoints.
    pub async fn deposit_binary(&mut self, data: &[u8]) -> io::Result<(String, String)> {
        let inner = serde_json::to_string(&json!({ "kind": "bin", "d": STANDARD.encode(data) }))
            .map_err(io::Error::other)?;
        self.deposit_inner(&inner).await
    }

    /// Deposits a verified `RevocationTombstone` as a `0x02` encrypted `revoke` blob.
    pub async fn deposit_revocation(
        &mut self,
        tombstone: &RevocationTombstone,
    ) -> io::Result<(String, String)> {
        let inner = json!({ "kind": "revoke", "tombstone": tombstone.to_value() }).to_string();
        self.deposit_inner(&inner).await
    }

    async fn deposit_inner(&mut self, inner_json: &str) -> io::Result<(String, String)> {
        self.validate_endpoints()?;
        let mut rng = OsRng;
        let dep = self
            .engine
            .build_deposit(now_unix_s(), inner_json, &mut rng)
            .map_err(|e| io::Error::other(e.to_string()))?;

        let blob = dep.blob.clone();
        let rid = dep.mailbox_room_id.clone();
        let futs = self.endpoints.iter_mut().map(|ep| {
            let blob = blob.clone();
            let rid = rid.clone();
            async move {
                for attempt in 0..2 {
                    let token = ep.ensure_token(Some(&rid)).await?;
                    let auth = format!("Bearer {token}");
                    let mut hdrs = vec![("Authorization", auth.as_str())];
                    if let Some(ref h) = ep.host_header {
                        hdrs.push(("Host", h.as_str()));
                    }
                    if let Some(ref o) = ep.origin_header {
                        hdrs.push(("Origin", o.as_str()));
                    }
                    let url = format!(
                        "{}/mailbox/v1/rooms/{}/messages",
                        ep.base_url,
                        pct_encode(&rid)
                    );
                    let write_to = mailbox_deposit_timeout(blob.len());
                    let resp = http_request_with_timeouts(
                        "POST",
                        &url,
                        &hdrs,
                        Some(&blob),
                        ep.proxy.as_ref(),
                        MAILBOX_MAX_RESPONSE_BYTES,
                        write_to,
                        MAILBOX_META_TIMEOUT,
                    )
                    .await?;
                    if resp.status == 401 && attempt == 0 {
                        ep.invalidate_token(Some(&rid), &token).await;
                        continue;
                    }
                    if resp.status != 200 && resp.status != 201 {
                        return Err(io::Error::other(format!(
                            "mailbox deposit failed: status {}",
                            resp.status
                        )));
                    }
                    let seq = serde_json::from_slice::<Value>(&resp.body)
                        .ok()
                        .and_then(|v| v.get("seq").and_then(Value::as_str).map(String::from))
                        .unwrap_or_else(|| "0".to_string());
                    return Ok::<String, io::Error>(seq);
                }
                Err(io::Error::other("mailbox deposit unauthorized"))
            }
        });
        let results = futures_util::future::join_all(futs).await;
        let mut first_seq: Option<String> = None;
        let mut last_err: Option<io::Error> = None;
        for res in results {
            match res {
                Ok(seq) => {
                    if first_seq.is_none() {
                        first_seq = Some(seq);
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        if let Some(seq) = first_seq {
            Ok((dep.bucket, seq))
        } else {
            Err(last_err.unwrap_or_else(|| io::Error::other("all mailbox endpoints failed")))
        }
    }

    fn validate_endpoints(&self) -> io::Result<()> {
        let any_proxy = self.endpoints.iter().any(|ep| ep.proxy.is_some());
        for ep in &self.endpoints {
            if ep.base_url.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mailbox endpoint base_url must not be empty",
                ));
            }
            if is_onion_url(&ep.base_url) && ep.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    ".onion mailbox endpoint requires a proxy",
                ));
            }
            if any_proxy && ep.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot mix proxied and direct mailbox endpoints",
                ));
            }
        }
        Ok(())
    }

    async fn poll_all_envelopes(
        &mut self,
        allow_partial: bool,
    ) -> (Vec<MailboxEnvelope>, Vec<io::Error>, usize) {
        if let Err(e) = self.validate_endpoints() {
            return (Vec::new(), vec![e], 0);
        }
        let now_s = now_unix_s();
        let all_targets: Vec<_> = self
            .endpoints
            .iter()
            .map(|ep| self.engine.poll_targets_for(&ep.id, now_s))
            .collect();

        let poll_timeout = self.poll_timeout;
        let futs = self.endpoints.iter_mut().zip(all_targets).map(|(ep, targets)| async move {
            let ep_idx = ep.index;
            let ep_id = ep.id.clone();
            let mut batches: Vec<(String, Option<String>, Vec<(String, Vec<u8>)>)> = Vec::new();
            let mut ep_ok = true;
            let mut ep_err: Option<io::Error> = None;
            for t in targets {
                let mut cursor = t.after_seq.clone();
                let mut oldest: Option<String> = None;
                let mut decoded: Vec<(String, Vec<u8>)> = Vec::new();
                let mut bucket_bytes = 0usize;
                let mut pages = 0usize;
                let mut auth_retried = false;
                loop {
                    let token = match ep.ensure_token(Some(&t.mailbox_room_id)).await {
                        Ok(tok) => tok,
                        Err(e) => {
                            ep_ok = false;
                            ep_err = Some(e);
                            break;
                        }
                    };
                    let auth = format!("Bearer {token}");
                    let mut hdrs = vec![("Authorization", auth.as_str())];
                    if let Some(ref h) = ep.host_header {
                        hdrs.push(("Host", h.as_str()));
                    }
                    if let Some(ref o) = ep.origin_header {
                        hdrs.push(("Origin", o.as_str()));
                    }
                    let lim = ep.page_limit.max(MAILBOX_SLOW_PAGE_LIMIT);
                    let url = format!(
                        "{}/mailbox/v1/rooms/{}/messages?after={}&limit={lim}",
                        ep.base_url,
                        pct_encode(&t.mailbox_room_id),
                        pct_encode(&cursor)
                    );
                    let resp = match http_request_with_timeouts(
                        "GET",
                        &url,
                        &hdrs,
                        None,
                        ep.proxy.as_ref(),
                        MAILBOX_MAX_RESPONSE_BYTES,
                        MAILBOX_META_TIMEOUT,
                        poll_timeout,
                    )
                    .await
                    {
                        Ok(r) if matches!(r.status, 408 | 504) && lim > MAILBOX_SLOW_PAGE_LIMIT => {
                            ep.page_limit = MAILBOX_SLOW_PAGE_LIMIT;
                            continue;
                        }
                        Ok(r) => r,
                        Err(e) if is_timeout_or_gateway_err(&e) && lim > MAILBOX_SLOW_PAGE_LIMIT => {
                            ep.page_limit = MAILBOX_SLOW_PAGE_LIMIT;
                            continue;
                        }
                        Err(e) => {
                            ep_ok = false;
                            ep_err = Some(e);
                            break;
                        }
                    };
                    if resp.status == 401 && !auth_retried {
                        auth_retried = true;
                        ep.invalidate_token(Some(&t.mailbox_room_id), &token).await;
                        continue;
                    }
                    if resp.status == 404 {
                        break;
                    }
                    if resp.status != 200 {
                        ep_ok = false;
                        ep_err = Some(io::Error::other(format!(
                            "mailbox poll failed: status {}",
                            resp.status
                        )));
                        break;
                    }
                    let val: Value = match serde_json::from_slice(&resp.body) {
                        Ok(v) => v,
                        Err(e) => {
                            ep_ok = false;
                            ep_err = Some(io::Error::new(io::ErrorKind::InvalidData, e));
                            break;
                        }
                    };
                    if oldest.is_none() {
                        oldest = val.get("oldest_seq").and_then(Value::as_str).map(String::from);
                    }
                    let msgs = val
                        .get("messages")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let has_more = val.get("has_more").and_then(Value::as_bool).unwrap_or(false);
                    let mut last_seq_str = cursor.clone();
                    let mut advanced = false;
                    for m in msgs {
                        if let (Some(seq), Some(p64)) = (
                            m.get("seq").and_then(Value::as_str),
                            m.get("payload").and_then(Value::as_str),
                        ) {
                            if compare_decimal_seq(seq, &last_seq_str) == Some(Ordering::Greater) {
                                last_seq_str = seq.to_string();
                                advanced = true;
                            }
                            if let Ok(bytes) = STANDARD.decode(p64) {
                                bucket_bytes = bucket_bytes.saturating_add(bytes.len());
                                decoded.push((seq.to_string(), bytes));
                            }
                        }
                    }
                    pages += 1;
                    if bucket_bytes >= 16 * 1024 * 1024 {
                        break;
                    }
                    if has_more && pages < MAILBOX_MAX_PAGES_PER_BUCKET && advanced {
                        cursor = last_seq_str;
                        continue;
                    }
                    break;
                }
                if !decoded.is_empty() || oldest.is_some() {
                    batches.push((t.bucket, oldest, decoded));
                }
                if !ep_ok {
                    break;
                }
            }
            (ep_idx, ep_id, batches, ep_err, ep_ok)
        });

        let results = futures_util::future::join_all(futs).await;
        let healthy = results.iter().filter(|(_, _, _, _, ok)| *ok).count();
        let single_failed = self.endpoints.len() == 1 && results.iter().any(|(_, _, _, err, _)| err.is_some());
        if !allow_partial && (single_failed || healthy == 0) {
            let errors: Vec<io::Error> = results.into_iter().filter_map(|(_, _, _, e, _)| e).collect();
            return (Vec::new(), errors, healthy);
        }
        let mut out = Vec::new();
        let mut errors = Vec::new();
        for (ep_idx, ep_id, batches, ep_err, ep_ok) in results {
            if allow_partial || ep_ok {
                for (bucket, oldest, decoded) in batches {
                    let refs: Vec<(&str, &[u8])> = decoded
                        .iter()
                        .map(|(s, b)| (s.as_str(), b.as_slice()))
                        .collect();
                    let items = self
                        .engine
                        .ingest_polled_items_for(&ep_id, &bucket, oldest.as_deref(), &refs);
                    if let Some(ref store_arc) = self.revocations {
                        let mut store = store_arc.lock().unwrap_or_else(|e| e.into_inner());
                        for it in &items {
                            if it.value.get("kind").and_then(Value::as_str) == Some("revoke") {
                                if let Some(t) =
                                    it.value.get("tombstone").and_then(RevocationTombstone::from_value)
                                {
                                    let _ = store.ingest_tracked(&self.cfg, &t);
                                }
                            }
                        }
                    }
                    for it in items {
                        out.push(value_to_envelope(ep_idx, it.bucket, it.seq, it.value));
                    }
                }
            }
            if let Some(e) = ep_err {
                errors.push(e);
            }
        }
        (out, errors, healthy)
    }

    /// Polls all active rotation buckets returning decrypted envelopes with `(bucket, seq)`.
    pub async fn poll_messages_partial(&mut self) -> (Vec<MailboxEnvelope>, Option<io::Error>) {
        let (msgs, mut errors, _) = self.poll_all_envelopes(true).await;
        let first_err = if errors.is_empty() {
            None
        } else {
            Some(errors.remove(0))
        };
        (msgs, first_err)
    }

    /// Polls all active rotation buckets returning decrypted envelopes with `(bucket, seq)`.
    pub async fn poll_messages(&mut self) -> io::Result<Vec<MailboxEnvelope>> {
        let (msgs, mut errors, healthy) = self.poll_all_envelopes(false).await;
        if self.endpoints.len() == 1 {
            if !errors.is_empty() {
                return Err(errors.remove(0));
            }
            return Ok(msgs);
        }
        if healthy == 0 {
            return Err(if errors.is_empty() {
                io::Error::other("all mailbox endpoints failed")
            } else {
                errors.remove(0)
            });
        }
        Ok(msgs)
    }

    /// Polls all active rotation buckets across all endpoints, returning any messages
    /// ingested along with the first error encountered (if any).
    pub async fn poll_partial(&mut self) -> (Vec<Value>, Option<io::Error>) {
        let (envs, err) = self.poll_messages_partial().await;
        (envs.into_iter().map(|e| e.payload).collect(), err)
    }

    /// Polls all active rotation buckets (`daily_utc` lookback + midnight skew overlap).
    pub async fn poll(&mut self) -> io::Result<Vec<Value>> {
        Ok(self
            .poll_messages()
            .await?
            .into_iter()
            .map(|e| e.payload)
            .collect())
    }

    /// Paged read over a bucket without advancing `poll()` cursors.
    pub async fn replay(&mut self, opts: MailboxReplayOptions) -> io::Result<MailboxReplayPage> {
        self.validate_endpoints()?;
        let idx = opts.endpoint_index;
        let (ep_id, targets) = {
            let ep = self
                .endpoints
                .get(idx)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid endpoint index"))?;
            let targets = self.engine.poll_targets_for(&ep.id, now_unix_s());
            (ep.id.clone(), targets)
        };
        let target = match opts.bucket {
            Some(ref b) => targets.into_iter().find(|t| t.bucket == *b).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("inactive bucket: {b}"))
            })?,
            None => targets
                .into_iter()
                .last()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no active buckets"))?,
        };
        if opts.after.is_some() && opts.before.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pass either after or before, not both",
            ));
        }
        let after = match opts.after {
            Some(ref a) => Some(validate_decimal_seq(a, "after")?),
            None => None,
        };
        let before = match opts.before {
            Some(ref b) => Some(validate_decimal_seq(b, "before")?),
            None => None,
        };
        let limit = opts.limit.unwrap_or(MAILBOX_DEFAULT_PAGE_LIMIT).clamp(1, 500);
        let mut query = vec![format!("limit={limit}")];
        if let Some(ref a) = after {
            query.push(format!("after={}", pct_encode(a)));
        }
        if let Some(ref b) = before {
            query.push(format!("before={}", pct_encode(b)));
        }
        let _ = ep_id;
        let poll_timeout = self.poll_timeout;
        let ep = &mut self.endpoints[idx];
        let mut resp_opt = None;
        for attempt in 0..2 {
            let token = ep.ensure_token(Some(&target.mailbox_room_id)).await?;
            let auth = format!("Bearer {token}");
            let mut hdrs = vec![("Authorization", auth.as_str())];
            if let Some(ref h) = ep.host_header {
                hdrs.push(("Host", h.as_str()));
            }
            if let Some(ref o) = ep.origin_header {
                hdrs.push(("Origin", o.as_str()));
            }
            let url = format!(
                "{}/mailbox/v1/rooms/{}/messages?{}",
                ep.base_url,
                pct_encode(&target.mailbox_room_id),
                query.join("&")
            );
            let resp = http_request_with_timeouts(
                "GET",
                &url,
                &hdrs,
                None,
                ep.proxy.as_ref(),
                MAILBOX_MAX_RESPONSE_BYTES,
                MAILBOX_META_TIMEOUT,
                poll_timeout,
            )
            .await?;
            if resp.status == 401 && attempt == 0 {
                ep.invalidate_token(Some(&target.mailbox_room_id), &token)
                    .await;
                continue;
            }
            resp_opt = Some(resp);
            break;
        }
        let resp = resp_opt.ok_or_else(|| io::Error::other("mailbox replay unauthorized"))?;
        if resp.status == 404 {
            let gap = after
                .as_deref()
                .is_some_and(|a| compare_decimal_seq(a, "0") == Some(Ordering::Greater));
            return Ok(MailboxReplayPage {
                items: Vec::new(),
                has_more: false,
                oldest_seq: None,
                latest_seq: None,
                gap,
            });
        }
        if resp.status != 200 {
            return Err(io::Error::other(format!(
                "mailbox replay failed: status {}",
                resp.status
            )));
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let oldest_seq = val.get("oldest_seq").and_then(Value::as_str).map(String::from);
        let latest_seq = val.get("latest_seq").and_then(Value::as_str).map(String::from);
        let has_more = val.get("has_more").and_then(Value::as_bool).unwrap_or(false);
        let gap = match (after.as_deref(), oldest_seq.as_deref()) {
            (Some(a), Some(oldest)) => increment_decimal_seq(a)
                .and_then(|next| compare_decimal_seq(oldest, &next))
                == Some(Ordering::Greater),
            _ => false,
        };
        let mut items = Vec::new();
        if let Some(arr) = val.get("messages").and_then(Value::as_array) {
            for m in arr {
                let (Some(seq), Some(p64)) = (
                    m.get("seq").and_then(Value::as_str),
                    m.get("payload").and_then(Value::as_str),
                ) else {
                    continue;
                };
                if let Ok(bytes) = STANDARD.decode(p64) {
                    if let Some(opened) = self.engine.open_blob_in_bucket(&target.bucket, &bytes) {
                        items.push(value_to_envelope(idx, target.bucket.clone(), seq.to_string(), opened));
                    }
                }
            }
        }
        Ok(MailboxReplayPage {
            items,
            has_more,
            oldest_seq,
            latest_seq,
            gap,
        })
    }
}
