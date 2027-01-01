use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ap2p_core::{
    MailboxEngine, MailboxRotation, NamespaceConfig, RevocationStore, RevocationTombstone,
    RoomSecret,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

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

/// Configuration for a single offline mailbox operator endpoint.
#[derive(Clone)]
pub struct MailboxEndpoint {
    pub base_url: String,
    pub host_header: Option<String>,
    pub origin_header: Option<String>,
    pub proxy: Option<ProxyConfig>,
    pub token: Option<String>,
}

impl std::fmt::Debug for MailboxEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxEndpoint")
            .field("base_url", &self.base_url)
            .field("host_header", &self.host_header)
            .field("origin_header", &self.origin_header)
            .field("proxy", &self.proxy.as_ref().map(|_| "<redacted>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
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

struct EndpointState {
    id: String,
    base_url: String,
    host_header: Option<String>,
    origin_header: Option<String>,
    proxy: Option<ProxyConfig>,
    token: Option<String>,
    token_expires_unix_s: u64,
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
            id: format!("{idx}:{base_url}"),
            base_url,
            host_header: ep.host_header,
            origin_header: ep.origin_header,
            proxy: ep.proxy,
            token: ep.token,
            token_expires_unix_s,
            page_limit: MAILBOX_DEFAULT_PAGE_LIMIT,
        }
    }

    async fn ensure_token(&mut self) -> io::Result<String> {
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
                let token = ep.ensure_token().await?;
                let auth = format!("Bearer {token}");
                let mut hdrs = vec![("Authorization", auth.as_str())];
                if let Some(ref h) = ep.host_header {
                    hdrs.push(("Host", h.as_str()));
                }
                if let Some(ref o) = ep.origin_header {
                    hdrs.push(("Origin", o.as_str()));
                }
                let url = format!("{}/mailbox/v1/rooms/{}/messages", ep.base_url, pct_encode(&rid));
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
                Ok::<String, io::Error>(seq)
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

    async fn poll_all(&mut self) -> (Vec<Value>, Vec<io::Error>, usize) {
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
            let ep_id = ep.id.clone();
            let token = match ep.ensure_token().await {
                Ok(tok) => tok,
                Err(e) => return (ep_id, Vec::new(), Some(e), false),
            };
            let mut batches: Vec<(String, Option<String>, Vec<(String, Vec<u8>)>)> = Vec::new();
            let mut ep_ok = true;
            let mut ep_err: Option<io::Error> = None;
            for t in targets {
                let auth = format!("Bearer {token}");
                let mut hdrs = vec![("Authorization", auth.as_str())];
                if let Some(ref h) = ep.host_header {
                    hdrs.push(("Host", h.as_str()));
                }
                if let Some(ref o) = ep.origin_header {
                    hdrs.push(("Origin", o.as_str()));
                }
                let mut cursor = t.after_seq.clone();
                let mut oldest: Option<String> = None;
                let mut decoded: Vec<(String, Vec<u8>)> = Vec::new();
                let mut bucket_bytes = 0usize;
                let mut pages = 0usize;
                loop {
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
                    let cur_num = cursor.parse::<u128>().unwrap_or(0);
                    let mut last_seq_str: Option<String> = None;
                    let mut last_seq_num: u128 = cur_num;
                    for m in msgs {
                        if let (Some(seq), Some(p64)) = (
                            m.get("seq").and_then(Value::as_str),
                            m.get("payload").and_then(Value::as_str),
                        ) {
                            if let Ok(sn) = seq.parse::<u128>() {
                                if sn > last_seq_num {
                                    last_seq_num = sn;
                                    last_seq_str = Some(seq.to_string());
                                }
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
                    if has_more && pages < MAILBOX_MAX_PAGES_PER_BUCKET {
                        if let Some(next_cur) = last_seq_str {
                            if last_seq_num > cur_num {
                                cursor = next_cur;
                                continue;
                            }
                        }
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
            (ep_id, batches, ep_err, ep_ok)
        });

        let results = futures_util::future::join_all(futs).await;
        let mut out = Vec::new();
        let mut errors = Vec::new();
        let mut healthy = 0usize;
        for (ep_id, batches, ep_err, ep_ok) in results {
            for (bucket, oldest, decoded) in batches {
                let refs: Vec<(&str, &[u8])> = decoded
                    .iter()
                    .map(|(s, b)| (s.as_str(), b.as_slice()))
                    .collect();
                let msgs = self
                    .engine
                    .ingest_polled_for(&ep_id, &bucket, oldest.as_deref(), &refs);
                if let Some(ref store_arc) = self.revocations {
                    let mut store = store_arc.lock().unwrap_or_else(|e| e.into_inner());
                    for m in &msgs {
                        if m.get("kind").and_then(Value::as_str) == Some("revoke") {
                            if let Some(t) =
                                m.get("tombstone").and_then(RevocationTombstone::from_value)
                            {
                                let _ = store.ingest_tracked(&self.cfg, &t);
                            }
                        }
                    }
                }
                out.extend(msgs);
            }
            if let Some(e) = ep_err {
                errors.push(e);
            }
            if ep_ok {
                healthy += 1;
            }
        }
        (out, errors, healthy)
    }

    /// Polls all active rotation buckets across all endpoints, returning any messages
    /// ingested along with the first error encountered (if any).
    pub async fn poll_partial(&mut self) -> (Vec<Value>, Option<io::Error>) {
        let (msgs, mut errors, _) = self.poll_all().await;
        let first_err = if errors.is_empty() {
            None
        } else {
            Some(errors.remove(0))
        };
        (msgs, first_err)
    }

    /// Polls all active rotation buckets (`daily_utc` lookback + midnight skew overlap).
    ///
    /// For single-endpoint clients, returns an error on any failure.
    /// For multi-endpoint clients, succeeds as long as at least one endpoint polls cleanly.
    pub async fn poll(&mut self) -> io::Result<Vec<Value>> {
        let (msgs, mut errors, healthy) = self.poll_all().await;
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
}
