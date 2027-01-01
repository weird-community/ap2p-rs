use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::Mutex;

use crate::net::{http_request_with_timeouts, is_onion_url, ProxyConfig};

const TURN_TIMEOUT: Duration = Duration::from_secs(15);
const TURN_MAX_RESPONSE_BYTES: usize = 65_536;

/// ICE server credentials returned by `TurnCredentialsProvider`.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnIceServer {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
}

impl std::fmt::Debug for TurnIceServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnIceServer")
            .field("urls_count", &self.urls.len())
            .field("username", &"<redacted>")
            .field("credential", &"<redacted>")
            .finish()
    }
}

struct CachedTurn {
    servers: Vec<TurnIceServer>,
    expires_at: Instant,
}

/// Fetches and caches short-lived TURN credentials from `GET <base_url>/turn-credentials`
/// through `ap2p_rs::net::http_request_with_timeouts` (no redirects, 64 KiB cap, proxy-aware).
pub struct TurnCredentialsProvider {
    base_url: String,
    origin_header: Option<String>,
    host_header: Option<String>,
    bearer_token: Option<String>,
    proxy: Option<ProxyConfig>,
    renew_before: Duration,
    cache: Arc<Mutex<Option<CachedTurn>>>,
}

impl std::fmt::Debug for TurnCredentialsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnCredentialsProvider")
            .field("base_url", &self.base_url)
            .field("bearer_token", &self.bearer_token.as_ref().map(|_| "<redacted>"))
            .field("proxy", &self.proxy.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl TurnCredentialsProvider {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            origin_header: None,
            host_header: None,
            bearer_token: None,
            proxy: None,
            renew_before: Duration::from_secs(60),
            cache: Arc::new(Mutex::new(None)),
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

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    pub fn with_proxy(mut self, proxy: ProxyConfig) -> Self {
        self.proxy = Some(proxy);
        self
    }

    pub fn with_renew_before(mut self, renew_before: Duration) -> Self {
        self.renew_before = renew_before;
        self
    }

    pub async fn servers(&self) -> io::Result<Vec<TurnIceServer>> {
        let mut guard = self.cache.lock().await;
        if let Some(ref c) = *guard {
            if c.expires_at.saturating_duration_since(Instant::now()) > self.renew_before {
                return Ok(c.servers.clone());
            }
        }
        if is_onion_url(&self.base_url) && self.proxy.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                ".onion turn-credentials endpoint requires a proxy",
            ));
        }
        let url = format!("{}/turn-credentials", self.base_url);
        let auth = self.bearer_token.as_ref().map(|t| format!("Bearer {t}"));
        let mut hdrs: Vec<(&str, &str)> = Vec::new();
        if let Some(ref h) = self.host_header {
            hdrs.push(("Host", h.as_str()));
        }
        if let Some(ref o) = self.origin_header {
            hdrs.push(("Origin", o.as_str()));
        }
        if let Some(ref a) = auth {
            hdrs.push(("Authorization", a.as_str()));
        }
        let resp = http_request_with_timeouts(
            "GET",
            &url,
            &hdrs,
            None,
            self.proxy.as_ref(),
            TURN_MAX_RESPONSE_BYTES,
            TURN_TIMEOUT,
            TURN_TIMEOUT,
        )
        .await?;
        if !(200..300).contains(&resp.status) {
            return Err(io::Error::other(format!(
                "turn-credentials returned status {}",
                resp.status
            )));
        }
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let inner = val.get("credentials").unwrap_or(&val);
        let raw_urls: Vec<String> = match inner.get("urls") {
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing urls in turn-credentials",
                ))
            }
        };
        let urls: Vec<String> = raw_urls
            .into_iter()
            .filter(|u| {
                let l = u.to_ascii_lowercase();
                l.starts_with("turn:") || l.starts_with("turns:")
            })
            .collect();
        if urls.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no valid turn:/turns: URLs in turn-credentials",
            ));
        }
        let username = inner
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let credential = inner
            .get("credential")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if username.is_empty() || credential.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty TURN username or credential in turn-credentials",
            ));
        }
        let raw_ttl = inner
            .get("ttl")
            .and_then(Value::as_u64)
            .unwrap_or(3600);
        let ttl = raw_ttl.clamp(60, 86_400);
        let list = vec![TurnIceServer {
            urls,
            username,
            credential,
        }];
        *guard = Some(CachedTurn {
            servers: list.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl),
        });
        Ok(list)
    }

    pub async fn current_servers(&self) -> Vec<TurnIceServer> {
        self.cache
            .lock()
            .await
            .as_ref()
            .map(|c| c.servers.clone())
            .unwrap_or_default()
    }
}
