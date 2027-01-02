use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ap2p_core::chunking::DropReason;
use ap2p_core::delegation::verify_revocation_tombstone;
use ap2p_core::{
    CoreError, CoverTrafficConfig, Fingerprint, HybridIdentity, IpPrivacy, MediaEpochKey,
    MediaRtcPolicy, NamespaceConfig, PeerDelegationInfo, PeerPublicKeys, RevocationStore,
    RevocationTombstone, RoomCommand, RoomEngine, RoomInput, RoomLimits, RoomSecret,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_tungstenite::tungstenite::Message;

use crate::net::{is_onion_url, ws_connect, ProxyConfig};
use crate::pins::BlobSender;
use crate::rng::{generate_peer_id, OsRng};
use crate::rtc::{RtcBackend, RtcEvent};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

const MAX_ROSTER_PEERS: usize = 4096;
const MULTI_CONNECT_SETTLE: Duration = Duration::from_millis(250);
const FATAL_RELAY_ERROR_CODES: &[&str] = &[
    "room-full",
    "too-many-rooms",
    "origin-not-allowed",
    "invalid-room",
    "invalid-peer",
    "app-suspended",
];

fn is_fatal_relay_error(code: &str) -> bool {
    FATAL_RELAY_ERROR_CODES.contains(&code)
}

/// Typed error returned by `Room` unicast operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomError {
    PeerNotFound(String),
    Custody(String),
    InvalidArgument(String),
    Transport(String),
}

impl std::fmt::Display for RoomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerNotFound(p) => write!(f, "peer not found: {p}"),
            Self::Custody(m) => write!(f, "custody error: {m}"),
            Self::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Self::Transport(m) => write!(f, "transport error: {m}"),
        }
    }
}

impl std::error::Error for RoomError {}

impl From<RoomError> for io::Error {
    fn from(e: RoomError) -> Self {
        match e {
            RoomError::PeerNotFound(_) => io::Error::new(io::ErrorKind::NotFound, e.to_string()),
            RoomError::Custody(_) => io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()),
            RoomError::InvalidArgument(_) => {
                io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
            }
            RoomError::Transport(_) => io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()),
        }
    }
}

/// Combined verified peer identity record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentityInfo {
    pub fingerprint: Fingerprint,
    pub public_keys: PeerPublicKeys,
    pub delegation: Option<PeerDelegationInfo>,
}

/// Active transport path for a verified peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTransport {
    Signaling,
    RelayedRtc,
    DirectRtc,
}

impl PeerTransport {
    pub fn from_core(s: &str) -> Option<Self> {
        match s {
            "signaling" => Some(Self::Signaling),
            "relayed_rtc" => Some(Self::RelayedRtc),
            "direct_rtc" => Some(Self::DirectRtc),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Signaling => "signaling",
            Self::RelayedRtc => "relayed_rtc",
            Self::DirectRtc => "direct_rtc",
        }
    }

    pub fn is_webrtc(&self) -> bool {
        !matches!(self, Self::Signaling)
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, Self::DirectRtc)
    }
}

/// Connection lifecycle state emitted by a `Room`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomConnectionStatus {
    Connecting,
    Joined {
        active_endpoints: usize,
        total_endpoints: usize,
    },
    Reconnecting {
        attempt: u32,
    },
    Closed {
        reason: String,
    },
}

/// Predicate determining whether direct peer-to-peer WebRTC is allowed for a peer ID
/// (and optional verified hybrid identity fingerprint).
pub type AllowsDirectFn = Arc<dyn Fn(&str, Option<&Fingerprint>) -> bool + Send + Sync>;

/// Configuration for a single signaling relay WebSocket endpoint.
#[derive(Clone, Debug)]
pub struct RoomEndpoint {
    pub ws_url: String,
    pub host_header: Option<String>,
    pub origin_header: Option<String>,
    pub proxy: Option<ProxyConfig>,
}

impl RoomEndpoint {
    pub fn new(ws_url: impl Into<String>) -> Self {
        Self {
            ws_url: ws_url.into(),
            host_header: None,
            origin_header: None,
            proxy: None,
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
}

/// Options for joining an AP2P room.
pub struct RoomOptions {
    /// Signaling WebSocket URL, e.g. `wss://p2p.example.com/ws`.
    pub ws_url: String,
    /// Optional list of `1..N` independent signaling endpoints for multi-operator striping.
    /// When non-empty, supersedes `ws_url` (inheriting unset headers/proxy from top-level fields).
    pub endpoints: Vec<RoomEndpoint>,
    pub host_header: Option<String>,
    pub origin_header: Option<String>,
    pub cfg: NamespaceConfig,
    pub secret: RoomSecret,
    pub peer_id: Option<String>,
    pub identity: Option<HybridIdentity>,
    /// Defaults to `IpPrivacy::TrustedDirect` (default-deny).
    pub ip_privacy: IpPrivacy,
    pub has_turn_servers: bool,
    pub limits: RoomLimits,
    /// Optional SOCKS5 / HTTP `CONNECT` proxy for `ws_only` signaling traffic.
    pub proxy: Option<ProxyConfig>,
    /// Must be explicitly set `true` to allow WebRTC alongside `proxy` (otherwise
    /// `Room::connect` fails closed unless `ip_privacy == IpPrivacy::WsOnly`).
    pub allow_proxy_with_rtc: bool,
    /// Optional WebRTC peer-connection backend.
    pub rtc: Option<Arc<dyn RtcBackend>>,
    /// Optional per-peer direct-trust predicate (default-deny `false`).
    pub allows_direct: Option<AllowsDirectFn>,
    /// Optional shared revocation store mirrored bidirectionally with `RoomEngine`.
    pub revocations: Option<Arc<Mutex<RevocationStore>>>,
    /// Optional root fingerprints pinned in the room's revocation store.
    pub pinned_roots: Vec<String>,
    /// Automatically reconnect dropped signaling endpoints with exponential backoff + jitter.
    pub auto_reconnect: bool,
    /// Maximum delay between reconnect attempts.
    pub max_reconnect_delay: Duration,
    /// Maximum time to wait for any inbound frame after a periodic ping before reconnecting.
    pub ping_timeout: Duration,
    /// Maximum time to wait for any inbound frame after a `wake()` probe before replacing the socket.
    pub wake_probe_timeout: Duration,
}

impl RoomOptions {
    pub fn new(ws_url: impl Into<String>, cfg: NamespaceConfig, secret: RoomSecret) -> Self {
        Self {
            ws_url: ws_url.into(),
            endpoints: Vec::new(),
            host_header: None,
            origin_header: None,
            cfg,
            secret,
            peer_id: None,
            identity: None,
            ip_privacy: IpPrivacy::TrustedDirect,
            has_turn_servers: false,
            limits: RoomLimits::default(),
            proxy: None,
            allow_proxy_with_rtc: false,
            rtc: None,
            allows_direct: None,
            revocations: None,
            pinned_roots: Vec::new(),
            auto_reconnect: true,
            max_reconnect_delay: Duration::from_secs(30),
            ping_timeout: Duration::from_secs(12),
            wake_probe_timeout: Duration::from_millis(3_500),
        }
    }

    pub fn new_multi(
        endpoints: Vec<RoomEndpoint>,
        cfg: NamespaceConfig,
        secret: RoomSecret,
    ) -> Self {
        Self {
            ws_url: String::new(),
            endpoints,
            host_header: None,
            origin_header: None,
            cfg,
            secret,
            peer_id: None,
            identity: None,
            ip_privacy: IpPrivacy::TrustedDirect,
            has_turn_servers: false,
            limits: RoomLimits::default(),
            proxy: None,
            allow_proxy_with_rtc: false,
            rtc: None,
            allows_direct: None,
            revocations: None,
            pinned_roots: Vec::new(),
            auto_reconnect: true,
            max_reconnect_delay: Duration::from_secs(30),
            ping_timeout: Duration::from_secs(12),
            wake_probe_timeout: Duration::from_millis(3_500),
        }
    }

    pub fn with_cover_traffic(mut self, cfg: CoverTrafficConfig) -> Self {
        self.limits.cover_traffic = cfg;
        self
    }

    pub fn with_auto_reconnect(mut self, auto_reconnect: bool) -> Self {
        self.auto_reconnect = auto_reconnect;
        self
    }

    pub fn with_max_reconnect_delay(mut self, delay: Duration) -> Self {
        self.max_reconnect_delay = delay.max(Duration::from_millis(250));
        self
    }

    fn resolve_endpoints(&self) -> io::Result<Vec<RoomEndpoint>> {
        let resolved: Vec<RoomEndpoint> = if !self.endpoints.is_empty() {
            let multi = self.endpoints.len() > 1;
            self.endpoints
                .iter()
                .map(|ep| RoomEndpoint {
                    ws_url: ep.ws_url.clone(),
                    host_header: if multi {
                        ep.host_header.clone()
                    } else {
                        ep.host_header.clone().or_else(|| self.host_header.clone())
                    },
                    origin_header: ep
                        .origin_header
                        .clone()
                        .or_else(|| self.origin_header.clone()),
                    proxy: ep.proxy.clone().or_else(|| self.proxy.clone()),
                })
                .collect()
        } else if !self.ws_url.is_empty() {
            vec![RoomEndpoint {
                ws_url: self.ws_url.clone(),
                host_header: self.host_header.clone(),
                origin_header: self.origin_header.clone(),
                proxy: self.proxy.clone(),
            }]
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one room endpoint is required",
            ));
        };
        let any_proxy = resolved.iter().any(|ep| ep.proxy.is_some());
        for ep in &resolved {
            if ep.ws_url.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "room endpoint ws_url must not be empty",
                ));
            }
            if is_onion_url(&ep.ws_url) && ep.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    ".onion room endpoint requires a proxy",
                ));
            }
            if any_proxy && ep.proxy.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot mix proxied and direct room endpoints",
                ));
            }
        }
        Ok(resolved)
    }
}

/// Events emitted by a live `Room`.
#[derive(Clone, Debug)]
pub enum RoomEvent {
    PeerVerified {
        peer_id: String,
        identity: Option<Fingerprint>,
        public_keys: Option<PeerPublicKeys>,
        delegation: Option<PeerDelegationInfo>,
    },
    PeerTransportChanged {
        peer_id: String,
        transport: PeerTransport,
    },
    ConnectionStatus(RoomConnectionStatus),
    RelayError {
        code: String,
        message: Option<String>,
        endpoint_index: usize,
    },
    IdentityRevoked {
        root: Fingerprint,
        tombstone: RevocationTombstone,
    },
    SelfDelegationInvalid {
        reason: String,
    },
    PeerLeft {
        peer_id: String,
    },
    Message {
        from: String,
        payload: Value,
    },
    Binary {
        from: String,
        data: Vec<u8>,
    },
    AssemblyDropped {
        from: String,
        id: String,
        reason: DropReason,
    },
    DirectPolicyChanged {
        peer_id: String,
        allow_direct: bool,
    },
    MediaEpochChanged {
        peer_id: String,
        epoch: String,
        gen: u64,
        purge_prior: bool,
    },
    MediaSignal {
        from: String,
        payload: Value,
    },
    WsClosed,
}

enum CtrlMsg {
    SendJson(Value),
    SendBinary(Vec<u8>),
    SendJsonTo {
        to: String,
        payload: Value,
        tx: oneshot::Sender<Result<(), RoomError>>,
    },
    SendBinaryTo {
        to: String,
        data: Vec<u8>,
        tx: oneshot::Sender<Result<(), RoomError>>,
    },
    Wake(oneshot::Sender<()>),
    SendRevocation(RevocationTombstone),
    IngestRevocation(RevocationTombstone),
    PinRoot(String),
    SetDirectTrust { peer_id: String, trusted: bool },
    SetHasTurnServers(bool),
    EnableMedia {
        enabled: bool,
        tx: oneshot::Sender<()>,
    },
    SendMediaSignal {
        to: String,
        payload: Value,
    },
    MediaEnabled(oneshot::Sender<bool>),
    RotateMediaEpoch(oneshot::Sender<()>),
    OutboundMediaKey(oneshot::Sender<Result<MediaEpochKey, CoreError>>),
    InboundMediaKey {
        peer_id: String,
        tx: oneshot::Sender<Option<MediaEpochKey>>,
    },
    PeerMediaRtcPolicy {
        peer_id: String,
        tx: oneshot::Sender<MediaRtcPolicy>,
    },
    PeerSafetyNumber {
        peer_id: String,
        tx: oneshot::Sender<Option<Vec<String>>>,
    },
    MediaSafetyNumber(oneshot::Sender<Option<Vec<String>>>),
    Close(oneshot::Sender<()>),
}

const PACE_PING_STRIDE: u64 = 32_768;
const PACE_WINDOW_MAX: u64 = 65_536;

struct WsPacerInner {
    pong_supported: bool,
    pong_grace_checked: bool,
    wake_ping_written: bool,
    rl_waiting: bool,
    rl_probe_sent: bool,
    rl_probe_at: Option<Instant>,
    total_data_written: u64,
    acked_data_bytes: u64,
    last_ping_target: u64,
    pending_pings: std::collections::VecDeque<(u64, bool)>,
    pending_wake_ping: bool,
    pending_period_ping: bool,
    last_data_write_ns: u64,
    closed: bool,
}

#[derive(Clone)]
struct WsPingState {
    inner: Arc<Mutex<WsPacerInner>>,
    notify: Arc<Notify>,
}

impl WsPingState {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(WsPacerInner {
                pong_supported: false,
                pong_grace_checked: false,
                wake_ping_written: false,
                rl_waiting: false,
                rl_probe_sent: false,
                rl_probe_at: None,
                total_data_written: 0,
                acked_data_bytes: 0,
                last_ping_target: 0,
                pending_pings: std::collections::VecDeque::new(),
                pending_wake_ping: false,
                pending_period_ping: false,
                last_data_write_ns: 0,
                closed: false,
            })),
            notify: Arc::new(Notify::new()),
        }
    }

    fn push_pending_ping(g: &mut WsPacerInner, target: u64, is_wake: bool) {
        if g.pending_pings.len() >= 128 {
            g.pending_pings.pop_front();
        }
        g.pending_pings.push_back((target, is_wake));
        g.last_ping_target = target;
    }

    fn send_ping(&self, is_wake: bool) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return false;
        }
        if is_wake {
            g.pending_wake_ping = true;
        } else {
            g.pending_period_ping = true;
        }
        drop(g);
        self.notify.notify_one();
        true
    }

    fn on_pong(&self) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let was_pong = g.pong_supported;
        g.pong_supported = true;
        if !was_pong && g.pong_grace_checked {
            g.pending_pings.clear();
            g.acked_data_bytes = g.total_data_written;
            g.last_ping_target = g.total_data_written;
        }
        let satisfied_wake = if g.rl_waiting {
            let sat = g.wake_ping_written || g.rl_probe_sent;
            g.wake_ping_written = false;
            if g.rl_probe_sent {
                g.rl_waiting = false;
                g.rl_probe_sent = false;
                g.rl_probe_at = None;
                g.pending_pings.clear();
                g.acked_data_bytes = g.total_data_written;
                g.last_ping_target = g.total_data_written;
            }
            sat
        } else {
            let sat = if let Some((target, is_wake)) = g.pending_pings.pop_front() {
                g.acked_data_bytes = g.acked_data_bytes.max(target);
                is_wake || g.wake_ping_written
            } else {
                g.acked_data_bytes = g.total_data_written;
                true
            };
            g.wake_ping_written = false;
            sat
        };
        drop(g);
        self.notify.notify_one();
        satisfied_wake
    }

    fn on_rate_limited(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pong_supported = true;
        g.pending_pings.clear();
        g.acked_data_bytes = g.total_data_written;
        g.last_ping_target = g.total_data_written;
        if !g.rl_waiting {
            g.rl_waiting = true;
            g.rl_probe_sent = false;
            g.rl_probe_at = Some(Instant::now() + Duration::from_millis(250));
        }
        drop(g);
        self.notify.notify_one();
    }

    fn progress_snapshot(&self) -> (bool, u64) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.pong_supported {
            (true, g.acked_data_bytes)
        } else {
            (false, g.last_data_write_ns)
        }
    }
}

fn mono_ns() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    (START.get_or_init(Instant::now).elapsed().as_nanos() as u64).saturating_add(1)
}

async fn run_ws_io(
    idx: usize,
    gen: u64,
    ep: RoomEndpoint,
    room_id: String,
    peer_id: String,
    ws_in_tx: mpsc::Sender<WsIn>,
) {
    let ws = match ws_connect(
        &ep.ws_url,
        ep.host_header.as_deref(),
        ep.origin_header.as_deref(),
        ep.proxy.as_ref(),
    )
    .await
    {
        Ok(w) => w,
        Err(err) => {
            let _ = ws_in_tx.send(WsIn::Failed { idx, gen, err }).await;
            return;
        }
    };
    let (mut ws_sink, mut ws_stream) = ws.split();
    let join_frame = json!({
        "t": "join",
        "room": room_id,
        "peer": peer_id,
    });
    if let Err(e) = ws_sink.send(Message::Text(join_frame.to_string())).await {
        let _ = ws_in_tx
            .send(WsIn::Failed {
                idx,
                gen,
                err: io::Error::other(format!("ws join send failed: {e}")),
            })
            .await;
        return;
    }
    let (out_tx, mut out_rx) = mpsc::channel::<WsOut>(4096);
    let ping_state = WsPingState::new();
    // Initial capability probe (does not arm ping_deadlines).
    {
        let mut g = ping_state.inner.lock().unwrap_or_else(|e| e.into_inner());
        WsPingState::push_pending_ping(&mut g, 0, false);
    }
    if ws_sink.send(Message::Text(r#"{"t":"ping"}"#.to_string())).await.is_err() {
        let _ = ws_in_tx
            .send(WsIn::Failed {
                idx,
                gen,
                err: io::Error::other("ws initial ping failed"),
            })
            .await;
        return;
    }
    let pacer_writer = ping_state.clone();
    if ws_in_tx
        .send(WsIn::Opened {
            idx,
            gen,
            tx: out_tx,
            ping: ping_state,
        })
        .await
        .is_err()
    {
        let _ = ws_sink.send(Message::Text(r#"{"t":"leave"}"#.to_string())).await;
        let _ = ws_sink.close().await;
        return;
    }

    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let writer = tokio::spawn(async move {
        let mut pending_data: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        let mut pending_close: Option<Option<oneshot::Sender<()>>> = None;
        loop {
            // 1) Priority pings and rate-limit recovery probes always go out immediately.
            let (send_ping_is_wake, rl_deadline) = {
                let mut g = pacer_writer.inner.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                if g.pending_wake_ping {
                    g.pending_wake_ping = false;
                    if g.rl_waiting {
                        g.rl_probe_sent = true;
                        g.wake_ping_written = true;
                    } else {
                        let t = g.total_data_written;
                        WsPingState::push_pending_ping(&mut g, t, true);
                        g.wake_ping_written = true;
                    }
                    (Some(true), g.rl_probe_at)
                } else if g.pending_period_ping {
                    g.pending_period_ping = false;
                    if g.rl_waiting {
                        g.rl_probe_sent = true;
                    } else {
                        let t = g.total_data_written;
                        WsPingState::push_pending_ping(&mut g, t, false);
                    }
                    (Some(false), g.rl_probe_at)
                } else if g.rl_waiting && g.rl_probe_at.is_some_and(|at| now >= at) {
                    g.rl_probe_sent = true;
                    g.rl_probe_at = Some(now + Duration::from_millis(500));
                    (Some(false), g.rl_probe_at)
                } else {
                    (None, if g.rl_waiting { g.rl_probe_at } else { None })
                }
            };
            if send_ping_is_wake.is_some() {
                if ws_sink.send(Message::Text(r#"{"t":"ping"}"#.to_string())).await.is_err() {
                    break;
                }
                continue;
            }
            // 2) Graceful close drains if requested.
            if let Some(ack) = pending_close.take() {
                let _ = ws_sink.send(Message::Text(r#"{"t":"leave"}"#.to_string())).await;
                let _ = ws_sink.close().await;
                if let Some(done_tx) = ack {
                    let _ = done_tx.send(());
                }
                break;
            }
            // 3) Check outbound data window before pulling/writing data frames.
            if let Some(text) = pending_data.pop_front() {
                enum Gate { Send, WaitGrace, WaitAck }
                let gate = {
                    let g = pacer_writer.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let in_flight = g.total_data_written.saturating_sub(g.acked_data_bytes);
                    if g.rl_waiting {
                        Gate::WaitAck
                    } else if in_flight < PACE_WINDOW_MAX || (g.pong_grace_checked && !g.pong_supported) {
                        Gate::Send
                    } else if !g.pong_supported {
                        Gate::WaitGrace
                    } else {
                        Gate::WaitAck
                    }
                };
                match gate {
                    Gate::Send => {
                        let plen = text.len() as u64;
                        if ws_sink.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                        let need_pace_ping = {
                            let mut g = pacer_writer.inner.lock().unwrap_or_else(|e| e.into_inner());
                            g.last_data_write_ns = mono_ns();
                            g.total_data_written = g.total_data_written.saturating_add(plen);
                            if (g.pong_supported || !g.pong_grace_checked)
                                && g.total_data_written.saturating_sub(g.last_ping_target) >= PACE_PING_STRIDE
                            {
                                let t = g.total_data_written;
                                WsPingState::push_pending_ping(&mut g, t, false);
                                true
                            } else {
                                false
                            }
                        };
                        if need_pace_ping
                            && ws_sink.send(Message::Text(r#"{"t":"ping"}"#.to_string())).await.is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    Gate::WaitGrace => {
                        pending_data.push_front(text);
                        tokio::select! {
                            biased;
                            _ = pacer_writer.notify.notified() => {}
                            _ = tokio::time::sleep(Duration::from_millis(40)) => {
                                let mut g = pacer_writer.inner.lock().unwrap_or_else(|e| e.into_inner());
                                g.pong_grace_checked = true;
                            }
                            msg = out_rx.recv(), if pending_data.len() < 4096 => {
                                match msg {
                                    Some(WsOut::Text(t)) => { pending_data.push_back(t); }
                                    Some(WsOut::Close(ack)) => { pending_close = Some(ack); }
                                    None => break,
                                }
                            }
                        }
                        continue;
                    }
                    Gate::WaitAck => {
                        pending_data.push_front(text);
                        if let Some(at) = rl_deadline {
                            tokio::select! {
                                biased;
                                _ = pacer_writer.notify.notified() => {}
                                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(at)) => {}
                                msg = out_rx.recv(), if pending_data.len() < 4096 => {
                                    match msg {
                                        Some(WsOut::Text(t)) => { pending_data.push_back(t); }
                                        Some(WsOut::Close(ack)) => { pending_close = Some(ack); }
                                        None => break,
                                    }
                                }
                            }
                        } else {
                            tokio::select! {
                                biased;
                                _ = pacer_writer.notify.notified() => {}
                                msg = out_rx.recv(), if pending_data.len() < 4096 => {
                                    match msg {
                                        Some(WsOut::Text(t)) => { pending_data.push_back(t); }
                                        Some(WsOut::Close(ack)) => { pending_close = Some(ack); }
                                        None => break,
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
            }
            // 4) Idle: wait for ping notify, rate-limit probe deadline, or next outbound frame.
            if let Some(at) = rl_deadline {
                tokio::select! {
                    biased;
                    _ = pacer_writer.notify.notified() => {}
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(at)) => {}
                    msg = out_rx.recv() => {
                        match msg {
                            Some(WsOut::Text(t)) => { pending_data.push_back(t); }
                            Some(WsOut::Close(ack)) => { pending_close = Some(ack); }
                            None => break,
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = pacer_writer.notify.notified() => {}
                    msg = out_rx.recv() => {
                        match msg {
                            Some(WsOut::Text(t)) => { pending_data.push_back(t); }
                            Some(WsOut::Close(ack)) => { pending_close = Some(ack); }
                            None => break,
                        }
                    }
                }
            }
        }
        let mut g = pacer_writer.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
    });
    let _writer_guard = AbortOnDrop(writer.abort_handle());

    while let Some(item) = ws_stream.next().await {
        match item {
            Ok(Message::Text(text)) => {
                if ws_in_tx.send(WsIn::Text { idx, gen, text }).await.is_err() {
                    break;
                }
            }
            Ok(Message::Close(_)) | Err(_) => break,
            _ => {}
        }
    }
    drop(_writer_guard);
    let _ = ws_in_tx.send(WsIn::Closed { idx, gen }).await;
}

enum WsOut {
    Text(String),
    Close(Option<oneshot::Sender<()>>),
}

enum WsIn {
    Opened {
        idx: usize,
        gen: u64,
        tx: mpsc::Sender<WsOut>,
        ping: WsPingState,
    },
    Failed {
        idx: usize,
        gen: u64,
        err: io::Error,
    },
    Text {
        idx: usize,
        gen: u64,
        text: String,
    },
    Closed {
        idx: usize,
        gen: u64,
    },
}

fn is_valid_peer_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn union_rosters(
    endpoint_rosters: &HashMap<usize, Vec<String>>,
    self_peer_id: &str,
) -> Vec<String> {
    let mut keys: Vec<usize> = endpoint_rosters.keys().copied().collect();
    keys.sort_unstable();
    let max_len = endpoint_rosters
        .values()
        .map(Vec::len)
        .max()
        .unwrap_or(0);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for pos in 0..max_len {
        for &k in &keys {
            if let Some(p) = endpoint_rosters.get(&k).and_then(|l| l.get(pos)) {
                if p == self_peer_id || !is_valid_peer_id(p) {
                    continue;
                }
                if seen.insert(p.clone()) {
                    out.push(p.clone());
                    if out.len() >= MAX_ROSTER_PEERS {
                        return out;
                    }
                }
            }
        }
    }
    out
}

fn spawn_endpoint(
    idx: usize,
    gen: u64,
    ep: RoomEndpoint,
    room_id: String,
    peer_id: String,
    ws_in_tx: mpsc::Sender<WsIn>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_ws_io(idx, gen, ep, room_id, peer_id, ws_in_tx))
}

/// Handle to a connected AP2P room running `ap2p_core::RoomEngine`.
pub struct Room {
    room_id: String,
    peer_id: String,
    pubsub_topic: String,
    ctrl_tx: mpsc::UnboundedSender<CtrlMsg>,
    close_notify: Arc<Notify>,
    closing: Arc<AtomicBool>,
    verified: Arc<Mutex<Vec<String>>>,
    delegations: Arc<Mutex<HashMap<String, PeerDelegationInfo>>>,
    peer_keys: Arc<Mutex<HashMap<String, PeerPublicKeys>>>,
    peer_fps: Arc<Mutex<HashMap<String, Fingerprint>>>,
    peer_transports: Arc<Mutex<HashMap<String, PeerTransport>>>,
    cfg: NamespaceConfig,
    self_root: Option<Fingerprint>,
    self_cert_expires_at: Option<u64>,
    self_delegation_revoked: Arc<AtomicBool>,
}

impl std::fmt::Debug for Room {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Room")
            .field("room_id", &self.room_id)
            .field("peer_id", &self.peer_id)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

impl Room {
    pub async fn connect(opts: RoomOptions) -> io::Result<(Self, mpsc::Receiver<RoomEvent>)> {
        let endpoints = opts.resolve_endpoints()?;
        let any_proxy = endpoints.iter().any(|ep| ep.proxy.is_some());
        if any_proxy && opts.ip_privacy != IpPrivacy::WsOnly && !opts.allow_proxy_with_rtc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy requires ip_privacy = WsOnly unless allow_proxy_with_rtc is explicitly true",
            ));
        }
        let peer_id = opts.peer_id.unwrap_or_else(generate_peer_id);
        let mut rng = OsRng;
        let cfg_for_rev = opts.cfg.clone();
        let revocations = opts.revocations.clone();
        if let (Some(ref store_arc), Some(ref id)) = (&revocations, &opts.identity) {
            if let Some(cert) = id.delegation() {
                let revoked = store_arc
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_cert_revoked(&cfg_for_rev, cert);
                if revoked {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "local delegated identity is revoked",
                    ));
                }
            }
        }
        let cfg_for_room = cfg_for_rev.clone();
        let self_root = opts
            .identity
            .as_ref()
            .and_then(|id| id.root_fingerprint());
        let self_cert_expires_at = opts
            .identity
            .as_ref()
            .and_then(|id| id.delegation())
            .map(|c| c.expires_at);
        let mut engine = RoomEngine::new(
            opts.cfg,
            opts.secret,
            peer_id.clone(),
            opts.identity,
            opts.ip_privacy,
            opts.has_turn_servers,
            opts.limits,
            now_ms(),
            &mut rng,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut initial_rev_gen = 0u64;
        if let Some(ref store_arc) = revocations {
            let mut g = store_arc.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref sr) = self_root {
                let _ = g.observe_root(&sr.hex);
            }
            for root_hex in &opts.pinned_roots {
                g.pin_root(root_hex)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            }
            engine
                .import_revocations_from_store(now_ms(), &mut rng, &g)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            if self_root.is_some() {
                let _ = engine.export_revocations_into(&mut g);
            }
            initial_rev_gen = g.generation();
        }
        for root_hex in opts.pinned_roots {
            engine
                .pin_root(&root_hex)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        }

        let room_id = engine.room_id().to_string();
        let pubsub_topic = engine.pubsub_topic().to_string();
        let tick_ms = engine.recommended_tick_ms();
        let total_endpoints = endpoints.len();
        let auto_reconnect = opts.auto_reconnect;
        let max_reconnect_delay = opts.max_reconnect_delay;
        let ping_timeout = opts.ping_timeout.max(Duration::from_millis(200));
        let wake_probe_timeout = opts.wake_probe_timeout.max(Duration::from_millis(100));
        let endpoints_bg = endpoints.clone();
        let next_gen = Arc::new(AtomicU64::new(1));

        let (ws_in_tx, mut ws_in_rx) = mpsc::channel::<WsIn>(256);
        let ws_in_tx_bg = ws_in_tx.clone();
        let mut endpoint_tasks: HashMap<usize, tokio::task::JoinHandle<()>> = HashMap::new();
        let mut socket_gens: HashMap<usize, u64> = HashMap::new();
        let mut socket_opened_at: HashMap<usize, Instant> = HashMap::new();
        for (idx, ep) in endpoints.into_iter().enumerate() {
            let gen = next_gen.fetch_add(1, Ordering::Relaxed);
            socket_gens.insert(idx, gen);
            endpoint_tasks.insert(
                idx,
                spawn_endpoint(
                    idx,
                    gen,
                    ep,
                    room_id.clone(),
                    peer_id.clone(),
                    ws_in_tx.clone(),
                ),
            );
        }

        let mut open_sinks: HashMap<usize, (u64, mpsc::Sender<WsOut>)> = HashMap::new();
        let mut sink_pings: HashMap<usize, (u64, WsPingState)> = HashMap::new();
        let mut buffered_events: Vec<WsIn> = Vec::new();
        let mut settled = 0usize;
        let mut last_err: Option<io::Error> = None;
        let mut failed_initial: Vec<usize> = Vec::new();
        let mut settle_deadline: Option<tokio::time::Instant> = None;

        while settled < total_endpoints {
            if let Some(deadline) = settle_deadline {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => break,
                    ev_opt = ws_in_rx.recv() => {
                        let Some(ev) = ev_opt else { break; };
                        match ev {
                            WsIn::Opened { idx, gen, tx, ping } => {
                                open_sinks.insert(idx, (gen, tx));
                                sink_pings.insert(idx, (gen, ping));
                                socket_opened_at.insert(idx, Instant::now());
                                settled += 1;
                            }
                            WsIn::Failed { idx, err, .. } => {
                                last_err = Some(err);
                                failed_initial.push(idx);
                                settled += 1;
                            }
                            other => buffered_events.push(other),
                        }
                    }
                }
            } else {
                let Some(ev) = ws_in_rx.recv().await else { break; };
                match ev {
                    WsIn::Opened { idx, gen, tx, ping } => {
                        open_sinks.insert(idx, (gen, tx));
                        sink_pings.insert(idx, (gen, ping));
                        socket_opened_at.insert(idx, Instant::now());
                        settled += 1;
                        if total_endpoints > 1 && settled < total_endpoints {
                            settle_deadline = Some(tokio::time::Instant::now() + MULTI_CONNECT_SETTLE);
                        }
                    }
                    WsIn::Failed { idx, err, .. } => {
                        last_err = Some(err);
                        failed_initial.push(idx);
                        settled += 1;
                    }
                    other => buffered_events.push(other),
                }
            }
        }

        if open_sinks.is_empty() {
            for (_, t) in endpoint_tasks {
                t.abort();
            }
            return Err(last_err.unwrap_or_else(|| io::Error::other("all room endpoints failed")));
        }

        let mut pending_initial_eps: HashSet<usize> = HashSet::new();
        for idx in 0..total_endpoints {
            if !open_sinks.contains_key(&idx) && !failed_initial.contains(&idx) {
                pending_initial_eps.insert(idx);
            }
        }
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<CtrlMsg>();
        let (evt_tx, evt_rx) = mpsc::channel::<RoomEvent>(512);
        let (rtc_tx, mut rtc_rx) = mpsc::unbounded_channel::<(u64, RtcEvent)>();
        let close_notify = Arc::new(Notify::new());
        let close_bg = close_notify.clone();
        let closing = Arc::new(AtomicBool::new(false));
        let closing_bg = closing.clone();
        let verified = Arc::new(Mutex::new(Vec::new()));
        let verified_bg = verified.clone();
        let delegations: Arc<Mutex<HashMap<String, PeerDelegationInfo>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let delegations_bg = delegations.clone();
        let peer_keys: Arc<Mutex<HashMap<String, PeerPublicKeys>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let peer_keys_bg = peer_keys.clone();
        let peer_fps: Arc<Mutex<HashMap<String, Fingerprint>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let peer_fps_bg = peer_fps.clone();
        let peer_transports: Arc<Mutex<HashMap<String, PeerTransport>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let peer_transports_bg = peer_transports.clone();
        let self_del_revoked = Arc::new(AtomicBool::new(false));
        let self_del_revoked_bg = self_del_revoked.clone();
        let rtc = opts.rtc;
        let allows_direct = opts.allows_direct;
        let self_pid_bg = peer_id.clone();
        let room_id_bg = room_id.clone();

        let _ = evt_tx.try_send(RoomEvent::ConnectionStatus(RoomConnectionStatus::Joined {
            active_endpoints: open_sinks.len(),
            total_endpoints,
        }));

        tokio::spawn(async move {
            let mut engine = engine;
            let mut rng = OsRng;
            let mut tick = tokio::time::interval(Duration::from_millis(tick_ms));
            let ping_interval = Duration::from_secs(20).min(ping_timeout.saturating_mul(2));
            let mut ping = tokio::time::interval(ping_interval);
            ping.reset();
            #[derive(Default)]
            struct ActiveRtcPeers {
                active: HashSet<String>,
                next_gen: u64,
                gens: HashMap<String, u64>,
                forwarders: HashMap<String, tokio::task::JoinHandle<()>>,
            }
            impl ActiveRtcPeers {
                fn next_for(&mut self, peer_id: &str) -> u64 {
                    self.next_gen = self.next_gen.wrapping_add(1).max(1);
                    let g = self.next_gen;
                    self.gens.insert(peer_id.to_string(), g);
                    self.active.insert(peer_id.to_string());
                    g
                }
                fn invalidate(&mut self, peer_id: &str) {
                    self.next_gen = self.next_gen.wrapping_add(1).max(1);
                    self.gens.insert(peer_id.to_string(), self.next_gen);
                    self.active.remove(peer_id);
                    if let Some(h) = self.forwarders.remove(peer_id) {
                        h.abort();
                    }
                }
                fn is_current(&self, peer_id: &str, gen: u64) -> bool {
                    self.gens.get(peer_id).copied() == Some(gen)
                }
                fn drain_close(&mut self) -> Vec<String> {
                    for (_, h) in self.forwarders.drain() {
                        h.abort();
                    }
                    self.active.drain().collect()
                }
            }
            let mut active_rtc_peers = ActiveRtcPeers::default();
            let mut endpoint_rosters: HashMap<usize, Vec<String>> = HashMap::new();
            let mut pending_initial_eps = pending_initial_eps;
            let mut last_rev_gen = initial_rev_gen;
            let mut reconnect_tasks: HashMap<usize, tokio::task::JoinHandle<()>> = HashMap::new();
            let mut reconnect_attempts: HashMap<usize, u32> = HashMap::new();
            let mut fatal_endpoints: HashSet<usize> = HashSet::new();
            let mut connecting_endpoints: HashSet<usize> = HashSet::new();
            let mut ping_deadlines: HashMap<
                usize,
                (u64, tokio::time::Instant, tokio::time::Instant, Duration, (bool, u64), bool),
            > = HashMap::new();
            // Mark any initial endpoints that are still settling as connecting.
            for &idx in &pending_initial_eps {
                if !open_sinks.contains_key(&idx) && endpoint_tasks.contains_key(&idx) {
                    connecting_endpoints.insert(idx);
                }
            }
            if auto_reconnect {
                for idx in failed_initial {
                    if !open_sinks.contains_key(&idx) && !fatal_endpoints.contains(&idx) {
                        schedule_reconnect(
                            idx,
                            auto_reconnect,
                            max_reconnect_delay,
                            &fatal_endpoints,
                            &open_sinks,
                            &connecting_endpoints,
                            &mut reconnect_tasks,
                            &mut reconnect_attempts,
                            &endpoints_bg,
                            &mut socket_gens,
                            &next_gen,
                            &room_id_bg,
                            &self_pid_bg,
                            &ws_in_tx_bg,
                            &evt_tx,
                        );
                    }
                }
            }

            async fn emit_evt(
                evt_tx: &mpsc::Sender<RoomEvent>,
                close_bg: &Arc<Notify>,
                closing_bg: &Arc<AtomicBool>,
                ev: RoomEvent,
            ) -> bool {
                if closing_bg.load(Ordering::Acquire) {
                    let _ = evt_tx.try_send(ev);
                    return true;
                }
                tokio::select! {
                    _ = close_bg.notified() => {
                        let _ = evt_tx.try_send(ev);
                        true
                    }
                    res = evt_tx.reserve() => {
                        match res {
                            Ok(permit) => {
                                permit.send(ev);
                                true
                            }
                            Err(_) => false,
                        }
                    }
                }
            }

            fn send_ws_signal(
                open_sinks: &HashMap<usize, (u64, mpsc::Sender<WsOut>)>,
                _endpoint_rosters: &HashMap<usize, Vec<String>>,
                _to: &str,
                frame_text: String,
            ) {
                for (_, tx) in open_sinks.values() {
                    let _ = tx.try_send(WsOut::Text(frame_text.clone()));
                }
            }

            async fn refresh_peer_transport(
                peer_id: &str,
                engine: &RoomEngine,
                peer_transports_bg: &Arc<Mutex<HashMap<String, PeerTransport>>>,
                evt_tx: &mpsc::Sender<RoomEvent>,
                close_bg: &Arc<Notify>,
                closing_bg: &Arc<AtomicBool>,
            ) -> bool {
                let next = engine.peer_transport(peer_id).and_then(PeerTransport::from_core);
                let changed = {
                    let mut map = peer_transports_bg.lock().unwrap_or_else(|e| e.into_inner());
                    match next {
                        Some(t) if map.get(peer_id) != Some(&t) => {
                            map.insert(peer_id.to_string(), t);
                            Some(t)
                        }
                        None => {
                            map.remove(peer_id);
                            None
                        }
                        _ => None,
                    }
                };
                if let Some(t) = changed {
                    return emit_evt(
                        evt_tx,
                        close_bg,
                        closing_bg,
                        RoomEvent::PeerTransportChanged {
                            peer_id: peer_id.to_string(),
                            transport: t,
                        },
                    )
                    .await;
                }
                true
            }

            #[allow(clippy::too_many_arguments)]
            fn schedule_reconnect(
                idx: usize,
                auto_reconnect: bool,
                max_reconnect_delay: Duration,
                fatal_endpoints: &HashSet<usize>,
                open_sinks: &HashMap<usize, (u64, mpsc::Sender<WsOut>)>,
                connecting_endpoints: &HashSet<usize>,
                reconnect_tasks: &mut HashMap<usize, tokio::task::JoinHandle<()>>,
                reconnect_attempts: &mut HashMap<usize, u32>,
                endpoints_bg: &[RoomEndpoint],
                socket_gens: &mut HashMap<usize, u64>,
                next_gen: &Arc<AtomicU64>,
                room_id_bg: &str,
                self_pid_bg: &str,
                ws_in_tx_bg: &mpsc::Sender<WsIn>,
                evt_tx: &mpsc::Sender<RoomEvent>,
            ) {
                if !auto_reconnect
                    || fatal_endpoints.contains(&idx)
                    || open_sinks.contains_key(&idx)
                    || connecting_endpoints.contains(&idx)
                    || reconnect_tasks.contains_key(&idx)
                {
                    return;
                }
                let Some(ep) = endpoints_bg.get(idx).cloned() else {
                    return;
                };
                let attempt = reconnect_attempts.get(&idx).copied().unwrap_or(0).saturating_add(1);
                reconnect_attempts.insert(idx, attempt);
                if open_sinks.is_empty() {
                    let _ = evt_tx.try_send(RoomEvent::ConnectionStatus(
                        RoomConnectionStatus::Reconnecting { attempt },
                    ));
                }
                let exp = 0.5_f64 * 2_f64.powi((attempt.saturating_sub(1)).min(10) as i32);
                let base_s = exp.min(max_reconnect_delay.as_secs_f64());
                let jitter_byte = {
                    let mut b = [0u8; 1];
                    use ap2p_core::EntropySource;
                    OsRng.fill_bytes(&mut b);
                    b[0] as f64 / 255.0
                };
                let delay = Duration::from_secs_f64((base_s * (0.75 + 0.5 * jitter_byte)).max(0.1));
                let gen = next_gen.fetch_add(1, Ordering::Relaxed);
                socket_gens.insert(idx, gen);
                let rid = room_id_bg.to_string();
                let pid = self_pid_bg.to_string();
                let tx = ws_in_tx_bg.clone();
                let handle = tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    run_ws_io(idx, gen, ep, rid, pid, tx).await;
                });
                reconnect_tasks.insert(idx, handle);
            }

            #[allow(clippy::too_many_arguments)]
            async fn dispatch(
                cmds: Vec<RoomCommand>,
                open_sinks: &HashMap<usize, (u64, mpsc::Sender<WsOut>)>,
                endpoint_rosters: &HashMap<usize, Vec<String>>,
                rtc: &Option<Arc<dyn RtcBackend>>,
                rtc_tx: &mpsc::UnboundedSender<(u64, RtcEvent)>,
                evt_tx: &mpsc::Sender<RoomEvent>,
                close_bg: &Arc<Notify>,
                closing_bg: &Arc<AtomicBool>,
                verified_bg: &Arc<Mutex<Vec<String>>>,
                delegations_bg: &Arc<Mutex<HashMap<String, PeerDelegationInfo>>>,
                peer_keys_bg: &Arc<Mutex<HashMap<String, PeerPublicKeys>>>,
                peer_fps_bg: &Arc<Mutex<HashMap<String, Fingerprint>>>,
                peer_transports_bg: &Arc<Mutex<HashMap<String, PeerTransport>>>,
                self_del_revoked_bg: &Arc<AtomicBool>,
                revocations: &Option<Arc<Mutex<RevocationStore>>>,
                _last_rev_gen: &mut u64,
                _cfg_for_rev: &NamespaceConfig,
                active_rtc_peers: &mut ActiveRtcPeers,
                engine: &mut RoomEngine,
            ) -> bool {
                *verified_bg.lock().unwrap_or_else(|e| e.into_inner()) = engine.verified_peers();
                for cmd in cmds {
                    match cmd {
                        RoomCommand::SendWsSignal { to, payload } => {
                            let parsed_payload: Value =
                                serde_json::from_str(&payload).unwrap_or(Value::String(payload));
                            let frame = json!({
                                "t": "signal",
                                "to": to,
                                "payload": parsed_payload,
                            });
                            send_ws_signal(open_sinks, endpoint_rosters, &to, frame.to_string());
                        }
                        RoomCommand::SendDcText { to, text } => {
                            if let Some(ref b) = rtc {
                                b.send_text(&to, &text);
                            }
                        }
                        RoomCommand::SendDcBinary { to, data } => {
                            if let Some(ref b) = rtc {
                                b.send_binary(&to, &data);
                            }
                        }
                        RoomCommand::SendPubsub { .. } => {}
                        RoomCommand::CreatePeerConnection {
                            peer_id,
                            channel_label,
                            relay_only,
                            ice_restart,
                        } => {
                            if let Some(ref b) = rtc {
                                if active_rtc_peers.active.contains(&peer_id) {
                                    b.close_peer(&peer_id);
                                }
                                if let Some(prev) = active_rtc_peers.forwarders.remove(&peer_id) {
                                    prev.abort();
                                }
                                let pc_gen = active_rtc_peers.next_for(&peer_id);
                                let (pc_tx, mut pc_rx) = mpsc::unbounded_channel::<RtcEvent>();
                                let out_tx = rtc_tx.clone();
                                let handle = tokio::spawn(async move {
                                    while let Some(ev) = pc_rx.recv().await {
                                        if out_tx.send((pc_gen, ev)).is_err() {
                                            break;
                                        }
                                    }
                                });
                                active_rtc_peers.forwarders.insert(peer_id.clone(), handle);
                                b.create_peer(
                                    &peer_id,
                                    &channel_label,
                                    relay_only,
                                    ice_restart,
                                    pc_tx,
                                );
                            }
                        }
                        RoomCommand::CreateOffer { peer_id } => {
                            if let Some(ref b) = rtc {
                                b.create_offer(&peer_id);
                            }
                        }
                        RoomCommand::CreateAnswer {
                            peer_id,
                            remote_sdp,
                        } => {
                            if let Some(ref b) = rtc {
                                b.create_answer(&peer_id, &remote_sdp);
                            }
                        }
                        RoomCommand::SetRemoteAnswer {
                            peer_id,
                            remote_sdp,
                        } => {
                            if let Some(ref b) = rtc {
                                b.set_remote_answer(&peer_id, &remote_sdp);
                            }
                        }
                        RoomCommand::AddIceCandidate {
                            peer_id,
                            candidate,
                            sdp_mid,
                            sdp_mline_index,
                        } => {
                            if let Some(ref b) = rtc {
                                b.add_ice_candidate(
                                    &peer_id,
                                    candidate.as_deref(),
                                    sdp_mid.as_deref(),
                                    sdp_mline_index,
                                );
                            }
                        }
                        RoomCommand::ClosePeerConnection { peer_id } => {
                            active_rtc_peers.invalidate(&peer_id);
                            if let Some(ref b) = rtc {
                                b.close_peer(&peer_id);
                            }
                            if !refresh_peer_transport(
                                &peer_id,
                                engine,
                                peer_transports_bg,
                                evt_tx,
                                close_bg,
                                closing_bg,
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitPeerVerified {
                            peer_id,
                            identity,
                            delegation,
                        } => {
                            if identity.is_some() {
                                if let Some(ref store_arc) = revocations {
                                    let mut g = store_arc.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = engine.export_revocations_into(&mut g);
                                }
                            }
                            if let Some(ref fp) = identity {
                                peer_fps_bg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(peer_id.clone(), fp.clone());
                            }
                            let public_keys = engine.peer_public_keys(&peer_id).cloned();
                            if let Some(ref pk) = public_keys {
                                peer_keys_bg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(peer_id.clone(), pk.clone());
                            }
                            if let Some(ref d) = delegation {
                                delegations_bg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(peer_id.clone(), d.clone());
                            }
                            let pid_for_t = peer_id.clone();
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::PeerVerified {
                                    peer_id,
                                    identity,
                                    public_keys,
                                    delegation,
                                },
                            )
                            .await
                            {
                                return false;
                            }
                            if !refresh_peer_transport(
                                &pid_for_t,
                                engine,
                                peer_transports_bg,
                                evt_tx,
                                close_bg,
                                closing_bg,
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitIdentityRevoked { root, tombstone } => {
                            if let Some(ref store_arc) = revocations {
                                let mut g = store_arc.lock().unwrap_or_else(|e| e.into_inner());
                                let _ = engine.export_revocations_into(&mut g);
                            }
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::IdentityRevoked { root, tombstone },
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitSelfDelegationInvalid { reason } => {
                            if reason == "revoked" {
                                self_del_revoked_bg.store(true, Ordering::Release);
                            }
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::SelfDelegationInvalid { reason },
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitPeerLeft { peer_id } => {
                            delegations_bg
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&peer_id);
                            peer_keys_bg
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&peer_id);
                            peer_fps_bg
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&peer_id);
                            peer_transports_bg
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&peer_id);
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::PeerLeft { peer_id },
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitMessage { from, payload } => {
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::Message { from, payload },
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitBinary { from, data } => {
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::Binary { from, data },
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitAssemblyDropped { from, id, reason } => {
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::AssemblyDropped { from, id, reason },
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitDirectPolicyChanged {
                            peer_id,
                            allow_direct,
                        } => {
                            let pid_t = peer_id.clone();
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::DirectPolicyChanged {
                                    peer_id,
                                    allow_direct,
                                },
                            )
                            .await
                            {
                                return false;
                            }
                            if !refresh_peer_transport(
                                &pid_t,
                                engine,
                                peer_transports_bg,
                                evt_tx,
                                close_bg,
                                closing_bg,
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitMediaEpochChanged {
                            peer_id,
                            epoch,
                            gen,
                            purge_prior,
                        } => {
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::MediaEpochChanged {
                                    peer_id,
                                    epoch,
                                    gen,
                                    purge_prior,
                                },
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        RoomCommand::EmitMediaSignal { from, payload } => {
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::MediaSignal { from, payload },
                            )
                            .await
                            {
                                return false;
                            }
                        }
                    }
                }
                true
            }

            #[allow(clippy::too_many_arguments)]
            async fn handle_ws_in(
                ev: WsIn,
                open_sinks: &mut HashMap<usize, (u64, mpsc::Sender<WsOut>)>,
                endpoint_rosters: &mut HashMap<usize, Vec<String>>,
                pending_initial_eps: &mut HashSet<usize>,
                self_pid: &str,
                engine: &mut RoomEngine,
                rng: &mut OsRng,
                rtc: &Option<Arc<dyn RtcBackend>>,
                rtc_tx: &mpsc::UnboundedSender<(u64, RtcEvent)>,
                evt_tx: &mpsc::Sender<RoomEvent>,
                close_bg: &Arc<Notify>,
                closing_bg: &Arc<AtomicBool>,
                verified_bg: &Arc<Mutex<Vec<String>>>,
                delegations_bg: &Arc<Mutex<HashMap<String, PeerDelegationInfo>>>,
                peer_keys_bg: &Arc<Mutex<HashMap<String, PeerPublicKeys>>>,
                peer_fps_bg: &Arc<Mutex<HashMap<String, Fingerprint>>>,
                peer_transports_bg: &Arc<Mutex<HashMap<String, PeerTransport>>>,
                self_del_revoked_bg: &Arc<AtomicBool>,
                revocations: &Option<Arc<Mutex<RevocationStore>>>,
                last_rev_gen: &mut u64,
                cfg_for_rev: &NamespaceConfig,
                active_rtc_peers: &mut ActiveRtcPeers,
                allows_direct: &Option<AllowsDirectFn>,
                ws_closed_emitted: &mut bool,
                auto_reconnect: bool,
                max_reconnect_delay: Duration,
                total_endpoints: usize,
                endpoints_bg: &[RoomEndpoint],
                socket_gens: &mut HashMap<usize, u64>,
                socket_opened_at: &mut HashMap<usize, Instant>,
                next_gen: &Arc<AtomicU64>,
                room_id_bg: &str,
                ws_in_tx_bg: &mpsc::Sender<WsIn>,
                reconnect_tasks: &mut HashMap<usize, tokio::task::JoinHandle<()>>,
                endpoint_tasks: &mut HashMap<usize, tokio::task::JoinHandle<()>>,
                ping_deadlines: &mut HashMap<
                    usize,
                    (u64, tokio::time::Instant, tokio::time::Instant, Duration, (bool, u64), bool),
                >,
                sink_pings: &mut HashMap<usize, (u64, WsPingState)>,
                reconnect_attempts: &mut HashMap<usize, u32>,
                fatal_endpoints: &mut HashSet<usize>,
                connecting_endpoints: &mut HashSet<usize>,
            ) -> bool {
                match ev {
                    WsIn::Opened { idx, gen, tx, ping } => {
                        pending_initial_eps.remove(&idx);
                        if socket_gens.get(&idx).copied() != Some(gen) {
                            let _ = tx.try_send(WsOut::Close(None));
                            return true;
                        }
                        connecting_endpoints.remove(&idx);
                        if let Some(h) = reconnect_tasks.remove(&idx) {
                            if let Some(old) = endpoint_tasks.insert(idx, h) {
                                old.abort();
                            }
                        }
                        ping_deadlines.remove(&idx);
                        if fatal_endpoints.contains(&idx) || closing_bg.load(Ordering::Acquire) {
                            let _ = tx.try_send(WsOut::Close(None));
                            return true;
                        }
                        open_sinks.insert(idx, (gen, tx));
                        sink_pings.insert(idx, (gen, ping));
                        socket_opened_at.insert(idx, Instant::now());
                        *ws_closed_emitted = false;
                        let _ = evt_tx.try_send(RoomEvent::ConnectionStatus(
                            RoomConnectionStatus::Joined {
                                active_endpoints: open_sinks.len(),
                                total_endpoints,
                            },
                        ));
                    }
                    WsIn::Failed { idx, gen, .. } => {
                        pending_initial_eps.remove(&idx);
                        if socket_gens.get(&idx).copied() != Some(gen) {
                            return true;
                        }
                        connecting_endpoints.remove(&idx);
                        reconnect_tasks.remove(&idx);
                        ping_deadlines.remove(&idx);
                        if auto_reconnect && !fatal_endpoints.contains(&idx) {
                            schedule_reconnect(
                                idx,
                                auto_reconnect,
                                max_reconnect_delay,
                                fatal_endpoints,
                                open_sinks,
                                connecting_endpoints,
                                reconnect_tasks,
                                reconnect_attempts,
                                endpoints_bg,
                                socket_gens,
                                next_gen,
                                room_id_bg,
                                self_pid,
                                ws_in_tx_bg,
                                evt_tx,
                            );
                        }
                        if open_sinks.is_empty()
                            && pending_initial_eps.is_empty()
                            && reconnect_tasks.is_empty()
                            && connecting_endpoints.is_empty()
                        {
                            if !*ws_closed_emitted {
                                *ws_closed_emitted = true;
                                let reason = if fatal_endpoints.is_empty() {
                                    "ws_closed"
                                } else {
                                    "relay_rejected"
                                };
                                let _ = evt_tx.try_send(RoomEvent::ConnectionStatus(
                                    RoomConnectionStatus::Closed {
                                        reason: reason.to_string(),
                                    },
                                ));
                                let _ = evt_tx.try_send(RoomEvent::WsClosed);
                            }
                            return true;
                        }
                    }
                    WsIn::Closed { idx, gen } => {
                        let matches_current = open_sinks
                            .get(&idx)
                            .is_some_and(|(cur_gen, _)| *cur_gen == gen);
                        if !matches_current {
                            return true;
                        }
                        open_sinks.remove(&idx);
                        sink_pings.remove(&idx);
                        socket_opened_at.remove(&idx);
                        ping_deadlines.remove(&idx);
                        if endpoint_rosters.remove(&idx).is_some() {
                            let peers = union_rosters(endpoint_rosters, self_pid);
                            let cmds = engine.handle_input(
                                now_ms(),
                                rng,
                                RoomInput::RosterUpdate { peers },
                            );
                            if !dispatch(
                                cmds,
                                open_sinks,
                                endpoint_rosters,
                                rtc,
                                rtc_tx,
                                evt_tx,
                                close_bg,
                                closing_bg,
                                verified_bg,
                                delegations_bg,
                                peer_keys_bg,
                                peer_fps_bg,
                                peer_transports_bg,
                                self_del_revoked_bg,
                                revocations,
                                last_rev_gen,
                                cfg_for_rev,
                                active_rtc_peers,
                                engine,
                            )
                            .await
                            {
                                return false;
                            }
                        }
                        if auto_reconnect && !fatal_endpoints.contains(&idx) {
                            schedule_reconnect(
                                idx,
                                auto_reconnect,
                                max_reconnect_delay,
                                fatal_endpoints,
                                open_sinks,
                                connecting_endpoints,
                                reconnect_tasks,
                                reconnect_attempts,
                                endpoints_bg,
                                socket_gens,
                                next_gen,
                                room_id_bg,
                                self_pid,
                                ws_in_tx_bg,
                                evt_tx,
                            );
                        } else if open_sinks.is_empty()
                            && pending_initial_eps.is_empty()
                            && reconnect_tasks.is_empty()
                            && connecting_endpoints.is_empty()
                        {
                            if !*ws_closed_emitted {
                                *ws_closed_emitted = true;
                                let reason = if fatal_endpoints.is_empty() {
                                    "ws_closed"
                                } else {
                                    "relay_rejected"
                                };
                                let _ = evt_tx.try_send(RoomEvent::ConnectionStatus(
                                    RoomConnectionStatus::Closed {
                                        reason: reason.to_string(),
                                    },
                                ));
                                let _ = evt_tx.try_send(RoomEvent::WsClosed);
                            }
                            return true;
                        }
                    }
                    WsIn::Text { idx, gen, text } => {
                        if open_sinks.get(&idx).map(|(cur_gen, _)| *cur_gen) != Some(gen) {
                            return true;
                        }
                        let Ok(val) = serde_json::from_str::<Value>(&text) else {
                            return true;
                        };
                        let kind = val
                            .get("t")
                            .or_else(|| val.get("type"))
                            .and_then(Value::as_str);
                        let is_rate_limited_err = kind == Some("error")
                            && matches!(
                                val.get("code").and_then(Value::as_str),
                                Some("rate-limited" | "app-rate-limited")
                            );
                        if kind == Some("pong") {
                            let satisfied_wake = sink_pings
                                .get(&idx)
                                .filter(|(g, _)| *g == gen)
                                .map(|(_, p)| p.on_pong())
                                .unwrap_or(true);
                            if ping_deadlines
                                .get(&idx)
                                .is_some_and(|(g, _, _, _, _, is_wake)| *g == gen && (satisfied_wake || !*is_wake))
                            {
                                ping_deadlines.remove(&idx);
                            }
                            reconnect_attempts.insert(idx, 0);
                            return true;
                        }
                        if is_rate_limited_err {
                            if let Some((_, p)) = sink_pings.get(&idx).filter(|(g, _)| *g == gen) {
                                p.on_rate_limited();
                            }
                            if ping_deadlines.get(&idx).is_some_and(|(g, ..)| *g == gen) {
                                ping_deadlines.remove(&idx);
                            }
                        } else if ping_deadlines
                            .get(&idx)
                            .is_some_and(|(g, _, _, _, _, is_wake)| *g == gen && !*is_wake)
                        {
                            ping_deadlines.remove(&idx);
                        }
                        match kind {
                            Some("error") => {
                                let code = val
                                    .get("code")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown")
                                    .to_string();
                                let message = val
                                    .get("message")
                                    .and_then(Value::as_str)
                                    .map(String::from);
                                if is_fatal_relay_error(&code) {
                                    fatal_endpoints.insert(idx);
                                    if let Some(t) = reconnect_tasks.remove(&idx) {
                                        t.abort();
                                    }
                                } else {
                                    let entry = reconnect_attempts.entry(idx).or_insert(0);
                                    *entry = (*entry).saturating_add(1).max(1);
                                }
                                if !emit_evt(
                                    evt_tx,
                                    close_bg,
                                    closing_bg,
                                    RoomEvent::RelayError {
                                        code,
                                        message,
                                        endpoint_index: idx,
                                    },
                                )
                                .await
                                {
                                    return false;
                                }
                            }
                            Some("peers") => {
                                reconnect_attempts.insert(idx, 0);
                                let list: Vec<String> = val
                                    .get("peers")
                                    .and_then(Value::as_array)
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(Value::as_str)
                                            .filter(|p| *p != self_pid && is_valid_peer_id(p))
                                            .take(MAX_ROSTER_PEERS)
                                            .map(String::from)
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                endpoint_rosters.insert(idx, list);
                                let peers = union_rosters(endpoint_rosters, self_pid);
                                let cmds = engine.handle_input(
                                    now_ms(),
                                    rng,
                                    RoomInput::RosterUpdate { peers },
                                );
                                if !dispatch(
                                    cmds,
                                    open_sinks,
                                    endpoint_rosters,
                                    rtc,
                                    rtc_tx,
                                    evt_tx,
                                    close_bg,
                                    closing_bg,
                                    verified_bg,
                                    delegations_bg,
                                    peer_keys_bg,
                                    peer_fps_bg,
                                    peer_transports_bg,
                                    self_del_revoked_bg,
                                    revocations,
                                    last_rev_gen,
                                    cfg_for_rev,
                                    active_rtc_peers,
                                    engine,
                                )
                                .await
                                {
                                    return false;
                                }
                            }
                            Some("peer-joined") => {
                                if let Some(p) = val.get("peer").and_then(Value::as_str) {
                                    if p != self_pid && is_valid_peer_id(p) {
                                        let entry = endpoint_rosters.entry(idx).or_default();
                                        if !entry.iter().any(|x| x == p)
                                            && entry.len() < MAX_ROSTER_PEERS
                                        {
                                            entry.push(p.to_string());
                                        }
                                        let peers = union_rosters(endpoint_rosters, self_pid);
                                        let cmds = engine.handle_input(
                                            now_ms(),
                                            rng,
                                            RoomInput::RosterUpdate { peers },
                                        );
                                        if !dispatch(
                                            cmds,
                                            open_sinks,
                                            endpoint_rosters,
                                            rtc,
                                            rtc_tx,
                                            evt_tx,
                                            close_bg,
                                            closing_bg,
                                            verified_bg,
                                            delegations_bg,
                                            peer_keys_bg,
                                            peer_fps_bg,
                                            peer_transports_bg,
                                            self_del_revoked_bg,
                                            revocations,
                                            last_rev_gen,
                                            cfg_for_rev,
                                            active_rtc_peers,
                                            engine,
                                        )
                                        .await
                                        {
                                            return false;
                                        }
                                    }
                                }
                            }
                            Some("peer-left") => {
                                if let Some(p) = val.get("peer").and_then(Value::as_str) {
                                    if let Some(entry) = endpoint_rosters.get_mut(&idx) {
                                        entry.retain(|x| x != p);
                                    }
                                    let peers = union_rosters(endpoint_rosters, self_pid);
                                    let cmds = engine.handle_input(
                                        now_ms(),
                                        rng,
                                        RoomInput::RosterUpdate { peers },
                                    );
                                    if !dispatch(
                                        cmds,
                                        open_sinks,
                                        endpoint_rosters,
                                        rtc,
                                        rtc_tx,
                                        evt_tx,
                                        close_bg,
                                        closing_bg,
                                        verified_bg,
                                        delegations_bg,
                                        peer_keys_bg,
                                        peer_fps_bg,
                                        peer_transports_bg,
                                        self_del_revoked_bg,
                                        revocations,
                                        last_rev_gen,
                                        cfg_for_rev,
                                        active_rtc_peers,
                                        engine,
                                    )
                                    .await
                                    {
                                        return false;
                                    }
                                }
                            }
                            Some("signal") => {
                                if let (Some(from), Some(payload)) = (
                                    val.get("from").and_then(Value::as_str),
                                    val.get("payload"),
                                ) {
                                    let payload_str = match payload {
                                        Value::String(s) => s.clone(),
                                        other => other.to_string(),
                                    };
                                    let cmds = engine.handle_input(
                                        now_ms(),
                                        rng,
                                        RoomInput::WsSignal {
                                            from: from.to_string(),
                                            payload: payload_str,
                                        },
                                    );
                                    let mut extra_trust = Vec::new();
                                    for cmd in &cmds {
                                        if let RoomCommand::EmitPeerVerified {
                                            peer_id,
                                            identity,
                                            ..
                                        } = cmd
                                        {
                                            let trusted = allows_direct
                                                .as_ref()
                                                .is_some_and(|pred| pred(peer_id, identity.as_ref()));
                                            extra_trust.push((peer_id.clone(), trusted));
                                        }
                                    }
                                    if !dispatch(
                                        cmds,
                                        open_sinks,
                                        endpoint_rosters,
                                        rtc,
                                        rtc_tx,
                                        evt_tx,
                                        close_bg,
                                        closing_bg,
                                        verified_bg,
                                        delegations_bg,
                                        peer_keys_bg,
                                        peer_fps_bg,
                                        peer_transports_bg,
                                        self_del_revoked_bg,
                                        revocations,
                                        last_rev_gen,
                                        cfg_for_rev,
                                        active_rtc_peers,
                                        engine,
                                    )
                                    .await
                                    {
                                        return false;
                                    }
                                    for (pid, trusted) in extra_trust {
                                        let tcmds = engine.handle_input(
                                            now_ms(),
                                            rng,
                                            RoomInput::SetPeerDirectTrust {
                                                peer_id: pid,
                                                trusted,
                                            },
                                        );
                                        if !dispatch(
                                            tcmds,
                                            open_sinks,
                                            endpoint_rosters,
                                            rtc,
                                            rtc_tx,
                                            evt_tx,
                                            close_bg,
                                            closing_bg,
                                            verified_bg,
                                            delegations_bg,
                                            peer_keys_bg,
                                            peer_fps_bg,
                                            peer_transports_bg,
                                            self_del_revoked_bg,
                                            revocations,
                                            last_rev_gen,
                                            cfg_for_rev,
                                            active_rtc_peers,
                                            engine,
                                        )
                                        .await
                                        {
                                            return false;
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                true
            }

            let mut close_done: Option<oneshot::Sender<()>> = None;
            let mut close_acks: Vec<oneshot::Receiver<()>> = Vec::new();
            let mut running = true;
            let mut ws_closed_emitted = false;
            for ev in buffered_events {
                if !handle_ws_in(
                    ev,
                    &mut open_sinks,
                    &mut endpoint_rosters,
                    &mut pending_initial_eps,
                    &self_pid_bg,
                    &mut engine,
                    &mut rng,
                    &rtc,
                    &rtc_tx,
                    &evt_tx,
                    &close_bg,
                    &closing_bg,
                    &verified_bg,
                    &delegations_bg,
                    &peer_keys_bg,
                    &peer_fps_bg,
                    &peer_transports_bg,
                    &self_del_revoked_bg,
                    &revocations,
                    &mut last_rev_gen,
                    &cfg_for_rev,
                    &mut active_rtc_peers,
                    &allows_direct,
                    &mut ws_closed_emitted,
                    auto_reconnect,
                    max_reconnect_delay,
                    total_endpoints,
                    &endpoints_bg,
                    &mut socket_gens,
                    &mut socket_opened_at,
                    &next_gen,
                    &room_id_bg,
                    &ws_in_tx_bg,
                    &mut reconnect_tasks,
                    &mut endpoint_tasks,
                    &mut ping_deadlines,
                    &mut sink_pings,
                    &mut reconnect_attempts,
                    &mut fatal_endpoints,
                    &mut connecting_endpoints,
                )
                .await
                {
                    running = false;
                    break;
                }
            }

            fn arm_ping_deadline(
                ping_deadlines: &mut HashMap<
                    usize,
                    (u64, tokio::time::Instant, tokio::time::Instant, Duration, (bool, u64), bool),
                >,
                sink_pings: &HashMap<usize, (u64, WsPingState)>,
                idx: usize,
                gen: u64,
                timeout: Duration,
                is_wake_probe: bool,
            ) {
                let now = tokio::time::Instant::now();
                let new_deadline = now + timeout;
                let cur_prog = sink_pings
                    .get(&idx)
                    .filter(|(g, _)| *g == gen)
                    .map(|(_, p)| p.progress_snapshot())
                    .unwrap_or((false, 0));
                match ping_deadlines.get_mut(&idx) {
                    Some((cur_gen, _armed_at, cur_deadline, cur_win, _base, cur_wake))
                        if *cur_gen == gen =>
                    {
                        if is_wake_probe {
                            *cur_wake = true;
                        }
                        if new_deadline < *cur_deadline {
                            *cur_deadline = new_deadline;
                            *cur_win = timeout;
                        }
                    }
                    _ => {
                        ping_deadlines.insert(
                            idx,
                            (gen, now, new_deadline, timeout, cur_prog, is_wake_probe),
                        );
                    }
                }
            }

            while running {
                let next_ping_deadline = ping_deadlines
                    .values()
                    .map(|(_, _, d, _, _, _)| *d)
                    .min();
                let ping_watchdog = async {
                    match next_ping_deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    _ = ping_watchdog => {
                        let mut queued_ws = Vec::new();
                        while let Ok(ev) = ws_in_rx.try_recv() {
                            queued_ws.push(ev);
                        }
                        if !queued_ws.is_empty() {
                            let mut still_running = true;
                            for ev in queued_ws {
                                if !handle_ws_in(
                                    ev,
                                    &mut open_sinks,
                                    &mut endpoint_rosters,
                                    &mut pending_initial_eps,
                                    &self_pid_bg,
                                    &mut engine,
                                    &mut rng,
                                    &rtc,
                                    &rtc_tx,
                                    &evt_tx,
                                    &close_bg,
                                    &closing_bg,
                                    &verified_bg,
                                    &delegations_bg,
                                    &peer_keys_bg,
                                    &peer_fps_bg,
                                    &peer_transports_bg,
                                    &self_del_revoked_bg,
                                    &revocations,
                                    &mut last_rev_gen,
                                    &cfg_for_rev,
                                    &mut active_rtc_peers,
                                    &allows_direct,
                                    &mut ws_closed_emitted,
                                    auto_reconnect,
                                    max_reconnect_delay,
                                    total_endpoints,
                                    &endpoints_bg,
                                    &mut socket_gens,
                                    &mut socket_opened_at,
                                    &next_gen,
                                    &room_id_bg,
                                    &ws_in_tx_bg,
                                    &mut reconnect_tasks,
                                    &mut endpoint_tasks,
                                    &mut ping_deadlines,
                                    &mut sink_pings,
                                    &mut reconnect_attempts,
                                    &mut fatal_endpoints,
                                    &mut connecting_endpoints,
                                ).await {
                                    still_running = false;
                                    break;
                                }
                            }
                            if !still_running {
                                break;
                            }
                        }
                        let now_inst = tokio::time::Instant::now();
                        let max_ext = Duration::from_secs(30);
                        let mut expired: Vec<(usize, u64, bool)> = Vec::new();
                        let mut extended: Vec<(usize, (bool, u64), tokio::time::Instant)> = Vec::new();
                        for (&idx, &(gen, armed_at, deadline, win, base_prog, is_wake)) in
                            &ping_deadlines
                        {
                            if now_inst >= deadline {
                                let cur_prog = sink_pings
                                    .get(&idx)
                                    .filter(|(g, _)| *g == gen)
                                    .map(|(_, p)| p.progress_snapshot())
                                    .unwrap_or((false, 0));
                                let elapsed = now_inst.saturating_duration_since(armed_at);
                                let made_progress = if cur_prog.0 != base_prog.0 {
                                    elapsed < max_ext
                                } else {
                                    cur_prog.1 > base_prog.1
                                };
                                if made_progress && elapsed < max_ext && win > Duration::ZERO {
                                    extended.push((idx, cur_prog, now_inst + win.min(max_ext - elapsed)));
                                } else {
                                    expired.push((idx, gen, is_wake));
                                }
                            }
                        }
                        for (idx, cur_prog, next_dl) in extended {
                            if let Some(entry) = ping_deadlines.get_mut(&idx) {
                                entry.2 = next_dl;
                                entry.4 = cur_prog;
                            }
                        }
                        for (idx, gen, is_wake) in expired {
                            ping_deadlines.remove(&idx);
                            if open_sinks.get(&idx).is_none_or(|(cg, _)| *cg != gen) {
                                continue;
                            }
                            open_sinks.remove(&idx);
                            sink_pings.remove(&idx);
                            socket_opened_at.remove(&idx);
                            if let Some(t) = endpoint_tasks.remove(&idx) {
                                t.abort();
                            }
                            if endpoint_rosters.remove(&idx).is_some() {
                                let peers = union_rosters(&endpoint_rosters, &self_pid_bg);
                                let cmds = engine.handle_input(
                                    now_ms(),
                                    &mut rng,
                                    RoomInput::RosterUpdate { peers },
                                );
                                if !dispatch(
                                    cmds,
                                    &open_sinks,
                                    &endpoint_rosters,
                                    &rtc,
                                    &rtc_tx,
                                    &evt_tx,
                                    &close_bg,
                                    &closing_bg,
                                    &verified_bg,
                                    &delegations_bg,
                                    &peer_keys_bg,
                                    &peer_fps_bg,
                                    &peer_transports_bg,
                                    &self_del_revoked_bg,
                                    &revocations,
                                    &mut last_rev_gen,
                                    &cfg_for_rev,
                                    &mut active_rtc_peers,
                                    &mut engine,
                                )
                                .await
                                {
                                    running = false;
                                    break;
                                }
                            }
                            if is_wake && !fatal_endpoints.contains(&idx) {
                                if let Some(t) = reconnect_tasks.remove(&idx) {
                                    t.abort();
                                }
                                pending_initial_eps.remove(&idx);
                                connecting_endpoints.remove(&idx);
                                reconnect_attempts.insert(idx, 0);
                                if open_sinks.is_empty() {
                                    let _ = evt_tx.try_send(RoomEvent::ConnectionStatus(
                                        RoomConnectionStatus::Reconnecting { attempt: 1 },
                                    ));
                                }
                                if let Some(ep) = endpoints_bg.get(idx).cloned() {
                                    let ngen = next_gen.fetch_add(1, Ordering::Relaxed);
                                    socket_gens.insert(idx, ngen);
                                    connecting_endpoints.insert(idx);
                                    endpoint_tasks.insert(
                                        idx,
                                        spawn_endpoint(
                                            idx,
                                            ngen,
                                            ep,
                                            room_id_bg.clone(),
                                            self_pid_bg.clone(),
                                            ws_in_tx_bg.clone(),
                                        ),
                                    );
                                }
                            } else if auto_reconnect && !fatal_endpoints.contains(&idx) {
                                schedule_reconnect(
                                    idx,
                                    auto_reconnect,
                                    max_reconnect_delay,
                                    &fatal_endpoints,
                                    &open_sinks,
                                    &connecting_endpoints,
                                    &mut reconnect_tasks,
                                    &mut reconnect_attempts,
                                    &endpoints_bg,
                                    &mut socket_gens,
                                    &next_gen,
                                    &room_id_bg,
                                    &self_pid_bg,
                                    &ws_in_tx_bg,
                                    &evt_tx,
                                );
                            } else if open_sinks.is_empty()
                                && pending_initial_eps.is_empty()
                                && reconnect_tasks.is_empty()
                                && connecting_endpoints.is_empty()
                                && !ws_closed_emitted
                            {
                                ws_closed_emitted = true;
                                let reason = if fatal_endpoints.is_empty() {
                                    "ws_closed"
                                } else {
                                    "relay_rejected"
                                };
                                let _ = evt_tx.try_send(RoomEvent::ConnectionStatus(
                                    RoomConnectionStatus::Closed {
                                        reason: reason.to_string(),
                                    },
                                ));
                                let _ = evt_tx.try_send(RoomEvent::WsClosed);
                            }
                        }
                    }
                    Some((pc_gen, rtc_ev)) = rtc_rx.recv() => {
                        let ev_pid = match &rtc_ev {
                            RtcEvent::LocalOffer { peer_id, .. }
                            | RtcEvent::LocalAnswer { peer_id, .. }
                            | RtcEvent::LocalIceCandidate { peer_id, .. }
                            | RtcEvent::DcOpen { peer_id }
                            | RtcEvent::DcClosed { peer_id }
                            | RtcEvent::DcText { peer_id, .. }
                            | RtcEvent::DcBinary { peer_id, .. } => peer_id.as_str(),
                        };
                        if !active_rtc_peers.is_current(ev_pid, pc_gen) {
                            continue;
                        }
                        let dc_pid = match &rtc_ev {
                            RtcEvent::DcOpen { peer_id } | RtcEvent::DcClosed { peer_id } => Some(peer_id.clone()),
                            _ => None,
                        };
                        let input = match rtc_ev {
                            RtcEvent::LocalOffer { peer_id, sdp } => RoomInput::LocalOffer { peer_id, sdp },
                            RtcEvent::LocalAnswer { peer_id, sdp } => RoomInput::LocalAnswer { peer_id, sdp },
                            RtcEvent::LocalIceCandidate { peer_id, candidate, sdp_mid, sdp_mline_index } => {
                                RoomInput::LocalIceCandidate { peer_id, candidate, sdp_mid, sdp_mline_index }
                            }
                            RtcEvent::DcOpen { peer_id } => RoomInput::DcOpen { peer_id },
                            RtcEvent::DcClosed { peer_id } => RoomInput::DcClosed { peer_id },
                            RtcEvent::DcText { peer_id, text } => RoomInput::DcText { from: peer_id, text },
                            RtcEvent::DcBinary { peer_id, data } => RoomInput::DcBinary { from: peer_id, data },
                        };
                        let cmds = engine.handle_input(now_ms(), &mut rng, input);
                        if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                            for (_, tx) in open_sinks.values() {
                                let _ = tx.try_send(WsOut::Close(None));
                            }
                            break;
                        }
                        if let Some(pid) = dc_pid {
                            if !refresh_peer_transport(&pid, &engine, &peer_transports_bg, &evt_tx, &close_bg, &closing_bg).await {
                                break;
                            }
                        }
                    }
                    ws_ev = ws_in_rx.recv() => {
                        match ws_ev {
                            Some(ev) => {
                                if !handle_ws_in(
                                    ev,
                                    &mut open_sinks,
                                    &mut endpoint_rosters,
                                    &mut pending_initial_eps,
                                    &self_pid_bg,
                                    &mut engine,
                                    &mut rng,
                                    &rtc,
                                    &rtc_tx,
                                    &evt_tx,
                                    &close_bg,
                                    &closing_bg,
                                    &verified_bg,
                                    &delegations_bg,
                                    &peer_keys_bg,
                                    &peer_fps_bg,
                                    &peer_transports_bg,
                                    &self_del_revoked_bg,
                                    &revocations,
                                    &mut last_rev_gen,
                                    &cfg_for_rev,
                                    &mut active_rtc_peers,
                                    &allows_direct,
                                    &mut ws_closed_emitted,
                                    auto_reconnect,
                                    max_reconnect_delay,
                                    total_endpoints,
                                    &endpoints_bg,
                                    &mut socket_gens,
                                    &mut socket_opened_at,
                                    &next_gen,
                                    &room_id_bg,
                                    &ws_in_tx_bg,
                                    &mut reconnect_tasks,
                                    &mut endpoint_tasks,
                                    &mut ping_deadlines,
                                    &mut sink_pings,
                                    &mut reconnect_attempts,
                                    &mut fatal_endpoints,
                                    &mut connecting_endpoints,
                                ).await {
                                    break;
                                }
                            }
                            None => {
                                if !ws_closed_emitted {
                                    let _ = evt_tx.try_send(RoomEvent::WsClosed);
                                }
                                break;
                            }
                        }
                    }
                    ctrl_opt = ctrl_rx.recv() => {
                        match ctrl_opt {
                            Some(CtrlMsg::SendJson(payload)) => {
                                let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::SendJson { payload });
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::SendBinary(data)) => {
                                let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::SendBinary { data });
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::SendJsonTo { to, payload, tx }) => {
                                match engine.send_json_to(now_ms(), &mut rng, &to, payload) {
                                    Ok(cmds) => {
                                        let _ = tx.send(Ok(()));
                                        if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        let pending_cmds = engine.drain_pending_commands();
                                        let err = match e {
                                            CoreError::PeerNotVerified => RoomError::PeerNotFound(to),
                                            CoreError::InvalidInput(m) if m.contains("delegated") => RoomError::Custody(m.to_string()),
                                            other => RoomError::InvalidArgument(other.to_string()),
                                        };
                                        let _ = tx.send(Err(err));
                                        if !pending_cmds.is_empty()
                                            && !dispatch(pending_cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            Some(CtrlMsg::SendBinaryTo { to, data, tx }) => {
                                match engine.send_binary_to(now_ms(), &mut rng, &to, &data) {
                                    Ok(cmds) => {
                                        let _ = tx.send(Ok(()));
                                        if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        let pending_cmds = engine.drain_pending_commands();
                                        let err = match e {
                                            CoreError::PeerNotVerified => RoomError::PeerNotFound(to),
                                            CoreError::InvalidInput(m) if m.contains("delegated") => RoomError::Custody(m.to_string()),
                                            other => RoomError::InvalidArgument(other.to_string()),
                                        };
                                        let _ = tx.send(Err(err));
                                        if !pending_cmds.is_empty()
                                            && !dispatch(pending_cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            Some(CtrlMsg::Wake(done)) => {
                                let was_fatal: HashSet<usize> = fatal_endpoints.drain().collect();
                                let mut had_fatal_roster = false;
                                for idx in &was_fatal {
                                    if let Some((_, sink)) = open_sinks.remove(idx) {
                                        let _ = sink.try_send(WsOut::Close(None));
                                    }
                                    sink_pings.remove(idx);
                                    socket_opened_at.remove(idx);
                                    if endpoint_rosters.remove(idx).is_some() {
                                        had_fatal_roster = true;
                                    }
                                }
                                if had_fatal_roster {
                                    let peers = union_rosters(&endpoint_rosters, &self_pid_bg);
                                    let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::RosterUpdate { peers });
                                    if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                        let _ = done.send(());
                                        break;
                                    }
                                }
                                for (&idx, (gen, _sink)) in &open_sinks {
                                    if socket_opened_at.get(&idx).is_some_and(|t| t.elapsed() >= Duration::from_secs(10)) {
                                        reconnect_attempts.insert(idx, 0);
                                    }
                                    let ok = sink_pings
                                        .get(&idx)
                                        .filter(|(g, _)| g == gen)
                                        .is_some_and(|(_, p)| p.send_ping(true));
                                    if ok {
                                        arm_ping_deadline(&mut ping_deadlines, &sink_pings, idx, *gen, wake_probe_timeout, true);
                                    } else {
                                        arm_ping_deadline(&mut ping_deadlines, &sink_pings, idx, *gen, Duration::ZERO, true);
                                    }
                                }
                                for idx in 0..total_endpoints {
                                    if !open_sinks.contains_key(&idx) {
                                        if let Some(t) = reconnect_tasks.remove(&idx) {
                                            t.abort();
                                        }
                                        if let Some(t) = endpoint_tasks.remove(&idx) {
                                            t.abort();
                                        }
                                        pending_initial_eps.remove(&idx);
                                        connecting_endpoints.remove(&idx);
                                        reconnect_attempts.insert(idx, 0);
                                        let Some(ep) = endpoints_bg.get(idx).cloned() else { continue; };
                                        let gen = next_gen.fetch_add(1, Ordering::Relaxed);
                                        socket_gens.insert(idx, gen);
                                        connecting_endpoints.insert(idx);
                                        endpoint_tasks.insert(
                                            idx,
                                            spawn_endpoint(idx, gen, ep, room_id_bg.clone(), self_pid_bg.clone(), ws_in_tx_bg.clone()),
                                        );
                                    }
                                }
                                let _ = done.send(());
                            }
                            Some(CtrlMsg::SendRevocation(tombstone)) => {
                                if let Ok(cmds) = engine.send_revocation(now_ms(), &mut rng, tombstone) {
                                    if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                        break;
                                    }
                                }
                            }
                            Some(CtrlMsg::IngestRevocation(tombstone)) => {
                                if let Ok(cmds) = engine.ingest_revocation(now_ms(), &mut rng, tombstone) {
                                    if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                        break;
                                    }
                                }
                            }
                            Some(CtrlMsg::PinRoot(root_fingerprint_hex)) => {
                                let _ = engine.pin_root(&root_fingerprint_hex);
                                if let Some(ref store_arc) = revocations {
                                    let mut g = store_arc.lock().unwrap_or_else(|e| e.into_inner());
                                    let _ = g.pin_root(&root_fingerprint_hex);
                                }
                            }
                            Some(CtrlMsg::SetDirectTrust { peer_id, trusted }) => {
                                let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::SetPeerDirectTrust { peer_id, trusted });
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::SetHasTurnServers(available)) => {
                                let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::SetHasTurnServers { available });
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::EnableMedia { enabled, tx }) => {
                                let cmds = engine.enable_media(now_ms(), &mut rng, enabled);
                                let _ = tx.send(());
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::SendMediaSignal { to, payload }) => {
                                let cmds = engine.send_media_signal(now_ms(), &to, &payload);
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::MediaEnabled(tx)) => {
                                let _ = tx.send(engine.media_enabled());
                            }
                            Some(CtrlMsg::RotateMediaEpoch(tx)) => {
                                let cmds = engine.rotate_media_epoch(now_ms(), &mut rng);
                                let _ = tx.send(());
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::OutboundMediaKey(tx)) => {
                                let _ = tx.send(engine.outbound_media_key(now_ms()));
                            }
                            Some(CtrlMsg::InboundMediaKey { peer_id, tx }) => {
                                let _ = tx.send(engine.inbound_media_key(&peer_id, now_ms()));
                            }
                            Some(CtrlMsg::PeerMediaRtcPolicy { peer_id, tx }) => {
                                let _ = tx.send(engine.peer_media_rtc_policy(&peer_id, now_ms()));
                            }
                            Some(CtrlMsg::PeerSafetyNumber { peer_id, tx }) => {
                                let _ = tx.send(engine.peer_safety_number(&peer_id, now_ms()));
                            }
                            Some(CtrlMsg::MediaSafetyNumber(tx)) => {
                                let _ = tx.send(engine.media_safety_number(now_ms()));
                            }
                            Some(CtrlMsg::Close(done)) => {
                                for (_, tx) in open_sinks.values() {
                                    let (ack_tx, ack_rx) = oneshot::channel();
                                    if tx.try_send(WsOut::Close(Some(ack_tx))).is_ok() {
                                        close_acks.push(ack_rx);
                                    }
                                }
                                close_done = Some(done);
                                break;
                            }
                            None => {
                                for (_, tx) in open_sinks.values() {
                                    let (ack_tx, ack_rx) = oneshot::channel();
                                    if tx.try_send(WsOut::Close(Some(ack_tx))).is_ok() {
                                        close_acks.push(ack_rx);
                                    }
                                }
                                break;
                            }
                        }
                    }
                    _ = tick.tick() => {
                        if let Some(ref store_arc) = revocations {
                            let synced = {
                                let g = store_arc.lock().unwrap_or_else(|e| e.into_inner());
                                let gen = g.generation();
                                if gen != last_rev_gen {
                                    match engine.sync_from_revocations(now_ms(), &mut rng, &g) {
                                        Ok(scmds) => {
                                            last_rev_gen = gen;
                                            Some(scmds)
                                        }
                                        Err(_) => None,
                                    }
                                } else {
                                    None
                                }
                            };
                            if let Some(scmds) = synced {
                                if !dispatch(scmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                        }
                        let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::TimerTick);
                        if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &peer_keys_bg, &peer_fps_bg, &peer_transports_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                            break;
                        }
                    }
                    _ = ping.tick() => {
                        for (&idx, (gen, _tx)) in &open_sinks {
                            if socket_opened_at.get(&idx).is_some_and(|t| t.elapsed() >= Duration::from_secs(10)) {
                                reconnect_attempts.insert(idx, 0);
                            }
                            let ok = sink_pings
                                .get(&idx)
                                .filter(|(g, _)| g == gen)
                                .is_some_and(|(_, p)| p.send_ping(false));
                            if ok {
                                arm_ping_deadline(&mut ping_deadlines, &sink_pings, idx, *gen, ping_timeout, false);
                            } else {
                                arm_ping_deadline(&mut ping_deadlines, &sink_pings, idx, *gen, Duration::ZERO, false);
                            }
                        }
                    }
                }
            }

            if !close_acks.is_empty() {
                let flush_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
                for rx in close_acks {
                    let _ = tokio::time::timeout_at(flush_deadline, rx).await;
                }
            }

            for (_, t) in endpoint_tasks {
                t.abort();
            }
            for (_, t) in reconnect_tasks {
                t.abort();
            }

            if let Some(ref b) = rtc {
                for pid in active_rtc_peers.drain_close() {
                    b.close_peer(&pid);
                }
            }
            if let Some(done) = close_done {
                let _ = done.send(());
            } else {
                while let Ok(ctrl) = ctrl_rx.try_recv() {
                    if let CtrlMsg::Close(done) = ctrl {
                        let _ = done.send(());
                    }
                }
            }
        });

        Ok((
            Self {
                room_id,
                peer_id,
                pubsub_topic,
                ctrl_tx,
                close_notify,
                closing,
                verified,
                delegations,
                peer_keys,
                peer_fps,
                peer_transports,
                cfg: cfg_for_room,
                self_root,
                self_cert_expires_at,
                self_delegation_revoked: self_del_revoked,
            },
            evt_rx,
        ))
    }

    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    pub fn pubsub_topic(&self) -> &str {
        &self.pubsub_topic
    }

    pub fn verified_peers(&self) -> Vec<String> {
        self.verified
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn self_delegation_usable(&self) -> bool {
        if self.closing.load(Ordering::Acquire)
            || self.self_delegation_revoked.load(Ordering::Acquire)
        {
            return false;
        }
        match self.self_cert_expires_at {
            Some(exp) => (now_ms() / 1000) < exp,
            None => true,
        }
    }

    pub fn send_json(&self, payload: Value) -> io::Result<()> {
        if !self.self_delegation_usable() {
            let _ = self.ctrl_tx.send(CtrlMsg::SendJson(payload));
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local delegated identity expired or revoked",
            ));
        }
        self.ctrl_tx
            .send(CtrlMsg::SendJson(payload))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub fn send_binary(&self, data: Vec<u8>) -> io::Result<()> {
        if !self.self_delegation_usable() {
            let _ = self.ctrl_tx.send(CtrlMsg::SendBinary(data));
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local delegated identity expired or revoked",
            ));
        }
        self.ctrl_tx
            .send(CtrlMsg::SendBinary(data))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub fn send_revocation(&self, tombstone: RevocationTombstone) -> io::Result<()> {
        let tomb_root = verify_revocation_tombstone(&self.cfg, &tombstone).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid revocation tombstone")
        })?;
        let is_self_root = self.self_root.as_ref().is_some_and(|r| r == &tomb_root);
        if !self.self_delegation_usable() && !is_self_root {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local delegated identity expired or revoked",
            ));
        }
        self.ctrl_tx
            .send(CtrlMsg::SendRevocation(tombstone))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub fn ingest_revocation(&self, tombstone: RevocationTombstone) -> io::Result<()> {
        if verify_revocation_tombstone(&self.cfg, &tombstone).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid revocation tombstone",
            ));
        }
        self.ctrl_tx
            .send(CtrlMsg::IngestRevocation(tombstone))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub fn pin_root(&self, root_fp_hex: impl Into<String>) -> io::Result<()> {
        let hex = root_fp_hex.into();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid root fingerprint hex",
            ));
        }
        self.ctrl_tx
            .send(CtrlMsg::PinRoot(hex))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    /// Sends a JSON payload exclusively to one verified peer using a dedicated pairwise `dskey`.
    pub async fn send_json_to(&self, to: impl Into<String>, payload: Value) -> Result<(), RoomError> {
        let to = to.into();
        if !self.self_delegation_usable() {
            let (tx, rx) = oneshot::channel();
            let _ = self.ctrl_tx.send(CtrlMsg::SendJsonTo { to, payload, tx });
            let _ = rx.await;
            return Err(RoomError::Custody("local delegated identity expired or revoked".to_string()));
        }
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::SendJsonTo { to, payload, tx })
            .map_err(|_| RoomError::Transport("room closed".to_string()))?;
        rx.await
            .map_err(|_| RoomError::Transport("room closed".to_string()))?
    }

    /// Sends raw binary bytes exclusively to one verified peer using a dedicated pairwise `dskey`.
    pub async fn send_binary_to(&self, to: impl Into<String>, data: Vec<u8>) -> Result<(), RoomError> {
        let to = to.into();
        if !self.self_delegation_usable() {
            let (tx, rx) = oneshot::channel();
            let _ = self.ctrl_tx.send(CtrlMsg::SendBinaryTo { to, data, tx });
            let _ = rx.await;
            return Err(RoomError::Custody("local delegated identity expired or revoked".to_string()));
        }
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::SendBinaryTo { to, data, tx })
            .map_err(|_| RoomError::Transport("room closed".to_string()))?;
        rx.await
            .map_err(|_| RoomError::Transport("room closed".to_string()))?
    }

    /// Starts a live resumable Merkle-verified `AP2F` blob transfer to one verified peer.
    pub async fn send_blob(
        &self,
        to: impl Into<String>,
        plaintext: &[u8],
        chunk_size: Option<u32>,
    ) -> Result<BlobSender, RoomError> {
        let to = to.into();
        let sender = BlobSender::new(&to, plaintext, chunk_size)
            .map_err(|e| RoomError::InvalidArgument(e.to_string()))?;
        let offer = sender
            .offer_frame()
            .map_err(|e| RoomError::InvalidArgument(e.to_string()))?;
        self.send_binary_to(to, offer).await?;
        Ok(sender)
    }

    pub fn peer_public_keys(&self, peer_id: &str) -> Option<PeerPublicKeys> {
        self.peer_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer_id)
            .cloned()
    }

    pub fn peer_identity(&self, peer_id: &str) -> Option<PeerIdentityInfo> {
        let fp = self
            .peer_fps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer_id)
            .cloned()?;
        let pk = self.peer_public_keys(peer_id)?;
        let del = self.peer_delegation(peer_id);
        Some(PeerIdentityInfo {
            fingerprint: fp,
            public_keys: pk,
            delegation: del,
        })
    }

    pub fn peer_transport(&self, peer_id: &str) -> Option<PeerTransport> {
        self.peer_transports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer_id)
            .copied()
    }

    /// Clears fatal endpoint flags, pings live sockets, cancels reconnect backoff, and
    /// immediately reconnects disconnected endpoints.
    pub async fn wake(&self) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::Wake(tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub fn peer_delegation(&self, peer_id: &str) -> Option<PeerDelegationInfo> {
        self.delegations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer_id)
            .cloned()
    }

    pub fn set_peer_direct_trust(
        &self,
        peer_id: impl Into<String>,
        trusted: bool,
    ) -> io::Result<()> {
        self.ctrl_tx
            .send(CtrlMsg::SetDirectTrust {
                peer_id: peer_id.into(),
                trusted,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub fn set_has_turn_servers(&self, available: bool) -> io::Result<()> {
        self.ctrl_tx
            .send(CtrlMsg::SetHasTurnServers(available))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub async fn enable_media(&self, enabled: bool) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::EnableMedia { enabled, tx })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub fn send_media_signal(&self, to: impl Into<String>, payload: Value) -> io::Result<()> {
        self.ctrl_tx
            .send(CtrlMsg::SendMediaSignal {
                to: to.into(),
                payload,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub async fn media_enabled(&self) -> io::Result<bool> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::MediaEnabled(tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub async fn rotate_media_epoch(&self) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::RotateMediaEpoch(tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub async fn outbound_media_key(&self) -> io::Result<MediaEpochKey> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::OutboundMediaKey(tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))
    }

    pub async fn inbound_media_key(&self, peer_id: impl Into<String>) -> io::Result<Option<MediaEpochKey>> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::InboundMediaKey {
                peer_id: peer_id.into(),
                tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub async fn peer_media_rtc_policy(&self, peer_id: impl Into<String>) -> io::Result<MediaRtcPolicy> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::PeerMediaRtcPolicy {
                peer_id: peer_id.into(),
                tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub async fn peer_safety_number(&self, peer_id: impl Into<String>) -> io::Result<Option<Vec<String>>> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::PeerSafetyNumber {
                peer_id: peer_id.into(),
                tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub async fn media_safety_number(&self) -> io::Result<Option<Vec<String>>> {
        let (tx, rx) = oneshot::channel();
        self.ctrl_tx
            .send(CtrlMsg::MediaSafetyNumber(tx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "room closed"))
    }

    pub async fn close(self) {
        self.closing.store(true, Ordering::Release);
        let (tx, rx) = oneshot::channel();
        let _ = self.ctrl_tx.send(CtrlMsg::Close(tx));
        self.close_notify.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
    }
}
