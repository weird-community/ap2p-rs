use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ap2p_core::chunking::DropReason;
use ap2p_core::delegation::verify_revocation_tombstone;
use ap2p_core::{
    CoreError, CoverTrafficConfig, Fingerprint, HybridIdentity, IpPrivacy, MediaEpochKey,
    MediaRtcPolicy, NamespaceConfig, PeerDelegationInfo, RevocationStore, RevocationTombstone,
    RoomCommand, RoomEngine, RoomInput, RoomLimits, RoomSecret,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio_tungstenite::tungstenite::Message;

use crate::net::{is_onion_url, ws_connect, ProxyConfig};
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
        }
    }

    pub fn with_cover_traffic(mut self, cfg: CoverTrafficConfig) -> Self {
        self.limits.cover_traffic = cfg;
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
        delegation: Option<PeerDelegationInfo>,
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

enum WsOut {
    Text(String),
    Close,
}

enum WsIn {
    Opened {
        idx: usize,
        tx: mpsc::Sender<WsOut>,
    },
    Failed {
        #[allow(dead_code)]
        idx: usize,
        err: io::Error,
    },
    Text {
        idx: usize,
        text: String,
    },
    Closed {
        idx: usize,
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
    ep: RoomEndpoint,
    room_id: String,
    peer_id: String,
    ws_in_tx: mpsc::Sender<WsIn>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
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
                let _ = ws_in_tx.send(WsIn::Failed { idx, err }).await;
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
                    err: io::Error::other(format!("ws join send failed: {e}")),
                })
                .await;
            return;
        }
        let (out_tx, mut out_rx) = mpsc::channel::<WsOut>(4096);
        if ws_in_tx.send(WsIn::Opened { idx, tx: out_tx }).await.is_err() {
            let _ = ws_sink.send(Message::Text(r#"{"t":"leave"}"#.to_string())).await;
            let _ = ws_sink.close().await;
            return;
        }

        let writer = tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                match msg {
                    WsOut::Text(text) => {
                        if ws_sink.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    WsOut::Close => {
                        let _ = ws_sink.send(Message::Text(r#"{"t":"leave"}"#.to_string())).await;
                        let _ = ws_sink.close().await;
                        break;
                    }
                }
            }
        });

        while let Some(item) = ws_stream.next().await {
            match item {
                Ok(Message::Text(text)) => {
                    if ws_in_tx.send(WsIn::Text { idx, text }).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
        writer.abort();
        let _ = ws_in_tx.send(WsIn::Closed { idx }).await;
    })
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

        let (ws_in_tx, mut ws_in_rx) = mpsc::channel::<WsIn>(256);
        let mut endpoint_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::with_capacity(total_endpoints);
        for (idx, ep) in endpoints.into_iter().enumerate() {
            endpoint_tasks.push(spawn_endpoint(
                idx,
                ep,
                room_id.clone(),
                peer_id.clone(),
                ws_in_tx.clone(),
            ));
        }
        drop(ws_in_tx);

        let mut open_sinks: HashMap<usize, mpsc::Sender<WsOut>> = HashMap::new();
        let mut buffered_events: Vec<WsIn> = Vec::new();
        let mut settled = 0usize;
        let mut last_err: Option<io::Error> = None;
        let mut settle_deadline: Option<tokio::time::Instant> = None;

        while settled < total_endpoints {
            if let Some(deadline) = settle_deadline {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => break,
                    ev_opt = ws_in_rx.recv() => {
                        let Some(ev) = ev_opt else { break; };
                        match ev {
                            WsIn::Opened { idx, tx } => {
                                open_sinks.insert(idx, tx);
                                settled += 1;
                            }
                            WsIn::Failed { err, .. } => {
                                last_err = Some(err);
                                settled += 1;
                            }
                            other => buffered_events.push(other),
                        }
                    }
                }
            } else {
                let Some(ev) = ws_in_rx.recv().await else { break; };
                match ev {
                    WsIn::Opened { idx, tx } => {
                        open_sinks.insert(idx, tx);
                        settled += 1;
                        if total_endpoints > 1 && settled < total_endpoints {
                            settle_deadline = Some(tokio::time::Instant::now() + MULTI_CONNECT_SETTLE);
                        }
                    }
                    WsIn::Failed { err, .. } => {
                        last_err = Some(err);
                        settled += 1;
                    }
                    other => buffered_events.push(other),
                }
            }
        }

        if open_sinks.is_empty() {
            for t in endpoint_tasks {
                t.abort();
            }
            return Err(last_err.unwrap_or_else(|| io::Error::other("all room endpoints failed")));
        }

        let pending_initial = total_endpoints.saturating_sub(settled);
        let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<CtrlMsg>();
        let (evt_tx, evt_rx) = mpsc::channel::<RoomEvent>(512);
        let (rtc_tx, mut rtc_rx) = mpsc::unbounded_channel::<RtcEvent>();
        let close_notify = Arc::new(Notify::new());
        let close_bg = close_notify.clone();
        let closing = Arc::new(AtomicBool::new(false));
        let closing_bg = closing.clone();
        let verified = Arc::new(Mutex::new(Vec::new()));
        let verified_bg = verified.clone();
        let delegations: Arc<Mutex<HashMap<String, PeerDelegationInfo>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let delegations_bg = delegations.clone();
        let self_del_revoked = Arc::new(AtomicBool::new(false));
        let self_del_revoked_bg = self_del_revoked.clone();
        let rtc = opts.rtc;
        let allows_direct = opts.allows_direct;
        let self_pid_bg = peer_id.clone();

        tokio::spawn(async move {
            let mut engine = engine;
            let mut rng = OsRng;
            let mut tick = tokio::time::interval(Duration::from_millis(tick_ms));
            let mut ping = tokio::time::interval(Duration::from_secs(20));
            let mut active_rtc_peers: HashSet<String> = HashSet::new();
            let mut endpoint_rosters: HashMap<usize, Vec<String>> = HashMap::new();
            let mut pending = pending_initial;
            let mut last_rev_gen = initial_rev_gen;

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
                open_sinks: &HashMap<usize, mpsc::Sender<WsOut>>,
                _endpoint_rosters: &HashMap<usize, Vec<String>>,
                _to: &str,
                frame_text: String,
            ) {
                for tx in open_sinks.values() {
                    let _ = tx.try_send(WsOut::Text(frame_text.clone()));
                }
            }

            #[allow(clippy::too_many_arguments)]
            async fn dispatch(
                cmds: Vec<RoomCommand>,
                open_sinks: &HashMap<usize, mpsc::Sender<WsOut>>,
                endpoint_rosters: &HashMap<usize, Vec<String>>,
                rtc: &Option<Arc<dyn RtcBackend>>,
                rtc_tx: &mpsc::UnboundedSender<RtcEvent>,
                evt_tx: &mpsc::Sender<RoomEvent>,
                close_bg: &Arc<Notify>,
                closing_bg: &Arc<AtomicBool>,
                verified_bg: &Arc<Mutex<Vec<String>>>,
                delegations_bg: &Arc<Mutex<HashMap<String, PeerDelegationInfo>>>,
                self_del_revoked_bg: &Arc<AtomicBool>,
                revocations: &Option<Arc<Mutex<RevocationStore>>>,
                _last_rev_gen: &mut u64,
                _cfg_for_rev: &NamespaceConfig,
                active_rtc_peers: &mut HashSet<String>,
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
                                active_rtc_peers.insert(peer_id.clone());
                                b.create_peer(
                                    &peer_id,
                                    &channel_label,
                                    relay_only,
                                    ice_restart,
                                    rtc_tx.clone(),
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
                            active_rtc_peers.remove(&peer_id);
                            if let Some(ref b) = rtc {
                                b.close_peer(&peer_id);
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
                            if let Some(ref d) = delegation {
                                delegations_bg
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .insert(peer_id.clone(), d.clone());
                            }
                            if !emit_evt(
                                evt_tx,
                                close_bg,
                                closing_bg,
                                RoomEvent::PeerVerified {
                                    peer_id,
                                    identity,
                                    delegation,
                                },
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
                open_sinks: &mut HashMap<usize, mpsc::Sender<WsOut>>,
                endpoint_rosters: &mut HashMap<usize, Vec<String>>,
                pending: &mut usize,
                self_pid: &str,
                engine: &mut RoomEngine,
                rng: &mut OsRng,
                rtc: &Option<Arc<dyn RtcBackend>>,
                rtc_tx: &mpsc::UnboundedSender<RtcEvent>,
                evt_tx: &mpsc::Sender<RoomEvent>,
                close_bg: &Arc<Notify>,
                closing_bg: &Arc<AtomicBool>,
                verified_bg: &Arc<Mutex<Vec<String>>>,
                delegations_bg: &Arc<Mutex<HashMap<String, PeerDelegationInfo>>>,
                self_del_revoked_bg: &Arc<AtomicBool>,
                revocations: &Option<Arc<Mutex<RevocationStore>>>,
                last_rev_gen: &mut u64,
                cfg_for_rev: &NamespaceConfig,
                active_rtc_peers: &mut HashSet<String>,
                allows_direct: &Option<AllowsDirectFn>,
                ws_closed_emitted: &mut bool,
            ) -> bool {
                match ev {
                    WsIn::Opened { idx, tx } => {
                        *pending = pending.saturating_sub(1);
                        open_sinks.insert(idx, tx);
                    }
                    WsIn::Failed { .. } => {
                        *pending = pending.saturating_sub(1);
                        if open_sinks.is_empty() && *pending == 0 {
                            if !*ws_closed_emitted {
                                *ws_closed_emitted = true;
                                let _ = evt_tx.try_send(RoomEvent::WsClosed);
                            }
                            return false;
                        }
                    }
                    WsIn::Closed { idx } => {
                        open_sinks.remove(&idx);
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
                        if open_sinks.is_empty() && *pending == 0 {
                            if !*ws_closed_emitted {
                                *ws_closed_emitted = true;
                                let _ = evt_tx.try_send(RoomEvent::WsClosed);
                            }
                            return false;
                        }
                    }
                    WsIn::Text { idx, text } => {
                        let Ok(val) = serde_json::from_str::<Value>(&text) else {
                            return true;
                        };
                        match val.get("t").and_then(Value::as_str) {
                            Some("peers") => {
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
                                    if let Some(ref pred) = allows_direct {
                                        for cmd in &cmds {
                                            if let RoomCommand::EmitPeerVerified {
                                                peer_id,
                                                identity,
                                                ..
                                            } = cmd
                                            {
                                                if pred(peer_id, identity.as_ref()) {
                                                    extra_trust.push(peer_id.clone());
                                                }
                                            }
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
                                    for pid in extra_trust {
                                        let tcmds = engine.handle_input(
                                            now_ms(),
                                            rng,
                                            RoomInput::SetPeerDirectTrust {
                                                peer_id: pid,
                                                trusted: true,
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
            let mut running = true;
            let mut ws_closed_emitted = false;
            for ev in buffered_events {
                if !handle_ws_in(
                    ev,
                    &mut open_sinks,
                    &mut endpoint_rosters,
                    &mut pending,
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
                    &self_del_revoked_bg,
                    &revocations,
                    &mut last_rev_gen,
                    &cfg_for_rev,
                    &mut active_rtc_peers,
                    &allows_direct,
                    &mut ws_closed_emitted,
                )
                .await
                {
                    running = false;
                    break;
                }
            }

            while running {
                tokio::select! {
                    Some(rtc_ev) = rtc_rx.recv() => {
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
                        if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                            for tx in open_sinks.values() {
                                let _ = tx.try_send(WsOut::Close);
                            }
                            break;
                        }
                    }
                    ws_ev = ws_in_rx.recv() => {
                        match ws_ev {
                            Some(ev) => {
                                if !handle_ws_in(
                                    ev,
                                    &mut open_sinks,
                                    &mut endpoint_rosters,
                                    &mut pending,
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
                                    &self_del_revoked_bg,
                                    &revocations,
                                    &mut last_rev_gen,
                                    &cfg_for_rev,
                                    &mut active_rtc_peers,
                                    &allows_direct,
                                    &mut ws_closed_emitted,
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
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::SendBinary(data)) => {
                                let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::SendBinary { data });
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::SendRevocation(tombstone)) => {
                                if let Ok(cmds) = engine.send_revocation(now_ms(), &mut rng, tombstone) {
                                    if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                        break;
                                    }
                                }
                            }
                            Some(CtrlMsg::IngestRevocation(tombstone)) => {
                                if let Ok(cmds) = engine.ingest_revocation(now_ms(), &mut rng, tombstone) {
                                    if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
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
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::SetHasTurnServers(available)) => {
                                let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::SetHasTurnServers { available });
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::EnableMedia { enabled, tx }) => {
                                let cmds = engine.enable_media(now_ms(), &mut rng, enabled);
                                let ok = dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await;
                                let _ = tx.send(());
                                if !ok {
                                    break;
                                }
                            }
                            Some(CtrlMsg::SendMediaSignal { to, payload }) => {
                                let cmds = engine.send_media_signal(now_ms(), &to, &payload);
                                if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                            Some(CtrlMsg::MediaEnabled(tx)) => {
                                let _ = tx.send(engine.media_enabled());
                            }
                            Some(CtrlMsg::RotateMediaEpoch(tx)) => {
                                let cmds = engine.rotate_media_epoch(now_ms(), &mut rng);
                                let ok = dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await;
                                let _ = tx.send(());
                                if !ok {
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
                                for tx in open_sinks.values() {
                                    let _ = tx.try_send(WsOut::Close);
                                }
                                close_done = Some(done);
                                break;
                            }
                            None => {
                                for tx in open_sinks.values() {
                                    let _ = tx.try_send(WsOut::Close);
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
                                if !dispatch(scmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                                    break;
                                }
                            }
                        }
                        let cmds = engine.handle_input(now_ms(), &mut rng, RoomInput::TimerTick);
                        if !dispatch(cmds, &open_sinks, &endpoint_rosters, &rtc, &rtc_tx, &evt_tx, &close_bg, &closing_bg, &verified_bg, &delegations_bg, &self_del_revoked_bg, &revocations, &mut last_rev_gen, &cfg_for_rev, &mut active_rtc_peers, &mut engine).await {
                            break;
                        }
                    }
                    _ = ping.tick() => {
                        for tx in open_sinks.values() {
                            let _ = tx.try_send(WsOut::Text(r#"{"t":"ping"}"#.to_string()));
                        }
                    }
                }
            }

            for t in endpoint_tasks {
                t.abort();
            }

            if let Some(ref b) = rtc {
                for pid in active_rtc_peers.drain() {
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
