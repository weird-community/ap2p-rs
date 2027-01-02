#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ap2p_core::derivations::to_hex;
use ap2p_core::{
    HybridIdentity, IpPrivacy, MailboxRotation, NamespaceConfig, OpenOutcome, PrivateBundle,
    PublicBundle, RoomLimits, RoomSecret, Session,
};
use ap2p_rs::{MailboxClient, OsRng, Room, RoomEvent, RoomOptions, RtcBackend, RtcEvent};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::sync::mpsc;

const DTLS_FP: &str = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";

fn arg(args: &[String], name: &str) -> String {
    let flag = format!("--{name}");
    for i in 0..args.len() {
        if args[i] == flag {
            return args[i + 1].clone();
        }
    }
    panic!("missing required flag {flag}");
}

fn chunk_payload() -> Vec<u8> {
    (0..70_000usize)
        .map(|i| ((i.wrapping_mul(37)).wrapping_add(13) & 0xff) as u8)
        .collect()
}

fn bin_payload() -> Vec<u8> {
    (0..512usize)
        .map(|i| ((i.wrapping_mul(17)).wrapping_add(0x42) & 0xff) as u8)
        .collect()
}

#[derive(Default)]
struct TcpDcStats {
    text_frames: usize,
    binary_frames: usize,
    dc_open: bool,
    peer_verified: bool,
    bundle_sent: bool,
}

#[derive(Default)]
struct TcpDcState {
    stream: Option<TcpStream>,
    events: Option<mpsc::UnboundedSender<RtcEvent>>,
    peer_id: String,
    stats: TcpDcStats,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
    closed: bool,
}

#[derive(Clone, Default)]
struct TcpDcBackend {
    state: Arc<Mutex<TcpDcState>>,
}

impl TcpDcBackend {
    fn new() -> Self {
        Self::default()
    }

    fn make_sdp(role: &str, port: u16) -> String {
        format!(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\nc=IN IP4 192.0.2.10\r\n\
             m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 {DTLS_FP}\r\n\
             a=setup:{role}\r\na=mid:0\r\na=sctp-port:{port}\r\n"
        )
    }

    fn mark_peer_verified(&self) {
        let cb = {
            let mut st = self.state.lock().expect("lock");
            st.stats.peer_verified = true;
            if st.stats.dc_open && !st.stats.bundle_sent {
                st.stats.bundle_sent = true;
                st.on_ready.take()
            } else {
                None
            }
        };
        if let Some(f) = cb {
            f();
        }
    }

    fn set_on_ready(&self, f: impl FnOnce() + Send + 'static) {
        let mut opt_f = Some(f);
        let fire = {
            let mut st = self.state.lock().expect("lock");
            if st.stats.dc_open && st.stats.peer_verified && !st.stats.bundle_sent {
                st.stats.bundle_sent = true;
                true
            } else {
                st.on_ready = Some(Box::new(opt_f.take().unwrap()));
                false
            }
        };
        if fire {
            if let Some(cb) = opt_f {
                cb();
            }
        }
    }

    fn snapshot(&self) -> (usize, usize) {
        let st = self.state.lock().expect("lock");
        (st.stats.text_frames, st.stats.binary_frames)
    }

    fn attach(&self, conn: TcpStream) {
        let reader = conn.try_clone().expect("clone tcp");
        let (tx, peer_id, cb) = {
            let mut st = self.state.lock().expect("lock");
            if st.closed {
                return;
            }
            st.stream = Some(conn);
            st.stats.dc_open = true;
            let cb = if st.stats.peer_verified && !st.stats.bundle_sent {
                st.stats.bundle_sent = true;
                st.on_ready.take()
            } else {
                None
            };
            (st.events.clone(), st.peer_id.clone(), cb)
        };
        if let Some(ref ev_tx) = tx {
            let _ = ev_tx.send(RtcEvent::DcOpen {
                peer_id: peer_id.clone(),
            });
        }
        if let Some(f) = cb {
            f();
        }
        let state = self.state.clone();
        thread::spawn(move || {
            let mut r = reader;
            let mut hdr = [0u8; 5];
            loop {
                if r.read_exact(&mut hdr).is_err() {
                    break;
                }
                let kind = hdr[0];
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let mut payload = vec![0u8; len];
                if r.read_exact(&mut payload).is_err() {
                    break;
                }
                {
                    let mut st = state.lock().expect("lock");
                    if kind == 0 {
                        st.stats.text_frames += 1;
                    } else {
                        st.stats.binary_frames += 1;
                    }
                }
                if let Some(ref ev_tx) = tx {
                    if kind == 0 {
                        if let Ok(text) = String::from_utf8(payload) {
                            let _ = ev_tx.send(RtcEvent::DcText {
                                peer_id: peer_id.clone(),
                                text,
                            });
                        }
                    } else {
                        let _ = ev_tx.send(RtcEvent::DcBinary {
                            peer_id: peer_id.clone(),
                            data: payload,
                        });
                    }
                }
            }
            if let Some(ref ev_tx) = tx {
                let _ = ev_tx.send(RtcEvent::DcClosed { peer_id });
            }
        });
    }

    fn write_frame(&self, kind: u8, payload: &[u8]) {
        let mut st = self.state.lock().expect("lock");
        if let Some(ref mut s) = st.stream {
            let mut buf = Vec::with_capacity(5 + payload.len());
            buf.push(kind);
            buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            buf.extend_from_slice(payload);
            let _ = s.write_all(&buf);
        }
    }
}

impl RtcBackend for TcpDcBackend {
    fn create_peer(
        &self,
        peer_id: &str,
        _channel_label: &str,
        _relay_only: bool,
        _ice_restart: bool,
        events: mpsc::UnboundedSender<RtcEvent>,
    ) {
        let mut st = self.state.lock().expect("lock");
        st.peer_id = peer_id.to_string();
        st.events = Some(events);
    }

    fn create_offer(&self, peer_id: &str) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let port = listener.local_addr().expect("addr").port();
        let ev_tx = self.state.lock().expect("lock").events.clone().unwrap();
        let this = self.clone();
        thread::spawn(move || {
            if let Ok((conn, _)) = listener.accept() {
                this.attach(conn);
            }
        });
        let _ = ev_tx.send(RtcEvent::LocalOffer {
            peer_id: peer_id.to_string(),
            sdp: Self::make_sdp("actpass", port),
        });
        let _ = ev_tx.send(RtcEvent::LocalIceCandidate {
            peer_id: peer_id.to_string(),
            candidate: Some("candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host".to_string()),
            sdp_mid: Some("0".to_string()),
            sdp_mline_index: Some(0),
        });
        let _ = ev_tx.send(RtcEvent::LocalIceCandidate {
            peer_id: peer_id.to_string(),
            candidate: Some(
                "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54321"
                    .to_string(),
            ),
            sdp_mid: Some("0".to_string()),
            sdp_mline_index: Some(0),
        });
    }

    fn create_answer(&self, peer_id: &str, remote_sdp: &str) {
        assert!(
            !remote_sdp.contains("192.0.2.10") && remote_sdp.contains("c=IN IP4 0.0.0.0"),
            "leaked IP in remote offer SDP: {remote_sdp}"
        );
        let port: u16 = remote_sdp
            .split("\r\n")
            .find_map(|l| l.strip_prefix("a=sctp-port:"))
            .expect("missing sctp-port")
            .parse()
            .expect("bad port");
        let conn = TcpStream::connect(("127.0.0.1", port)).expect("connect tcp dc");
        let ev_tx = self.state.lock().expect("lock").events.clone().unwrap();
        let _ = ev_tx.send(RtcEvent::LocalAnswer {
            peer_id: peer_id.to_string(),
            sdp: Self::make_sdp("active", port),
        });
        let _ = ev_tx.send(RtcEvent::LocalIceCandidate {
            peer_id: peer_id.to_string(),
            candidate: Some("candidate:1 1 udp 2122260223 192.0.2.10 54322 typ host".to_string()),
            sdp_mid: Some("0".to_string()),
            sdp_mline_index: Some(0),
        });
        let _ = ev_tx.send(RtcEvent::LocalIceCandidate {
            peer_id: peer_id.to_string(),
            candidate: Some(
                "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54322"
                    .to_string(),
            ),
            sdp_mid: Some("0".to_string()),
            sdp_mline_index: Some(0),
        });
        self.attach(conn);
    }

    fn set_remote_answer(&self, _peer_id: &str, remote_sdp: &str) {
        assert!(
            !remote_sdp.contains("192.0.2.10") && remote_sdp.contains("c=IN IP4 0.0.0.0"),
            "leaked IP in remote answer SDP"
        );
    }

    fn add_ice_candidate(
        &self,
        _peer_id: &str,
        candidate: Option<&str>,
        _sdp_mid: Option<&str>,
        _sdp_mline_index: Option<u32>,
    ) {
        if let Some(c) = candidate {
            assert!(
                !c.contains("192.0.2.10") && !c.contains("typ host"),
                "unscrubbed ICE candidate: {c}"
            );
        }
    }

    fn send_text(&self, _peer_id: &str, text: &str) {
        self.write_frame(0, text.as_bytes());
    }

    fn send_binary(&self, _peer_id: &str, data: &[u8]) {
        self.write_frame(1, data);
    }

    fn close_peer(&self, _peer_id: &str) {
        let mut st = self.state.lock().expect("lock");
        st.closed = true;
        if let Some(s) = st.stream.take() {
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let role = arg(&args, "role");
    let url = arg(&args, "url");
    let host = arg(&args, "host");
    let namespace = arg(&args, "namespace");
    let channel_label = arg(&args, "channel-label");
    let secret_b64 = arg(&args, "secret");
    let out_file = PathBuf::from(arg(&args, "out"));
    let label = arg(&args, "label");

    let cfg = NamespaceConfig::new(&namespace)
        .expect("namespace")
        .with_channel_label(&channel_label)
        .expect("channel label");
    let secret = RoomSecret::from_b64url(&secret_b64).expect("secret");
    let mut rng = OsRng;
    let identity = HybridIdentity::generate(&mut rng, &cfg);
    let my_fp = identity.fingerprint();
    let my_bundle = PrivateBundle::generate(&mut rng);
    let my_bundle_id = {
        let pb = my_bundle.public_bundle(None);
        let kx: [u8; 32] = URL_SAFE_NO_PAD.decode(&pb.kx).unwrap().try_into().unwrap();
        let xw: [u8; 1216] = URL_SAFE_NO_PAD.decode(&pb.xw).unwrap().try_into().unwrap();
        let mk: [u8; 1568] = URL_SAFE_NO_PAD.decode(&pb.mk).unwrap().try_into().unwrap();
        identity.sign_bundle(&cfg, &kx, &xw, &mk, &mut rng).unwrap()
    };
    let my_pub_bundle = my_bundle.public_bundle(Some(my_bundle_id.clone()));
    let my_pub_b64 = my_pub_bundle.to_b64url();

    let backend = TcpDcBackend::new();
    let ws_url = format!(
        "{}/ws",
        url.trim_end_matches('/')
            .replace("http://", "ws://")
            .replace("https://", "wss://")
    );
    let mut opts = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    opts.host_header = Some(host.clone());
    opts.identity = Some(identity);
    opts.ip_privacy = IpPrivacy::TrustedDirect;
    opts.has_turn_servers = true;
    opts.rtc = Some(Arc::new(backend.clone()));
    opts.limits = RoomLimits::default();

    let (room, mut events) = Room::connect(opts).await.expect("room connect");
    let mut mbx = MailboxClient::new(
        &url,
        cfg.clone(),
        secret.clone(),
        MailboxRotation::DailyUtc { lookback_days: 1 },
        None,
    )
    .with_host_header(&host);

    let context = "interop-session/v1";
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);

    if role == "sender" {
        let mut peer_fp = None;
        let mut sess: Option<Session> = None;
        let mut their_bundle: Option<PublicBundle> = None;
        let mut got_s2 = false;
        let mut safety = String::new();
        let mut sent_data = false;

        while !got_s2 {
            let ev = tokio::time::timeout_at(deadline, events.recv())
                .await
                .expect("sender timeout")
                .expect("channel closed");
            match ev {
                RoomEvent::PeerVerified { identity, .. } => {
                    peer_fp = identity;
                }
                RoomEvent::Message { payload, .. } => {
                    match payload.get("t").and_then(Value::as_str) {
                        Some("bundle") => {
                            let b64 = payload["b"].as_str().expect("bundle b64");
                            let pb = PublicBundle::from_b64url(b64).expect("parse bundle");
                            if !sent_data {
                                sent_data = true;
                                mbx.deposit_json(&json!({ "kind_tag": "mailbox", "from": label }))
                                    .await
                                    .expect("mailbox deposit");
                                room.send_json(json!({ "t": "msg", "from": label }))
                                    .expect("send msg");
                                room.send_binary(bin_payload()).expect("send bin");
                                room.send_binary(chunk_payload()).expect("send chunked");
                            }
                            let mut s = Session::begin(
                                &cfg,
                                &my_bundle,
                                Some(my_bundle_id.clone()),
                                &pb,
                                context,
                                &mut rng,
                            )
                            .expect("session begin");
                            let s1 = s
                                .seal(
                                    Some((&pb, context)),
                                    format!("pq-start-{label}").as_bytes(),
                                    &mut rng,
                                )
                                .expect("seal s1");
                            safety = s.safety_number().join(" ");
                            their_bundle = Some(pb);
                            sess = Some(s);
                            room.send_json(json!({ "t": "s1", "env": STANDARD.encode(s1) }))
                                .expect("send s1");
                        }
                        Some("s2") => {
                            let env_b64 = payload["env"].as_str().expect("s2 env");
                            let env_bytes = STANDARD.decode(env_b64).expect("decode s2");
                            let s = sess.as_mut().expect("session exists");
                            match s.open(&env_bytes, &mut rng) {
                                OpenOutcome::Opened(pt) => {
                                    let txt = String::from_utf8(pt).expect("utf8");
                                    assert!(txt.starts_with("pq-reply-"), "bad s2: {txt}");
                                    got_s2 = true;
                                }
                                other => panic!("expected Opened for s2, got {other:?}"),
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        assert!(their_bundle.is_some());
        let fp = peer_fp.expect("peer identity verified");
        let (tf, bf) = backend.snapshot();
        let report = json!({
            "role": "sender",
            "label": label,
            "self_fp_hex": my_fp.hex,
            "self_fp_emoji": my_fp.emoji,
            "peer_fp_hex": fp.hex,
            "peer_fp_emoji": fp.emoji,
            "safety_number": safety,
            "dc_text_frames": tf,
            "dc_binary_frames": bf,
        });
        fs::write(&out_file, serde_json::to_string_pretty(&report).unwrap()).unwrap();
        let wait_end = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Some(ev)) = tokio::time::timeout_at(wait_end, events.recv()).await {
            if matches!(ev, RoomEvent::PeerLeft { .. } | RoomEvent::WsClosed) {
                break;
            }
        }
        room.close().await;
    } else if role == "receiver" {
        let mut peer_fp = None;
        let mut got_msg = false;
        let mut got_bin = false;
        let mut got_chunk = false;
        let mut got_mbx = false;
        let mut got_s1 = false;
        let mut safety = String::new();
        let want_bin = bin_payload();
        let want_chunk = chunk_payload();
        let (ready_tx, mut ready_rx) = mpsc::unbounded_channel::<()>();
        backend.set_on_ready(move || {
            let _ = ready_tx.send(());
        });

        while !(got_msg && got_bin && got_chunk && got_mbx && got_s1) {
            let ev = tokio::select! {
                Some(()) = ready_rx.recv() => {
                    room.send_json(json!({ "t": "bundle", "b": my_pub_b64 }))
                        .expect("send bundle");
                    continue;
                }
                res = tokio::time::timeout_at(deadline, events.recv()) => {
                    res.expect("receiver timeout").expect("channel closed")
                }
            };
            match ev {
                RoomEvent::PeerVerified { identity, .. } => {
                    peer_fp = identity;
                    backend.mark_peer_verified();
                }
                RoomEvent::Message { payload, .. } => {
                    match payload.get("t").and_then(Value::as_str) {
                        Some("msg") => {
                            let from_lbl = payload["from"].as_str().unwrap_or("");
                            assert!(!from_lbl.is_empty());
                            got_msg = true;
                            for _ in 0..20 {
                                let polled = mbx.poll().await.expect("mailbox poll");
                                if polled.iter().any(|v| {
                                    v.get("payload")
                                        .and_then(|p| p.get("kind_tag"))
                                        .and_then(Value::as_str)
                                        == Some("mailbox")
                                }) {
                                    got_mbx = true;
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                            assert!(got_mbx, "did not receive mailbox blob");
                        }
                        Some("s1") => {
                            let env_b64 = payload["env"].as_str().expect("s1 env");
                            let env_bytes = STANDARD.decode(env_b64).expect("decode s1");
                            let (mut s, pt) = Session::accept(
                                &cfg,
                                &my_bundle,
                                Some(my_bundle_id.clone()),
                                &env_bytes,
                                context,
                            )
                            .expect("accept s1");
                            let txt = String::from_utf8(pt).expect("utf8");
                            assert!(txt.starts_with("pq-start-"), "bad s1: {txt}");
                            safety = s.safety_number().join(" ");
                            s.prepare_responder_turn(&mut rng).expect("prepare turn");
                            let s2 = s
                                .seal(None, format!("pq-reply-{label}").as_bytes(), &mut rng)
                                .expect("seal s2");
                            room.send_json(json!({ "t": "s2", "env": STANDARD.encode(s2) }))
                                .expect("send s2");
                            got_s1 = true;
                        }
                        _ => {}
                    }
                }
                RoomEvent::Binary { data, .. } => {
                    if data.len() == want_bin.len() {
                        assert_eq!(to_hex(&data), to_hex(&want_bin));
                        got_bin = true;
                    } else if data.len() == want_chunk.len() {
                        assert_eq!(data, want_chunk);
                        got_chunk = true;
                    } else {
                        panic!("unexpected binary len {}", data.len());
                    }
                }
                _ => {}
            }
        }
        let fp = peer_fp.expect("peer identity verified");
        let (tf, bf) = backend.snapshot();
        let report = json!({
            "role": "receiver",
            "label": label,
            "self_fp_hex": my_fp.hex,
            "self_fp_emoji": my_fp.emoji,
            "peer_fp_hex": fp.hex,
            "peer_fp_emoji": fp.emoji,
            "safety_number": safety,
            "dc_text_frames": tf,
            "dc_binary_frames": bf,
        });
        fs::write(&out_file, serde_json::to_string_pretty(&report).unwrap()).unwrap();
        let wait_end = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Some(ev)) = tokio::time::timeout_at(wait_end, events.recv()).await {
            if matches!(ev, RoomEvent::PeerLeft { .. } | RoomEvent::WsClosed) {
                break;
            }
        }
        room.close().await;
    } else {
        panic!("unknown role {role}");
    }
}
