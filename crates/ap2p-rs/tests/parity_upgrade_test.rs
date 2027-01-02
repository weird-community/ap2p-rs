use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ap2p_rs::{
    HybridIdentity, MailboxClient, MailboxEndpoint, MailboxReplayOptions, MailboxRotation,
    MailboxTokenProvider, NamespaceConfig, OpenMintMailboxTokenProvider, PeerTransport, Room,
    RoomConnectionStatus, RoomError, RoomEvent, RoomOptions, RoomSecret, TurnCredentialsProvider,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use std::sync::atomic::AtomicBool;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

async fn start_mock_relay(
    reject_peer_code: Arc<Mutex<Option<String>>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rooms: Arc<Mutex<HashMap<String, HashMap<String, mpsc::UnboundedSender<String>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rooms = rooms.clone();
            let reject_code = reject_peer_code.clone();
            tokio::spawn(async move {
                let Ok(ws) = accept_async(stream).await else { return; };
                let (mut sink, mut stream) = ws.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                let writer = tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if sink.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                });
                let mut joined: Option<(String, String)> = None;
                while let Some(Ok(Message::Text(text))) = stream.next().await {
                    let Ok(val) = serde_json::from_str::<Value>(&text) else { continue; };
                    match val.get("t").and_then(Value::as_str) {
                        Some("join") => {
                            let maybe_code = reject_code.lock().unwrap().clone();
                            if let Some(code) = maybe_code {
                                let _ = tx.send(json!({ "t": "error", "code": code, "message": "rejected" }).to_string());
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                break;
                            }
                            let room = val.get("room").and_then(Value::as_str).unwrap_or("").to_string();
                            let peer = val.get("peer").and_then(Value::as_str).unwrap_or("").to_string();
                            let existing: Vec<String> = {
                                let mut g = rooms.lock().unwrap();
                                let entry = g.entry(room.clone()).or_default();
                                let existing: Vec<String> = entry.keys().cloned().collect();
                                for ptx in entry.values() {
                                    let _ = ptx.send(json!({ "t": "peer-joined", "peer": peer }).to_string());
                                }
                                entry.insert(peer.clone(), tx.clone());
                                existing
                            };
                            joined = Some((room, peer));
                            let _ = tx.send(json!({ "t": "peers", "peers": existing }).to_string());
                        }
                        Some("signal") => {
                            if let Some((ref room, ref peer)) = joined {
                                let to = val.get("to").and_then(Value::as_str).unwrap_or("");
                                let pl = val.get("payload").cloned().unwrap_or(Value::Null);
                                let target = rooms
                                    .lock()
                                    .unwrap()
                                    .get(room)
                                    .and_then(|r| r.get(to))
                                    .cloned();
                                if let Some(ptx) = target {
                                    let _ = ptx.send(json!({ "t": "signal", "from": peer, "payload": pl }).to_string());
                                }
                            }
                        }
                        Some("ping") => {
                            let _ = tx.send(r#"{"t":"pong"}"#.to_string());
                        }
                        Some("leave") => break,
                        _ => {}
                    }
                }
                if let Some((room, peer)) = joined {
                    let mut g = rooms.lock().unwrap();
                    if let Some(entry) = g.get_mut(&room) {
                        entry.remove(&peer);
                        for ptx in entry.values() {
                            let _ = ptx.send(json!({ "t": "peer-left", "peer": peer }).to_string());
                        }
                    }
                }
                writer.abort();
            });
        }
    });
    (format!("ws://{addr}/ws"), handle)
}

async fn recv_until(
    rx: &mut mpsc::Receiver<RoomEvent>,
    pred: impl Fn(&RoomEvent) -> bool,
) -> RoomEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let ev = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .expect("timed out waiting for room event")
            .expect("room event channel closed");
        if pred(&ev) {
            return ev;
        }
    }
}

#[tokio::test]
async fn unicast_isolation_keys_transport_and_key_seeds() {
    let ed_seed = [0x11u8; 32];
    let ml_seed = [0x22u8; 32];
    let id_a = HybridIdentity::from_key_seeds(&ed_seed, &ml_seed).unwrap();
    let expected_ed = URL_SAFE_NO_PAD.encode(id_a.ed_pub());
    let expected_ml = URL_SAFE_NO_PAD.encode(id_a.mldsa_pub());
    assert!(HybridIdentity::from_key_seeds(&[0u8; 32], &ml_seed).is_err());

    let reject = Arc::new(Mutex::new(None));
    let (url, server) = start_mock_relay(reject).await;
    let cfg = NamespaceConfig::new("org.example.rs-parity/v1").unwrap();
    let sec = RoomSecret::from_bytes(vec![0x55; 32]).unwrap();

    let mut oa = RoomOptions::new(&url, cfg.clone(), sec.clone());
    oa.identity = Some(id_a);
    let ob = RoomOptions::new(&url, cfg.clone(), sec.clone());
    let oc = RoomOptions::new(&url, cfg, sec);

    let (ra, mut eva) = Room::connect(oa).await.unwrap();
    let (rb, mut evb) = Room::connect(ob).await.unwrap();
    let (rc, mut evc) = Room::connect(oc).await.unwrap();

    let mut seen_a = std::collections::HashSet::new();
    while seen_a.len() < 2 {
        if let RoomEvent::PeerVerified { peer_id, .. } =
            recv_until(&mut eva, |e| matches!(e, RoomEvent::PeerVerified { .. })).await
        {
            seen_a.insert(peer_id);
        }
    }
    let ev_b = recv_until(&mut evb, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == ra.peer_id())).await;
    if let RoomEvent::PeerVerified { public_keys, .. } = ev_b {
        let pks = public_keys.expect("public_keys missing on PeerVerified");
        assert_eq!(pks.ed_pub, expected_ed);
        assert_eq!(pks.mldsa_pub, expected_ml);
    }
    assert_eq!(rb.peer_public_keys(ra.peer_id()).unwrap().ed_pub, expected_ed);
    assert_eq!(rb.peer_identity(ra.peer_id()).unwrap().public_keys.mldsa_pub, expected_ml);
    assert_eq!(ra.peer_transport(rb.peer_id()), Some(PeerTransport::Signaling));

    recv_until(&mut evc, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == ra.peer_id())).await;

    ra.send_json_to(rb.peer_id(), json!({ "secret": "for-bob" })).await.unwrap();
    ra.send_binary_to(rb.peer_id(), b"bob-bin".to_vec()).await.unwrap();

    recv_until(&mut evb, |e| matches!(e, RoomEvent::Message { payload, .. } if payload.get("secret").and_then(Value::as_str) == Some("for-bob"))).await;
    recv_until(&mut evb, |e| matches!(e, RoomEvent::Binary { data, .. } if data == b"bob-bin")).await;

    // Charlie must receive neither unicast message.
    assert!(tokio::time::timeout(Duration::from_millis(200), async {
        while let Some(e) = evc.recv().await {
            if matches!(e, RoomEvent::Message { .. } | RoomEvent::Binary { .. }) {
                return true;
            }
        }
        false
    })
    .await
    .is_err());

    // Unknown peer returns typed PeerNotFound.
    let err = ra.send_json_to("0123456789abcdef0123456789abcdef", json!({})).await.unwrap_err();
    assert!(matches!(err, RoomError::PeerNotFound(_)));

    // Departed peer returns PeerNotFound.
    let charlie_pid = rc.peer_id().to_string();
    rc.close().await;
    recv_until(&mut eva, |e| matches!(e, RoomEvent::PeerLeft { peer_id } if peer_id == &charlie_pid)).await;
    let err2 = ra.send_binary_to(&charlie_pid, b"late".to_vec()).await.unwrap_err();
    assert!(matches!(err2, RoomError::PeerNotFound(_)));

    rb.close().await;
    ra.close().await;
    server.abort();
}

#[tokio::test]
async fn relay_error_fatal_pause_and_wake() {
    let reject = Arc::new(Mutex::new(Some("room-full".to_string())));
    let (url, server) = start_mock_relay(reject.clone()).await;
    let cfg = NamespaceConfig::new("org.example.rs-err/v1").unwrap();
    let sec = RoomSecret::from_bytes(vec![0x77; 32]).unwrap();
    let (room, mut evs) = Room::connect(RoomOptions::new(&url, cfg, sec)).await.unwrap();
    let ev = recv_until(&mut evs, |e| matches!(e, RoomEvent::RelayError { .. })).await;
    if let RoomEvent::RelayError { code, endpoint_index, .. } = ev {
        assert_eq!(code, "room-full");
        assert_eq!(endpoint_index, 0);
    }
    *reject.lock().unwrap() = None;
    room.wake().await.unwrap();
    recv_until(&mut evs, |e| matches!(e, RoomEvent::ConnectionStatus(RoomConnectionStatus::Joined { .. }))).await;
    room.close().await;
    server.abort();
}

#[tokio::test]
async fn wake_cancels_stalled_in_flight_connect() {
    let (relay_url, server) = start_mock_relay(Arc::new(Mutex::new(None))).await;
    let relay_port: u16 = relay_url
        .split(':')
        .nth(2)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let stall = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pump_handles: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_port = fwd_listener.local_addr().unwrap().port();
    let stall_bg = stall.clone();
    let handles_bg = pump_handles.clone();
    let fwd_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut client, _)) = fwd_listener.accept().await {
            if stall_bg.load(std::sync::atomic::Ordering::SeqCst) {
                held.push(client);
                continue;
            }
            let h = tokio::spawn(async move {
                if let Ok(mut upstream) =
                    tokio::net::TcpStream::connect(("127.0.0.1", relay_port)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
            handles_bg.lock().unwrap().push(h);
        }
    });
    let cfg = NamespaceConfig::new("org.example.rs-stall/v1").unwrap();
    let sec = RoomSecret::from_bytes(vec![0x78; 32]).unwrap();
    let (room, mut evs) = Room::connect(RoomOptions::new(
        &format!("ws://127.0.0.1:{fwd_port}/ws"),
        cfg,
        sec,
    ))
    .await
    .unwrap();
    recv_until(&mut evs, |e| {
        matches!(e, RoomEvent::ConnectionStatus(RoomConnectionStatus::Joined { .. }))
    })
    .await;
    stall.store(true, std::sync::atomic::Ordering::SeqCst);
    for h in pump_handles.lock().unwrap().drain(..) {
        h.abort();
    }
    tokio::time::sleep(Duration::from_millis(900)).await;
    stall.store(false, std::sync::atomic::Ordering::SeqCst);
    let t0 = std::time::Instant::now();
    room.wake().await.unwrap();
    recv_until(&mut evs, |e| {
        matches!(e, RoomEvent::ConnectionStatus(RoomConnectionStatus::Joined { .. }))
    })
    .await;
    assert!(t0.elapsed() < Duration::from_millis(2500));
    room.close().await;
    for h in pump_handles.lock().unwrap().drain(..) {
        h.abort();
    }
    fwd_task.abort();
    server.abort();
}

async fn read_http_req(stream: &mut tokio::net::TcpStream) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = vec![0u8; 65_536];
    let mut total = 0usize;
    let hdr_end = loop {
        let n = stream.read(&mut buf[total..]).await.ok()?;
        if n == 0 {
            return None;
        }
        total += n;
        if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..hdr_end]).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut fp = first.split_whitespace();
    let method = fp.next()?.to_string();
    let target = fp.next()?.to_string();
    let mut headers = HashMap::new();
    for ln in lines {
        if let Some((k, v)) = ln.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let cl: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    while total < hdr_end + cl {
        let n = stream.read(&mut buf[total..]).await.ok()?;
        if n == 0 {
            break;
        }
        total += n;
    }
    let body = buf[hdr_end..(hdr_end + cl).min(total)].to_vec();
    Some((method, target, headers, body))
}

#[tokio::test]
async fn mailbox_cursors_replay_shared_origin_token_provider_and_turn() {
    let origin = "https://app.example";
    let mint_count = Arc::new(AtomicUsize::new(0));
    let revoked_tok = Arc::new(Mutex::new(None::<String>));
    let store: Arc<Mutex<HashMap<String, Vec<(u64, Vec<u8>)>>>> = Arc::new(Mutex::new(HashMap::new()));
    let seq_ctr = Arc::new(AtomicUsize::new(100));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mc = mint_count.clone();
    let rt = revoked_tok.clone();
    let st = store.clone();
    let sc = seq_ctr.clone();
    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mc = mc.clone();
            let rt = rt.clone();
            let st = st.clone();
            let sc = sc.clone();
            tokio::spawn(async move {
                let Some((method, target, hdrs, body)) = read_http_req(&mut stream).await else { return; };
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                let (status, resp_body) = if method == "GET" && path == "/mailbox-credentials" {
                    if hdrs.get("origin").map(String::as_str) != Some(origin) {
                        (403, json!({ "error": "bad_origin" }).to_string())
                    } else {
                        let n = mc.fetch_add(1, Ordering::SeqCst) + 1;
                        (200, json!({ "token": format!("tok-{n}"), "ttl": 3600 }).to_string())
                    }
                } else if method == "GET" && path == "/turn-credentials" {
                    if hdrs.get("origin").map(String::as_str) != Some(origin) {
                        (403, json!({ "error": "bad_origin" }).to_string())
                    } else {
                        (200, json!({
                            "urls": ["stun:bad.example:3478", "turns:relay.example:5349"],
                            "username": "u1",
                            "credential": "supersecret",
                            "ttl": 10
                        }).to_string())
                    }
                } else if path.starts_with("/mailbox/v1/rooms/") {
                    let auth = hdrs.get("authorization").map(String::as_str).unwrap_or("");
                    let bad = rt.lock().unwrap().as_ref().is_some_and(|t| auth == format!("Bearer {t}"));
                    if bad {
                        (401, json!({ "error": "expired" }).to_string())
                    } else {
                        let rm = path.split('/').nth(4).unwrap_or("").to_string();
                        if method == "POST" {
                            let s = sc.fetch_add(1, Ordering::SeqCst) as u64;
                            st.lock().unwrap().entry(rm).or_default().push((s, body));
                            (201, json!({ "seq": s.to_string() }).to_string())
                        } else if method == "GET" {
                            let mut after = 0u64;
                            let mut limit = 50usize;
                            for kv in query.split('&') {
                                if let Some((k, v)) = kv.split_once('=') {
                                    if k == "after" { after = v.parse().unwrap_or(0); }
                                    if k == "limit" { limit = v.parse().unwrap_or(50); }
                                }
                            }
                            let g = st.lock().unwrap();
                            let list = g.get(&rm).cloned().unwrap_or_default();
                            if list.is_empty() {
                                (404, json!({ "error": "not_found" }).to_string())
                            } else {
                                let oldest = list.first().unwrap().0.to_string();
                                let filtered: Vec<_> = list.into_iter().filter(|(s, _)| *s > after).collect();
                                let has_more = filtered.len() > limit;
                                let page: Vec<_> = filtered.into_iter().take(limit).map(|(s, b)| {
                                    use base64::Engine as _;
                                    json!({ "seq": s.to_string(), "payload": base64::engine::general_purpose::STANDARD.encode(b) })
                                }).collect();
                                (200, json!({ "oldest_seq": oldest, "has_more": has_more, "messages": page }).to_string())
                            }
                        } else {
                            (404, "{}".to_string())
                        }
                    }
                } else {
                    (404, "{}".to_string())
                };
                let resp = format!("HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}", resp_body.len());
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let base_url = format!("http://{addr}");
    let provider = Arc::new(OpenMintMailboxTokenProvider::new().with_origin(origin));

    // 15 concurrent mints coalesce into 1 HTTP request.
    let futs = (0..15).map(|i| {
        let p = provider.clone();
        let u = base_url.clone();
        async move { p.token(&u, Some(&format!("room-{i}"))).await.unwrap().token }
    });
    let tokens = futures_util::future::join_all(futs).await;
    assert_eq!(mint_count.load(Ordering::SeqCst), 1);
    assert!(tokens.iter().all(|t| t == "tok-1"));

    // Deposit, poll envelopes, export/import cursors, replay w/ gap, and 401 retry.
    let cfg = NamespaceConfig::new("org.example.rs-mbx/v1").unwrap();
    let sec = RoomSecret::from_bytes(vec![0x99; 32]).unwrap();
    let mut c1 = MailboxClient::new_multi(
        vec![MailboxEndpoint::new(&base_url).with_origin(origin).with_token_provider(provider.clone())],
        cfg.clone(),
        sec.clone(),
        MailboxRotation::Static,
    )
    .unwrap();
    c1.deposit_json(&json!({ "n": 1 })).await.unwrap();
    c1.deposit_json(&json!({ "n": 2 })).await.unwrap();
    let envs = c1.poll_messages().await.unwrap();
    assert_eq!(envs.len(), 2);
    assert_eq!(envs[0].bucket, "static");
    assert_eq!(envs[0].seq, "100");
    assert_eq!(envs[1].seq, "101");

    let saved = c1.export_cursors_json().unwrap();
    let mut c2 = MailboxClient::new_multi(
        vec![MailboxEndpoint::new(&base_url).with_origin(origin).with_token_provider(provider.clone())],
        cfg,
        sec,
        MailboxRotation::Static,
    )
    .unwrap()
    .with_cursors_json(&saved)
    .unwrap();
    assert!(c2.poll_messages().await.unwrap().is_empty());

    let page = c2.replay(MailboxReplayOptions { after: Some("10".to_string()), limit: Some(1), ..Default::default() }).await.unwrap();
    assert!(page.gap);
    assert!(page.has_more);
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].seq, "100");

    // Simulate HTTP 401 revocation -> single re-mint succeeds.
    *revoked_tok.lock().unwrap() = Some("tok-1".to_string());
    c2.deposit_json(&json!({ "n": 3 })).await.unwrap();
    assert_eq!(mint_count.load(Ordering::SeqCst), 2);

    // TurnCredentialsProvider filters non-turn URLs and redacts debug output.
    let tp = TurnCredentialsProvider::new(&base_url).with_origin(origin);
    let servers = tp.servers().await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].urls, vec!["turns:relay.example:5349"]);
    assert!(!format!("{:?}", servers[0]).contains("supersecret"));

    srv.abort();
}

#[tokio::test]
async fn cancelled_mint_leader_does_not_wedge_provider() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let provider = Arc::new(ap2p_rs::CustomMailboxTokenProvider::new(move |_url, _room| {
        let calls_c = calls_c.clone();
        async move {
            calls_c.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(120)).await;
            Ok(ap2p_rs::MailboxToken {
                token: "recovered-tok".to_string(),
                expires_at_unix_s: u64::MAX / 2,
                room: None,
            })
        }
    }));

    let p1 = provider.clone();
    let timed_out = tokio::time::timeout(
        Duration::from_millis(20),
        async move { p1.token("http://127.0.0.1:9", None).await },
    )
    .await;
    assert!(timed_out.is_err());

    let p2 = provider.clone();
    let tok = tokio::time::timeout(
        Duration::from_secs(2),
        async move { p2.token("http://127.0.0.1:9", None).await },
    )
    .await
    .expect("provider must not hang after cancelled leader")
    .unwrap();
    assert_eq!(tok.token, "recovered-tok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

struct RetrustRtcEntry {
    closed: Arc<std::sync::atomic::AtomicBool>,
    events: mpsc::UnboundedSender<ap2p_rs::RtcEvent>,
    paired: Mutex<Option<Arc<RetrustRtcEntry>>>,
}

struct RetrustRtcBackend {
    owner: String,
    hub: Arc<Mutex<HashMap<(String, String), Arc<RetrustRtcEntry>>>>,
}

impl ap2p_rs::RtcBackend for RetrustRtcBackend {
    fn create_peer(
        &self,
        peer_id: &str,
        _channel_label: &str,
        _relay_only: bool,
        _ice_restart: bool,
        events: mpsc::UnboundedSender<ap2p_rs::RtcEvent>,
    ) {
        let entry = Arc::new(RetrustRtcEntry {
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            events,
            paired: Mutex::new(None),
        });
        self.hub
            .lock()
            .unwrap()
            .insert((self.owner.clone(), peer_id.to_string()), entry);
    }

    fn create_offer(&self, peer_id: &str) {
        let offer_sdp = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n";
        let entry = self
            .hub
            .lock()
            .unwrap()
            .get(&(self.owner.clone(), peer_id.to_string()))
            .cloned();
        if let Some(entry) = entry {
            if !entry.closed.load(Ordering::SeqCst) {
                let _ = entry.events.send(ap2p_rs::RtcEvent::LocalOffer {
                    peer_id: peer_id.to_string(),
                    sdp: offer_sdp.to_string(),
                });
            }
        }
    }

    fn create_answer(&self, peer_id: &str, _remote_sdp: &str) {
        let ans_sdp = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n";
        let (entry, paired_peer) = {
            let g = self.hub.lock().unwrap();
            let e = g.get(&(self.owner.clone(), peer_id.to_string())).cloned();
            let p = g.get(&(peer_id.to_string(), self.owner.clone())).cloned();
            (e, p)
        };
        let Some(entry) = entry else { return };
        if entry.closed.load(Ordering::SeqCst) {
            return;
        }
        if let Some(ref peer) = paired_peer {
            *entry.paired.lock().unwrap() = Some(peer.clone());
            *peer.paired.lock().unwrap() = Some(entry.clone());
        }
        let _ = entry.events.send(ap2p_rs::RtcEvent::LocalAnswer {
            peer_id: peer_id.to_string(),
            sdp: ans_sdp.to_string(),
        });
        let hub = self.hub.clone();
        let owner = self.owner.clone();
        let remote = peer_id.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if entry.closed.load(Ordering::SeqCst) {
                return;
            }
            let _ = entry.events.send(ap2p_rs::RtcEvent::DcOpen {
                peer_id: remote.clone(),
            });
            if let Some(peer) = paired_peer {
                let still_current = hub
                    .lock()
                    .unwrap()
                    .get(&(remote, owner.clone()))
                    .is_some_and(|cur| Arc::ptr_eq(cur, &peer));
                if still_current && !peer.closed.load(Ordering::SeqCst) {
                    let _ = peer.events.send(ap2p_rs::RtcEvent::DcOpen {
                        peer_id: owner,
                    });
                }
            }
        });
    }

    fn set_remote_answer(&self, _peer_id: &str, _remote_sdp: &str) {}
    fn add_ice_candidate(&self, _: &str, _: Option<&str>, _: Option<&str>, _: Option<u32>) {}
    fn send_text(&self, peer_id: &str, text: &str) {
        let paired = self
            .hub
            .lock()
            .unwrap()
            .get(&(self.owner.clone(), peer_id.to_string()))
            .and_then(|e| e.paired.lock().unwrap().clone());
        if let Some(p) = paired {
            if !p.closed.load(Ordering::SeqCst) {
                let _ = p.events.send(ap2p_rs::RtcEvent::DcText {
                    peer_id: self.owner.clone(),
                    text: text.to_string(),
                });
            }
        }
    }
    fn send_binary(&self, peer_id: &str, data: &[u8]) {
        let paired = self
            .hub
            .lock()
            .unwrap()
            .get(&(self.owner.clone(), peer_id.to_string()))
            .and_then(|e| e.paired.lock().unwrap().clone());
        if let Some(p) = paired {
            if !p.closed.load(Ordering::SeqCst) {
                let _ = p.events.send(ap2p_rs::RtcEvent::DcBinary {
                    peer_id: self.owner.clone(),
                    data: data.to_vec(),
                });
            }
        }
    }

    fn close_peer(&self, peer_id: &str) {
        let entry = {
            let mut g = self.hub.lock().unwrap();
            let Some(entry) = g.get(&(self.owner.clone(), peer_id.to_string())).cloned() else {
                return;
            };
            if entry.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            g.remove(&(self.owner.clone(), peer_id.to_string()));
            entry
        };
        let peer_to_close = entry.paired.lock().unwrap().take();
        if let Some(peer) = peer_to_close {
            if !peer.closed.load(Ordering::SeqCst) {
                let hub = self.hub.clone();
                let owner = self.owner.clone();
                let remote = peer_id.to_string();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let still_current = hub
                        .lock()
                        .unwrap()
                        .get(&(remote, owner.clone()))
                        .is_some_and(|cur| Arc::ptr_eq(cur, &peer));
                    if still_current && !peer.closed.load(Ordering::SeqCst) {
                        let _ = peer.events.send(ap2p_rs::RtcEvent::DcClosed {
                            peer_id: owner,
                        });
                    }
                });
            }
        }
    }
}

#[tokio::test]
async fn direct_trust_withdraw_and_regrant_emits_transport_events_both_roles() {
    let (url, server) = start_mock_relay(Arc::new(Mutex::new(None))).await;
    let cfg = NamespaceConfig::new("org.example.rs-retrust/v1").unwrap();
    for (idx, x_is_offerer) in [true, false].into_iter().enumerate() {
        let sec = RoomSecret::from_bytes(vec![0x77 + idx as u8; 32]).unwrap();
        let (id_x, id_y) = if x_is_offerer {
            ("0000000000000000000000000000001a", "0000000000000000000000000000002b")
        } else {
            ("0000000000000000000000000000002b", "0000000000000000000000000000001a")
        };
        let hub = Arc::new(Mutex::new(HashMap::new()));
        let mut ox = RoomOptions::new(&url, cfg.clone(), sec.clone());
        ox.peer_id = Some(id_x.to_string());
        ox.ip_privacy = ap2p_rs::IpPrivacy::TrustedDirect;
        ox.has_turn_servers = false;
        ox.rtc = Some(Arc::new(RetrustRtcBackend {
            owner: id_x.to_string(),
            hub: hub.clone(),
        }));
        ox.allows_direct = Some(Arc::new(|_, _| true));

        let mut oy = RoomOptions::new(&url, cfg.clone(), sec.clone());
        oy.peer_id = Some(id_y.to_string());
        oy.ip_privacy = ap2p_rs::IpPrivacy::TrustedDirect;
        oy.has_turn_servers = false;
        oy.rtc = Some(Arc::new(RetrustRtcBackend {
            owner: id_y.to_string(),
            hub,
        }));
        oy.allows_direct = Some(Arc::new(|_, _| true));

        let (rx, mut ex) = Room::connect(ox).await.unwrap();
        let (ry, mut ey) = Room::connect(oy).await.unwrap();

        let r1 = tokio::time::timeout(Duration::from_secs(3), recv_until(&mut ex, |e| matches!(e, RoomEvent::PeerTransportChanged { peer_id, transport: PeerTransport::Signaling } if peer_id == id_y))).await;
        assert!(r1.is_ok(), "x_is_offerer={x_is_offerer}: missing X initial signaling");
        let r2 = tokio::time::timeout(Duration::from_secs(3), recv_until(&mut ex, |e| matches!(e, RoomEvent::PeerTransportChanged { peer_id, transport: PeerTransport::DirectRtc } if peer_id == id_y))).await;
        assert!(r2.is_ok(), "x_is_offerer={x_is_offerer}: missing X initial direct_rtc");
        let r3 = tokio::time::timeout(Duration::from_secs(3), recv_until(&mut ey, |e| matches!(e, RoomEvent::PeerTransportChanged { peer_id, transport: PeerTransport::Signaling } if peer_id == id_x))).await;
        assert!(r3.is_ok(), "x_is_offerer={x_is_offerer}: missing Y initial signaling");
        let r4 = tokio::time::timeout(Duration::from_secs(3), recv_until(&mut ey, |e| matches!(e, RoomEvent::PeerTransportChanged { peer_id, transport: PeerTransport::DirectRtc } if peer_id == id_x))).await;
        assert!(r4.is_ok(), "x_is_offerer={x_is_offerer}: missing Y initial direct_rtc");

        let _ = rx.set_peer_direct_trust(id_y, false);
        let r5 = tokio::time::timeout(Duration::from_secs(3), recv_until(&mut ex, |e| matches!(e, RoomEvent::PeerTransportChanged { peer_id, transport: PeerTransport::Signaling } if peer_id == id_y))).await;
        assert!(r5.is_ok(), "x_is_offerer={x_is_offerer}: missing X withdraw signaling");
        let r6 = tokio::time::timeout(Duration::from_secs(3), recv_until(&mut ey, |e| matches!(e, RoomEvent::PeerTransportChanged { peer_id, transport: PeerTransport::Signaling } if peer_id == id_x))).await;
        assert!(r6.is_ok(), "x_is_offerer={x_is_offerer}: missing Y withdraw signaling");

        tokio::time::sleep(Duration::from_millis(700)).await;
        let _ = rx.set_peer_direct_trust(id_y, true);
        let r7 = tokio::time::timeout(Duration::from_secs(3), recv_until(&mut ex, |e| matches!(e, RoomEvent::PeerTransportChanged { peer_id, transport: PeerTransport::DirectRtc } if peer_id == id_y))).await;
        assert!(r7.is_ok(), "x_is_offerer={x_is_offerer}: missing X regrant direct_rtc");
        let r8 = tokio::time::timeout(Duration::from_secs(3), recv_until(&mut ey, |e| matches!(e, RoomEvent::PeerTransportChanged { peer_id, transport: PeerTransport::DirectRtc } if peer_id == id_x))).await;
        assert!(r8.is_ok(), "x_is_offerer={x_is_offerer}: missing Y regrant direct_rtc");

        rx.close().await;
        ry.close().await;
    }
    server.abort();
}

#[tokio::test]
async fn silent_relay_wake_probe_and_fifo_events_and_dskey_rotation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (relay_url, server) = start_mock_relay(Arc::new(Mutex::new(None))).await;
    let target_addr = relay_url
        .trim_start_matches("ws://")
        .trim_end_matches("/ws")
        .to_string();

    // 1) Local TCP forwarder that can silently drop bytes in both directions without closing TCP.
    let blackhole = Arc::new(AtomicBool::new(false));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_port = listener.local_addr().unwrap().port();
    let fwd_url = format!("ws://127.0.0.1:{fwd_port}/ws");
    let bh_srv = blackhole.clone();
    let fwd_sockets: Arc<Mutex<Vec<Arc<tokio::sync::Notify>>>> = Arc::new(Mutex::new(Vec::new()));
    let fwd_sockets_srv = fwd_sockets.clone();
    let fwd_task = tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else { break; };
            let bh = bh_srv.clone();
            let dst_addr = target_addr.clone();
            let cut = Arc::new(tokio::sync::Notify::new());
            fwd_sockets_srv.lock().unwrap().push(cut.clone());
            tokio::spawn(async move {
                let Ok(upstream) = tokio::net::TcpStream::connect(&dst_addr).await else { return; };
                let (mut cr, mut cw) = client.into_split();
                let (mut ur, mut uw) = upstream.into_split();
                let bh1 = bh.clone();
                let c1 = cut.clone();
                let mut t1 = tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        tokio::select! {
                            _ = c1.notified() => break,
                            res = cr.read(&mut buf) => {
                                let Ok(n) = res else { break; };
                                if n == 0 { break; }
                                if bh1.load(Ordering::Acquire) { continue; }
                                if uw.write_all(&buf[..n]).await.is_err() { break; }
                            }
                        }
                    }
                });
                let bh2 = bh.clone();
                let c2 = cut.clone();
                let mut t2 = tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        tokio::select! {
                            _ = c2.notified() => break,
                            res = ur.read(&mut buf) => {
                                let Ok(n) = res else { break; };
                                if n == 0 { break; }
                                if bh2.load(Ordering::Acquire) { continue; }
                                if cw.write_all(&buf[..n]).await.is_err() { break; }
                            }
                        }
                    }
                });
                tokio::select! {
                    _ = &mut t1 => t2.abort(),
                    _ = &mut t2 => t1.abort(),
                }
            });
        }
    });

    let cfg = NamespaceConfig::new("org.example.rs-v014/v1").unwrap();
    let sec = RoomSecret::from_bytes(vec![0x88; 32]).unwrap();
    let mut oa = RoomOptions::new(&fwd_url, cfg.clone(), sec.clone());
    oa.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    oa.wake_probe_timeout = Duration::from_millis(250);
    oa.ping_timeout = Duration::from_millis(500);
    let mut ob = RoomOptions::new(&relay_url, cfg.clone(), sec.clone());
    ob.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    let (ra, mut ea) = Room::connect(oa).await.unwrap();
    let (rb, mut eb) = Room::connect(ob).await.unwrap();
    let b_pid = rb.peer_id().to_string();
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &b_pid)),
    ).await.is_ok());

    // Enter silent blackhole (sockets stay open!).
    // 1a) Passive ping-timeout detection WITHOUT wake() (ping_timeout=500ms => ping_interval=1s).
    blackhole.store(true, Ordering::Release);
    let t_passive = std::time::Instant::now();
    let saw_passive = tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::ConnectionStatus(RoomConnectionStatus::Reconnecting { .. }))),
    ).await;
    assert!(saw_passive.is_ok(), "passive ping watchdog must detect silent blackholed relay");
    assert!(t_passive.elapsed() < Duration::from_secs(3));
    blackhole.store(false, Ordering::Release);
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::ConnectionStatus(RoomConnectionStatus::Joined { .. }))),
    ).await.is_ok());
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &b_pid)),
    ).await.is_ok());

    // 1b) Active wake() probe detects silent blackhole even faster (< 2s).
    blackhole.store(true, Ordering::Release);
    let t0 = std::time::Instant::now();
    ra.wake().await.unwrap();
    let saw_reconn = tokio::time::timeout(
        Duration::from_secs(3),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::ConnectionStatus(RoomConnectionStatus::Reconnecting { .. }))),
    ).await;
    assert!(saw_reconn.is_ok(), "wake() must detect silent blackholed relay");
    assert!(t0.elapsed() < Duration::from_secs(2));

    // Resume forwarding and verify A rejoins and delivers a message to B.
    blackhole.store(false, Ordering::Release);
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::ConnectionStatus(RoomConnectionStatus::Joined { .. }))),
    ).await.is_ok());
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &b_pid)),
    ).await.is_ok());
    ra.send_json_to(&b_pid, json!({ "after": "wake" })).await.unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut eb, |e| matches!(e, RoomEvent::Message { payload, .. } if payload["after"] == "wake")),
    ).await.is_ok());

    ra.close().await;
    rb.close().await;

    // 2) Slow consumer FIFO causal ordering: msg1 & msg2 must precede peerLeft, which precedes visit 2 & msg3.
    let sec2 = RoomSecret::from_bytes(vec![0x89; 32]).unwrap();
    let fixed_b = "000000000000000000000000000000b1";
    let mut oa2 = RoomOptions::new(&relay_url, cfg.clone(), sec2.clone());
    oa2.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    let (ra2, mut ea2) = Room::connect(oa2).await.unwrap();
    let a2_pid = ra2.peer_id().to_string();
    let mut ob = RoomOptions::new(&fwd_url, cfg.clone(), sec2.clone());
    ob.peer_id = Some(fixed_b.to_string());
    ob.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    let (rb_reconn, mut eb_reconn) = Room::connect(ob).await.unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut eb_reconn, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &a2_pid)),
    ).await.is_ok());
    tokio::time::sleep(Duration::from_millis(50)).await;
    rb_reconn.send_json(json!({ "seq": 1 })).unwrap();
    rb_reconn.send_json(json!({ "seq": 2 })).unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    for n in fwd_sockets.lock().unwrap().drain(..) {
        n.notify_waiters();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    rb_reconn.wake().await.unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut eb_reconn, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &a2_pid)),
    ).await.is_ok());
    tokio::time::sleep(Duration::from_millis(50)).await;
    rb_reconn.send_json(json!({ "seq": 3 })).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut seq = Vec::new();
    while let Ok(ev) = ea2.try_recv() {
        match ev {
            RoomEvent::PeerVerified { peer_id, .. } if peer_id == fixed_b => seq.push("V"),
            RoomEvent::PeerLeft { peer_id } if peer_id == fixed_b => seq.push("L"),
            RoomEvent::Message { payload, .. } => match payload["seq"].as_i64() {
                Some(1) => seq.push("M1"),
                Some(2) => seq.push("M2"),
                Some(3) => seq.push("M3"),
                _ => {}
            },
            _ => {}
        }
    }
    assert_eq!(seq, vec!["V", "M1", "M2", "L", "V", "M3"]);
    ra2.close().await;
    rb_reconn.close().await;
    fwd_task.abort();

    // 3) dskey rotation over DataChannel with skey_rotate_frames = 2 delivers 8/8 unicast frames.
    let sec3 = RoomSecret::from_bytes(vec![0x8A; 32]).unwrap();
    let hub = Arc::new(Mutex::new(HashMap::new()));
    let mut oa3 = RoomOptions::new(&relay_url, cfg.clone(), sec3.clone());
    oa3.peer_id = Some("000000000000000000000000000000a3".to_string());
    oa3.ip_privacy = ap2p_rs::IpPrivacy::TrustedDirect;
    oa3.limits.skey_rotate_frames = 2;
    oa3.rtc = Some(Arc::new(RetrustRtcBackend { owner: "000000000000000000000000000000a3".to_string(), hub: hub.clone() }));
    oa3.allows_direct = Some(Arc::new(|_, _| true));
    let mut ob3 = RoomOptions::new(&relay_url, cfg.clone(), sec3.clone());
    ob3.peer_id = Some("000000000000000000000000000000b3".to_string());
    ob3.ip_privacy = ap2p_rs::IpPrivacy::TrustedDirect;
    ob3.limits.skey_rotate_frames = 2;
    ob3.rtc = Some(Arc::new(RetrustRtcBackend { owner: "000000000000000000000000000000b3".to_string(), hub }));
    ob3.allows_direct = Some(Arc::new(|_, _| true));
    let (ra3, mut ea3) = Room::connect(oa3).await.unwrap();
    let (rb3, mut eb3) = Room::connect(ob3).await.unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        recv_until(&mut ea3, |e| matches!(e, RoomEvent::PeerTransportChanged { transport: PeerTransport::DirectRtc, .. })),
    ).await.is_ok());
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        recv_until(&mut eb3, |e| matches!(e, RoomEvent::PeerTransportChanged { transport: PeerTransport::DirectRtc, .. })),
    ).await.is_ok());
    for i in 0..8u8 {
        ra3.send_binary_to("000000000000000000000000000000b3", vec![i; 10]).await.unwrap();
    }
    let mut got = 0usize;
    while got < 8 {
        let ev = tokio::time::timeout(
            Duration::from_secs(3),
            recv_until(&mut eb3, |e| matches!(e, RoomEvent::Binary { .. })),
        ).await;
        if let Ok(RoomEvent::Binary { data, .. }) = ev {
            assert_eq!(data, vec![got as u8; 10]);
            got += 1;
        } else {
            break;
        }
    }
    assert_eq!(got, 8);
    ra3.close().await;
    rb3.close().await;
    server.abort();
}

async fn start_zombie_throttle_fwd(
    target_addr: String,
) -> (
    String,
    Arc<AtomicBool>,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://127.0.0.1:{}/ws", listener.local_addr().unwrap().port());
    let blackhole_first = Arc::new(AtomicBool::new(false));
    let throttle_bps = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let bh = blackhole_first.clone();
    let tb = throttle_bps.clone();
    let task = tokio::spawn(async move {
        let mut conn_id = 0usize;
        loop {
            let Ok((client, _)) = listener.accept().await else { break; };
            conn_id += 1;
            let cid = conn_id;
            let dst = target_addr.clone();
            let bhc = bh.clone();
            let tbc = tb.clone();
            tokio::spawn(async move {
                let Ok(upstream) = tokio::net::TcpStream::connect(&dst).await else { return; };
                let (mut cr, mut cw) = client.into_split();
                let (mut ur, mut uw) = upstream.into_split();
                let bh1 = bhc.clone();
                let tb1 = tbc.clone();
                let mut t1 = tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(n) = cr.read(&mut buf).await else { break; };
                        if n == 0 { break; }
                        if cid == 1 && bh1.load(Ordering::Acquire) { continue; }
                        let bps = tb1.load(Ordering::Acquire);
                        let mut off = 0;
                        while off < n {
                            let step = if bps > 0 { 2048.min(n - off) } else { n - off };
                            if uw.write_all(&buf[off..off + step]).await.is_err() { return; }
                            off += step;
                            if bps > 0 {
                                let us = ((step * 1_000_000) / bps).max(1) as u64;
                                tokio::time::sleep(Duration::from_micros(us)).await;
                            }
                        }
                    }
                });
                let bh2 = bhc.clone();
                let mut t2 = tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(n) = ur.read(&mut buf).await else { break; };
                        if n == 0 { break; }
                        if cid == 1 && bh2.load(Ordering::Acquire) { continue; }
                        if cw.write_all(&buf[..n]).await.is_err() { break; }
                    }
                });
                tokio::select! {
                    _ = &mut t1 => t2.abort(),
                    _ = &mut t2 => t1.abort(),
                }
            });
        }
    });
    (url, blackhole_first, throttle_bps, task)
}

#[tokio::test]
async fn zombie_relay_reconnect_and_slow_active_wake() {
    let (relay_url, server) = start_mock_relay(Arc::new(Mutex::new(None))).await;
    let target_addr = relay_url
        .trim_start_matches("ws://")
        .trim_end_matches("/ws")
        .to_string();
    let cfg = NamespaceConfig::new("org.example.rs-v015/v1").unwrap();

    // A) Zombie-relay silent loss: conn #1 is blackholed WITHOUT closing either TCP half.
    let (z_url, bh_first, _, z_task) = start_zombie_throttle_fwd(target_addr.clone()).await;
    let sec_a = RoomSecret::from_bytes(vec![0x91; 32]).unwrap();
    let fixed_a = "000000000000000000000000000000aa";
    let mut oa = RoomOptions::new(&z_url, cfg.clone(), sec_a.clone());
    oa.peer_id = Some(fixed_a.to_string());
    oa.identity = Some(ap2p_rs::HybridIdentity::from_seed(&[0x31; 32], &cfg));
    oa.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    oa.ping_timeout = Duration::from_secs(10);
    oa.wake_probe_timeout = Duration::from_millis(400);
    let mut ob = RoomOptions::new(&relay_url, cfg.clone(), sec_a.clone());
    ob.identity = Some(ap2p_rs::HybridIdentity::from_seed(&[0x42; 32], &cfg));
    ob.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    let (ra, mut ea) = Room::connect(oa).await.unwrap();
    let (rb, mut eb) = Room::connect(ob).await.unwrap();
    let b_pid = rb.peer_id().to_string();
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &b_pid)),
    ).await.is_ok());
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut eb, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == fixed_a)),
    ).await.is_ok());

    bh_first.store(true, Ordering::Release);
    ra.wake().await.unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        recv_until(&mut eb, |e| matches!(e, RoomEvent::PeerLeft { peer_id } if peer_id == fixed_a)),
    ).await.is_ok(), "B must emit PeerLeft on silent reconnect");
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        recv_until(&mut eb, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == fixed_a)),
    ).await.is_ok(), "B must re-verify A under same peer_id");
    assert!(tokio::time::timeout(
        Duration::from_secs(5),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &b_pid)),
    ).await.is_ok(), "A must re-verify B");
    ra.send_json_to(&b_pid, json!({ "dir": "a->b" })).await.unwrap();
    rb.send_json_to(fixed_a, json!({ "dir": "b->a" })).await.unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut eb, |e| matches!(e, RoomEvent::Message { payload, .. } if payload["dir"] == "a->b")),
    ).await.is_ok());
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::Message { payload, .. } if payload["dir"] == "b->a")),
    ).await.is_ok());
    ra.close().await;
    rb.close().await;
    z_task.abort();

    // B) Slow active link (~125 KB/s): queueing 20 x 30 KB binary messages + wake() must NOT drop.
    let (s_url, _, throttle_bps, s_task) = start_zombie_throttle_fwd(target_addr).await;
    let sec_b = RoomSecret::from_bytes(vec![0x92; 32]).unwrap();
    let mut soa = RoomOptions::new(&s_url, cfg.clone(), sec_b.clone());
    soa.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    soa.ping_timeout = Duration::from_secs(10);
    soa.wake_probe_timeout = Duration::from_millis(1200);
    let mut sob = RoomOptions::new(&relay_url, cfg.clone(), sec_b.clone());
    sob.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    let (sra, mut sea) = Room::connect(soa).await.unwrap();
    let (srb, mut seb) = Room::connect(sob).await.unwrap();
    let sa_pid = sra.peer_id().to_string();
    let sb_pid = srb.peer_id().to_string();
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut sea, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &sb_pid)),
    ).await.is_ok());
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut seb, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &sa_pid)),
    ).await.is_ok());

    throttle_bps.store(125_000, Ordering::Release);
    let dropped = Arc::new(AtomicBool::new(false));
    let dr_flag = dropped.clone();
    let watch = tokio::spawn(async move {
        while let Some(ev) = sea.recv().await {
            if matches!(ev, RoomEvent::ConnectionStatus(RoomConnectionStatus::Reconnecting { .. })) {
                dr_flag.store(true, Ordering::Release);
            }
        }
    });
    for i in 0u8..20 {
        sra.send_binary_to(&sb_pid, vec![i; 30_000]).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    sra.wake().await.unwrap();
    let mut seen = std::collections::HashSet::new();
    let dl = tokio::time::Instant::now() + Duration::from_secs(20);
    while seen.len() < 20 && tokio::time::Instant::now() < dl {
        if let Ok(Some(RoomEvent::Binary { data, .. })) = tokio::time::timeout(Duration::from_secs(2), seb.recv()).await {
            if data.len() == 30_000 {
                seen.insert(data[0]);
            }
        }
    }
    watch.abort();
    assert!(!dropped.load(Ordering::Acquire), "wake() must NOT drop an active slow socket");
    assert_eq!(seen.len(), 20, "all 20/20 30KB binary messages must arrive");
    sra.close().await;
    srb.close().await;
    s_task.abort();
    server.abort();
}

#[tokio::test]
async fn rate_limited_ping_drop_recovers_and_preserves_wake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_url = format!("ws://{addr}/ws");
    let rooms: Arc<Mutex<HashMap<String, HashMap<String, mpsc::UnboundedSender<Message>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let target_pid = Arc::new(Mutex::new(String::new()));
    let rl_once = Arc::new(AtomicBool::new(false));
    let rl_drops = Arc::new(AtomicUsize::new(0));

    let rooms_srv = rooms.clone();
    let target_srv = target_pid.clone();
    let rl_once_srv = rl_once.clone();
    let rl_drops_srv = rl_drops.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rooms = rooms_srv.clone();
            let target_pid = target_srv.clone();
            let rl_once = rl_once_srv.clone();
            let rl_drops = rl_drops_srv.clone();
            tokio::spawn(async move {
                let ws = match accept_async(stream).await {
                    Ok(w) => w,
                    Err(_) => return,
                };
                let (mut sink, mut stream) = ws.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
                let writer = tokio::spawn(async move {
                    while let Some(m) = rx.recv().await {
                        if sink.send(m).await.is_err() {
                            break;
                        }
                    }
                });
                let mut joined: Option<(String, String)> = None;
                while let Some(Ok(msg)) = stream.next().await {
                    let Message::Text(text) = msg else { continue };
                    let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
                    match v.get("t").and_then(Value::as_str).unwrap_or("") {
                        "join" => {
                            let rm = v.get("room").and_then(Value::as_str).unwrap_or("").to_string();
                            let pr = v.get("peer").and_then(Value::as_str).unwrap_or("").to_string();
                            let mut rs = rooms.lock().unwrap();
                            let entry = rs.entry(rm.clone()).or_default();
                            let existing: Vec<String> = entry.keys().cloned().collect();
                            for o in entry.values() {
                                let _ = o.send(Message::Text(json!({ "t": "peer-joined", "peer": pr }).to_string()));
                            }
                            entry.insert(pr.clone(), tx.clone());
                            joined = Some((rm, pr));
                            let _ = tx.send(Message::Text(json!({ "t": "peers", "peers": existing }).to_string()));
                        }
                        "signal" => {
                            if let Some((rm, pr)) = &joined {
                                let is_t = pr == &*target_pid.lock().unwrap();
                                if is_t && rl_once.compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                                    rl_drops.store(3, Ordering::Release);
                                    let _ = tx.send(Message::Text(json!({ "t": "error", "code": "rate-limited" }).to_string()));
                                    continue;
                                }
                                if is_t && rl_drops.load(Ordering::Acquire) > 0 {
                                    continue;
                                }
                                let to = v.get("to").and_then(Value::as_str).unwrap_or("");
                                if let Some(dest) = rooms.lock().unwrap().get(rm).and_then(|m| m.get(to)).cloned() {
                                    let _ = dest.send(Message::Text(json!({
                                        "t": "signal", "from": pr, "payload": v.get("payload").cloned().unwrap_or(Value::Null),
                                    }).to_string()));
                                }
                            }
                        }
                        "ping" => {
                            let is_t = joined.as_ref().is_some_and(|(_, pr)| pr == &*target_pid.lock().unwrap());
                            if is_t {
                                let cur = rl_drops.load(Ordering::Acquire);
                                if cur > 0 {
                                    rl_drops.store(cur - 1, Ordering::Release);
                                    continue;
                                }
                            }
                            let _ = tx.send(Message::Text(r#"{"t":"pong"}"#.to_string()));
                        }
                        "leave" => break,
                        _ => {}
                    }
                }
                if let Some((rm, pr)) = joined {
                    let mut rs = rooms.lock().unwrap();
                    if let Some(m) = rs.get_mut(&rm) {
                        m.remove(&pr);
                        for o in m.values() {
                            let _ = o.send(Message::Text(json!({ "t": "peer-left", "peer": pr }).to_string()));
                        }
                    }
                }
                writer.abort();
            });
        }
    });

    let cfg = NamespaceConfig::new("ap2p-rl-rs-test/v1").unwrap();
    let sec = RoomSecret::from_bytes(vec![0x95; 32]).unwrap();
    let mut oa = RoomOptions::new(&relay_url, cfg.clone(), sec.clone());
    oa.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    oa.ping_timeout = Duration::from_secs(10);
    oa.wake_probe_timeout = Duration::from_millis(1500);
    let mut ob = RoomOptions::new(&relay_url, cfg.clone(), sec.clone());
    ob.ip_privacy = ap2p_rs::IpPrivacy::WsOnly;
    let (ra, mut ea) = Room::connect(oa).await.unwrap();
    let (rb, mut eb) = Room::connect(ob).await.unwrap();
    let a_pid = ra.peer_id().to_string();
    let b_pid = rb.peer_id().to_string();
    *target_pid.lock().unwrap() = a_pid.clone();

    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut ea, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &b_pid)),
    ).await.is_ok());
    assert!(tokio::time::timeout(
        Duration::from_secs(4),
        recv_until(&mut eb, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == &a_pid)),
    ).await.is_ok());

    let dropped = Arc::new(AtomicBool::new(false));
    let dr_flag = dropped.clone();
    let watch = tokio::spawn(async move {
        while let Some(ev) = ea.recv().await {
            if matches!(ev, RoomEvent::ConnectionStatus(RoomConnectionStatus::Reconnecting { .. })) {
                dr_flag.store(true, Ordering::Release);
            }
        }
    });
    ra.send_binary_to(&b_pid, vec![99u8]).await.unwrap();
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        recv_until(&mut eb, |e| matches!(e, RoomEvent::Binary { data, .. } if data == &[99u8])),
    ).await.is_ok());
    rl_once.store(true, Ordering::Release);
    for i in 0u8..5 {
        ra.send_binary_to(&b_pid, vec![i; 20_000]).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    rl_drops.store(0, Ordering::Release);
    ra.wake().await.unwrap();
    for i in 5u8..12 {
        ra.send_binary_to(&b_pid, vec![i; 20_000]).await.unwrap();
    }
    let mut got = std::collections::HashSet::new();
    let dl = tokio::time::Instant::now() + Duration::from_secs(5);
    while got.len() < 7 && tokio::time::Instant::now() < dl {
        if let Ok(Some(RoomEvent::Binary { data, .. })) = tokio::time::timeout(Duration::from_millis(500), eb.recv()).await {
            if data.len() == 20_000 {
                got.insert(data[0]);
            }
        }
    }
    watch.abort();
    assert!(!dropped.load(Ordering::Acquire), "wake() must NOT tear down socket after rate-limited ping drops");
    assert!(got.len() >= 7, "expected post-recovery throughput (got {})", got.len());
    ra.close().await;
    rb.close().await;
    server.abort();
}
