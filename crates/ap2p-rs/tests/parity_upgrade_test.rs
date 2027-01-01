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
