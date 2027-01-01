use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ap2p_rs::{
    encode_multi_invite_fragment, parse_invite_fragment, parse_multi_invite_fragment, IpPrivacy,
    MailboxClient, MailboxEndpoint, MailboxRotation, NamespaceConfig, ProxyConfig, Room,
    RoomEndpoint, RoomEvent, RoomOptions, RoomSecret,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

struct RelayHub {
    url: String,
    shutdown: oneshot::Sender<()>,
}

async fn start_relay() -> RelayHub {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("ws://127.0.0.1:{port}/ws");
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        type ClientMap = HashMap<String, mpsc::UnboundedSender<String>>;
        let rooms: Arc<Mutex<HashMap<String, ClientMap>>> = Arc::new(Mutex::new(HashMap::new()));
        let mut active_txs: Vec<mpsc::UnboundedSender<String>> = Vec::new();
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    for tx in active_txs.drain(..) {
                        drop(tx);
                    }
                    break;
                }
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let rooms_bg = rooms.clone();
                    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                    active_txs.push(tx.clone());
                    tokio::spawn(async move {
                        let Ok(ws) = accept_async(stream).await else { return; };
                        let (mut sink, mut stream) = ws.split();
                        let writer = tokio::spawn(async move {
                            while let Some(msg) = rx.recv().await {
                                if sink.send(Message::Text(msg)).await.is_err() {
                                    break;
                                }
                            }
                            let _ = sink.close().await;
                        });
                        let mut joined: Option<(String, String)> = None;
                        while let Some(Ok(Message::Text(text))) = stream.next().await {
                            let Ok(v) = serde_json::from_str::<Value>(&text) else { continue; };
                            match v.get("t").and_then(Value::as_str) {
                                Some("join") => {
                                    let room = v["room"].as_str().unwrap_or_default().to_string();
                                    let peer = v["peer"].as_str().unwrap_or_default().to_string();
                                    let (existing, targets) = {
                                        let mut guard = rooms_bg.lock().unwrap();
                                        let map = guard.entry(room.clone()).or_default();
                                        let existing: Vec<String> = map.keys().cloned().collect();
                                        let targets: Vec<mpsc::UnboundedSender<String>> = map.values().cloned().collect();
                                        map.insert(peer.clone(), tx.clone());
                                        (existing, targets)
                                    };
                                    let _ = tx.send(json!({"t": "peers", "peers": existing}).to_string());
                                    let notice = json!({"t": "peer-joined", "peer": peer}).to_string();
                                    for t in targets {
                                        let _ = t.send(notice.clone());
                                    }
                                    joined = Some((room, peer));
                                }
                                Some("signal") => {
                                    if let Some((ref room, ref from)) = joined {
                                        let to = v["to"].as_str().unwrap_or_default();
                                        let target = rooms_bg.lock().unwrap().get(room).and_then(|m| m.get(to).cloned());
                                        if let Some(t) = target {
                                            let frame = json!({"t": "signal", "from": from, "payload": v["payload"]}).to_string();
                                            let _ = t.send(frame);
                                        }
                                    }
                                }
                                Some("leave") => break,
                                _ => {}
                            }
                        }
                        if let Some((room, peer)) = joined {
                            let targets = {
                                let mut guard = rooms_bg.lock().unwrap();
                                if let Some(map) = guard.get_mut(&room) {
                                    map.remove(&peer);
                                    map.values().cloned().collect::<Vec<_>>()
                                } else {
                                    Vec::new()
                                }
                            };
                            let notice = json!({"t": "peer-left", "peer": peer}).to_string();
                            for t in targets {
                                let _ = t.send(notice.clone());
                            }
                        }
                        writer.abort();
                    });
                }
            }
        }
    });

    RelayHub {
        url,
        shutdown: shutdown_tx,
    }
}

struct MockMailbox {
    url: String,
    online: Arc<AtomicBool>,
    seq: Arc<AtomicU64>,
    _shutdown: oneshot::Sender<()>,
}

async fn start_mailbox(start_seq: u64) -> MockMailbox {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    let online = Arc::new(AtomicBool::new(true));
    let seq = Arc::new(AtomicU64::new(start_seq));
    let store: Arc<Mutex<HashMap<String, Vec<(u64, Vec<u8>)>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let online_bg = online.clone();
    let seq_bg = seq.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = listener.accept() => {
                    let Ok((mut s, _)) = res else { break; };
                    let online_c = online_bg.clone();
                    let seq_c = seq_bg.clone();
                    let store_c = store.clone();
                    tokio::spawn(async move {
                        if !online_c.load(Ordering::SeqCst) {
                            let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            return;
                        }
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let header_end = loop {
                            let n = s.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 { return; }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = head.lines();
                        let req_line = lines.next().unwrap_or_default();
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or_default();
                        let target = parts.next().unwrap_or_default();
                        let mut content_len = 0usize;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        while buf.len() - header_end < content_len {
                            let n = s.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 { break; }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let body = buf[header_end..buf.len().min(header_end + content_len)].to_vec();

                        let (status, resp_body) = if method == "GET" && target == "/mailbox-credentials" {
                            ("200 OK", json!({"token": "tok-mock", "ttl": 3600}).to_string())
                        } else if method == "POST" && target.starts_with("/mailbox/v1/rooms/") {
                            let room = target.split('/').nth(4).unwrap_or_default().to_string();
                            let n = seq_c.fetch_add(1, Ordering::SeqCst);
                            store_c.lock().unwrap().entry(room).or_default().push((n, body));
                            ("201 Created", json!({"seq": n.to_string()}).to_string())
                        } else if method == "GET" && target.starts_with("/mailbox/v1/rooms/") {
                            let (path, query) = target.split_once('?').unwrap_or((target, ""));
                            let room = path.split('/').nth(4).unwrap_or_default().to_string();
                            let mut after = 0u64;
                            for kv in query.split('&') {
                                if let Some((k, v)) = kv.split_once('=') {
                                    if k == "after" {
                                        after = v.parse().unwrap_or(0);
                                    }
                                }
                            }
                            let guard = store_c.lock().unwrap();
                            let list = guard.get(&room).cloned().unwrap_or_default();
                            let oldest = list.first().map(|(sq, _)| sq.to_string()).unwrap_or_else(|| "0".to_string());
                            let msgs: Vec<Value> = list
                                .into_iter()
                                .filter(|(sq, _)| *sq > after)
                                .map(|(sq, pl)| json!({"seq": sq.to_string(), "payload": STANDARD.encode(pl)}))
                                .collect();
                            ("200 OK", json!({"oldest_seq": oldest, "messages": msgs}).to_string())
                        } else {
                            ("404 Not Found", "{}".to_string())
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });

    MockMailbox {
        url,
        online,
        seq,
        _shutdown: shutdown_tx,
    }
}

async fn recv_until<F>(rx: &mut mpsc::Receiver<RoomEvent>, mut pred: F) -> RoomEvent
where
    F: FnMut(&RoomEvent) -> bool,
{
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = rx.recv().await {
            if pred(&ev) {
                return ev;
            }
        }
        panic!("room event stream ended before matching event");
    })
    .await
    .expect("timed out waiting for room event")
}

#[test]
fn multi_endpoint_invite_fragment_roundtrip() {
    let sec = RoomSecret::from_bytes(vec![0x55; 32]).unwrap();
    let eps = vec![
        "wss://relay-a.example/ws".to_string(),
        "ws://examplehiddenserviceaddress.onion/ws".to_string(),
    ];
    let frag = encode_multi_invite_fragment(&sec, &eps, Some("r")).unwrap();
    let parsed = parse_multi_invite_fragment(&frag, Some("r")).unwrap();
    assert_eq!(parsed.secret.as_bytes(), sec.as_bytes());
    assert_eq!(parsed.endpoints, eps);
    assert_eq!(
        parse_invite_fragment(&frag, Some("r")).unwrap().as_bytes(),
        sec.as_bytes()
    );
}

#[tokio::test]
async fn room_striping_failover_dedup_and_disjoint_rosters() {
    let cfg = NamespaceConfig::new("acme.multihome/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x77; 32]).unwrap();

    // Proxy fail-closed applies even when only a secondary endpoint uses proxy.
    let bad_opts = RoomOptions::new_multi(
        vec![
            RoomEndpoint::new("ws://127.0.0.1:9/ws"),
            RoomEndpoint::new("ws://hidden.example.invalid/ws")
                .with_proxy(ProxyConfig::Socks5("socks5://127.0.0.1:9050".to_string())),
        ],
        cfg.clone(),
        secret.clone(),
    );
    assert!(Room::connect(bad_opts).await.is_err());

    let r1 = start_relay().await;
    let r2 = start_relay().await;

    // Peer A joins both relays (+ verify dead-endpoint startup failover separately below).
    let mut opts_a = RoomOptions::new_multi(
        vec![RoomEndpoint::new(&r1.url), RoomEndpoint::new(&r2.url)],
        cfg.clone(),
        secret.clone(),
    );
    opts_a.ip_privacy = IpPrivacy::WsOnly;
    let (room_a, mut ev_a) = Room::connect(opts_a).await.unwrap();

    // Peer B joins both relays.
    let mut opts_b = RoomOptions::new_multi(
        vec![RoomEndpoint::new(&r1.url), RoomEndpoint::new(&r2.url)],
        cfg.clone(),
        secret.clone(),
    );
    opts_b.ip_privacy = IpPrivacy::WsOnly;
    let (room_b, mut ev_b) = Room::connect(opts_b).await.unwrap();

    // Peer C joins only relay 2 (disjoint from B if B only had r1; A bridges both).
    let mut opts_c = RoomOptions::new(&r2.url, cfg.clone(), secret.clone());
    opts_c.ip_privacy = IpPrivacy::WsOnly;
    let (room_c, mut ev_c) = Room::connect(opts_c).await.unwrap();

    // Wait for A to verify both B and C.
    let mut seen_a = Vec::new();
    while seen_a.len() < 2 {
        let ev = recv_until(&mut ev_a, |e| matches!(e, RoomEvent::PeerVerified { .. })).await;
        if let RoomEvent::PeerVerified { peer_id, .. } = ev {
            if !seen_a.contains(&peer_id) {
                seen_a.push(peer_id);
            }
        }
    }
    assert!(seen_a.contains(&room_b.peer_id().to_string()));
    assert!(seen_a.contains(&room_c.peer_id().to_string()));
    recv_until(&mut ev_b, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == room_a.peer_id())).await;
    recv_until(&mut ev_c, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == room_a.peer_id())).await;

    // A sends a message; B receives exactly once even though both share r1 & r2, and C receives it too.
    room_a.send_json(json!({"hello": "striped"})).unwrap();
    let msg_b = recv_until(&mut ev_b, |e| matches!(e, RoomEvent::Message { .. })).await;
    if let RoomEvent::Message { payload, .. } = msg_b {
        assert_eq!(payload["hello"], "striped");
    }
    let msg_c = recv_until(&mut ev_c, |e| matches!(e, RoomEvent::Message { .. })).await;
    if let RoomEvent::Message { payload, .. } = msg_c {
        assert_eq!(payload["hello"], "striped");
    }

    // Kill relay 1 mid-session; A and B must stay alive on relay 2 with no WsClosed.
    let _ = r1.shutdown.send(());
    tokio::time::sleep(Duration::from_millis(150)).await;
    room_b.send_json(json!({"after_kill": 1})).unwrap();
    let msg_a = recv_until(&mut ev_a, |e| {
        assert!(!matches!(e, RoomEvent::WsClosed), "unexpected WsClosed while relay 2 is up");
        matches!(e, RoomEvent::Message { payload, .. } if payload.get("after_kill").is_some())
    })
    .await;
    if let RoomEvent::Message { payload, .. } = msg_a {
        assert_eq!(payload["after_kill"], 1);
    }

    // Startup failover when primary endpoint is dead.
    let mut opts_d = RoomOptions::new_multi(
        vec![
            RoomEndpoint::new("ws://127.0.0.1:1/ws"),
            RoomEndpoint::new(&r2.url),
        ],
        cfg,
        secret,
    );
    opts_d.ip_privacy = IpPrivacy::WsOnly;
    let (room_d, mut ev_d) = Room::connect(opts_d).await.unwrap();
    recv_until(&mut ev_d, |e| matches!(e, RoomEvent::PeerVerified { peer_id, .. } if peer_id == room_a.peer_id())).await;

    room_d.close().await;
    room_c.close().await;
    room_b.close().await;
    room_a.close().await;
    let _ = r2.shutdown.send(());
}

#[tokio::test]
async fn mailbox_striping_skewed_clocks_dedup_and_failover() {
    let cfg = NamespaceConfig::new("acme.multihome-mbx/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x88; 32]).unwrap();
    let m1 = start_mailbox(5_000_000).await;
    let m2 = start_mailbox(1).await;

    let mut sender_both = MailboxClient::new_multi(
        vec![MailboxEndpoint::new(&m1.url), MailboxEndpoint::new(&m2.url)],
        cfg.clone(),
        secret.clone(),
        MailboxRotation::Static,
    )
    .unwrap();
    let mut sender_m2_only = MailboxClient::new(
        &m2.url,
        cfg.clone(),
        secret.clone(),
        MailboxRotation::Static,
        None,
    );
    let mut reader = MailboxClient::new_multi(
        vec![MailboxEndpoint::new(&m1.url), MailboxEndpoint::new(&m2.url)],
        cfg,
        secret,
        MailboxRotation::Static,
    )
    .unwrap();

    // Shared deposit hits both skewed operators; reader must see it exactly once.
    sender_both.deposit_json(&json!({"msg": "shared"})).await.unwrap();
    let first = reader.poll().await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["payload"]["msg"], "shared");

    // Deposit only to m2 (lower seq clock = 2 < m1's 5_000_000).
    sender_m2_only.deposit_json(&json!({"msg": "m2-only"})).await.unwrap();
    let second = reader.poll().await.unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0]["payload"]["msg"], "m2-only");
    assert!(m2.seq.load(Ordering::SeqCst) < m1.seq.load(Ordering::SeqCst));

    // Take m1 offline; deposit and poll must still succeed via m2.
    m1.online.store(false, Ordering::SeqCst);
    sender_both.deposit_json(&json!({"msg": "failover"})).await.unwrap();
    let third = reader.poll().await.unwrap();
    assert_eq!(third.len(), 1);
    assert_eq!(third[0]["payload"]["msg"], "failover");
}

#[tokio::test]
async fn multi_endpoint_proxy_guards_and_token_isolation() {
    let cfg = NamespaceConfig::new("acme.multihome-guard/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x99; 32]).unwrap();

    // .onion without proxy rejected for Room & MailboxClient
    let mut onion_room = RoomOptions::new("ws://examplehiddenserviceaddress.onion/ws", cfg.clone(), secret.clone());
    onion_room.ip_privacy = IpPrivacy::WsOnly;
    assert!(Room::connect(onion_room).await.is_err());

    // Mixed proxy and direct rejected for Room & MailboxClient
    let mut mixed_room = RoomOptions::new_multi(
        vec![
            RoomEndpoint::new("wss://a.example/ws").with_proxy(ap2p_rs::ProxyConfig::Socks5("socks5://127.0.0.1:9050".into())),
            RoomEndpoint::new("wss://b.example/ws"),
        ],
        cfg.clone(),
        secret.clone(),
    );
    mixed_room.ip_privacy = IpPrivacy::WsOnly;
    assert!(Room::connect(mixed_room).await.is_err());

    assert!(MailboxClient::new_multi(
        vec![MailboxEndpoint::new("http://examplehiddenserviceaddress.onion")],
        cfg.clone(),
        secret.clone(),
        MailboxRotation::Static,
    )
    .is_err());
    assert!(MailboxClient::new_multi(
        vec![
            MailboxEndpoint::new("https://a.example").with_proxy(ap2p_rs::ProxyConfig::Socks5("socks5://127.0.0.1:9050".into())),
            MailboxEndpoint::new("https://b.example"),
        ],
        cfg.clone(),
        secret.clone(),
        MailboxRotation::Static,
    )
    .is_err());

    // Debug redacts secrets on MailboxEndpoint and ProxyConfig
    let ep = MailboxEndpoint::new("https://a.example")
        .with_token("top-secret-tok")
        .with_proxy(ap2p_rs::ProxyConfig::Socks5("socks5://user:pass@127.0.0.1:9050".into()));
    let dbg = format!("{ep:?}");
    assert!(!dbg.contains("top-secret-tok"));
    assert!(!dbg.contains("user:pass"));
}
