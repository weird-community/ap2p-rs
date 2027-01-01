use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ap2p_rs::crdt::{
    decode_ap2c_frame, encode_ap2c_frame, is_ap2c_frame, Ap2cEngine, Ap2cFrame, Ap2cKind, CrdtSync,
    CrdtSyncOptions, LwwMapCrdt, MemoryBlobStore,
};
use ap2p_rs::{
    EntropySource, IpPrivacy, MailboxClient, MailboxRotation, NamespaceConfig, Room, RoomEvent,
    RoomOptions, RoomSecret,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_secret() -> RoomSecret {
    let mut b = vec![0u8; 32];
    ap2p_rs::OsRng.fill_bytes(&mut b);
    RoomSecret::from_bytes(b).unwrap()
}

async fn start_relay() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rooms: Arc<Mutex<HashMap<String, HashMap<String, mpsc::UnboundedSender<String>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rooms = rooms.clone();
            tokio::spawn(async move {
                let Ok(ws) = accept_async(stream).await else {
                    return;
                };
                let (mut sink, mut stream) = ws.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if sink.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                });
                let mut cur_room: Option<String> = None;
                let mut cur_peer: Option<String> = None;
                while let Some(Ok(Message::Text(text))) = stream.next().await {
                    let Ok(v) = serde_json::from_str::<Value>(&text) else {
                        continue;
                    };
                    match v.get("t").and_then(Value::as_str) {
                        Some("join") => {
                            let rid = v["room"].as_str().unwrap_or("").to_string();
                            let pid = v["peer"].as_str().unwrap_or("").to_string();
                            let mut g = rooms.lock().unwrap();
                            let entry = g.entry(rid.clone()).or_default();
                            let existing: Vec<String> = entry.keys().cloned().collect();
                            let _ = tx.send(json!({ "t": "peers", "peers": existing }).to_string());
                            for peer_tx in entry.values() {
                                let _ = peer_tx
                                    .send(json!({ "t": "peer-joined", "peer": pid }).to_string());
                            }
                            entry.insert(pid.clone(), tx.clone());
                            cur_room = Some(rid);
                            cur_peer = Some(pid);
                        }
                        Some("signal") => {
                            if let (Some(ref rid), Some(ref pid)) = (&cur_room, &cur_peer) {
                                let to = v["to"].as_str().unwrap_or("");
                                if let Some(target) =
                                    rooms.lock().unwrap().get(rid).and_then(|m| m.get(to)).cloned()
                                {
                                    let _ = target.send(
                                        json!({
                                            "t": "signal",
                                            "from": pid,
                                            "payload": v["payload"],
                                        })
                                        .to_string(),
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if let (Some(rid), Some(pid)) = (cur_room, cur_peer) {
                    if let Some(m) = rooms.lock().unwrap().get_mut(&rid) {
                        m.remove(&pid);
                        for peer_tx in m.values() {
                            let _ =
                                peer_tx.send(json!({ "t": "peer-left", "peer": pid }).to_string());
                        }
                    }
                }
            });
        }
    });

    format!("ws://127.0.0.1:{}/ws", addr.port())
}

async fn start_mailbox() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store: Arc<Mutex<HashMap<String, Vec<(u64, String)>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let next_seq = Arc::new(Mutex::new(1u64));

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let store = store.clone();
            let next_seq = next_seq.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = &buf[header_end..header_end + content_len];

                let (status, resp_body) = if target == "/mailbox-credentials" {
                    ("200 OK", json!({ "token": "t", "ttl": 3600 }).to_string())
                } else if let Some(rest) = target.strip_prefix("/mailbox/v1/rooms/") {
                    let (rid_part, query) = rest.split_once('?').unwrap_or((rest, ""));
                    let rid = rid_part.strip_suffix("/messages").unwrap_or("").to_string();
                    if method == "POST" {
                        let seq = {
                            let mut s = next_seq.lock().unwrap();
                            let v = *s;
                            *s += 1;
                            v
                        };
                        store
                            .lock()
                            .unwrap()
                            .entry(rid)
                            .or_default()
                            .push((seq, STANDARD.encode(body)));
                        (
                            "201 Created",
                            json!({ "seq": seq.to_string(), "deduped": false }).to_string(),
                        )
                    } else {
                        let after: u64 = query
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("after="))
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let all = store.lock().unwrap().get(&rid).cloned().unwrap_or_default();
                        let oldest = all.first().map(|(s, _)| s.to_string()).unwrap_or_else(|| "0".into());
                        let latest = all.last().map(|(s, _)| s.to_string()).unwrap_or_else(|| "0".into());
                        let msgs: Vec<Value> = all
                            .into_iter()
                            .filter(|(s, _)| *s > after)
                            .map(|(s, p)| json!({ "seq": s.to_string(), "payload": p }))
                            .collect();
                        (
                            "200 OK",
                            json!({
                                "messages": msgs,
                                "has_more": false,
                                "oldest_seq": oldest,
                                "latest_seq": latest,
                            })
                            .to_string(),
                        )
                    }
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    format!("http://127.0.0.1:{}", addr.port())
}

#[test]
fn ap2c_v1_golden_vector_and_validation() {
    let golden = "41503243010102010005646f632d3100112233445566778899aabbccddeeffdeadbeef";
    let encoded = encode_ap2c_frame(&Ap2cFrame {
        engine: Ap2cEngine::Yjs,
        kind: Ap2cKind::SyncStep2,
        doc_id: "doc-1".to_string(),
        target_peer: Some("00112233445566778899aabbccddeeff".to_string()),
        body: vec![0xde, 0xad, 0xbe, 0xef],
    })
    .unwrap();
    assert_eq!(hex_str(&encoded), golden);
    assert!(is_ap2c_frame(&encoded));
    assert!(!is_ap2c_frame(&[1, 2, 3, 4]));

    let decoded = decode_ap2c_frame(&encoded).unwrap();
    assert_eq!(decoded.engine, Ap2cEngine::Yjs);
    assert_eq!(decoded.kind, Ap2cKind::SyncStep2);
    assert_eq!(decoded.doc_id, "doc-1");
    assert_eq!(
        decoded.target_peer.as_deref(),
        Some("00112233445566778899aabbccddeeff")
    );
    assert_eq!(decoded.body, vec![0xde, 0xad, 0xbe, 0xef]);

    let mut bad = encoded.clone();
    bad[4] = 2;
    assert!(decode_ap2c_frame(&bad).is_none());
    assert!(decode_ap2c_frame(&encoded[..14]).is_none());
}

#[tokio::test]
async fn lww_map_live_sync_awareness_and_user_binary_passthrough() {
    let ws_url = start_relay().await;
    let cfg = NamespaceConfig::new("org.example.rs-crdt/v1").unwrap();
    let secret = random_secret();

    let mut o1 = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    o1.ip_privacy = IpPrivacy::WsOnly;
    let mut o2 = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    o2.ip_privacy = IpPrivacy::WsOnly;

    let (r1, rx1) = Room::connect(o1).await.unwrap();
    let (r2, rx2) = Room::connect(o2).await.unwrap();
    let r1 = Arc::new(r1);
    let r2 = Arc::new(r2);

    let s1 = CrdtSync::new(
        LwwMapCrdt::new(r1.peer_id()),
        Some(r1.clone()),
        None,
        CrdtSyncOptions::new("map-1"),
    );
    let s2 = CrdtSync::new(
        LwwMapCrdt::new(r2.peer_id()),
        Some(r2.clone()),
        None,
        CrdtSyncOptions::new("map-1"),
    );
    let _fwd1 = s1.attach_room_events(rx1);
    let mut fwd2 = s2.attach_room_events(rx2);

    for _ in 0..100 {
        if r1.verified_peers().len() == 1 && r2.verified_peers().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(r1.verified_peers().len(), 1);

    let u1 = {
        let mut tmp = LwwMapCrdt::new(r1.peer_id());
        tmp.set("from_r1", json!("hello"))
    };
    s1.record_local_update(u1).unwrap();
    s1.set_awareness(&json!({ "cursor": 9 })).unwrap();
    r1.send_binary(vec![7, 8, 9]).unwrap();

    let mut saw_user_bin = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(50), fwd2.recv()).await
        {
            if let RoomEvent::Binary { data, .. } = ev {
                if !is_ap2c_frame(&data) {
                    assert_eq!(data, vec![7, 8, 9]);
                    saw_user_bin = true;
                }
            }
        }
        if saw_user_bin
            && s2.with_doc(|d| d.get("from_r1") == Some(&json!("hello")))
            && s2.remote_awareness().get(r1.peer_id()) == Some(&json!({ "cursor": 9 }))
        {
            break;
        }
    }
    assert!(saw_user_bin);
    assert_eq!(s2.with_doc(|d| d.get("from_r1").cloned()), Some(json!("hello")));
    assert_eq!(
        s2.remote_awareness().get(r1.peer_id()).cloned(),
        Some(json!({ "cursor": 9 }))
    );
}

#[tokio::test]
async fn lww_map_offline_mailbox_blob_offload_and_segmented_fallback() {
    let mbx_url = start_mailbox().await;
    let cfg = NamespaceConfig::new("org.example.rs-crdt-mbx/v1").unwrap();

    // 1) >64 KiB blob offload (0x13)
    let sec1 = random_secret();
    let blob_store = Arc::new(MemoryBlobStore::new());
    let mut o1 = CrdtSyncOptions::new("big-blob");
    o1.blob_store = Some(blob_store.clone());
    let mut o2 = CrdtSyncOptions::new("big-blob");
    o2.blob_store = Some(blob_store.clone());

    let mut d1 = LwwMapCrdt::new("a");
    let big_val = "Q".repeat(70_000);
    let upd = d1.set("big", json!(big_val));
    let s1 = CrdtSync::new(
        d1,
        None,
        Some(MailboxClient::new(
            &mbx_url,
            cfg.clone(),
            sec1.clone(),
            MailboxRotation::default(),
            None,
        )),
        o1,
    );
    let s2 = CrdtSync::new(
        LwwMapCrdt::new("b"),
        None,
        Some(MailboxClient::new(
            &mbx_url,
            cfg.clone(),
            sec1,
            MailboxRotation::default(),
            None,
        )),
        o2,
    );
    s1.record_local_update(upd).unwrap();
    s1.flush_mailbox().await.unwrap();
    assert_eq!(s2.sync_mailbox().await.unwrap(), 1);
    assert_eq!(
        s2.with_doc(|d| d.get("big").and_then(Value::as_str).map(|s| s.len())),
        Some(70_000)
    );

    // 2) Segmented fallback (0x12, no blob_store)
    let sec2 = random_secret();
    let mut so1 = CrdtSyncOptions::new("big-seg");
    so1.max_inline_bytes = 40_000;
    let mut so2 = CrdtSyncOptions::new("big-seg");
    so2.max_inline_bytes = 40_000;
    let mut writer2 = LwwMapCrdt::new("a");
    let upd2 = writer2.set("seg", json!("W".repeat(75_000)));
    let p1 = CrdtSync::new(
        writer2,
        None,
        Some(MailboxClient::new(
            &mbx_url,
            cfg.clone(),
            sec2.clone(),
            MailboxRotation::default(),
            None,
        )),
        so1,
    );
    let p2 = CrdtSync::new(
        LwwMapCrdt::new("b"),
        None,
        Some(MailboxClient::new(
            &mbx_url,
            cfg,
            sec2,
            MailboxRotation::default(),
            None,
        )),
        so2,
    );
    p1.record_local_update(upd2).unwrap();
    p1.flush_mailbox().await.unwrap();
    assert_eq!(p2.sync_mailbox().await.unwrap(), 1);
    assert_eq!(
        p2.with_doc(|d| d.get("seg").and_then(Value::as_str).map(|s| s.len())),
        Some(75_000)
    );
}

#[tokio::test]
async fn record_local_update_compaction_and_input_validation() {
    use ap2p_rs::crdt::CrdtDocument;

    // 1) Compaction via flush_mailbox() retains updates applied through record_local_update().
    let mbx_url = start_mailbox().await;
    let cfg = NamespaceConfig::new("org.example.rs-crdt-reg/v1").unwrap();
    let sec = random_secret();
    let s1 = CrdtSync::new(
        LwwMapCrdt::new("a"),
        None,
        Some(MailboxClient::new(
            &mbx_url,
            cfg.clone(),
            sec.clone(),
            MailboxRotation::default(),
            None,
        )),
        CrdtSyncOptions::new("local-compact"),
    );
    let s2 = CrdtSync::new(
        LwwMapCrdt::new("b"),
        None,
        Some(MailboxClient::new(
            &mbx_url,
            cfg.clone(),
            sec.clone(),
            MailboxRotation::default(),
            None,
        )),
        CrdtSyncOptions::new("local-compact"),
    );
    let mut writer = LwwMapCrdt::new("a");
    let u1 = writer.set("k1", json!("v1"));
    let u2 = writer.set("k2", json!("v2"));
    s1.record_local_update(u1).unwrap();
    s1.record_local_update(u2).unwrap();
    s1.flush_mailbox().await.unwrap();
    assert_eq!(s2.sync_mailbox().await.unwrap(), 1);
    assert_eq!(s2.with_doc(|d| d.get("k1").cloned()), Some(json!("v1")));
    assert_eq!(s2.with_doc(|d| d.get("k2").cloned()), Some(json!("v2")));

    // 2) LwwMapCrdt rejects u64::MAX timestamp and non-ASCII actor poisoning.
    let mut doc = LwwMapCrdt::new("honest");
    let poison_ts = json!({
        "k": { "ts": u64::MAX, "actor": "z", "value": "bad" }
    });
    assert!(doc.apply_update(&serde_json::to_vec(&poison_ts).unwrap()).is_ok());
    assert!(doc.get("k").is_none());
    let poison_actor = json!({
        "k": { "ts": 1000, "actor": "\u{ffff}", "value": "bad" }
    });
    assert!(doc.apply_update(&serde_json::to_vec(&poison_actor).unwrap()).is_ok());
    assert!(doc.get("k").is_none());
    let valid = doc.set("k", json!("good"));
    assert_eq!(doc.get("k"), Some(&json!("good")));
    let mut peer = LwwMapCrdt::new("peer");
    peer.apply_update(&valid).unwrap();
    assert_eq!(peer.get("k"), Some(&json!("good")));

    // 3) Malformed delta and tampered blob descriptor do not block subsequent valid updates.
    let store = Arc::new(MemoryBlobStore::new());
    let sec2 = random_secret();
    let mut sender = MailboxClient::new(&mbx_url, cfg.clone(), sec2.clone(), MailboxRotation::default(), None);
    let bad_delta = encode_ap2c_frame(&Ap2cFrame {
        engine: Ap2cEngine::Custom,
        kind: Ap2cKind::MailboxDelta,
        doc_id: "resilient".to_string(),
        target_peer: None,
        body: vec![0xff],
    })
    .unwrap();
    sender.deposit_binary(&bad_delta).await.unwrap();
    let bad_desc = json!({
        "v": 1, "cid": "bafk-bad", "key": "k", "size": 10, "merkle_root": "wrong", "chunk_size": 16,
        "url": "http://169.254.169.254/latest/meta-data"
    });
    let bad_ref = encode_ap2c_frame(&Ap2cFrame {
        engine: Ap2cEngine::Custom,
        kind: Ap2cKind::MailboxSnapshotBlobRef,
        doc_id: "resilient".to_string(),
        target_peer: None,
        body: serde_json::to_vec(&bad_desc).unwrap(),
    })
    .unwrap();
    sender.deposit_binary(&bad_ref).await.unwrap();
    let good_upd = {
        let mut w = LwwMapCrdt::new("a");
        w.set("ok", json!(42))
    };
    let good_delta = encode_ap2c_frame(&Ap2cFrame {
        engine: Ap2cEngine::Custom,
        kind: Ap2cKind::MailboxDelta,
        doc_id: "resilient".to_string(),
        target_peer: None,
        body: good_upd,
    })
    .unwrap();
    sender.deposit_binary(&good_delta).await.unwrap();

    let mut opts = CrdtSyncOptions::new("resilient");
    opts.blob_store = Some(store);
    let recv = CrdtSync::new(
        LwwMapCrdt::new("b"),
        None,
        Some(MailboxClient::new(&mbx_url, cfg, sec2, MailboxRotation::default(), None)),
        opts,
    );
    assert_eq!(recv.sync_mailbox().await.unwrap(), 1);
    assert_eq!(recv.with_doc(|d| d.get("ok").cloned()), Some(json!(42)));
}
