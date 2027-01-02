use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ap2p_rs::{
    decode_sframe_header, encode_sframe_header, format_u64_hex, make_sframe_kid, split_sframe_kid,
    FrameDecryptor, FrameEncryptor, HybridIdentity, IpPrivacy, NamespaceConfig, OsRng, Room,
    RoomOptions, RoomSecret,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn start_relay() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peers: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<String>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let peers = peers.clone();
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut sink, mut stream) = ws.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                let writer = tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if sink.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                });
                let mut my_id = String::new();
                while let Some(Ok(Message::Text(text))) = stream.next().await {
                    let Ok(v) = serde_json::from_str::<Value>(&text) else {
                        continue;
                    };
                    match v.get("t").and_then(Value::as_str) {
                        Some("join") => {
                            my_id = v["peer"].as_str().unwrap_or("").to_string();
                            let existing: Vec<String> = {
                                let g = peers.lock().unwrap();
                                let list = g.keys().cloned().collect();
                                for other in g.values() {
                                    let _ = other.send(
                                        json!({ "t": "peer-joined", "peer": my_id }).to_string(),
                                    );
                                }
                                list
                            };
                            let _ = tx.send(json!({ "t": "peers", "peers": existing }).to_string());
                            peers.lock().unwrap().insert(my_id.clone(), tx.clone());
                        }
                        Some("signal") => {
                            if let Some(to) = v.get("to").and_then(Value::as_str) {
                                if let Some(target) = peers.lock().unwrap().get(to).cloned() {
                                    let _ = target.send(
                                        json!({ "t": "signal", "from": my_id, "payload": v["payload"] })
                                            .to_string(),
                                    );
                                }
                            }
                        }
                        Some("leave") => break,
                        _ => {}
                    }
                }
                if !my_id.is_empty() {
                    peers.lock().unwrap().remove(&my_id);
                }
                writer.abort();
            });
        }
    });
    format!("ws://127.0.0.1:{}/ws", addr.port())
}

#[tokio::test]
async fn sframe_vectors_and_room_media_encryptor_decryptor() {
    let raw = std::fs::read_to_string("../../spec/vectors/sframe-media.json").unwrap();
    let v: Value = serde_json::from_str(&raw).unwrap();
    let epoch_hex = v["epoch_hex"].as_str().unwrap();
    let epoch: [u8; 4] = (0..4)
        .map(|i| u8::from_str_radix(&epoch_hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let kid = make_sframe_kid(epoch, 2, 7).unwrap();
    assert_eq!(split_sframe_kid(kid), (epoch, 2, 7));
    assert_eq!(
        format_u64_hex(kid).len(),
        16
    );
    let hdr = encode_sframe_header(kid, 0x01_00_00_00);
    assert_eq!(
        hdr.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        v["header_large_hex"].as_str().unwrap()
    );
    assert_eq!(decode_sframe_header(&hdr).unwrap().kid, kid);

    let url = start_relay().await;
    let cfg = NamespaceConfig::new("rs-media/v1").unwrap();
    let mut rng = OsRng;
    let mut sraw = [0u8; 32];
    ap2p_rs::EntropySource::fill_bytes(&mut rng, &mut sraw);
    let secret = RoomSecret::from_bytes(sraw.to_vec()).unwrap();
    let id_a = HybridIdentity::generate(&mut rng, &cfg);
    let id_b = HybridIdentity::generate(&mut rng, &cfg);

    let (ra, _ea) = Room::connect(RoomOptions {
        ws_url: url.clone(),
        endpoints: vec![],
        host_header: None,
        origin_header: None,
        cfg: cfg.clone(),
        secret: secret.clone(),
        peer_id: None,
        identity: Some(id_a),
        ip_privacy: IpPrivacy::TrustedDirect,
        has_turn_servers: false,
        limits: Default::default(),
        proxy: None,
        allow_proxy_with_rtc: false,
        rtc: None,
        allows_direct: None,
        revocations: None,
        pinned_roots: vec![],
        auto_reconnect: true,
        max_reconnect_delay: std::time::Duration::from_secs(30),
        ping_timeout: std::time::Duration::from_secs(12),
        wake_probe_timeout: std::time::Duration::from_millis(3_500),
    })
    .await
    .unwrap();
    let (rb, _eb) = Room::connect(RoomOptions {
        ws_url: url,
        endpoints: vec![],
        host_header: None,
        origin_header: None,
        cfg,
        secret,
        peer_id: None,
        identity: Some(id_b),
        ip_privacy: IpPrivacy::TrustedDirect,
        has_turn_servers: false,
        limits: Default::default(),
        proxy: None,
        allow_proxy_with_rtc: false,
        rtc: None,
        allows_direct: None,
        revocations: None,
        pinned_roots: vec![],
        auto_reconnect: true,
        max_reconnect_delay: std::time::Duration::from_secs(30),
        ping_timeout: std::time::Duration::from_secs(12),
        wake_probe_timeout: std::time::Duration::from_millis(3_500),
    })
    .await
    .unwrap();

    let pa = ra.peer_id().to_string();
    let pb = rb.peer_id().to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if ra.verified_peers().contains(&pb) && rb.verified_peers().contains(&pa) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "peer verify timeout");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert!(!ra.peer_media_rtc_policy(&pb).await.unwrap().allowed);
    ra.enable_media(true).await.unwrap();
    rb.enable_media(true).await.unwrap();
    assert!(ra.media_enabled().await.unwrap());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let a_in_b = loop {
        if let Some(k) = rb.inbound_media_key(&pa).await.unwrap() {
            break k;
        }
        assert!(tokio::time::Instant::now() < deadline, "media key timeout");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let a_out = ra.outbound_media_key().await.unwrap();
    assert_eq!(
        ra.peer_safety_number(&pb).await.unwrap(),
        rb.peer_safety_number(&pa).await.unwrap()
    );
    assert_eq!(
        ra.media_safety_number().await.unwrap(),
        rb.media_safety_number().await.unwrap()
    );

    let enc = FrameEncryptor::new(&a_out, 0).unwrap();
    let dec = FrameDecryptor::new(&pa).unwrap();
    assert!(dec.install_epoch(&a_in_b, now_ms(), false).unwrap());
    let ct = enc.encrypt(b"native-opus-frame", b"meta", 0).unwrap();
    assert_eq!(
        dec.decrypt(now_ms(), &ct, b"meta", 0).as_deref(),
        Some(&b"native-opus-frame"[..])
    );
    assert!(dec.decrypt(now_ms(), &ct, b"meta", 0).is_none());

    ra.close().await;
    rb.close().await;
}
