use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ap2p_rs::{
    http_request, ws_connect, HybridIdentity, IpPrivacy, KeyfileCustody, LoopbackRtcRegistry,
    NamespaceConfig, OsRng, PrivateBundle, ProxyConfig, Room, RoomOptions, RoomSecret,
    SealedStateGuard, Session,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[test]
fn redacted_debug_and_keyfile_custody_anti_rollback() {
    let cfg = NamespaceConfig::new("acme.rs-test/v1")
        .unwrap()
        .with_storage_prefix("acme-rs-store")
        .unwrap();
    let mut rng = OsRng;
    let secret = RoomSecret::from_bytes(vec![0x42; 32]).unwrap();
    assert_eq!(format!("{secret:?}"), "RoomSecret(<redacted>)");
    let id = HybridIdentity::generate(&mut rng, &cfg);
    assert!(format!("{id:?}").contains("<redacted>"));

    let dir = std::env::temp_dir().join(format!("ap2p-rs-custody-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let custody = KeyfileCustody::open(&dir, &cfg).unwrap();
    assert!(format!("{custody:?}").contains("<redacted>"));

    let key_hash: String = Sha256::digest(cfg.storage_prefix().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let key_path = dir.join(format!("{key_hash}.key"));
    #[cfg(unix)]
    {
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "keyfile must be 0600");
    }

    let alice_b = PrivateBundle::generate(&mut rng);
    let bob_b = PrivateBundle::generate(&mut rng);
    let bob_pub = bob_b.public_bundle(None);
    let mut alice = Session::begin(&cfg, &alice_b, None, &bob_pub, "ctx", &mut rng).unwrap();
    let mut guard = SealedStateGuard::new();
    let _e1 = custody
        .seal_and_save("s1", &mut alice, &mut guard, Some((&bob_pub, "ctx")), b"m1")
        .unwrap();
    let old_blob = custody.read_raw_blob("s1").unwrap();
    let _e2 = custody
        .seal_and_save("s1", &mut alice, &mut guard, Some((&bob_pub, "ctx")), b"m2")
        .unwrap();
    let latest_guard = guard.clone();

    // Rollback to gen 1 blob must fail against gen 2 guard.
    custody.overwrite_raw_blob("s1", &old_blob).unwrap();
    assert!(custody.load_session("s1", &cfg, &latest_guard).is_err());

    // Slot binding prevents cross-slot blob swaps, and a/b vs a_b never collide.
    let mut g_ab = SealedStateGuard::new();
    let mut g_au = SealedStateGuard::new();
    custody.save_session("a/b", &alice, &mut g_ab).unwrap();
    custody.save_session("a_b", &alice, &mut g_au).unwrap();
    let ab_blob = custody.read_raw_blob("a/b").unwrap();
    custody.overwrite_raw_blob("a_b", &ab_blob).unwrap();
    assert!(custody
        .load_session("a_b", &cfg, &SealedStateGuard::new())
        .is_err());
    assert!(custody
        .load_session("../escape", &cfg, &SealedStateGuard::new())
        .is_err());

    // Loose permissions on keyfile must be rejected.
    #[cfg(unix)]
    {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(KeyfileCustody::open(&dir, &cfg).is_err());
    }
    let _ = fs::remove_dir_all(&dir);

    // Default storage_prefix containing '/' opens cleanly.
    let slash_dir =
        std::env::temp_dir().join(format!("ap2p-rs-custody-slash-{}", std::process::id()));
    let _ = fs::remove_dir_all(&slash_dir);
    let slash_cfg = NamespaceConfig::new("acme.org/app/v1").unwrap();
    assert!(KeyfileCustody::open(&slash_dir, &slash_cfg).is_ok());
    let _ = fs::remove_dir_all(&slash_dir);
}

#[tokio::test]
async fn socks5_domain_atyp_proxy_tunnels_http_and_ws() {
    // Minimal echo HTTP target on loopback.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = target_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let body = "proxied-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    // Minimal SOCKS5 proxy verifying ATYP == 0x03 (domain name) and routing to target_port.
    let saw_domain_atyp = Arc::new(AtomicBool::new(false));
    let saw_bg = saw_domain_atyp.clone();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut c, _) = proxy_listener.accept().await.unwrap();
        let mut g = [0u8; 3];
        c.read_exact(&mut g).await.unwrap();
        c.write_all(&[0x05, 0x00]).await.unwrap();
        let mut hdr = [0u8; 4];
        c.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[3], 0x03, "expected RFC 1928 domain ATYP=0x03");
        saw_bg.store(true, Ordering::SeqCst);
        let mut len = [0u8; 1];
        c.read_exact(&mut len).await.unwrap();
        let mut host = vec![0u8; len[0] as usize];
        c.read_exact(&mut host).await.unwrap();
        let mut port_b = [0u8; 2];
        c.read_exact(&mut port_b).await.unwrap();
        let port = u16::from_be_bytes(port_b);
        assert_eq!(String::from_utf8(host).unwrap(), "hidden.example.invalid");
        assert_eq!(port, target_port);
        let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", target_port))
            .await
            .unwrap();
        c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut c, &mut upstream).await;
    });

    let proxy = ProxyConfig::Socks5(format!("socks5://127.0.0.1:{proxy_port}"));
    let url = format!("http://hidden.example.invalid:{target_port}/ping");
    let resp = http_request("GET", &url, &[], None, Some(&proxy))
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(String::from_utf8(resp.body).unwrap(), "proxied-ok");
    assert!(saw_domain_atyp.load(Ordering::SeqCst));
}

#[tokio::test]
async fn socks5_rfc1929_user_pass_auth_and_proxy_requires_ws_only() {
    let cfg = NamespaceConfig::new("acme.proxy-guard/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x55; 32]).unwrap();
    let mut opts = RoomOptions::new("ws://127.0.0.1:1/ws", cfg, secret);
    opts.proxy = Some(ProxyConfig::Socks5("socks5://127.0.0.1:9050".to_string()));
    let err = Room::connect(opts).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = target_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let body = "auth-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut c, _) = proxy_listener.accept().await.unwrap();
        let mut g = [0u8; 4];
        c.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x02, 0x00, 0x02]);
        c.write_all(&[0x05, 0x02]).await.unwrap();
        let mut ver_ulen = [0u8; 2];
        c.read_exact(&mut ver_ulen).await.unwrap();
        assert_eq!(ver_ulen[0], 0x01);
        let mut user = vec![0u8; ver_ulen[1] as usize];
        c.read_exact(&mut user).await.unwrap();
        let mut plen = [0u8; 1];
        c.read_exact(&mut plen).await.unwrap();
        let mut pass = vec![0u8; plen[0] as usize];
        c.read_exact(&mut pass).await.unwrap();
        assert_eq!(user, b"alice");
        assert_eq!(pass, b"secret");
        c.write_all(&[0x01, 0x00]).await.unwrap();

        let mut hdr = [0u8; 4];
        c.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[3], 0x01); // IPv4 literal 127.0.0.1
        let mut rest = [0u8; 6];
        c.read_exact(&mut rest).await.unwrap();
        let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", target_port))
            .await
            .unwrap();
        c.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut c, &mut upstream).await;
    });

    let proxy = ProxyConfig::Socks5(format!("socks5://alice:secret@127.0.0.1:{proxy_port}"));
    let url = format!("http://127.0.0.1:{target_port}/ping");
    let resp = http_request("GET", &url, &[], None, Some(&proxy))
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(String::from_utf8(resp.body).unwrap(), "auth-ok");
}

#[tokio::test]
async fn trusted_direct_mixed_room_isolation_and_promotion() {
    // Minimal in-process /ws signaling hub for deterministic 3-peer Room testing.
    use std::collections::HashMap;
    use tokio::sync::{mpsc, Mutex};
    type Peers = Arc<Mutex<HashMap<String, mpsc::UnboundedSender<String>>>>;
    let peers: Peers = Arc::new(Mutex::new(HashMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = listener.local_addr().unwrap().port();
    let observed_signals = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
    let obs_bg = observed_signals.clone();
    let peers_srv = peers.clone();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let peers = peers_srv.clone();
            let obs = obs_bg.clone();
            tokio::spawn(async move {
                let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let (mut sink, mut stream) = ws.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if sink.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                });
                let mut my_id = String::new();
                while let Some(Ok(Message::Text(t))) = stream.next().await {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    match v.get("t").and_then(Value::as_str) {
                        Some("join") => {
                            my_id = v["peer"].as_str().unwrap().to_string();
                            let mut g = peers.lock().await;
                            let roster: Vec<String> = g.keys().cloned().collect();
                            let _ = tx.send(json!({ "t": "peers", "peers": roster }).to_string());
                            for other in g.values() {
                                let _ = other
                                    .send(json!({ "t": "peer-joined", "peer": my_id }).to_string());
                            }
                            g.insert(my_id.clone(), tx.clone());
                        }
                        Some("signal") => {
                            let to = v["to"].as_str().unwrap().to_string();
                            let payload = v["payload"].to_string();
                            obs.lock()
                                .await
                                .push((my_id.clone(), to.clone(), payload.clone()));
                            if let Some(target) = peers.lock().await.get(&to) {
                                let _ = target.send(
                                    json!({ "t": "signal", "from": my_id, "payload": v["payload"] })
                                        .to_string(),
                                );
                            }
                        }
                        Some("leave") => break,
                        _ => {}
                    }
                }
            });
        }
    });

    let cfg = NamespaceConfig::new("acme.isolation/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x77; 32]).unwrap();
    let ws_url = format!("ws://127.0.0.1:{ws_port}/ws");
    let rtc_reg = LoopbackRtcRegistry::new();

    let id_a = "11111111111111111111111111111111".to_string();
    let id_b = "22222222222222222222222222222222".to_string();
    let id_c = "33333333333333333333333333333333".to_string();

    let mut oa = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    oa.peer_id = Some(id_a.clone());
    oa.ip_privacy = IpPrivacy::TrustedDirect;
    oa.has_turn_servers = true;
    oa.rtc = Some(Arc::new(rtc_reg.backend_for(&id_a)));

    let mut ob = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    ob.peer_id = Some(id_b.clone());
    ob.ip_privacy = IpPrivacy::TrustedDirect;
    ob.has_turn_servers = true;
    ob.rtc = Some(Arc::new(rtc_reg.backend_for(&id_b)));

    let mut oc = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    oc.peer_id = Some(id_c.clone());
    oc.ip_privacy = IpPrivacy::TrustedDirect;
    oc.has_turn_servers = true;
    oc.rtc = Some(Arc::new(rtc_reg.backend_for(&id_c)));

    let (ra, mut ea) = Room::connect(oa).await.unwrap();
    let (rb, mut eb) = Room::connect(ob).await.unwrap();
    let (rc, mut ec) = Room::connect(oc).await.unwrap();

    // Wait for all peers to verify each other on TURN (default-deny).
    tokio::time::sleep(Duration::from_millis(250)).await;
    let _ = ea.try_recv();
    let _ = eb.try_recv();
    let _ = ec.try_recv();

    assert!(rtc_reg.recorded_config(&id_a, &id_b).unwrap().relay_only);
    assert!(rtc_reg.recorded_config(&id_a, &id_c).unwrap().relay_only);

    // Promote only (a <-> b); c must stay strictly relay_only.
    ra.set_peer_direct_trust(&id_b, true).unwrap();
    rb.set_peer_direct_trust(&id_a, true).unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert!(!rtc_reg.recorded_config(&id_a, &id_b).unwrap().relay_only);
    assert!(rtc_reg.recorded_config(&id_a, &id_c).unwrap().relay_only);

    // Also verify ws_connect succeeds cleanly without proxy.
    let mut ws = ws_connect(&ws_url, None, None, None).await.unwrap();
    let _ = ws.close(None).await;

    ra.close().await;
    rb.close().await;
    rc.close().await;
}

#[tokio::test]
async fn cover_traffic_emits_wire_chaff_with_zero_spurious_events() {
    use std::collections::HashMap;
    use tokio::sync::{mpsc, Mutex};
    type Peers = Arc<Mutex<HashMap<String, mpsc::UnboundedSender<String>>>>;
    let peers: Peers = Arc::new(Mutex::new(HashMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = listener.local_addr().unwrap().port();
    let signal_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sc_bg = signal_count.clone();
    let peers_srv = peers.clone();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let peers = peers_srv.clone();
            let sc = sc_bg.clone();
            tokio::spawn(async move {
                let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                let (mut sink, mut stream) = ws.split();
                let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        if sink.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                });
                let mut my_id = String::new();
                while let Some(Ok(Message::Text(t))) = stream.next().await {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    match v.get("t").and_then(Value::as_str) {
                        Some("join") => {
                            my_id = v["peer"].as_str().unwrap().to_string();
                            let mut g = peers.lock().await;
                            let roster: Vec<String> = g.keys().cloned().collect();
                            let _ = tx.send(json!({ "t": "peers", "peers": roster }).to_string());
                            for other in g.values() {
                                let _ = other
                                    .send(json!({ "t": "peer-joined", "peer": my_id }).to_string());
                            }
                            g.insert(my_id.clone(), tx.clone());
                        }
                        Some("signal") => {
                            sc.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let to = v["to"].as_str().unwrap().to_string();
                            if let Some(target) = peers.lock().await.get(&to) {
                                let _ = target.send(
                                    json!({ "t": "signal", "from": my_id, "payload": v["payload"] })
                                        .to_string(),
                                );
                            }
                        }
                        Some("leave") => break,
                        _ => {}
                    }
                }
            });
        }
    });

    let cfg = NamespaceConfig::new("acme.cover/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x88; 32]).unwrap();
    let ws_url = format!("ws://127.0.0.1:{ws_port}/ws");

    let oa = RoomOptions::new(&ws_url, cfg.clone(), secret.clone()).with_cover_traffic(
        ap2p_rs::CoverTrafficConfig {
            enabled: true,
            schedule: ap2p_rs::CoverSchedule::Steady,
            interval_ms: 100,
            jitter_ms: 0,
            min_pad_bytes: 256,
            max_pad_bytes: 512,
            max_bytes_per_sec: 262_144,
            suppress_when_active: false,
            shape_real_traffic: true,
        },
    );
    let mut oa = oa;
    oa.ip_privacy = IpPrivacy::WsOnly;
    let mut ob = RoomOptions::new(&ws_url, cfg, secret);
    ob.ip_privacy = IpPrivacy::WsOnly;

    let (ra, _ea) = Room::connect(oa).await.unwrap();
    let (rb, mut eb) = Room::connect(ob).await.unwrap();

    // Wait for handshake + several cover frames (>2 hellos + 2 skeys).
    tokio::time::sleep(Duration::from_millis(650)).await;
    let sigs = signal_count.load(std::sync::atomic::Ordering::Relaxed);
    assert!(sigs >= 6, "expected chaff signals on wire, got {sigs}");

    // Send one real message and verify it is the ONLY data event received.
    ra.send_json(json!({ "real": "ok" })).unwrap();
    let mut got_real = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), eb.recv()).await {
            Ok(Some(ap2p_rs::RoomEvent::Message { payload, .. })) => {
                assert_eq!(payload["real"], "ok");
                got_real = true;
            }
            Ok(Some(ap2p_rs::RoomEvent::Binary { .. })) => panic!("unexpected binary from chaff"),
            Ok(Some(_)) => {}
            _ => {
                if got_real {
                    break;
                }
            }
        }
    }
    assert!(got_real, "peer did not receive real message after chaff");

    ra.close().await;
    rb.close().await;
}

#[tokio::test]
async fn room_and_mailbox_device_delegation_and_revocation() {
    use ap2p_rs::{
        pairing_safety_number, verify_delegation_cert, verify_revocation_tombstone,
        MailboxClient, MailboxRotation, RevocationStore, CAP_ALL, CAP_ROOM,
    };
    use std::sync::Mutex;

    let peers: Arc<tokio::sync::Mutex<std::collections::HashMap<String, tokio::sync::mpsc::UnboundedSender<String>>>> =
        Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = listener.local_addr().unwrap().port();
    let peers_bg = peers.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let peers = peers_bg.clone();
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                let (mut sink, mut stream) = ws.split();
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
                tokio::spawn(async move {
                    while let Some(m) = rx.recv().await {
                        if sink.send(Message::Text(m)).await.is_err() { break; }
                    }
                });
                let mut my_id = String::new();
                while let Some(Ok(Message::Text(text))) = stream.next().await {
                    let Ok(v): Result<Value, _> = serde_json::from_str(&text) else { continue; };
                    match v["t"].as_str() {
                        Some("join") => {
                            my_id = v["peer"].as_str().unwrap_or("").to_string();
                            let mut g = peers.lock().await;
                            let roster: Vec<String> = g.keys().cloned().collect();
                            let _ = tx.send(json!({ "t": "peers", "peers": roster }).to_string());
                            for other in g.values() {
                                let _ = other.send(json!({ "t": "peer-joined", "peer": my_id }).to_string());
                            }
                            g.insert(my_id.clone(), tx.clone());
                        }
                        Some("signal") => {
                            if let Some(to) = v["to"].as_str() {
                                if let Some(target) = peers.lock().await.get(to) {
                                    let _ = target.send(json!({ "t": "signal", "from": my_id, "payload": v["payload"] }).to_string());
                                }
                            }
                        }
                        Some("leave") => break,
                        _ => {}
                    }
                }
            });
        }
    });

    let cfg = NamespaceConfig::new("acme.delegation/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x77; 32]).unwrap();
    let mut rng = OsRng;
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let root = HybridIdentity::generate(&mut rng, &cfg);
    let root_fp = root.fingerprint();
    let dev = HybridIdentity::generate(&mut rng, &cfg);
    let dev_fp = dev.fingerprint();
    let req = dev.create_device_link_request(&cfg, "desktop", &mut rng).unwrap();
    assert_eq!(pairing_safety_number(&cfg, root.ed_pub(), root.mldsa_pub(), &req).unwrap().len(), 12);
    let cert = root
        .issue_delegation_cert(&cfg, &req, 1, now_s - 5, now_s + 3600, CAP_ALL, &mut rng)
        .unwrap();
    assert!(verify_delegation_cert(&cfg, &cert, CAP_ROOM, Some(now_s), None).is_some());
    let dev_del = dev.clone().with_delegation(&cfg, cert.clone()).unwrap();

    let ws_url = format!("ws://127.0.0.1:{ws_port}/ws");
    let shared_rev = Arc::new(Mutex::new(RevocationStore::new()));
    let mut o_root = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    o_root.ip_privacy = IpPrivacy::WsOnly;
    o_root.identity = Some(root.clone());
    let mut o_dev = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    o_dev.ip_privacy = IpPrivacy::WsOnly;
    o_dev.identity = Some(dev_del);
    let mut o_bob = RoomOptions::new(&ws_url, cfg.clone(), secret.clone());
    o_bob.ip_privacy = IpPrivacy::WsOnly;
    o_bob.revocations = Some(shared_rev.clone());
    o_bob.pinned_roots = vec![root_fp.hex.clone()];

    let (r_root, _e_root) = Room::connect(o_root).await.unwrap();
    let (r_dev, _e_dev) = Room::connect(o_dev).await.unwrap();
    let (r_bob, mut e_bob) = Room::connect(o_bob).await.unwrap();
    let dev_pid = r_dev.peer_id().to_string();

    let mut verified_del = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(ap2p_rs::RoomEvent::PeerVerified { peer_id, identity, delegation, .. })) =
            tokio::time::timeout(Duration::from_millis(200), e_bob.recv()).await
        {
            if peer_id == dev_pid {
                assert_eq!(identity.as_ref(), Some(&root_fp));
                assert_eq!(delegation.unwrap().device, dev_fp);
                verified_del = true;
                break;
            }
        }
    }
    assert!(verified_del);
    assert_eq!(r_bob.peer_delegation(&dev_pid).unwrap().device_label, "desktop");

    let tomb = root
        .issue_revocation_tombstone(&cfg, 1, now_s, Some(dev_fp.hex.clone()), Some(1), 1, &mut rng)
        .unwrap();
    assert_eq!(verify_revocation_tombstone(&cfg, &tomb), Some(root_fp.clone()));
    r_root.send_revocation(tomb.clone()).unwrap();

    let mut saw_rev = false;
    let mut saw_left = false;
    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline2 && !(saw_rev && saw_left) {
        match tokio::time::timeout(Duration::from_millis(200), e_bob.recv()).await {
            Ok(Some(ap2p_rs::RoomEvent::IdentityRevoked { root, .. })) if root == root_fp => {
                saw_rev = true;
            }
            Ok(Some(ap2p_rs::RoomEvent::PeerLeft { peer_id })) if peer_id == dev_pid => {
                saw_left = true;
            }
            _ => {}
        }
    }
    assert!(saw_rev && saw_left);
    assert!(shared_rev.lock().unwrap().is_cert_revoked(&cfg, &cert));

    // Mailbox revocation deposit/poll round-trip over loopback.
    let mbx_store: Arc<tokio::sync::Mutex<Vec<String>>> = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let mbx_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mbx_port = mbx_listener.local_addr().unwrap().port();
    let mbx_bg = mbx_store.clone();
    tokio::spawn(async move {
        use base64::Engine as _;
        while let Ok((mut s, _)) = mbx_listener.accept().await {
            let store = mbx_bg.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let raw = &buf[..n];
                let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(n);
                let head = String::from_utf8_lossy(&raw[..sep]);
                let mut body = raw.get(sep + 4..).unwrap_or(&[]).to_vec();
                let cl: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while body.len() < cl {
                    let mut tmp = vec![0u8; 16384];
                    let m = s.read(&mut tmp).await.unwrap_or(0);
                    if m == 0 { break; }
                    body.extend_from_slice(&tmp[..m]);
                }
                let first = head.lines().next().unwrap_or("");
                let resp_body = if first.starts_with("POST ") {
                    let mut g = store.lock().await;
                    g.push(base64::engine::general_purpose::STANDARD.encode(&body[..cl]));
                    json!({ "seq": g.len().to_string() }).to_string()
                } else {
                    let g = store.lock().await;
                    let msgs: Vec<Value> = g
                        .iter()
                        .enumerate()
                        .map(|(i, p)| json!({ "seq": (i + 1).to_string(), "payload": p }))
                        .collect();
                    json!({ "oldest_seq": "1", "messages": msgs }).to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    let mbx_url = format!("http://127.0.0.1:{mbx_port}");
    let mbx_rev = Arc::new(Mutex::new(RevocationStore::new()));
    mbx_rev.lock().unwrap().pin_root(&root_fp.hex).unwrap();
    let mut tx_mbx = MailboxClient::new(&mbx_url, cfg.clone(), secret.clone(), MailboxRotation::Static, None)
        .with_token("tok");
    tx_mbx.deposit_revocation(&tomb).await.unwrap();
    let mut rx_mbx = MailboxClient::new(&mbx_url, cfg.clone(), secret, MailboxRotation::Static, None)
        .with_token("tok")
        .with_revocations(mbx_rev.clone());
    let polled = rx_mbx.poll().await.unwrap();
    assert_eq!(polled.len(), 1);
    assert_eq!(polled[0]["kind"], "revoke");
    assert!(mbx_rev.lock().unwrap().is_cert_revoked(&cfg, &cert));

    r_root.close().await;
    r_dev.close().await;
    r_bob.close().await;
}
