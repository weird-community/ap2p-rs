use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ap2p_core::blob::{
    cidv1_raw_from_bytes, cidv1_to_base32, unpack_car_v1, verify_blob_plaintext,
    BlobDescriptor as CoreDesc, MAX_BLOB_CHUNKS, MAX_CAR_BLOCK_LEN, MAX_CAR_BYTES,
};
use ap2p_rs::{BlobReceiver, BlobSender, BlobStore, PinBlobStore, PinClient, PinEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn read_http_req(
    sock: &mut tokio::net::TcpStream,
) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let sep = loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
    };
    let head = String::from_utf8(buf[..sep].to_vec()).ok()?;
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "content-length" {
                content_len = vt.parse().unwrap_or(0);
            }
            headers.insert(kl, vt);
        }
    }
    let mut body = buf[sep + 4..].to_vec();
    while body.len() < content_len {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some((method, path, headers, body))
}

async fn write_http_resp(sock: &mut tokio::net::TcpStream, status: u16, ct: &str, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = sock.write_all(hdr.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let _ = sock.flush().await;
}

#[derive(Default)]
struct FakePinState {
    cars: HashMap<String, Vec<u8>>,
    blocks: HashMap<String, Vec<u8>>,
    corrupt_next_get: bool,
}

async fn spawn_fake_pin_server(
    expected_token: &'static str,
    state: Arc<Mutex<FakePinState>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let Some((method, path, headers, body)) = read_http_req(&mut sock).await else {
                    return;
                };
                if path == "/pin-credentials" {
                    let json = format!(r#"{{"token":"{expected_token}","ttl":3600}}"#);
                    write_http_resp(&mut sock, 200, "application/json", json.as_bytes()).await;
                    return;
                }
                let auth = headers
                    .get("authorization")
                    .map(String::as_str)
                    .unwrap_or("");
                if auth != format!("Bearer {expected_token}") {
                    write_http_resp(&mut sock, 401, "application/json", br#"{"error":"unauthorized"}"#)
                        .await;
                    return;
                }
                match (method.as_str(), path.as_str()) {
                    ("POST", "/pins/v1/car") => {
                        let Ok(arch) =
                            unpack_car_v1(&body, MAX_CAR_BYTES, MAX_BLOB_CHUNKS + 1, MAX_CAR_BLOCK_LEN)
                        else {
                            write_http_resp(&mut sock, 400, "application/json", br#"{"error":"bad_car"}"#)
                                .await;
                            return;
                        };
                        let root_cid = cidv1_to_base32(&arch.roots[0]);
                        {
                            let mut g = st.lock().unwrap();
                            for b in arch.blocks {
                                g.blocks.insert(cidv1_to_base32(&b.cid), b.data);
                            }
                            g.cars.insert(root_cid.clone(), body);
                        }
                        let resp = format!(r#"{{"cid":"{root_cid}","deduped":false}}"#);
                        write_http_resp(&mut sock, 201, "application/json", resp.as_bytes()).await;
                    }
                    ("GET", p) if p.starts_with("/pins/v1/car/") => {
                        let cid = &p["/pins/v1/car/".len()..];
                        let car_opt = {
                            let mut g = st.lock().unwrap();
                            let opt = g.cars.get(cid).cloned();
                            opt.map(|mut car| {
                                if g.corrupt_next_get {
                                    g.corrupt_next_get = false;
                                    let last = car.len() - 1;
                                    car[last] ^= 0xff;
                                }
                                car
                            })
                        };
                        match car_opt {
                            Some(car) => write_http_resp(&mut sock, 200, "application/vnd.ipld.car", &car).await,
                            None => write_http_resp(&mut sock, 404, "application/json", br#"{"error":"not_found"}"#).await,
                        }
                    }
                    ("PUT", p) if p.starts_with("/pins/v1/blocks/") => {
                        let cid = &p["/pins/v1/blocks/".len()..];
                        let actual = cidv1_to_base32(&cidv1_raw_from_bytes(&body));
                        if actual != cid {
                            write_http_resp(&mut sock, 400, "application/json", br#"{"error":"cid_mismatch"}"#)
                                .await;
                            return;
                        }
                        st.lock().unwrap().blocks.insert(actual, body);
                        write_http_resp(&mut sock, 201, "application/json", br#"{"ok":true}"#).await;
                    }
                    ("GET", p) if p.starts_with("/pins/v1/blocks/") => {
                        let cid = &p["/pins/v1/blocks/".len()..];
                        let data = st.lock().unwrap().blocks.get(cid).cloned();
                        match data {
                            Some(b) => write_http_resp(&mut sock, 200, "application/octet-stream", &b).await,
                            None => write_http_resp(&mut sock, 404, "application/json", br#"{"error":"not_found"}"#).await,
                        }
                    }
                    ("HEAD", p) if p.starts_with("/pins/v1/blocks/") => {
                        let cid = &p["/pins/v1/blocks/".len()..];
                        let exists = st.lock().unwrap().blocks.contains_key(cid);
                        write_http_resp(&mut sock, if exists { 200 } else { 404 }, "application/octet-stream", &[])
                            .await;
                    }
                    ("DELETE", p) if p.starts_with("/pins/v1/pins/") => {
                        let cid = &p["/pins/v1/pins/".len()..];
                        let removed = st.lock().unwrap().cars.remove(cid).is_some();
                        write_http_resp(&mut sock, if removed { 200 } else { 404 }, "application/json", br#"{"ok":true}"#)
                            .await;
                    }
                    _ => {
                        write_http_resp(&mut sock, 404, "application/json", br#"{"error":"not_found"}"#).await;
                    }
                }
            });
        }
    });
    format!("http://127.0.0.1:{}", addr.port())
}

#[tokio::test]
async fn pin_client_auth_failover_tamper_and_crdt_adapter() {
    let s1 = Arc::new(Mutex::new(FakePinState::default()));
    let s2 = Arc::new(Mutex::new(FakePinState::default()));
    let u1 = spawn_fake_pin_server("tok-a", Arc::clone(&s1)).await;
    let u2 = spawn_fake_pin_server("tok-b", Arc::clone(&s2)).await;

    let client = Arc::new(
        PinClient::new_multi(vec![PinEndpoint::new(&u1), PinEndpoint::new(&u2)]).unwrap(),
    );
    let data: Vec<u8> = (0..20_000usize).map(|i| (i * 17 + 3) as u8).collect();
    let desc = client.put_blob(&data, Some(4096)).await.unwrap();
    assert!(desc.cid.starts_with("bafkrei"));
    let core_desc = CoreDesc {
        v: desc.v as u8,
        cid: desc.cid.clone(),
        key: desc.key.clone(),
        size: desc.size,
        merkle_root: desc.merkle_root.clone(),
        chunk_size: desc.chunk_size as u32,
        url: None,
    };
    assert!(verify_blob_plaintext(&core_desc, &data));

    // Tamper endpoint 1: client must reject corrupted CAR and fail over to endpoint 2.
    s1.lock().unwrap().corrupt_next_get = true;
    let got = client.get_blob(&desc, None).await.unwrap();
    assert_eq!(got, data);

    // Block CRUD + CID check.
    let blk_cid = client.put_block(b"encrypted-block").await.unwrap();
    assert!(client.has_block(&blk_cid).await.unwrap());
    assert_eq!(client.get_block(&blk_cid).await.unwrap(), b"encrypted-block");
    client.delete_pin(&desc.cid).await.unwrap();

    // CRDT PinBlobStore adapter round-trip.
    let store = PinBlobStore::new(Arc::clone(&client)).with_chunk_size(4096);
    let snap = vec![0x42u8; 70_000];
    let sdesc = store.put(snap.clone()).await.unwrap();
    assert_eq!(store.get(&sdesc).await.unwrap(), snap);

    // .onion without proxy and mixed proxy/direct must be rejected.
    assert!(PinClient::new(PinEndpoint::new("http://exampleonion.onion")).is_err());
    assert!(PinClient::new_multi(vec![
        PinEndpoint::new(&u1).with_proxy(ap2p_rs::ProxyConfig::Socks5("socks5://127.0.0.1:9050".into())),
        PinEndpoint::new(&u2),
    ])
    .is_err());
}

#[test]
fn ap2f_live_transfer_resume_and_injection_rejection() {
    let alice = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let bob = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mallory = "cccccccccccccccccccccccccccccccc";
    let payload: Vec<u8> = (0..50_000usize).map(|i| (i * 29 + 7) as u8).collect();

    let mut sender = BlobSender::new(bob, &payload, Some(4096))
        .unwrap()
        .with_window_chunks(4);
    let receiver = BlobReceiver::new(bob);

    let offer = sender.offer_frame().unwrap();
    let (replies, done) = receiver.handle_frame(alice, &offer);
    assert!(done.is_none());
    assert_eq!(replies.len(), 1);

    // Sender emits first window (chunks 0..4).
    let window1 = sender.handle_frame(bob, &replies[0]);
    assert_eq!(window1.len(), 4);

    // Deliver only chunks 0 and 1, plus attempt forged chunk & third-peer injection.
    for c in &window1[..2] {
        let mut forged = c.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0x01;
        assert!(receiver.handle_frame(alice, &forged).0.is_empty());
        assert!(receiver.handle_frame(mallory, c).0.is_empty());
        let (ack, done) = receiver.handle_frame(alice, c);
        assert_eq!(ack.len(), 1);
        assert!(done.is_none());
    }

    // Simulate reconnect: receiver asks to resume from chunk 2 (never re-sends 0 or 1!).
    let resume = receiver.resume_request(sender.transfer_id).unwrap();
    let mut queue = sender.handle_frame(bob, &resume);
    let mut finished = None;
    while !queue.is_empty() {
        let frame = queue.remove(0);
        let (acks, done) = receiver.handle_frame(alice, &frame);
        if done.is_some() {
            finished = done;
        }
        for a in acks {
            queue.extend(sender.handle_frame(bob, &a));
        }
    }
    assert_eq!(finished, Some(sender.transfer_id));
    let received = receiver.take_completed(sender.transfer_id).unwrap();
    assert_eq!(received, payload);
    let sdesc = CoreDesc {
        v: sender.descriptor.v as u8,
        cid: sender.descriptor.cid.clone(),
        key: sender.descriptor.key.clone(),
        size: sender.descriptor.size,
        merkle_root: sender.descriptor.merkle_root.clone(),
        chunk_size: sender.descriptor.chunk_size as u32,
        url: None,
    };
    assert!(verify_blob_plaintext(&sdesc, &received));

    // Malicious Ack(total) + RangeRequest(0, total) cannot bypass sender window.
    let mut s_win = BlobSender::new(bob, &payload, Some(4096))
        .unwrap()
        .with_window_chunks(3);
    let total_chunks = ((payload.len() + 4095) / 4096) as u32;
    let fake_ack = ap2p_core::blob::encode_ap2f_frame(&ap2p_core::blob::Ap2fFrame {
        kind: ap2p_core::blob::Ap2fKind::Ack,
        transfer_id: s_win.transfer_id,
        index: total_chunks,
        total: total_chunks,
        target_peer: Some(alice.to_string()),
        body: total_chunks.to_be_bytes().to_vec(),
    })
    .unwrap();
    assert!(s_win.handle_frame(bob, &fake_ack).is_empty());
    let mut rr_body = Vec::with_capacity(8);
    rr_body.extend_from_slice(&0u32.to_be_bytes());
    rr_body.extend_from_slice(&total_chunks.to_be_bytes());
    let rr = ap2p_core::blob::encode_ap2f_frame(&ap2p_core::blob::Ap2fFrame {
        kind: ap2p_core::blob::Ap2fKind::RangeRequest,
        transfer_id: s_win.transfer_id,
        index: 0,
        total: total_chunks,
        target_peer: Some(alice.to_string()),
        body: rr_body,
    })
    .unwrap();
    assert_eq!(s_win.handle_frame(bob, &rr).len(), 3);

    // Hostile Offer payloads ("[]", "null") and missing target_peer drop cleanly.
    for bad_body in [b"[]".as_slice(), b"null".as_slice()] {
        let bad_offer = ap2p_core::blob::encode_ap2f_frame(&ap2p_core::blob::Ap2fFrame {
            kind: ap2p_core::blob::Ap2fKind::Offer,
            transfer_id: [0x99; 16],
            index: 0,
            total: 1,
            target_peer: Some(bob.to_string()),
            body: bad_body.to_vec(),
        })
        .unwrap();
        assert!(receiver.handle_frame(alice, &bad_offer).0.is_empty());
    }
    let untargeted = ap2p_core::blob::encode_ap2f_frame(&ap2p_core::blob::Ap2fFrame {
        kind: ap2p_core::blob::Ap2fKind::Offer,
        transfer_id: [0x88; 16],
        index: 0,
        total: 1,
        target_peer: None,
        body: b"{}".to_vec(),
    })
    .unwrap();
    assert!(receiver.handle_frame(alice, &untargeted).0.is_empty());
}
