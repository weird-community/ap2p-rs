use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ap2p_core::blob::{cidv1_from_base32, cidv1_to_base32};
use ap2p_core::{MailboxRotation, NamespaceConfig, RoomSecret};
use ap2p_rs::mailbox::{MailboxClient, MailboxEndpoint};
use ap2p_rs::pins::{PinClient, PinEndpoint, PinTransferOptions};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockPinState {
    blocks: HashMap<String, Vec<u8>>,
    pins: HashMap<String, Vec<String>>,
    force_car_post_status: Option<u16>,
    force_car_get_status: Option<u16>,
    force_commit_409: bool,
    drop_missing_once: bool,
    head_probes: usize,
    car_posts: usize,
    car_gets: usize,
    block_puts: usize,
    block_gets: usize,
    manifest_commits: usize,
    tamper_chunk_cid: Option<String>,
}

fn encode_uvarint(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
}

fn read_uvarint(data: &[u8], off: &mut usize) -> usize {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let b = data[*off];
        *off += 1;
        val |= ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 {
            return val;
        }
        shift += 7;
    }
}

fn pack_car(root_cid: &str, blocks: &[(String, Vec<u8>)]) -> Vec<u8> {
    let root_u8 = cidv1_from_base32(root_cid).unwrap();
    let mut hdr = Vec::with_capacity(58);
    hdr.extend_from_slice(&[0xa2, 0x65, b'r', b'o', b'o', b't', b's', 0x81, 0xd8, 42, 0x58, 37, 0x00]);
    hdr.extend_from_slice(&root_u8);
    hdr.extend_from_slice(&[0x67, b'v', b'e', b'r', b's', b'i', b'o', b'n', 0x01]);
    let mut out = Vec::new();
    encode_uvarint(hdr.len(), &mut out);
    out.extend_from_slice(&hdr);
    for (cid, data) in blocks {
        let cid_u8 = cidv1_from_base32(cid).unwrap();
        encode_uvarint(cid_u8.len() + data.len(), &mut out);
        out.extend_from_slice(&cid_u8);
        out.extend_from_slice(data);
    }
    out
}

fn unpack_car(data: &[u8]) -> (String, Vec<(String, Vec<u8>)>) {
    let mut off = 0usize;
    let hlen = read_uvarint(data, &mut off);
    let hdr = &data[off..off + hlen];
    let root_u8 = &hdr[13..13 + 36];
    let root_cid = cidv1_to_base32(&root_u8.try_into().unwrap());
    off += hlen;
    let mut blocks = Vec::new();
    while off < data.len() {
        let slen = read_uvarint(data, &mut off);
        let cid_u8: [u8; 36] = data[off..off + 36].try_into().unwrap();
        let cid = cidv1_to_base32(&cid_u8);
        let body = data[off + 36..off + slen].to_vec();
        off += slen;
        blocks.push((cid, body));
    }
    (root_cid, blocks)
}

async fn read_http_req(sock: &mut tokio::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).ok()?.to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut cl = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + cl {
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Some((method, path, buf[body_start..body_start + cl].to_vec()))
}

async fn write_http_resp(sock: &mut tokio::net::TcpStream, status: u16, ct: &str, body: &[u8]) {
    let resp = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let _ = sock.flush().await;
}

async fn spawn_mock_pin_server(state: Arc<Mutex<MockPinState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let Some((method, path, body)) = read_http_req(&mut sock).await else {
                    return;
                };
                if path == "/pins/v1/car" && method == "POST" {
                    let forced = {
                        let mut g = st.lock().unwrap();
                        g.car_posts += 1;
                        g.force_car_post_status
                    };
                    if let Some(code) = forced {
                        write_http_resp(&mut sock, code, "application/json", br#"{"error":"car_too_large"}"#).await;
                        return;
                    }
                    let (root, blocks) = unpack_car(&body);
                    {
                        let mut g = st.lock().unwrap();
                        let mut refs = Vec::new();
                        for (c, d) in blocks {
                            g.blocks.insert(c.clone(), d);
                            refs.push(c);
                        }
                        g.pins.insert(root.clone(), refs);
                    }
                    write_http_resp(&mut sock, 201, "application/json", format!(r#"{{"cid":"{root}"}}"#).as_bytes()).await;
                } else if path.starts_with("/pins/v1/car/") && method == "GET" {
                    let cid = path.trim_start_matches("/pins/v1/car/");
                    let res = {
                        let mut g = st.lock().unwrap();
                        g.car_gets += 1;
                        if let Some(code) = g.force_car_get_status {
                            Err(code)
                        } else if let Some(refs) = g.pins.get(cid).cloned() {
                            let blks: Vec<(String, Vec<u8>)> = refs
                                .into_iter()
                                .filter_map(|c| g.blocks.get(&c).cloned().map(|d| (c, d)))
                                .collect();
                            Ok(pack_car(cid, &blks))
                        } else {
                            Err(404)
                        }
                    };
                    match res {
                        Ok(car) => write_http_resp(&mut sock, 200, "application/vnd.ipld.car", &car).await,
                        Err(code) => write_http_resp(&mut sock, code, "application/json", br#"{"error":"err"}"#).await,
                    }
                } else if path.starts_with("/pins/v1/blocks/") && method == "HEAD" {
                    let cid = path.trim_start_matches("/pins/v1/blocks/");
                    let exists = {
                        let mut g = st.lock().unwrap();
                        g.head_probes += 1;
                        g.blocks.contains_key(cid)
                    };
                    write_http_resp(&mut sock, if exists { 200 } else { 404 }, "application/octet-stream", b"").await;
                } else if path.starts_with("/pins/v1/blocks/") && method == "PUT" {
                    let cid = path.trim_start_matches("/pins/v1/blocks/");
                    {
                        let mut g = st.lock().unwrap();
                        g.block_puts += 1;
                        g.blocks.insert(cid.to_string(), body);
                    }
                    write_http_resp(&mut sock, 201, "application/json", format!(r#"{{"cid":"{cid}"}}"#).as_bytes()).await;
                } else if path.starts_with("/pins/v1/blocks/") && method == "GET" {
                    let cid = path.trim_start_matches("/pins/v1/blocks/");
                    let out = {
                        let mut g = st.lock().unwrap();
                        g.block_gets += 1;
                        let mut d = g.blocks.get(cid).cloned();
                        if let Some(ref mut bytes) = d {
                            if g.tamper_chunk_cid.as_deref() == Some(cid) {
                                if let Some(b) = bytes.last_mut() {
                                    *b ^= 1;
                                }
                            }
                        }
                        d
                    };
                    match out {
                        Some(d) => write_http_resp(&mut sock, 200, "application/octet-stream", &d).await,
                        None => write_http_resp(&mut sock, 404, "application/json", br#"{"error":"not_found"}"#).await,
                    }
                } else if path.starts_with("/pins/v1/pins/") && method == "POST" {
                    let cid = path.trim_start_matches("/pins/v1/pins/").to_string();
                    let val: Value = serde_json::from_slice(&body).unwrap();
                    let chunks: Vec<String> = val["chunks"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_string())
                        .collect();
                    let resp = {
                        let mut g = st.lock().unwrap();
                        g.manifest_commits += 1;
                        if g.force_commit_409 {
                            (409, r#"{"error":"pin_exists"}"#.to_string())
                        } else if g.drop_missing_once {
                            g.drop_missing_once = false;
                            let victim = chunks[0].clone();
                            g.blocks.remove(&victim);
                            (400, json!({"error":"missing_blocks","missing":[victim]}).to_string())
                        } else {
                            let missing: Vec<String> = chunks
                                .iter()
                                .filter(|c| !g.blocks.contains_key(*c))
                                .cloned()
                                .collect();
                            if !missing.is_empty() {
                                (400, json!({"error":"missing_blocks","missing":missing}).to_string())
                            } else {
                                let mut refs = vec![cid.clone()];
                                let mut seen = HashSet::new();
                                for c in chunks {
                                    if seen.insert(c.clone()) {
                                        refs.push(c);
                                    }
                                }
                                g.blocks.insert(cid.clone(), body);
                                g.pins.insert(cid.clone(), refs);
                                (201, format!(r#"{{"cid":"{cid}","deduped":false}}"#))
                            }
                        }
                    };
                    write_http_resp(&mut sock, resp.0, "application/json", resp.1.as_bytes()).await;
                } else {
                    write_http_resp(&mut sock, 404, "application/json", br#"{"error":"not_found"}"#).await;
                }
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn adaptive_pins_fast_car_chunked_cross_mode_fallback_and_errors() {
    let st = Arc::new(Mutex::new(MockPinState::default()));
    let base = spawn_mock_pin_server(Arc::clone(&st)).await;
    let client = PinClient::new(PinEndpoint::new(&base).with_token("tok")).unwrap();
    let payload: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();

    // 1. Fast single-shot CAR round-trip
    let desc_car = client.put_blob(&payload, Some(4096)).await.unwrap();
    assert_eq!(client.get_blob(&desc_car, None).await.unwrap(), payload);
    assert_eq!(st.lock().unwrap().car_posts, 1);
    assert_eq!(st.lock().unwrap().car_gets, 1);

    // 2. Chunked upload -> downloaded via fast CAR, and CAR upload -> downloaded chunked
    let desc_ch = client
        .put_blob_chunked(
            &payload,
            PinTransferOptions {
                chunk_size: Some(4096),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(client.get_blob(&desc_ch, None).await.unwrap(), payload);
    assert_eq!(
        client
            .get_blob_chunked(&desc_car, PinTransferOptions::default())
            .await
            .unwrap(),
        payload
    );
    assert!(st.lock().unwrap().manifest_commits >= 1);

    // 3. Fallback on 413 with HEAD probe resume + missing_blocks repair
    {
        let mut g = st.lock().unwrap();
        g.force_car_post_status = Some(413);
        g.force_car_get_status = Some(413);
        g.drop_missing_once = true;
    }
    let desc_fb = client.put_blob(&payload, Some(4096)).await.unwrap();
    assert_eq!(client.get_blob(&desc_fb, None).await.unwrap(), payload);
    {
        let g = st.lock().unwrap();
        assert!(g.head_probes > 0);
    }

    // 4. 409 pin_exists propagates without retrying forever
    {
        let mut g = st.lock().unwrap();
        g.force_commit_409 = true;
    }
    let err409 = client
        .put_blob_chunked(
            &payload,
            PinTransferOptions {
                chunk_size: Some(4096),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(err409.to_string().contains("409"));

    // 5. Tampered chunk fails closed before decryption
    {
        let mut g = st.lock().unwrap();
        g.force_commit_409 = false;
        let first_chunk = g.pins[&desc_car.cid][1].clone();
        g.tamper_chunk_cid = Some(first_chunk);
    }
    assert!(client
        .get_blob_chunked(&desc_car, PinTransferOptions::default())
        .await
        .is_err());
}

#[tokio::test]
async fn mailbox_adaptive_poll_limit_fallback_and_paging() {
    let msgs: Arc<Mutex<Vec<(String, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
    let limits_seen: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
    let msgs_srv = Arc::clone(&msgs);
    let limits_srv = Arc::clone(&limits_seen);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let ms = Arc::clone(&msgs_srv);
            let ls = Arc::clone(&limits_srv);
            tokio::spawn(async move {
                let Some((method, path, body)) = read_http_req(&mut sock).await else {
                    return;
                };
                if method == "POST" {
                    let seq = {
                        let mut g = ms.lock().unwrap();
                        let s = (g.len() + 1).to_string();
                        g.push((s.clone(), body));
                        s
                    };
                    write_http_resp(&mut sock, 201, "application/json", format!(r#"{{"seq":"{seq}"}}"#).as_bytes()).await;
                } else if method == "GET" {
                    let q = path.split('?').nth(1).unwrap_or("");
                    let mut after = 0usize;
                    let mut limit = 50usize;
                    for kv in q.split('&') {
                        if let Some(v) = kv.strip_prefix("after=") {
                            after = v.parse().unwrap_or(0);
                        } else if let Some(v) = kv.strip_prefix("limit=") {
                            limit = v.parse().unwrap_or(50);
                        }
                    }
                    ls.lock().unwrap().push(limit);
                    if limit > 5 {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        write_http_resp(&mut sock, 200, "application/json", br#"{"messages":[],"has_more":false}"#).await;
                        return;
                    }
                    let body = {
                        let g = ms.lock().unwrap();
                        let filtered: Vec<_> = g
                            .iter()
                            .filter(|(s, _)| s.parse::<usize>().unwrap() > after)
                            .collect();
                        let page: Vec<_> = filtered.iter().take(limit).collect();
                        let has_more = filtered.len() > limit;
                        let out_msgs: Vec<Value> = page
                            .iter()
                            .map(|(s, b)| json!({"seq": s, "payload": STANDARD.encode(b)}))
                            .collect();
                        let oldest = g.first().map(|(s, _)| s.as_str()).unwrap_or("0");
                        json!({"oldest_seq": oldest, "messages": out_msgs, "has_more": has_more}).to_string()
                    };
                    write_http_resp(&mut sock, 200, "application/json", body.as_bytes()).await;
                }
            });
        }
    });

    let cfg = NamespaceConfig::new("app-a").unwrap();
    let secret = RoomSecret::from_bytes(vec![7u8; 32]).unwrap();
    let mut mb = MailboxClient::new_multi(
        vec![MailboxEndpoint::new(format!("http://{addr}")).with_token("tok")],
        cfg,
        secret,
        MailboxRotation::DailyUtc { lookback_days: 0 },
    )
    .unwrap()
    .with_poll_timeout(Duration::from_millis(120));

    for i in 0..7 {
        mb.deposit_json(&json!({"n": i})).await.unwrap();
    }
    let got = mb.poll().await.unwrap();
    assert_eq!(got.len(), 7);
    let seen = limits_seen.lock().unwrap().clone();
    assert_eq!(seen[0], 50);
    assert!(seen[1..].iter().all(|&l| l == 5));
}
