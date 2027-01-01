use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::WebSocketStream;
use url::Url;

const MAX_HTTP_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_WS_MESSAGE_BYTES: usize = 1_048_576;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(30);

fn validate_no_ctl(s: &str, label: &str) -> io::Result<()> {
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} contains forbidden control character"),
        ));
    }
    Ok(())
}

fn format_host_port(host: &str, port: u16) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

/// Optional proxy configuration for `ws_only` anonymity (e.g., Tor SOCKS5 or HTTP CONNECT).
#[derive(Clone, PartialEq, Eq)]
pub enum ProxyConfig {
    /// SOCKS5 proxy URL, e.g. `socks5://127.0.0.1:9050`. Uses RFC 1928 domain-name `ATYP=0x03`.
    Socks5(String),
    /// HTTP CONNECT proxy URL, e.g. `http://127.0.0.1:8118`.
    HttpConnect(String),
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socks5(_) => f.write_str("ProxyConfig::Socks5(<redacted>)"),
            Self::HttpConnect(_) => f.write_str("ProxyConfig::HttpConnect(<redacted>)"),
        }
    }
}

pub(crate) fn is_onion_url(raw: &str) -> bool {
    Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase().ends_with(".onion")))
        .unwrap_or_else(|| raw.to_ascii_lowercase().contains(".onion"))
}

struct ParsedProxy {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

impl ProxyConfig {
    fn parse(raw: &str, default_port: u16) -> io::Result<ParsedProxy> {
        let u = Url::parse(raw).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("bad proxy url: {e}"))
        })?;
        let host = u
            .host_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "proxy missing host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy host must not be empty",
            ));
        }
        validate_no_ctl(&host, "proxy host")?;
        let port = u.port().unwrap_or(default_port);
        let username = if !u.username().is_empty() {
            Some(u.username().to_string())
        } else {
            None
        };
        let password = u.password().map(str::to_string);
        Ok(ParsedProxy {
            host,
            port,
            username,
            password,
        })
    }
}

/// Type-erased async byte stream supporting plain TCP, proxied TCP, and TLS.
pub enum AsyncStream {
    Plain(TcpStream),
    Tls(Box<tokio_native_tls::TlsStream<TcpStream>>),
}

impl AsyncRead for AsyncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for AsyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Connects to `target_host:target_port`, optionally via SOCKS5 (`ATYP=0x03`) or HTTP `CONNECT`,
/// and wraps in TLS when `use_tls` is true.
pub async fn connect_tunnel(
    target_host: &str,
    target_port: u16,
    use_tls: bool,
    proxy: Option<&ProxyConfig>,
) -> io::Result<AsyncStream> {
    validate_no_ctl(target_host, "target host")?;
    let bare_host = target_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(target_host);
    let tcp = match proxy {
        None => tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((bare_host, target_port)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp connect timed out"))??,
        Some(ProxyConfig::Socks5(url)) => {
            let p = ProxyConfig::parse(url, 1080)?;
            let mut s = tokio::time::timeout(
                CONNECT_TIMEOUT,
                TcpStream::connect((p.host.as_str(), p.port)),
            )
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "socks5 proxy connect timed out")
            })??;
            let auth = match (p.username.as_deref(), p.password.as_deref()) {
                (Some(u), Some(pw)) => Some((u, pw)),
                (Some(u), None) => Some((u, "")),
                _ => None,
            };
            tokio::time::timeout(
                CONNECT_TIMEOUT,
                socks5_handshake(&mut s, bare_host, target_port, auth),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 handshake timed out"))??;
            s
        }
        Some(ProxyConfig::HttpConnect(url)) => {
            let p = ProxyConfig::parse(url, 8080)?;
            let mut s = tokio::time::timeout(
                CONNECT_TIMEOUT,
                TcpStream::connect((p.host.as_str(), p.port)),
            )
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "http proxy connect timed out")
            })??;
            let auth = match (p.username.as_deref(), p.password.as_deref()) {
                (Some(u), Some(pw)) => Some((u, pw)),
                (Some(u), None) => Some((u, "")),
                _ => None,
            };
            tokio::time::timeout(
                CONNECT_TIMEOUT,
                http_connect_handshake(&mut s, bare_host, target_port, auth),
            )
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "http connect handshake timed out")
            })??;
            s
        }
    };
    if use_tls {
        let connector = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()
            .map_err(|e| io::Error::other(format!("tls init failed: {e}")))?;
        let connector = tokio_native_tls::TlsConnector::from(connector);
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(bare_host, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tls handshake timed out"))?
            .map_err(|e| io::Error::other(format!("tls handshake failed: {e}")))?;
        Ok(AsyncStream::Tls(Box::new(tls)))
    } else {
        Ok(AsyncStream::Plain(tcp))
    }
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    auth: Option<(&str, &str)>,
) -> io::Result<()> {
    if let Some((u, pw)) = auth {
        if u.len() > 255 || pw.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 credentials exceed 255 bytes",
            ));
        }
        // Offer NO AUTH (0x00) and USERNAME/PASSWORD (0x02).
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        // Greeting: VER=5, NMETHODS=1, NO AUTH=0
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 version in greeting response",
        ));
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let Some((u, pw)) = auth else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 proxy requested username/password auth but none provided",
                ));
            };
            // RFC 1929 subnegotiation: VER=0x01, ULEN, UNAME, PLEN, PASSWD
            let mut req = Vec::with_capacity(3 + u.len() + pw.len());
            req.push(0x01);
            req.push(u.len() as u8);
            req.extend_from_slice(u.as_bytes());
            req.push(pw.len() as u8);
            req.extend_from_slice(pw.as_bytes());
            stream.write_all(&req).await?;
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[0] != 0x01 || resp[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 username/password authentication failed",
                ));
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SOCKS5 proxy rejected auth methods (chosen=0x{other:02x})"),
            ));
        }
    }

    // Encode IPv4/IPv6 literals with ATYP=0x01/0x04; domains use ATYP=0x03 so DNS stays remote.
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let host_bytes = host.as_bytes();
            if host_bytes.is_empty() || host_bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 target host length must be 1..=255",
                ));
            }
            req.push(0x03);
            req.push(host_bytes.len() as u8);
            req.extend_from_slice(host_bytes);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 connect failed: reply=0x{:02x}", hdr[1]),
        ));
    }
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 unknown ATYP 0x{atyp:02x}"),
            ));
        }
    }
    Ok(())
}

async fn http_connect_handshake(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    auth: Option<(&str, &str)>,
) -> io::Result<()> {
    validate_no_ctl(host, "http connect host")?;
    let hp = format_host_port(host, port);
    let mut req = format!("CONNECT {hp} HTTP/1.1\r\nHost: {hp}\r\n");
    if let Some((u, pw)) = auth {
        validate_no_ctl(u, "proxy username")?;
        validate_no_ctl(pw, "proxy password")?;
        let token = STANDARD.encode(format!("{u}:{pw}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= 16_384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP CONNECT response header too large",
            ));
        }
        stream.read_exact(&mut byte).await?;
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = std::str::from_utf8(&buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 proxy response"))?;
    let status_line = text.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("HTTP CONNECT rejected: {status_line}"),
        ));
    }
    Ok(())
}

/// Minimal HTTP response returned by `http_request`.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Sends an HTTP/1.1 request over `connect_tunnel` with explicit response size and I/O deadlines.
#[allow(clippy::too_many_arguments)]
pub async fn http_request_with_timeouts(
    method: &str,
    raw_url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy: Option<&ProxyConfig>,
    max_bytes: usize,
    write_timeout: Duration,
    read_timeout: Duration,
) -> io::Result<HttpResponse> {
    let url = Url::parse(raw_url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid url: {e}")))?;
    let use_tls = match url.scheme() {
        "https" => true,
        "http" => false,
        s => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported http scheme: {s}"),
            ))
        }
    };
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "url missing host"))?
        .to_string();
    let port = url
        .port_or_known_default()
        .unwrap_or(if use_tls { 443 } else { 80 });
    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }

    let mut stream = connect_tunnel(&host, port, use_tls, proxy).await?;

    let mut has_host = false;
    validate_no_ctl(method, "http method")?;
    validate_no_ctl(&path, "http path")?;
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    for (k, v) in headers {
        validate_no_ctl(k, "http header name")?;
        validate_no_ctl(v, "http header value")?;
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        let default_port = if use_tls { 443 } else { 80 };
        if port == default_port {
            let bare = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(&host);
            if bare.parse::<std::net::Ipv6Addr>().is_ok() {
                req.push_str(&format!("Host: [{bare}]\r\n"));
            } else {
                req.push_str(&format!("Host: {bare}\r\n"));
            }
        } else {
            req.push_str(&format!("Host: {}\r\n", format_host_port(&host, port)));
        }
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    tokio::time::timeout(write_timeout, async {
        stream.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            stream.write_all(b).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http request write timed out"))??;

    let mut raw = Vec::new();
    let mut tmp = [0u8; 8192];
    tokio::time::timeout(read_timeout, async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            if raw
                .len()
                .checked_add(n)
                .map(|t| t > max_bytes.saturating_add(16_384))
                .unwrap_or(true)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "http response exceeded size limit",
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http response read timed out"))??;

    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed http response"))?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 http header"))?;
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad http status line"))?;

    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let body_slice = &raw[sep + 4..];
    let body = if chunked {
        decode_chunked_limit(body_slice, max_bytes)?
    } else {
        if body_slice.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http response exceeded size limit",
            ));
        }
        body_slice.to_vec()
    };
    Ok(HttpResponse { status, body })
}

/// Sends an HTTP/1.1 request over `connect_tunnel` with an explicit response size limit.
pub async fn http_request_with_limit(
    method: &str,
    raw_url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy: Option<&ProxyConfig>,
    max_bytes: usize,
) -> io::Result<HttpResponse> {
    http_request_with_timeouts(
        method,
        raw_url,
        headers,
        body,
        proxy,
        max_bytes,
        IO_TIMEOUT,
        IO_TIMEOUT,
    )
    .await
}

pub async fn http_request(
    method: &str,
    raw_url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy: Option<&ProxyConfig>,
) -> io::Result<HttpResponse> {
    http_request_with_limit(method, raw_url, headers, body, proxy, MAX_HTTP_RESPONSE_BYTES).await
}

fn decode_chunked_limit(mut data: &[u8], max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated chunk header",
            ));
        };
        let len_line = std::str::from_utf8(&data[..pos])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 chunk len"))?;
        let hex_len = len_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex_len, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        data = &data[pos + 2..];
        if len == 0 {
            break;
        }
        let needed = len
            .checked_add(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;
        let new_total = out
            .len()
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk total overflow"))?;
        if data.len() < needed || new_total > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated or oversized chunk body",
            ));
        }
        out.extend_from_slice(&data[..len]);
        data = &data[needed..];
    }
    Ok(out)
}

/// Connects a WebSocket client over `connect_tunnel` with optional custom `Host`, `Origin`, and proxy.
pub async fn ws_connect(
    ws_url: &str,
    host_header: Option<&str>,
    origin_header: Option<&str>,
    proxy: Option<&ProxyConfig>,
) -> io::Result<WebSocketStream<AsyncStream>> {
    let url = Url::parse(ws_url)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid ws url: {e}")))?;
    let use_tls = match url.scheme() {
        "wss" => true,
        "ws" => false,
        s => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported ws scheme: {s}"),
            ))
        }
    };
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ws url missing host"))?
        .to_string();
    let port = url
        .port_or_known_default()
        .unwrap_or(if use_tls { 443 } else { 80 });
    let stream = connect_tunnel(&host, port, use_tls, proxy).await?;

    let mut req = ws_url
        .into_client_request()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("ws req error: {e}")))?;
    if let Some(h) = host_header {
        validate_no_ctl(h, "host header")?;
        let hv = HeaderValue::from_str(h)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad host: {e}")))?;
        req.headers_mut().insert("Host", hv);
    }
    if let Some(o) = origin_header {
        validate_no_ctl(o, "origin header")?;
        let ov = HeaderValue::from_str(o)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad origin: {e}")))?;
        req.headers_mut().insert("Origin", ov);
    }

    let ws_cfg = WebSocketConfig {
        max_message_size: Some(MAX_WS_MESSAGE_BYTES),
        max_frame_size: Some(MAX_WS_MESSAGE_BYTES),
        ..Default::default()
    };
    let (ws, _) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::client_async_with_config(req, stream, Some(ws_cfg)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ws handshake timed out"))?
    .map_err(|e| io::Error::other(format!("ws handshake failed: {e}")))?;
    Ok(ws)
}

pub fn encode_b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn decode_b64(s: &str) -> io::Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bad base64: {e}")))
}
