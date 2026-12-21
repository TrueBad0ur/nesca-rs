//! Low-level networking for probes: raw TCP, HTTP/TLS, RTSP, FTP and SSH banners.
//!
//! TLS verification defaults to accepting any certificate because the scanner
//! probes arbitrary hosts (matching the original NESCA behaviour with
//! CURLOPT_SSL_VERIFYPEER off). Set `NetConfig::tls_verify` to verify against
//! system CA roots (used by tracker/geo HTTPS and the optional scanner toggle).

use crate::ip::bracket_host;
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

pub const MAX_RESPONSE_SIZE: usize = 350_000;

#[derive(Debug, Clone)]
pub struct NetConfig {
    pub timeout: Duration,
    pub proxy: Option<(String, u16)>,
    pub max_response: usize,
    pub tls_verify: bool,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
            proxy: None,
            max_response: MAX_RESPONSE_SIZE,
            tls_verify: false,
        }
    }
}

fn cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

pub fn connect_tcp(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid host name",
        ));
    }
    let addrs = (host, port).to_socket_addrs()?;
    let deadline = Instant::now() + timeout;
    let mut last_err: Option<io::Error> = None;
    for addr in addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "connect timed out")))
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

fn load_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    let mut paths = Vec::new();
    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        paths.push(std::path::PathBuf::from(path));
    }
    paths.extend(
        [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ]
        .into_iter()
        .map(std::path::PathBuf::from),
    );
    for path in paths {
        let Ok(pem) = std::fs::read_to_string(path) else {
            continue;
        };
        for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
            let Some(end) = block.find("-----END CERTIFICATE-----") else {
                continue;
            };
            let b64: String = block[..end].chars().filter(|c| !c.is_whitespace()).collect();
            if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) {
                let _ = store.add(CertificateDer::from(der));
            }
        }
    }
    #[cfg(target_os = "windows")]
    if store.is_empty() {
        load_windows_root_store(&mut store);
    }
    store
}

#[cfg(target_os = "windows")]
fn load_windows_root_store(store: &mut RootCertStore) {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW,
    };
    static ROOT_NAME: &[u16] = &[
        b'R' as u16,
        b'O' as u16,
        b'O' as u16,
        b'T' as u16,
        0,
    ];
    let handle = unsafe { CertOpenSystemStoreW(0, ROOT_NAME.as_ptr()) };
    if handle.is_null() {
        return;
    }
    let mut current: *const CERT_CONTEXT = std::ptr::null();
    loop {
        let next = unsafe { CertEnumCertificatesInStore(handle, current) };
        if next.is_null() {
            break;
        }
        let cert = unsafe { &*next };
        if !cert.pbCertEncoded.is_null() && cert.cbCertEncoded > 0 {
            let der = unsafe {
                std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize)
            }
            .to_vec();
            let _ = store.add(CertificateDer::from(der));
        }
        current = next;
    }
    unsafe {
        CertCloseStore(handle, 0);
    }
}

// rustls deprecates the ring provider because ring has no post-quantum key
// exchange; this build intentionally avoids the native aws-lc-rs dependency.
#[allow(deprecated)]
fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn build_tls_config(verify: bool) -> Arc<ClientConfig> {
    let _ = ring_crypto_provider().install_default();
    let provider = ring_crypto_provider();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions");
    let config = if verify {
        builder
            .with_root_certificates(load_root_store())
            .with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    };
    Arc::new(config)
}

fn tls_config(verify: bool) -> &'static Arc<ClientConfig> {
    static INSECURE: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| build_tls_config(false));
    static VERIFIED: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| build_tls_config(true));
    if verify {
        &VERIFIED
    } else {
        &INSECURE
    }
}

enum Conn {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Conn {
    fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.set_read_timeout(d),
            Conn::Tls(s) => s.sock.set_read_timeout(d),
        }
    }

    fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.set_write_timeout(d),
            Conn::Tls(s) => s.sock.set_write_timeout(d),
        }
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

fn is_retryable(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn write_all_deadline(
    conn: &mut Conn,
    data: &[u8],
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> io::Result<()> {
    let mut written = 0;
    while written < data.len() {
        if cancelled(cancel) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "write timed out"));
        }
        let step = (deadline - now).min(Duration::from_millis(200));
        conn.set_write_timeout(Some(step))?;
        match conn.write(&data[written..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")),
            Ok(n) => written += n,
            Err(e) if is_retryable(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    // Flush TLS buffers as well.
    loop {
        if Instant::now() >= deadline {
            return Ok(());
        }
        conn.set_write_timeout(Some(Duration::from_millis(200)))?;
        match conn.flush() {
            Ok(()) => return Ok(()),
            Err(e) if is_retryable(&e) => continue,
            Err(e) => return Err(e),
        }
    }
}

fn read_until_deadline(
    conn: &mut Conn,
    max: usize,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
    stop_on: impl Fn(&[u8]) -> bool,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if cancelled(cancel) {
            break;
        }
        if stop_on(&out) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(Duration::from_millis(200));
        conn.set_read_timeout(Some(step))?;
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(max.saturating_sub(out.len()));
                out.extend_from_slice(&chunk[..take]);
                if out.len() >= max {
                    break;
                }
            }
            Err(e) if is_retryable(&e) => continue,
            Err(_) => break,
        }
    }
    Ok(out)
}

fn open_connection(
    host: &str,
    port: u16,
    use_tls: bool,
    cfg: &NetConfig,
    cancel: Option<&AtomicBool>,
) -> Result<(Conn, bool), String> {
    let deadline = Instant::now() + cfg.timeout;
    let proxy = cfg.proxy.as_ref().filter(|(h, p)| !h.trim().is_empty() && *p != 0);
    let (mut tcp, connected_to_proxy) = match proxy {
        Some((proxy_host, proxy_port)) => {
            let tcp = connect_tcp(proxy_host.trim(), *proxy_port, cfg.timeout)
                .map_err(|e| format!("proxy connect failed: {e}"))?;
            (tcp, true)
        }
        None => {
            let tcp = connect_tcp(host, port, cfg.timeout)
                .map_err(|e| format!("connect failed: {e}"))?;
            (tcp, false)
        }
    };

    if connected_to_proxy && use_tls {
        let (proxy_host, proxy_port) = proxy.expect("proxy must exist");
        let _ = proxy_host;
        let _ = proxy_port;
        let bracketed = bracket_host(host);
        let connect_req = format!(
            "CONNECT {bracketed}:{port} HTTP/1.0\r\nHost: {bracketed}:{port}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        let mut plain = Conn::Plain(tcp);
        write_all_deadline(&mut plain, connect_req.as_bytes(), deadline, cancel)
            .map_err(|e| format!("proxy CONNECT write failed: {e}"))?;
        let reply = read_until_deadline(
            &mut plain,
            cfg.max_response.min(64 * 1024),
            deadline,
            cancel,
            |buf| buf.windows(4).any(|w| w == b"\r\n\r\n"),
        )
        .map_err(|e| format!("proxy CONNECT read failed: {e}"))?;
        let reply_text = String::from_utf8_lossy(&reply);
        if !reply_text.starts_with("HTTP/") || !reply_text.contains(" 200") {
            return Err("proxy CONNECT rejected".to_string());
        }
        tcp = match plain {
            Conn::Plain(s) => s,
            Conn::Tls(_) => unreachable!(),
        };
    }

    let conn = if use_tls {
        // Handshake happens on the first read/write with blocking-ish timeouts.
        let _ = tcp.set_read_timeout(Some(cfg.timeout));
        let _ = tcp.set_write_timeout(Some(cfg.timeout));
        let server_name = ServerName::try_from(host.to_string())
            .or_else(|_| ServerName::try_from("localhost").map(|n| n.to_owned()))
            .map_err(|e| format!("invalid TLS server name: {e}"))?;
        let connection = ClientConnection::new(tls_config(cfg.tls_verify).clone(), server_name)
            .map_err(|e| format!("TLS init failed: {e}"))?;
        Conn::Tls(Box::new(StreamOwned::new(connection, tcp)))
    } else {
        Conn::Plain(tcp)
    };
    Ok((conn, connected_to_proxy))
}

fn host_header(host: &str, port: u16) -> String {
    format!("{}:{port}", bracket_host(host))
}

fn sanitize_http_path(path: &str) -> String {
    let raw = if path.trim().is_empty() { "/" } else { path.trim() };
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        if ch.is_control() || ch == ' ' {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        } else {
            out.push(ch);
        }
    }
    if !out.starts_with('/') {
        out.insert(0, '/');
    }
    out
}

/// Performs an HTTP request and returns the raw response bytes.
#[allow(clippy::too_many_arguments)]
pub fn http_exchange(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    extra_headers: &[(String, String)],
    body: Option<&str>,
    use_tls: bool,
    cfg: &NetConfig,
    cancel: Option<&AtomicBool>,
) -> Result<(String, Vec<u8>), String> {
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid HTTP host".to_string());
    }
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_uppercase())
    {
        return Err("invalid HTTP method".to_string());
    }
    for (key, value) in extra_headers {
        if key.is_empty()
            || key.bytes().any(|b| b.is_ascii_control() || b == b':')
            || value.bytes().any(|b| b.is_ascii_control())
        {
            return Err("invalid HTTP header".to_string());
        }
    }
    let path = sanitize_http_path(path);
    let host_hdr = host_header(host, port);
    let proxy_active = cfg.proxy.as_ref().is_some_and(|(h, p)| !h.trim().is_empty() && *p != 0);
    let target = if proxy_active && !use_tls {
        format!("http://{}:{port}{path}", bracket_host(host))
    } else {
        path.clone()
    };
    let mut request = format!("{method} {target} HTTP/1.1\r\n");
    request.push_str(&format!("Host: {host_hdr}\r\n"));
    request.push_str("User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:35.0) Gecko/20100101 Firefox/35.0\r\n");
    request.push_str("Accept: */*\r\n");
    for (k, v) in extra_headers {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        request.push_str(&format!("Content-Length: {}\r\n", b.as_bytes().len()));
        if !extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        {
            request.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        }
    }
    request.push_str("Connection: close\r\n\r\n");
    if let Some(b) = body {
        request.push_str(b);
    }

    let deadline = Instant::now() + cfg.timeout;
    let (mut conn, _) = open_connection(host, port, use_tls, cfg, cancel)?;
    write_all_deadline(&mut conn, request.as_bytes(), deadline, cancel)
        .map_err(|e| format!("request write failed: {e}"))?;
    let response = read_until_deadline(&mut conn, cfg.max_response.max(1), deadline, cancel, |_| false)
        .map_err(|e| format!("response read failed: {e}"))?;
    if response.is_empty() {
        return Err("empty response".to_string());
    }
    Ok((request, response))
}

pub struct ProbeOutput {
    pub request: String,
    pub response: Vec<u8>,
}

/// HTTP/HTTPS probe of `GET /` on the given port (443 uses TLS).
pub fn probe_http(
    host: &str,
    port: u16,
    cfg: &NetConfig,
    cancel: Option<&AtomicBool>,
) -> Result<ProbeOutput, String> {
    let use_tls = port == 443 || port == 8443;
    let (request, response) = http_exchange(
        host,
        port,
        "GET",
        "/",
        &[],
        None,
        use_tls,
        cfg,
        cancel,
    )?;
    Ok(ProbeOutput { request, response })
}

/// Streaming HTTP response body (used by the native MJPEG/snapshot camera player).
pub struct HttpBodyStream {
    conn: Conn,
    prefix: Vec<u8>,
    prefix_pos: usize,
    pub status: u16,
    pub content_type: String,
    pub content_length: Option<usize>,
}

impl Read for HttpBodyStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.prefix_pos < self.prefix.len() {
            let available = &self.prefix[self.prefix_pos..];
            let take = available.len().min(buf.len());
            buf[..take].copy_from_slice(&available[..take]);
            self.prefix_pos += take;
            return Ok(take);
        }
        self.conn.read(buf)
    }
}

/// Opens an HTTP(S) GET request and returns the streaming body without waiting
/// for connection close (needed for multipart/x-mixed-replace MJPEG streams).
pub fn open_http_stream(
    host: &str,
    port: u16,
    path: &str,
    use_tls: bool,
    cfg: &NetConfig,
    authorization: Option<&str>,
) -> Result<HttpBodyStream, String> {
    let deadline = Instant::now() + cfg.timeout;
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid HTTP host".to_string());
    }
    let path = sanitize_http_path(path);
    let (mut conn, _) = open_connection(host, port, use_tls, cfg, None)?;
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}:{port}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:35.0) Gecko/20100101 Firefox/35.0\r\nAccept: */*\r\nConnection: close\r\n",
        bracket_host(host)
    );
    if let Some(auth) = authorization {
        request.push_str(&format!("Authorization: {auth}\r\n"));
    }
    request.push_str("\r\n");
    write_all_deadline(&mut conn, request.as_bytes(), deadline, None)
        .map_err(|e| format!("HTTP request write failed: {e}"))?;
    let raw = read_until_deadline(&mut conn, 64 * 1024, deadline, None, |buf| {
        buf.windows(4).any(|w| w == b"\r\n\r\n")
    })
    .map_err(|e| format!("HTTP header read failed: {e}"))?;
    let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("HTTP header incomplete".to_string());
    };
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    if !first.starts_with("HTTP/") {
        return Err(format!("not an HTTP response: {first}"));
    }
    let status: u16 = first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid HTTP status line: {first}"))?;
    let mut content_type = String::new();
    let mut content_length = None;
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            if key == "content-type" {
                content_type = value.to_string();
            } else if key == "content-length" {
                content_length = value.parse().ok();
            }
        }
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    let _ = conn.set_read_timeout(Some(cfg.timeout));
    let prefix = raw[head_end + 4..].to_vec();
    Ok(HttpBodyStream {
        conn,
        prefix,
        prefix_pos: 0,
        status,
        content_type,
        content_length,
    })
}

/// RTSP DESCRIBE/OPTIONS probe for port 554 and similar services.
pub fn probe_rtsp(
    host: &str,
    port: u16,
    cfg: &NetConfig,
    cancel: Option<&AtomicBool>,
) -> Result<ProbeOutput, String> {
    let request = format!(
        "OPTIONS rtsp://{}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:35.0) Gecko/20100101 Firefox/35.0\r\n\r\n",
        bracket_host(host)
    );
    let tcp = connect_tcp(host, port, cfg.timeout).map_err(|e| format!("connect failed: {e}"))?;
    let _ = tcp.set_read_timeout(Some(cfg.timeout));
    let _ = tcp.set_write_timeout(Some(cfg.timeout));
    let mut conn = Conn::Plain(tcp);
    let deadline = Instant::now() + cfg.timeout;
    write_all_deadline(&mut conn, request.as_bytes(), deadline, cancel)
        .map_err(|e| format!("request write failed: {e}"))?;
    let response = read_until_deadline(&mut conn, 64 * 1024, deadline, cancel, |buf| {
        buf.windows(4).any(|w| w == b"\r\n\r\n")
    })
    .map_err(|e| format!("response read failed: {e}"))?;
    if response.is_empty() {
        return Err("empty response".to_string());
    }
    Ok(ProbeOutput { request, response })
}

/// Reads a single protocol banner line (FTP/SSH) without waiting for EOF.
pub fn probe_banner(
    host: &str,
    port: u16,
    cfg: &NetConfig,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, String> {
    let tcp = connect_tcp(host, port, cfg.timeout).map_err(|e| format!("connect failed: {e}"))?;
    let _ = tcp.set_read_timeout(Some(cfg.timeout));
    let _ = tcp.set_write_timeout(Some(cfg.timeout));
    let mut conn = Conn::Plain(tcp);
    let deadline = Instant::now() + cfg.timeout;
    let banner = read_until_deadline(&mut conn, 2048, deadline, cancel, |buf| {
        buf.contains(&b'\n') || buf.len() >= 512
    })
    .map_err(|e| format!("banner read failed: {e}"))?;
    if banner.is_empty() {
        return Err("empty banner".to_string());
    }
    Ok(banner)
}

/// TCP-only port check used for ports whose banners must not be read (e.g. 9000, 37777).
pub fn port_open(host: &str, port: u16, timeout: Duration) -> bool {
    connect_tcp(host, port, timeout).is_ok()
}

/// Resolves the first IPv4/IPv6 socket address for logging.
pub fn resolve_first(host: &str, port: u16, _timeout: Duration) -> Option<String> {
    let mut addrs = (host, port).to_socket_addrs().ok()?;
    addrs.next().map(|a| a.ip().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_http_path_and_rejects_header_injection() {
        assert_eq!(sanitize_http_path(""), "/");
        assert_eq!(sanitize_http_path("relative"), "/relative");
        assert_eq!(sanitize_http_path("/a b\r\nX-Evil: 1"), "/a%20b%0D%0AX-Evil:%201");
        let cfg = NetConfig::default();
        let bad_host = http_exchange("bad host", 80, "GET", "/", &[], None, false, &cfg, None);
        assert!(bad_host.is_err());
        let bad_header = http_exchange(
            "127.0.0.1",
            1,
            "GET",
            "/",
            &[("X-Test".to_string(), "a\r\nb".to_string())],
            None,
            false,
            &cfg,
            None,
        );
        assert!(bad_header.is_err());
    }

    #[test]
    fn host_header_includes_port() {
        assert_eq!(host_header("1.2.3.4", 8080), "1.2.3.4:8080");
    }

    #[test]
    fn connect_fails_fast_for_closed_local_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let res = connect_tcp("127.0.0.1", port, Duration::from_millis(300));
        assert!(res.is_err());
    }

    #[test]
    fn http_exchange_reads_mock_response() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with("GET / HTTP/1.1\r\n"));
            assert!(req.contains("Host: 127.0.0.1:"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><title>Mock</title></html>")
                .unwrap();
        });
        let out = probe_http("127.0.0.1", port, &NetConfig::default(), None).unwrap();
        handle.join().unwrap();
        let resp = crate::fingerprint::parse_http_response(&out.response).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(crate::fingerprint::extract_title(&resp.body_text()).as_deref(), Some("Mock"));
    }
}
