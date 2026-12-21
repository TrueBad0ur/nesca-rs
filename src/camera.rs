//! Camera stream discovery: vendor-aware RTSP/snapshot URL candidates and
//! RTSP `DESCRIBE` probing with Basic authentication.

use crate::ip::bracket_host;
use crate::net;
use base64::Engine as _;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCandidate {
    pub url: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspUrlParts {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub user: Option<String>,
    pub pass: Option<String>,
}

/// Parses `rtsp://[user:pass@]host[:port]/path`, including bracketed IPv6 hosts.
pub fn parse_rtsp_url(url: &str) -> Option<RtspUrlParts> {
    let rest = url.strip_prefix("rtsp://")?;
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (creds, hostport) = match authority.rsplit_once('@') {
        Some((c, h)) => (Some(c), h),
        None => (None, authority),
    };
    let (user, pass) = match creds {
        Some(c) => match c.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(c.to_string()), None),
        },
        None => (None, None),
    };
    let (host, port) = if hostport.starts_with('[') {
        let end = hostport.find(']')?;
        let host = hostport[1..end].to_string();
        let after = &hostport[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse().ok()?
        } else {
            554
        };
        (host, port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().ok()?),
            _ => (hostport.to_string(), 554),
        }
    };
    if host.is_empty() {
        return None;
    }
    let path = if path_part.is_empty() { "/" } else { path_part };
    Some(RtspUrlParts {
        host,
        port,
        path: path.to_string(),
        user,
        pass,
    })
}

fn url_escape_userinfo(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn auth_prefix(user: Option<&str>, pass: Option<&str>) -> String {
    match (user, pass) {
        (Some(u), Some(p)) if !u.is_empty() => {
            format!("{}:{}@", url_escape_userinfo(u), url_escape_userinfo(p))
        }
        (Some(u), None) if !u.is_empty() => format!("{}@", url_escape_userinfo(u)),
        _ => String::new(),
    }
}

fn vendor_rtsp_paths(vendor: &str) -> Vec<(&'static str, &'static str)> {
    let lower = vendor.to_ascii_lowercase();
    if lower.contains("hikvision") {
        return vec![
            ("/Streaming/Channels/101", "Hikvision main stream"),
            ("/Streaming/Channels/102", "Hikvision substream"),
            ("/ISAPI/Streaming/channels/101", "Hikvision ISAPI"),
        ];
    }
    if lower.contains("dahua") {
        return vec![
            ("/cam/realmonitor?channel=1&subtype=0", "Dahua main stream"),
            ("/cam/realmonitor?channel=1&subtype=1", "Dahua substream"),
        ];
    }
    if lower.contains("axis") {
        return vec![("/axis-media/media.amp", "Axis media")];
    }
    if lower.contains("sony") {
        return vec![("/video1", "Sony video1"), ("/live", "Sony live")];
    }
    if lower.contains("d-link") || lower.contains("dlink") {
        return vec![("/live.sdp", "D-Link live"), ("/play1.sdp", "D-Link play")];
    }
    if lower.contains("netgear") || lower.contains("tp-link") || lower.contains("asus") {
        return vec![("/live/ch0", "Router camera"), ("/stream1", "Stream 1")];
    }
    vec![
        ("/", "RTSP root"),
        ("/live", "Live"),
        ("/stream1", "Stream 1"),
        ("/onvif1", "ONVIF 1"),
    ]
}

/// Builds likely RTSP and HTTP MJPEG/snapshot URLs for a camera/device.
pub fn candidate_stream_urls(
    vendor: &str,
    found_host: &str,
    found_port: u16,
    user: Option<&str>,
    pass: Option<&str>,
) -> Vec<StreamCandidate> {
    let bracketed = bracket_host(found_host);
    let auth = auth_prefix(user, pass);
    let mut ports = Vec::new();
    if found_port != 0 {
        ports.push(found_port);
    }
    if !ports.contains(&554) {
        ports.insert(0, 554);
    }
    if found_port != 0 && found_port != 554 && !ports.contains(&found_port) {
        ports.push(found_port);
    }
    let lower_vendor = vendor.to_ascii_lowercase();
    let mut rtsp = Vec::new();
    let mut seen = HashSet::new();
    for port in ports {
        for (path, label) in vendor_rtsp_paths(vendor) {
            let url = format!("rtsp://{auth}{bracketed}:{port}{path}");
            if seen.insert(url.clone()) {
                rtsp.push(StreamCandidate {
                    url,
                    label: format!("{label} :{port}"),
                });
            }
        }
    }
    // HTTP MJPEG/snapshot candidates use the scanned HTTP port when available.
    let mut http = Vec::new();
    if found_port != 0 && found_port != 554 && found_port != 443 {
        let cred_query = match (user, pass) {
            (Some(u), Some(p)) if !u.is_empty() => format!(
                "user={}&pwd={}",
                url_escape_userinfo(u),
                url_escape_userinfo(p)
            ),
            _ => "user=admin&pwd=".to_string(),
        };
        let mut paths: Vec<(String, &'static str)> = Vec::new();
        if lower_vendor.contains("hikvision") {
            paths.push(("/ISAPI/Streaming/channels/101/picture".into(), "Hikvision still"));
            paths.push(("/Streaming/Channels/101/picture".into(), "Hikvision still alt"));
        } else if lower_vendor.contains("axis") {
            paths.push(("/mjpg/video.mjpg".into(), "Axis MJPEG"));
            paths.push(("/axis-cgi/mjpg/video.cgi".into(), "Axis CGI MJPEG"));
            paths.push(("/axis-cgi/jpg/image.cgi".into(), "Axis still"));
        } else if lower_vendor.contains("mobotix") {
            paths.push((
                "/cgi-bin/faststream.jpg?stream=half&fps=15".into(),
                "Mobotix faststream",
            ));
            paths.push(("/cgi-bin/image.jpg".into(), "Mobotix still"));
        } else if lower_vendor.contains("dahua") {
            paths.push(("/snapshot.jpg".into(), "Dahua still"));
            paths.push(("/onvif-http/snapshot".into(), "ONVIF still"));
        } else {
            paths.push((format!("/videostream.cgi?{cred_query}"), "MJPEG videostream"));
            paths.push(("/mjpg/video.mjpg".into(), "MJPEG mjpg"));
            paths.push(("/video.mjpg".into(), "MJPEG video"));
            paths.push(("/cam_1.cgi".into(), "MJPEG cam_1"));
            paths.push((
                "/cgi-bin/faststream.jpg?stream=half&fps=15".into(),
                "Mobotix faststream",
            ));
            paths.push(("/snapshot.jpg".into(), "Still snapshot"));
            paths.push(("/tmpfs/auto.jpg".into(), "Still auto"));
            paths.push(("/onvif-http/snapshot".into(), "Still ONVIF"));
        }
        for (path, label) in paths {
            let url = format!("http://{auth}{bracketed}:{found_port}{path}");
            if seen.insert(url.clone()) {
                http.push(StreamCandidate {
                    url,
                    label: format!("{label} :{found_port}"),
                });
            }
        }
    }
    let http_first = ["axis", "ip camera", "mobotix", "foscam", "d-link", "dlink"]
        .iter()
        .any(|needle| lower_vendor.contains(needle));
    if http_first {
        http.extend(rtsp);
        http
    } else {
        rtsp.extend(http);
        rtsp
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspDescribeResult {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub codec: Option<String>,
}

impl RtspDescribeResult {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Sends an RTSP `DESCRIBE` request and parses the reply.
pub fn probe_rtsp_describe(
    host: &str,
    port: u16,
    path: &str,
    auth: Option<(&str, &str)>,
    timeout: Duration,
) -> Result<RtspDescribeResult, String> {
    let bracketed = bracket_host(host);
    let uri_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let uri = format!("rtsp://{bracketed}:{port}{uri_path}");
    let basic_header = auth.map(|(u, p)| {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        format!("Basic {token}")
    });
    let first = request_describe(host, port, &uri, basic_header.as_deref(), timeout)?;
    if first.status == 401 {
        if let Some((u, p)) = auth {
            let digest_challenge = first
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
                .map(|(_, v)| v.as_str())
                .filter(|v| v.trim().to_ascii_lowercase().starts_with("digest"));
            if let Some(challenge) = digest_challenge {
                if let Some(header) = crate::auth::digest_authorization(u, p, "DESCRIBE", &uri, challenge) {
                    return request_describe(host, port, &uri, Some(&header), timeout);
                }
            }
        }
    }
    Ok(first)
}

fn request_describe(
    host: &str,
    port: u16,
    uri: &str,
    auth_header: Option<&str>,
    timeout: Duration,
) -> Result<RtspDescribeResult, String> {
    let mut request = format!(
        "DESCRIBE {uri} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:35.0) Gecko/20100101 Firefox/35.0\r\nAccept: application/sdp\r\n"
    );
    if let Some(header) = auth_header {
        request.push_str(&format!("Authorization: {header}\r\n"));
    }
    request.push_str("\r\n");

    let mut stream = net::connect_tcp(host, port, timeout).map_err(|e| format!("connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let response = read_response(&mut stream, timeout);
    if response.is_empty() {
        return Err("empty RTSP response".to_string());
    }
    let text = String::from_utf8_lossy(&response).to_string();
    let (head, body) = match text.find("\r\n\r\n") {
        Some(idx) => (&text[..idx], text[idx + 4..].to_string()),
        None => (text.as_str(), String::new()),
    };
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("").trim();
    let mut parts = first.split_whitespace();
    let _version = parts.next().unwrap_or("");
    if !first.starts_with("RTSP/") {
        return Err(format!("not an RTSP response: {first}"));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid RTSP status line: {first}"))?;
    let reason = parts.collect::<Vec<_>>().join(" ");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.trim().split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let codec = parse_sdp_codec(&body);
    Ok(RtspDescribeResult {
        status,
        reason,
        headers,
        body,
        codec,
    })
}

/// Probes common RTSP paths with the supplied credentials, returning the first
/// path that answers 200 (used by the port-554 credential brute force).
pub fn probe_rtsp_credentials(
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    timeout: Duration,
) -> Result<Option<String>, String> {
    for path in ["/", "/live", "/Streaming/Channels/101", "/cam/realmonitor?channel=1&subtype=0"] {
        let response = probe_rtsp_describe(host, port, path, Some((user, pass)), timeout)?;
        if response.status == 200 {
            return Ok(Some(path.to_string()));
        }
        if response.status == 401 || response.status == 403 {
            return Ok(None);
        }
    }
    Ok(None)
}

fn read_response(stream: &mut TcpStream, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let _ = stream.set_read_timeout(Some((deadline - now).min(Duration::from_millis(200))));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if out.len() > 128 * 1024 {
                    break;
                }
                if let Some(pos) = crate::fingerprint::find_subslice(&out, b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&out[..pos]);
                    let content_length = head
                        .lines()
                        .find_map(|l| {
                            let lower = l.to_ascii_lowercase();
                            lower
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if out.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
            Err(_) => break,
        }
    }
    out
}

pub fn parse_sdp_codec(sdp: &str) -> Option<String> {
    let mut payload_types = Vec::new();
    for line in sdp.lines() {
        if let Some(rest) = line.trim().strip_prefix("m=video ") {
            for token in rest.split_whitespace().skip(1) {
                if token.chars().all(|c| c.is_ascii_digit()) {
                    payload_types.push(token.to_string());
                }
            }
        }
    }
    for line in sdp.lines() {
        if let Some(rest) = line.trim().strip_prefix("a=rtpmap:") {
            if let Some((pt, codec)) = rest.split_once(' ') {
                if payload_types.is_empty() || payload_types.iter().any(|t| t == pt.trim()) {
                    return Some(
                        codec
                            .split('/')
                            .next()
                            .unwrap_or(codec)
                            .to_ascii_uppercase(),
                    );
                }
            }
        }
    }
    None
}

/// Probes a candidate RTSP URL, using embedded credentials when present.
pub fn probe_candidate(candidate: &str, timeout: Duration) -> Result<RtspDescribeResult, String> {
    let parts = parse_rtsp_url(candidate).ok_or_else(|| "invalid RTSP URL".to_string())?;
    let auth = parts
        .user
        .as_deref()
        .zip(parts.pass.as_deref());
    probe_rtsp_describe(&parts.host, parts.port, &parts.path, auth, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rtsp_urls_with_ipv6() {
        let p = parse_rtsp_url("rtsp://admin:pw@[2001:db8::1]:554/Streaming/Channels/101").unwrap();
        assert_eq!(p.host, "2001:db8::1");
        assert_eq!(p.port, 554);
        assert_eq!(p.path, "/Streaming/Channels/101");
        assert_eq!(p.user.as_deref(), Some("admin"));
        assert_eq!(p.pass.as_deref(), Some("pw"));
        let p = parse_rtsp_url("rtsp://10.0.0.5/live").unwrap();
        assert_eq!(p.host, "10.0.0.5");
        assert_eq!(p.port, 554);
        assert_eq!(p.path, "/live");
        assert!(parse_rtsp_url("http://x/").is_none());
    }

    #[test]
    fn candidates_respect_vendor_credentials_and_ipv6() {
        let list = candidate_stream_urls("Hikvision", "2001:db8::1", 80, Some("admin"), Some("pw"));
        assert!(list.iter().any(|c| c.url == "rtsp://admin:pw@[2001:db8::1]:554/Streaming/Channels/101"));
        assert!(list.iter().any(|c| c.url.contains("http://admin:pw@[2001:db8::1]:80/ISAPI/")));
        let list = candidate_stream_urls("Dahua", "10.0.0.5", 554, None, None);
        assert!(list.iter().any(|c| c.url == "rtsp://10.0.0.5:554/cam/realmonitor?channel=1&subtype=0"));
        let list = candidate_stream_urls("Unknown", "10.0.0.5", 8080, None, None);
        assert!(list.iter().any(|c| c.url.contains(":554/live")));
        assert!(list.iter().any(|c| c.url.contains(":8080/live")));
        let generic = candidate_stream_urls("IP Camera", "10.0.0.5", 80, None, None);
        assert!(generic[0].url.contains("/videostream.cgi?user=admin&pwd="));
        assert!(generic.iter().any(|c| c.url.contains("/mjpg/video.mjpg")));
        let axis = candidate_stream_urls("Axis", "10.0.0.5", 8082, None, None);
        assert!(axis[0].url.ends_with(":8082/mjpg/video.mjpg"));
        assert!(axis.iter().any(|c| c.label.contains("still")));
        let mobotix = candidate_stream_urls("Mobotix", "10.0.0.5", 80, None, None);
        assert!(mobotix[0].url.contains("/cgi-bin/faststream.jpg"));
        let with_creds = candidate_stream_urls("IP Camera", "10.0.0.5", 80, Some("demo"), Some("p w"));
        assert!(with_creds[0].url.contains("/videostream.cgi?user=demo&pwd=p%20w"));
    }

    #[test]
    fn sdp_codec_extraction() {
        let sdp = "v=0\r\no=- 0 0 IN IP4 1.2.3.4\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
        assert_eq!(parse_sdp_codec(sdp).as_deref(), Some("H264"));
        assert_eq!(parse_sdp_codec("v=0\r\n").as_deref(), None);
    }

    #[test]
    fn probes_mock_rtsp_server_with_basic_auth() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let expected = base64::engine::general_purpose::STANDARD.encode("admin:pw");
                if req.contains(&format!("Authorization: Basic {expected}")) {
                    let body = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
                    let resp = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    stream
                        .write_all(b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm=\"cam\"\r\n\r\n")
                        .unwrap();
                }
            }
        });
        let unauth = probe_rtsp_describe("127.0.0.1", port, "/live", None, Duration::from_secs(2)).unwrap();
        assert_eq!(unauth.status, 401);
        let ok = probe_rtsp_describe(
            "127.0.0.1",
            port,
            "/live",
            Some(("admin", "pw")),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.codec.as_deref(), Some("H264"));
        handle.join().unwrap();
    }
    #[test]
    fn probes_rtsp_digest_auth_after_challenge() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let challenge = "Digest realm=\"cam\", nonce=\"n1\", qop=\"auth\"";
        let uri = format!("rtsp://127.0.0.1:{port}/live");
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let cnonce = req
                    .split("cnonce=\"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
                    .unwrap_or("");
                let expected = crate::auth::digest_authorization_with_cnonce(
                    "admin", "pw", "DESCRIBE", &uri, challenge, cnonce,
                )
                .unwrap();
                if req.contains(&format!("Authorization: {expected}")) {
                    let body = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
                    let resp = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    let resp = format!(
                        "RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: {challenge}\r\n\r\n"
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                }
            }
        });
        let ok = probe_rtsp_describe(
            "127.0.0.1",
            port,
            "/live",
            Some(("admin", "pw")),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.codec.as_deref(), Some("H264"));
        handle.join().unwrap();
    }

}
