//! HTTP/RTSP/FTP/SSH response parsing and service fingerprinting.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Category {
    Camera,
    BasicAuth,
    Other,
    Ftp,
    Ssh,
    Telnet,
}

impl Category {
    pub fn file_name(self) -> &'static str {
        match self {
            Category::Camera => "camera.html",
            Category::BasicAuth => "auth.html",
            Category::Other => "other.html",
            Category::Ftp => "ftp.html",
            Category::Ssh => "ssh.html",
            Category::Telnet => "telnet.html",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Category::Camera => "Cameras",
            Category::BasicAuth => "Basic Auth",
            Category::Other => "Other",
            Category::Ftp => "FTP",
            Category::Ssh => "SSH",
            Category::Telnet => "Telnet",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    Basic,
    Digest,
    Other,
}

#[derive(Debug, Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub raw_size: usize,
    pub raw: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let wanted = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == wanted)
            .map(|(_, v)| v.as_str())
    }

    pub fn header_contains(&self, needle: &str) -> bool {
        let needle = needle.to_ascii_lowercase();
        self.headers
            .iter()
            .any(|(k, v)| k.to_ascii_lowercase().contains(&needle) || v.to_ascii_lowercase().contains(&needle))
    }

    pub fn body_text(&self) -> String {
        decode_text(&self.body)
    }

    pub fn raw_text(&self) -> String {
        decode_text(&self.raw)
    }

    pub fn summary(&self) -> String {
        if self.reason.is_empty() {
            format!("HTTP {}", self.status)
        } else {
            format!("HTTP {} {}", self.status, self.reason)
        }
    }

    pub fn auth_scheme(&self) -> Option<AuthScheme> {
        let value = self
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate"))
            .map(|(_, v)| v.to_ascii_lowercase())?;
        if value.contains("basic") {
            Some(AuthScheme::Basic)
        } else if value.contains("digest") {
            Some(AuthScheme::Digest)
        } else {
            Some(AuthScheme::Other)
        }
    }

    pub fn is_redirect(&self) -> bool {
        (300..=399).contains(&self.status)
    }
}

pub fn decode_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => String::from_utf8_lossy(bytes).to_string(),
    }
}

/// Parses an HTTP/1.x response. Returns `None` if the first line does not look
/// like an HTTP status line.
pub fn parse_http_response(bytes: &[u8]) -> Option<HttpResponse> {
    let header_end = find_subslice(bytes, b"\r\n\r\n")
        .map(|i| (i, i + 4))
        .or_else(|| find_subslice(bytes, b"\n\n").map(|i| (i, i + 2)));
    let (head_bytes, body_start) = match header_end {
        Some((end, start)) => (&bytes[..end], start),
        None => (bytes, bytes.len()),
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.lines();
    let first = lines.next()?.trim_end_matches('\r');
    if !first.starts_with("HTTP/") && !first.starts_with("RTSP/") {
        return None;
    }
    let mut parts = first.split_whitespace();
    let _version = parts.next()?;
    let status: u16 = parts.next()?.parse().ok()?;
    let reason = parts.collect::<Vec<_>>().join(" ");
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let body = bytes.get(body_start..).unwrap_or(&[]).to_vec();
    Some(HttpResponse {
        status,
        reason,
        headers,
        body,
        raw_size: bytes.len(),
        raw: bytes.to_vec(),
    })
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn decode_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        if let Some(semi) = tail.find(';').filter(|&s| s <= 10) {
            let entity = &tail[1..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" | "#39" => Some('\''),
                "nbsp" => Some(' '),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => entity[1..]
                    .parse::<u32>()
                    .ok()
                    .and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &tail[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &tail[1..];
    }
    out.push_str(rest);
    out
}

/// Extracts the first `<title>` from an HTML document.
pub fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = lower[start..].find('>')? + start + 1;
    let rest_lower = &lower[open_end..];
    let close = rest_lower
        .find("</title")
        .or_else(|| rest_lower.find('<'))
        .unwrap_or(rest_lower.len());
    let raw = &html[open_end..open_end + close];
    let decoded = decode_entities(raw);
    let collapsed = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(200).collect())
    }
}

pub fn resolve_redirect_path(location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() {
        return None;
    }
    if let Some(rest) = loc
        .strip_prefix("http://")
        .or_else(|| loc.strip_prefix("https://"))
    {
        let (_, path) = rest.split_once('/').unwrap_or((rest, ""));
        return Some(format!("/{path}"));
    }
    if loc.starts_with('/') {
        Some(loc.to_string())
    } else {
        Some(format!("/{loc}"))
    }
}

/// Extracts the redirect path from an HTML `<meta http-equiv="refresh">` tag.
pub fn meta_refresh_path(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("<meta") {
        let start = pos + rel;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(lower.len());
        let tag_lower = &lower[start..end];
        if tag_lower.contains("refresh") {
            if let Some(url_pos) = tag_lower.find("url=") {
                let raw = html[start + url_pos + 4..end].trim_start_matches([' ', '\t']);
                let value = if let Some(quote) = raw.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    raw[1..].split(quote).next().unwrap_or("")
                } else {
                    raw.trim_start_matches(['"', '\''])
                        .split(['>', ' ', '\t', '"', '\''])
                        .next()
                        .unwrap_or("")
                };
                let decoded = decode_entities(value.trim());
                if !decoded.is_empty() {
                    return resolve_redirect_path(&decoded);
                }
            }
        }
        pos = end + 1;
    }
    None
}

/// Ordered camera/NAS/router signatures, checked against lowercased text.
const CAMERA_SIGNATURES: &[(&str, &[&str])] = &[
    ("Hikvision", &["hikvision", "dvrnvr", "doc/page/login.asp", "webs/btn", "ivms"]),
    ("Dahua", &["dahua", "dh-ipc", "dh-sd", "webservice/login"]),
    ("Axis", &["axis communications", "axis-cgi"]),
    ("Sony", &["sony network camera", "snc-"]),
    ("Panasonic", &["panasonic", "wv-"]),
    ("Canon", &["canon network camera", "canon webview", "canon-"]),
    ("Mobotix", &["mobotix"]),
    ("Vivotek", &["vivotek", "fd81", "fd83"]),
    ("Foscam", &["foscam"]),
    ("Trendnet", &["trendnet", "tv-ip"]),
    ("Xiongmai", &["xiongmai", "xm030", "uc-"]),
    ("TP-Link", &["tp-link", "tl-wr", "archer", "tplink"]),
    ("D-Link", &["d-link", "dir-", "dlink"]),
    ("Netgear", &["netgear", "r7800", "wndr"]),
    ("ASUS", &["asus", "rt-ac", "rt-n"]),
    ("MikroTik", &["routeros", "mikrotik"]),
    ("Zyxel", &["zyxel"]),
    ("QNAP", &["qnap", "qts"]),
    ("Synology", &["synology", "dsm"]),
    ("Linksys", &["linksys"]),
    ("Huawei", &["huawei", "hg8"]),
    ("Vigor", &["vigor", "draytek"]),
    ("GoAhead", &["goahead-webs"]),
    ("IP Camera", &["ip camera", "network camera", "webcam", "camera login"]),
    ("Router", &["router management", "router login"]),
];

/// Returns a human-readable vendor/device label when known camera/router
/// signatures are present.
pub fn detect_camera(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    for (vendor, needles) in CAMERA_SIGNATURES {
        if needles.iter().any(|needle| lower.contains(needle)) {
            return Some(vendor);
        }
    }
    None
}

/// Parses a single-line 220 FTP greeting.
pub fn parse_ftp_banner(raw: &str) -> Option<String> {
    let line = raw.lines().next()?.trim();
    if line.starts_with("220") {
        Some(line.chars().take(200).collect())
    } else {
        None
    }
}

/// Parses an SSH identification banner (`SSH-2.0-...` or `SSH-1.99-...`).
pub fn parse_ssh_banner(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let line = line.trim_end_matches('\r').trim();
        if line.starts_with("SSH-2.0-") || line.starts_with("SSH-1.99-") || line.starts_with("SSH-1.5-") {
            return Some(line.chars().take(200).collect());
        }
        if !line.is_empty() {
            // SSH servers may send pre-banner lines; stop on the first one unless it is text.
            if line.len() > 255 {
                break;
            }
        }
    }
    None
}

pub fn is_rtsp_response(raw: &str) -> bool {
    raw.starts_with("RTSP/")
}

pub fn rtsp_server(raw: &str) -> Option<String> {
    raw.lines()
        .find_map(|line| line.strip_prefix("Server:").or_else(|| line.strip_prefix("server:")))
        .map(|v| v.trim().chars().take(200).collect())
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// First line summary of a raw response for logs/results.
pub fn response_summary(raw: &[u8]) -> String {
    if let Some(resp) = parse_http_response(raw) {
        return resp.summary();
    }
    let text = decode_text(raw);
    text.lines()
        .next()
        .map(|l| l.trim().chars().take(160).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_response_with_headers_and_body() {
        let raw = b"HTTP/1.1 401 Unauthorized\r\nServer: GoAhead-Webs\r\nWWW-Authenticate: Basic realm=\"RT-AC68U\"\r\nContent-Type: text/html\r\n\r\n<html><head><title>RT-AC68U</title></head></html>";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 401);
        assert_eq!(resp.reason, "Unauthorized");
        assert_eq!(resp.header("server"), Some("GoAhead-Webs"));
        assert_eq!(resp.auth_scheme(), Some(AuthScheme::Basic));
        assert_eq!(resp.summary(), "HTTP 401 Unauthorized");
        assert_eq!(extract_title(&resp.body_text()).as_deref(), Some("RT-AC68U"));
        assert!(!resp.body.is_empty());
    }

    #[test]
    fn extracts_meta_refresh_redirect() {
        let html = r#"<html><head>
            <META HTTP-EQUIV="Refresh" CONTENT="0; URL=/view/index.shtml">
        </head></html>"#;
        assert_eq!(meta_refresh_path(html).as_deref(), Some("/view/index.shtml"));
        let html2 = r#"<meta name="refresh" content="0; url=/view/viewer_index.shtml?id=3085&amp;x=1" />"#;
        assert_eq!(
            meta_refresh_path(html2).as_deref(),
            Some("/view/viewer_index.shtml?id=3085&x=1")
        );
        assert_eq!(meta_refresh_path("<title>No redirect</title>"), None);
    }

    #[test]
    fn handles_truncated_and_non_http() {
        let resp = parse_http_response(b"HTTP/1.0 200 OK\r\nServer: x\r\n").unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.body.is_empty());
        assert!(parse_http_response(b"SSH-2.0-OpenSSH_9.0\r\n").is_none());
    }

    #[test]
    fn extracts_titles_with_entities_and_whitespace() {
        assert_eq!(
            extract_title("<TITLE>\n  Foo &amp; Bar  \n</TITLE>").as_deref(),
            Some("Foo & Bar")
        );
        assert_eq!(extract_title("<title></title>"), None);
        assert_eq!(extract_title("no title"), None);
        assert_eq!(extract_title("<title>A &#x41; &#66;</title>").as_deref(), Some("A A B"));
    }

    #[test]
    fn detects_cameras_case_insensitively() {
        assert_eq!(detect_camera("<html>HIKVISION login</html>"), Some("Hikvision"));
        assert_eq!(detect_camera("<title>RT-AC68U</title> ASUS"), Some("ASUS"));
        assert_eq!(detect_camera("<html>generic printer</html>"), None);
        assert_eq!(
            detect_camera("<html><head><link rel=\"canonical\" href=\"/\"></head></html>"),
            None
        );
        assert_eq!(detect_camera("<title>Canon Network Camera</title>"), Some("Canon"));
    }

    #[test]
    fn banners_and_rtsp() {
        assert_eq!(
            parse_ftp_banner("220 ProFTPD Server ready\r\n").as_deref(),
            Some("220 ProFTPD Server ready")
        );
        assert_eq!(parse_ftp_banner("530 denied"), None);
        assert_eq!(
            parse_ssh_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n").as_deref(),
            Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu")
        );
        assert_eq!(parse_ssh_banner("hello\r\n"), None);
        let rtsp = "RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nServer: Hikvision RTSP\r\n\r\n";
        assert!(is_rtsp_response(rtsp));
        assert_eq!(rtsp_server(rtsp).as_deref(), Some("Hikvision RTSP"));
    }

    #[test]
    fn escapes_html() {
        assert_eq!(html_escape("<script>\"'&"), "&lt;script&gt;&quot;&#39;&amp;");
    }
}
