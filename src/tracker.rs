//! Optional public database ("NS-Track") upload.
//!
//! Disabled by default. When enabled, the user-configured server receives a
//! JSON batch with the personal key and scan metadata, mirroring the original
//! tracker flow (without contacting the defunct `d3w.org` infrastructure).

use crate::net;
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrackerConfig {
    pub enabled: bool,
    pub server: String,
    pub script: String,
    pub port: u16,
    pub personal_key: String,
}

pub fn valid_personal_key(key: &str) -> bool {
    key.len() == 32 && key.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Sends one JSON batch. Returns the HTTP status code on success.
///
/// `port == 443` (or an `https://` server value) uses verified TLS. Legacy
/// plain HTTP on other ports remains supported for original tracker servers.
pub fn send_batch(
    cfg: &TrackerConfig,
    payload: &Value,
    timeout: Duration,
) -> Result<u16, String> {
    if !cfg.enabled {
        return Ok(0);
    }
    let raw_server = cfg.server.trim();
    if raw_server.is_empty() {
        return Err("tracker server is empty".to_string());
    }
    if !valid_personal_key(&cfg.personal_key) {
        return Err("personal key must be 32 alphanumeric characters".to_string());
    }
    let use_tls = cfg.port == 443 || raw_server.starts_with("https://");
    let host = raw_server
        .strip_prefix("https://")
        .or_else(|| raw_server.strip_prefix("http://"))
        .unwrap_or(raw_server)
        .trim();
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid tracker server".to_string());
    }
    let script: String = cfg
        .script
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let mut script = if script.is_empty() {
        "/".to_string()
    } else {
        script
    };
    if !script.starts_with('/') {
        script.insert(0, '/');
    }
    let body = serde_json::to_string(payload).map_err(|e| e.to_string())?;
    let headers = vec![
        ("X-Nescav3".to_string(), "True".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    let net_cfg = net::NetConfig {
        timeout,
        proxy: None,
        max_response: 64 * 1024,
        tls_verify: true,
    };
    let (_, raw) = net::http_exchange(
        host,
        cfg.port,
        "POST",
        &script,
        &headers,
        Some(&body),
        use_tls,
        &net_cfg,
        None,
    )?;
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "invalid tracker response".to_string())?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("tracker returned HTTP {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    #[test]
    fn validates_keys() {
        assert!(valid_personal_key("abcdefghijklmnopqrstuvwxyz012345"));
        assert!(!valid_personal_key("short"));
        assert!(!valid_personal_key("abcdefghijklmnopqrstuvwxyz01234!"));
    }

    #[test]
    fn sends_json_batch_to_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            assert!(first.starts_with("POST /go/ HTTP/1.1"));
            assert!(first.contains("HTTP/1.1"));
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_length = v.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).unwrap();
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["key"], "abcdefghijklmnopqrstuvwxyz012345");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let cfg = TrackerConfig {
            enabled: true,
            server: "127.0.0.1".to_string(),
            script: "/go/".to_string(),
            port,
            personal_key: "abcdefghijklmnopqrstuvwxyz012345".to_string(),
        };
        let payload = json!({"key": cfg.personal_key, "saved": 1});
        let status = send_batch(&cfg, &payload, Duration::from_secs(2)).unwrap();
        assert_eq!(status, 200);
        handle.join().unwrap();
    }

    #[test]
    fn disabled_tracker_is_noop() {
        let cfg = TrackerConfig::default();
        assert_eq!(send_batch(&cfg, &json!({}), Duration::from_secs(1)).unwrap(), 0);
    }
}
