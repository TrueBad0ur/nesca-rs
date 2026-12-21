//! IP geolocation with offline MaxMind database support and an optional
//! ip-api.com compatible HTTP fallback.
//!
//! Resolution order:
//! 1. loopback / private / link-local -> "Local network"
//! 2. `<data_dir>/GeoLite2-Country.mmdb` (or `NESCA_GEOIP_DB` env) when present
//! 3. HTTPS/HTTP API configured via `geo_api_base` (default `https://ipwho.is/{ip}`)
//! 4. "Unknown"
//!
//! Results are cached per IP so repeated findings do not trigger new lookups.

use crate::net::{self, NetConfig};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GeoInfo {
    pub country_code: String,
    pub country_name: String,
    pub city: Option<String>,
}

impl GeoInfo {
    pub fn unknown() -> Self {
        Self {
            country_code: "ZZ".to_string(),
            country_name: "Unknown".to_string(),
            city: None,
        }
    }

    pub fn local() -> Self {
        Self {
            country_code: "LOC".to_string(),
            country_name: "Local network".to_string(),
            city: None,
        }
    }

    pub fn is_known(&self) -> bool {
        self.country_code != "ZZ" && self.country_code != "LOC" && !self.country_code.is_empty()
    }
}

pub fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_v4(v4),
        IpAddr::V6(v6) => is_local_v6(v6),
    }
}

fn is_local_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 224
}

fn is_local_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_local_v4(mapped);
    }
    let seg = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
        || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
}

fn default_db_path() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("NESCA_GEOIP_DB") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub struct GeoResolver {
    db: Option<maxminddb::Reader<Vec<u8>>>,
    api_base: Option<String>,
    timeout: Duration,
    cache: Mutex<HashMap<IpAddr, GeoInfo>>,
}

impl GeoResolver {
    pub fn new(
        data_dir: &Path,
        api_base: Option<String>,
        enabled: bool,
        timeout: Duration,
    ) -> Self {
        let mut db = None;
        if enabled {
            let candidates = [
                default_db_path(),
                Some(data_dir.join("GeoLite2-Country.mmdb")),
                Some(data_dir.join("countries.mmdb")),
            ];
            for candidate in candidates.into_iter().flatten() {
                if candidate.is_file() {
                    if let Ok(reader) = maxminddb::Reader::open_readfile(&candidate) {
                        db = Some(reader);
                        break;
                    }
                }
            }
        }
        let api_base = if enabled {
            api_base
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        Self {
            db,
            api_base,
            timeout,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn has_database(&self) -> bool {
        self.db.is_some()
    }

    pub fn lookup_mmdb_value(value: &serde_json::Value) -> Option<GeoInfo> {
        let country = value.get("country").or_else(|| value.get("registered_country"));
        let country = country?;
        let code = country
            .get("iso_code")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        if code.is_empty() || code == "-99" {
            return None;
        }
        let name = country
            .get("names")
            .and_then(|n| n.get("en"))
            .and_then(|v| v.as_str())
            .unwrap_or(&code)
            .to_string();
        let city = value
            .get("city")
            .and_then(|c| c.get("names"))
            .and_then(|n| n.get("en"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        Some(GeoInfo {
            country_code: code,
            country_name: name,
            city,
        })
    }

    fn lookup_db(&self, ip: IpAddr) -> Option<GeoInfo> {
        let db = self.db.as_ref()?;
        let result = db.lookup(ip).ok()?;
        if !result.has_data() {
            return None;
        }
        let value: serde_json::Value = result.decode().ok().flatten()?;
        Self::lookup_mmdb_value(&value)
    }

    fn lookup_http(&self, ip: IpAddr, net_cfg: &NetConfig) -> Option<GeoInfo> {
        let base = self.api_base.as_ref()?;
        let effective = if base.contains("{ip}") {
            base.replacen("{ip}", &ip.to_string(), 1)
        } else {
            base.clone()
        };
        let (host, port, prefix, use_tls) = parse_http_base(&effective)?;
        let path = if base.contains("{ip}") {
            prefix
        } else {
            let sep = if prefix.ends_with('/') || prefix.is_empty() { "" } else { "/" };
            let mut p = format!("{prefix}{sep}{ip}");
            if !p.contains('?') {
                p.push_str("?fields=status,country,countryCode,city");
            }
            p
        };
        let mut cfg = net_cfg.clone();
        cfg.timeout = self.timeout.min(net_cfg.timeout);
        cfg.tls_verify = true;
        cfg.max_response = 64 * 1024;
        let (_, raw) =
            net::http_exchange(&host, port, "GET", &path, &[], None, use_tls, &cfg, None).ok()?;
        let resp = crate::fingerprint::parse_http_response(&raw)?;
        let parsed: ApiGeoResponse = serde_json::from_slice(&resp.body).ok()?;
        if parsed.status.as_deref().is_some_and(|s| s != "success") || parsed.success == Some(false) {
            return None;
        }
        let code = parsed.country_code.unwrap_or_default().to_ascii_uppercase();
        if code.is_empty() {
            return None;
        }
        Some(GeoInfo {
            country_code: code,
            country_name: parsed.country.unwrap_or_else(|| "Unknown".to_string()),
            city: parsed.city,
        })
    }

    /// Resolves an IP to a country, using cache first.
    pub fn resolve(&self, ip: &str, net_cfg: &NetConfig) -> GeoInfo {
        let Ok(parsed) = ip.trim().parse::<IpAddr>() else {
            return GeoInfo::unknown();
        };
        if is_local_ip(parsed) {
            return GeoInfo::local();
        }
        if let Some(hit) = self.cache.lock().unwrap().get(&parsed).cloned() {
            return hit;
        }
        let info = self
            .lookup_db(parsed)
            .or_else(|| self.lookup_http(parsed, net_cfg))
            .unwrap_or_else(GeoInfo::unknown);
        self.cache.lock().unwrap().insert(parsed, info.clone());
        info
    }
}

#[derive(Deserialize)]
struct ApiGeoResponse {
    status: Option<String>,
    success: Option<bool>,
    country: Option<String>,
    #[serde(alias = "countryCode", alias = "country_code")]
    country_code: Option<String>,
    city: Option<String>,
}

fn parse_http_base(base: &str) -> Option<(String, u16, String, bool)> {
    let (stripped, use_tls) = if let Some(s) = base.strip_prefix("https://") {
        (s, true)
    } else if let Some(s) = base.strip_prefix("http://") {
        (s, false)
    } else {
        return None;
    };
    let (hostport, rest) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, ""),
    };
    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().ok()?),
        _ => (hostport.to_string(), default_port),
    };
    if host.is_empty() {
        return None;
    }
    let path = if rest.is_empty() { "/".to_string() } else { rest.to_string() };
    Some((host, port, path, use_tls))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn local_addresses() {
        assert_eq!(GeoResolver::new(Path::new("/nonexistent"), None, true, Duration::from_secs(1)).resolve("127.0.0.1", &NetConfig::default()).country_name, "Local network");
        assert_eq!(GeoResolver::new(Path::new("/nonexistent"), None, true, Duration::from_secs(1)).resolve("::1", &NetConfig::default()).country_code, "LOC");
        assert_eq!(GeoResolver::new(Path::new("/nonexistent"), None, true, Duration::from_secs(1)).resolve("10.0.0.5", &NetConfig::default()).country_code, "LOC");
        assert_eq!(GeoResolver::new(Path::new("/nonexistent"), None, true, Duration::from_secs(1)).resolve("fe80::1", &NetConfig::default()).country_code, "LOC");
    }

    #[test]
    fn extracts_mmdb_country_values() {
        let value = serde_json::json!({
            "country": {"iso_code": "RU", "names": {"en": "Russia"}},
            "city": {"names": {"en": "Moscow"}}
        });
        let geo = GeoResolver::lookup_mmdb_value(&value).unwrap();
        assert_eq!(geo.country_code, "RU");
        assert_eq!(geo.country_name, "Russia");
        assert_eq!(geo.city.as_deref(), Some("Moscow"));
        assert!(GeoResolver::lookup_mmdb_value(&serde_json::json!({})).is_none());
    }

    #[test]
    fn resolves_via_mock_http_api_and_caches() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            // Only one request should arrive due to caching.
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("GET /json/8.8.8.8?fields="));
            let body = br#"{"status":"success","country":"United States","countryCode":"US","city":"Mountain View"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                String::from_utf8_lossy(body)
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });
        let resolver = GeoResolver::new(
            Path::new("/nonexistent"),
            Some(format!("http://127.0.0.1:{port}/json/")),
            true,
            Duration::from_secs(2),
        );
        let cfg = NetConfig::default();
        let info = resolver.resolve("8.8.8.8", &cfg);
        assert_eq!(info.country_code, "US");
        assert_eq!(info.country_name, "United States");
        assert_eq!(info.city.as_deref(), Some("Mountain View"));
        // Cached, so no second request is made.
        let again = resolver.resolve("8.8.8.8", &cfg);
        assert_eq!(again, info);
        handle.join().unwrap();
    }

    #[test]
    fn disabled_or_missing_returns_unknown() {
        let resolver = GeoResolver::new(Path::new("/nonexistent"), None, false, Duration::from_secs(1));
        let info = resolver.resolve("8.8.8.8", &NetConfig::default());
        assert_eq!(info.country_code, "ZZ");
        assert!(!info.is_known());
    }

    #[test]
    fn parses_https_geo_base_with_ip_placeholder() {
        assert_eq!(
            parse_http_base("https://ipwho.is/8.8.8.8"),
            Some(("ipwho.is".to_string(), 443, "/8.8.8.8".to_string(), true))
        );
        assert_eq!(
            parse_http_base("http://ip-api.com/json/"),
            Some(("ip-api.com".to_string(), 80, "/json/".to_string(), false))
        );
    }
}
