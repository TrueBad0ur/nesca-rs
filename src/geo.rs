//! IP geolocation with offline MaxMind database support and HTTP API fallbacks.
//!
//! Resolution order:
//! 1. loopback / private / link-local -> "Local network"
//! 2. `<data_dir>/GeoLite2-Country.mmdb` (or `NESCA_GEOIP_DB` env) when present
//! 3. HTTP(S) API configured via `geo_api_base`, or the built-in fallback chain
//!    (`api.country.is`, `ip.guide`, `ip-api.com`, `api.iplocation.net`)
//! 4. "Unknown"
//!
//! Results are cached per IP so repeated findings do not trigger new lookups.

use crate::net::{self, NetConfig};
use serde_json::Value;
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

pub const DEFAULT_GEO_API_BASE: &str = "https://api.country.is/{ip}";
const LEGACY_GEO_API_BASE: &str = "https://ipwho.is/{ip}";
const FALLBACK_GEO_APIS: &[&str] = &[
    DEFAULT_GEO_API_BASE,
    "https://ip.guide/{ip}",
    "http://ip-api.com/json/{ip}?fields=status,country,countryCode,city",
    "https://api.iplocation.net/?ip={ip}",
];

fn builtin_geo_bases() -> Vec<String> {
    FALLBACK_GEO_APIS.iter().map(|s| s.to_string()).collect()
}

pub struct GeoResolver {
    db: Option<maxminddb::Reader<Vec<u8>>>,
    api_bases: Vec<String>,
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
        let api_bases = if enabled {
            match api_base
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                None => builtin_geo_bases(),
                Some(base)
                    if base == DEFAULT_GEO_API_BASE || base == LEGACY_GEO_API_BASE =>
                {
                    builtin_geo_bases()
                }
                Some(custom) => vec![custom],
            }
        } else {
            Vec::new()
        };
        Self {
            db,
            api_bases,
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
        for base in &self.api_bases {
            if let Some(info) = self.lookup_http_base(base, ip, net_cfg) {
                return Some(info);
            }
        }
        None
    }

    fn lookup_http_base(&self, base: &str, ip: IpAddr, net_cfg: &NetConfig) -> Option<GeoInfo> {
        let effective = if base.contains("{ip}") {
            base.replacen("{ip}", &ip.to_string(), 1)
        } else {
            base.to_string()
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
        cfg.timeout = self.timeout.min(net_cfg.timeout).max(Duration::from_millis(500));
        cfg.tls_verify = true;
        cfg.max_response = 64 * 1024;
        let (_, raw) =
            net::http_exchange(&host, port, "GET", &path, &[], None, use_tls, &cfg, None).ok()?;
        let resp = crate::fingerprint::parse_http_response(&raw)?;
        parse_api_json(&resp.body)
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

fn country_name_for_code(code: &str) -> String {
    crate::analytics::world_map()
        .by_code(code)
        .map(|country| country.name.clone())
        .unwrap_or_else(|| code.to_string())
}

fn parse_api_json(body: &[u8]) -> Option<GeoInfo> {
    let value: Value = serde_json::from_slice(body).ok()?;
    if value
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|status| !status.eq_ignore_ascii_case("success") && status != "200")
    {
        return None;
    }
    if value.get("success").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    if let Some(code) = value.get("response_code") {
        let ok = code.as_str() == Some("200") || code.as_i64() == Some(200);
        if !ok {
            return None;
        }
    }

    let raw_code = value
        .get("country_code")
        .or_else(|| value.get("countryCode"))
        .or_else(|| value.get("country_code2"))
        .or_else(|| {
            value
                .get("network")
                .and_then(|n| n.get("autonomous_system"))
                .and_then(|a| a.get("country"))
        })
        .and_then(Value::as_str)
        .or_else(|| {
            value
                .get("country")
                .and_then(Value::as_str)
                .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
        })?;
    let code = raw_code.trim().to_ascii_uppercase();
    if code.len() != 2 || code == "ZZ" || code == "-9" {
        return None;
    }

    let raw_name = value
        .get("country_name")
        .and_then(Value::as_str)
        .or_else(|| {
            value
                .get("country")
                .and_then(Value::as_str)
                .filter(|s| !(s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic())))
        })
        .or_else(|| {
            value
                .get("location")
                .and_then(|l| l.get("country"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"));
    let country_name = raw_name
        .map(str::to_string)
        .unwrap_or_else(|| country_name_for_code(&code));

    let city = value
        .get("city")
        .and_then(Value::as_str)
        .or_else(|| {
            value
                .get("location")
                .and_then(|l| l.get("city"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Some(GeoInfo {
        country_code: code,
        country_name,
        city,
    })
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

    #[test]
    fn parses_all_builtin_geo_provider_formats() {
        let country_is = br#"{"ip":"194.108.117.16","country":"CZ"}"#;
        let cz = parse_api_json(country_is).unwrap();
        assert_eq!(cz.country_code, "CZ");
        assert!(!cz.country_name.is_empty());
        assert_ne!(cz.country_name, "Unknown");

        let ip_guide = br#"{
            "ip":"104.154.89.105",
            "network":{"autonomous_system":{"country":"US"}},
            "location":{"city":"Council Bluffs","country":"United States"}
        }"#;
        let us = parse_api_json(ip_guide).unwrap();
        assert_eq!(us.country_code, "US");
        assert_eq!(us.country_name, "United States");
        assert_eq!(us.city.as_deref(), Some("Council Bluffs"));

        let ip_api = br#"{"status":"success","country":"Germany","countryCode":"DE","city":"Berlin"}"#;
        let de = parse_api_json(ip_api).unwrap();
        assert_eq!(de.country_code, "DE");
        assert_eq!(de.country_name, "Germany");
        assert_eq!(de.city.as_deref(), Some("Berlin"));

        let iplocation = br#"{"response_code":"200","country_name":"Czechia","country_code2":"CZ"}"#;
        let cz2 = parse_api_json(iplocation).unwrap();
        assert_eq!(cz2.country_code, "CZ");
        assert_eq!(cz2.country_name, "Czechia");

        assert!(parse_api_json(br#"{"status":"fail"}"#).is_none());
        assert!(parse_api_json(br#"{"country":"ZZ"}"#).is_none());
    }

    #[test]
    fn default_and_legacy_api_bases_use_fallback_chain() {
        let resolver = GeoResolver::new(
            Path::new("/nonexistent"),
            Some(DEFAULT_GEO_API_BASE.to_string()),
            true,
            Duration::from_secs(1),
        );
        assert!(resolver.api_bases.len() >= 3);
        let legacy = GeoResolver::new(
            Path::new("/nonexistent"),
            Some("https://ipwho.is/{ip}".to_string()),
            true,
            Duration::from_secs(1),
        );
        assert!(legacy.api_bases.len() >= 3);
        let custom = GeoResolver::new(
            Path::new("/nonexistent"),
            Some("http://127.0.0.1:1/geo/".to_string()),
            true,
            Duration::from_secs(1),
        );
        assert_eq!(custom.api_bases, vec!["http://127.0.0.1:1/geo/".to_string()]);
    }
}
