//! Live network tests against the public test services documented in README.
//!
//! These tests are ignored by default because they require Internet access and
//! talk to third-party hosts. Run them explicitly before changing the scanner,
//! geo lookup or output formatting:
//!
//! `cargo test --test public_live -- --ignored --nocapture`

use nesca_rs::config::SessionData;
use nesca_rs::fingerprint::Category;
use nesca_rs::geo::GeoResolver;
use nesca_rs::model::{FoundRecord, LogLine, ScanSummary};
use nesca_rs::net::NetConfig;
use nesca_rs::scanner::{start_scan, EngineEvent, ScanConfig, ScanMode};
use nesca_rs::tracker::TrackerConfig;
use nesca_rs::wordlists::Wordlists;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

const PUBLIC_HOSTS: &[&str] = &[
    "scanme.nmap.org",
    "badssl.com",
    "testphp.vulnweb.com",
    "public-firing-range.appspot.com",
    "test.rebex.net",
    "demo.owasp-juice.shop",
    "portquiz.net",
];

const PUBLIC_TARGETS_IP: &[&str] = &[
    "45.33.32.156",    // scanme.nmap.org (US)
    "104.154.89.105",  // badssl.com (US)
    "44.228.249.3",    // testphp.vulnweb.com (US)
    "172.253.115.153", // public-firing-range.appspot.com (US)
    "194.108.117.16",  // test.rebex.net (CZ)
    "81.169.145.156",  // demo.owasp-juice.shop (DE)
    "13.216.200.40",   // portquiz.net (US)
];

fn public_config(
    dir: &Path,
    mode: ScanMode,
    target: &str,
    tld: &str,
    ports: Vec<u16>,
    timeout: Duration,
) -> ScanConfig {
    ScanConfig {
        mode,
        target: target.to_string(),
        tld: tld.to_string(),
        ports,
        threads: 7,
        timeout,
        max_brute_threads: 0,
        thread_delay_ms: 0,
        ping: false,
        shuffle: false,
        proxy: None,
        tracker: TrackerConfig {
            enabled: false,
            server: String::new(),
            script: String::new(),
            port: 0,
            personal_key: String::new(),
        },
        output_root: dir.join("results"),
        data_dir: dir.join("data"),
        geo_lookup: true,
        geo_api_base: SessionData::default().geo_api_base,
        tls_verify: false,
    }
}

struct Outcome {
    summary: ScanSummary,
    records: Vec<FoundRecord>,
    logs: Vec<LogLine>,
}

fn run_live_scan(cfg: ScanConfig) -> Outcome {
    let handle = start_scan(cfg, Wordlists::embedded()).expect("scan start");
    let mut records = Vec::new();
    let mut logs = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(90);
    let summary = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "live scan did not finish in 90s");
        match handle.events.recv_timeout(remaining.min(Duration::from_millis(200))) {
            Ok(EngineEvent::Found(record)) => records.push(record),
            Ok(EngineEvent::Log(line)) => {
                eprintln!("[LIVE LOG {:?}] {}", line.level, line.text);
                logs.push(line);
            }
            Ok(EngineEvent::Done(summary)) => break summary,
            Ok(_) => {}
            Err(_) => {}
        }
    };
    for record in &records {
        eprintln!(
            "[LIVE RECORD] target={} ip={} port={} category={:?} country={} ({}) summary={}",
            record.target,
            record.ip,
            record.port,
            record.category,
            record.country_code,
            record.country_name,
            record.summary
        );
    }
    Outcome {
        summary,
        records,
        logs,
    }
}

fn done_log(out: &Outcome) -> &LogLine {
    out.logs
        .iter()
        .find(|line| line.text.starts_with("Done."))
        .expect("Done log line")
}

fn assert_plain_done_log(out: &Outcome) {
    let done = done_log(out);
    assert!(!done.text.contains("<u>"), "raw HTML in log: {}", done.text);
    assert!(!done.text.contains("</u>"), "raw HTML in log: {}", done.text);
    assert!(!done.text.contains('<'), "raw markup in log: {}", done.text);
    assert!(out.summary.stats.saved <= out.summary.stats.found);
}

fn assert_known_country(record: &FoundRecord) {
    assert_ne!(record.country_code, "ZZ", "unknown country for {}", record.ip);
    assert_ne!(record.country_code, "", "empty country for {}", record.ip);
    assert_ne!(record.country_name, "Unknown", "unknown country name for {}", record.ip);
}

fn write_hosts_file(dir: &Path, names: &[&str]) -> std::path::PathBuf {
    let path = dir.join("public-hosts.txt");
    let mut text = String::from("# public test targets\n");
    for name in names {
        text.push_str(name);
        text.push('\n');
    }
    std::fs::write(&path, text).unwrap();
    path
}

fn write_ip_file(dir: &Path, ips: &[&str]) -> std::path::PathBuf {
    let path = dir.join("public-ips.txt");
    let mut text = String::from("# public test targets\n");
    for ip in ips {
        text.push_str(ip);
        text.push('\n');
    }
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
#[ignore = "live network: resolves public test IPs via the default geo API"]
fn live_geo_lookup_public_countries() {
    let dir = tempfile::tempdir().unwrap();
    let resolver = GeoResolver::new(
        dir.path(),
        Some(SessionData::default().geo_api_base),
        true,
        Duration::from_secs(8),
    );
    let cfg = NetConfig {
        timeout: Duration::from_secs(8),
        ..Default::default()
    };
    let cases = [
        ("194.108.117.16", "CZ"),
        ("104.154.89.105", "US"),
        ("81.169.145.156", "DE"),
    ];
    for (ip, expected) in cases {
        let info = resolver.resolve(ip, &cfg);
        eprintln!("[LIVE GEO] {ip} -> {} ({})", info.country_code, info.country_name);
        assert_eq!(info.country_code, expected, "geo lookup failed for {ip}");
        assert!(!info.country_name.is_empty());
        assert_ne!(info.country_name, "Unknown");
    }
}

#[test]
#[ignore = "live network: scans hostname import list over 22/80/443"]
fn live_public_hostname_import_scan_finds_services_and_countries() {
    let dir = tempfile::tempdir().unwrap();
    let list_path = write_hosts_file(dir.path(), PUBLIC_HOSTS);
    let cfg = public_config(
        dir.path(),
        ScanMode::Import,
        list_path.to_str().unwrap(),
        "",
        vec![22, 80, 443],
        Duration::from_secs(6),
    );
    let out = run_live_scan(cfg);

    assert_eq!(out.summary.stats.total_targets, PUBLIC_HOSTS.len() as u64);
    assert_eq!(out.summary.stats.processed_targets, PUBLIC_HOSTS.len() as u64);
    assert_plain_done_log(&out);

    let hosts: BTreeSet<&str> = out.records.iter().map(|r| r.target.as_str()).collect();
    assert!(
        out.records.iter().any(|r| r.target == "test.rebex.net"
            && r.port == 22
            && r.category == Category::Ssh),
        "test.rebex.net SSH:22 must be found; hosts={hosts:?}"
    );
    assert!(
        hosts.contains("portquiz.net"),
        "portquiz.net HTTP must be found with Host header; hosts={hosts:?}"
    );
    assert!(
        hosts.contains("public-firing-range.appspot.com"),
        "public-firing-range.appspot.com must be found with Host header; hosts={hosts:?}"
    );
    assert!(
        hosts.len() >= 4,
        "expected at least 4 public test hosts to be saved, got {hosts:?}"
    );
    for record in &out.records {
        assert_known_country(record);
    }
    let countries: BTreeSet<&str> = out.records.iter().map(|r| r.country_code.as_str()).collect();
    assert!(countries.contains("US"), "countries={countries:?}");
    assert!(countries.contains("CZ"), "countries={countries:?}");
    assert!(countries.contains("DE"), "countries={countries:?}");
}

#[test]
#[ignore = "live network: scans raw public IP test list over 22/80/443"]
fn live_public_ip_import_scan_finds_raw_services() {
    let dir = tempfile::tempdir().unwrap();
    let list_path = write_ip_file(dir.path(), PUBLIC_TARGETS_IP);
    let cfg = public_config(
        dir.path(),
        ScanMode::Import,
        list_path.to_str().unwrap(),
        "",
        vec![22, 80, 443],
        Duration::from_secs(5),
    );
    let out = run_live_scan(cfg);

    assert_eq!(out.summary.stats.total_targets, PUBLIC_TARGETS_IP.len() as u64);
    assert_eq!(out.summary.stats.processed_targets, PUBLIC_TARGETS_IP.len() as u64);
    assert_plain_done_log(&out);

    let hosts: BTreeSet<&str> = out.records.iter().map(|r| r.target.as_str()).collect();
    assert!(
        out.records.iter().any(|r| r.target == "194.108.117.16"
            && r.port == 22
            && r.category == Category::Ssh),
        "test.rebex.net SSH:22 must be found; hosts={hosts:?}"
    );
    assert!(
        out.records.iter().any(|r| r.target == "13.216.200.40" && r.port == 80),
        "portquiz.net HTTP:80 must be found by IP; hosts={hosts:?}"
    );
    assert!(hosts.len() >= 2, "expected raw IP services, got {hosts:?}");
    for record in &out.records {
        assert_known_country(record);
    }
    let countries: BTreeSet<&str> = out.records.iter().map(|r| r.country_code.as_str()).collect();
    assert!(countries.contains("US"), "countries={countries:?}");
    assert!(countries.contains("CZ"), "countries={countries:?}");
}

#[test]
#[ignore = "live network: DNS scan of test.rebex.net on 22/80/443"]
fn live_dns_scan_resolves_public_test_service() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = public_config(
        dir.path(),
        ScanMode::Dns,
        "test",
        ".rebex.net",
        vec![22, 80, 443],
        Duration::from_secs(5),
    );
    let out = run_live_scan(cfg);
    assert_eq!(out.summary.stats.total_targets, 1);
    assert_eq!(out.summary.stats.processed_targets, 1);
    assert_plain_done_log(&out);
    assert!(
        out.records
            .iter()
            .any(|r| r.port == 22 && r.category == Category::Ssh),
        "expected DNS-scanned SSH service on test.rebex.net; got {:?}",
        out.records
            .iter()
            .map(|r| (r.port, r.category))
            .collect::<Vec<_>>()
    );
    for record in &out.records {
        assert_eq!(record.ip, "194.108.117.16");
        assert_eq!(record.country_code, "CZ");
        assert_ne!(record.country_name, "Unknown");
    }
}

#[test]
#[ignore = "live network: DNS scans of public web services on 80/443"]
fn live_dns_scan_public_web_services() {
    for (mask, tld, expected_country) in [
        ("public-firing-range", ".appspot.com", "US"),
        ("demo", ".owasp-juice.shop", "DE"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = public_config(
            dir.path(),
            ScanMode::Dns,
            mask,
            tld,
            vec![80, 443],
            Duration::from_secs(6),
        );
        let out = run_live_scan(cfg);
        assert_eq!(out.summary.stats.total_targets, 1);
        assert_eq!(out.summary.stats.processed_targets, 1);
        assert_plain_done_log(&out);
        assert!(
            !out.records.is_empty(),
            "DNS scan for {mask}{tld} returned no findings"
        );
        for record in &out.records {
            assert_ne!(record.country_code, "ZZ", "unknown country for {}", record.ip);
            assert_eq!(record.country_code, expected_country);
            assert_ne!(record.country_name, "Unknown");
        }
    }
}
