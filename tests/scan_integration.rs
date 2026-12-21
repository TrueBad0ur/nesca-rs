use nesca_rs::fingerprint::Category;
use nesca_rs::model::{FoundRecord, LogLine, ScanSummary};
use nesca_rs::scanner::{inspect_targets, start_scan, EngineEvent, ScanConfig, ScanMode};
use nesca_rs::tracker::TrackerConfig;
use nesca_rs::wordlists::Wordlists;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;


struct MockHttp {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

fn read_http_request(stream: &mut TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let mut header_end = None;
    while header_end.is_none() {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
                if buf.len() > 256 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if let Some(end) = header_end {
        let headers = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
        let content_length = headers
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < end + content_length {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

impl MockHttp {
    fn start(handler: impl Fn(&str) -> String + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        Self::spawn(listener, port, handler)
    }

    fn start_v6(handler: impl Fn(&str) -> String + Send + 'static) -> Option<Self> {
        let listener = TcpListener::bind("[::1]:0").ok()?;
        let port = listener.local_addr().unwrap().port();
        Some(Self::spawn(listener, port, handler))
    }

    fn spawn(listener: TcpListener, port: u16, handler: impl Fn(&str) -> String + Send + 'static) -> Self {
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let req = read_http_request(&mut stream);
                        let response = handler(&req);
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for MockHttp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn http_response(status: &str, extra_headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n{body}",
        body.len()
    )
}

fn empty_lists() -> Wordlists {
    Wordlists::from_lists(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

fn base_config(dir: &TempDir, mode: ScanMode, target: &str, ports: Vec<u16>) -> ScanConfig {
    ScanConfig {
        mode,
        target: target.to_string(),
        tld: String::new(),
        ports,
        threads: 2,
        timeout: Duration::from_secs(2),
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
        output_root: dir.path().join("results"),
        data_dir: dir.path().join("data"),
        geo_lookup: false,
        geo_api_base: String::new(),
        tls_verify: false,
    }
}

struct ScanOutcome {
    summary: ScanSummary,
    records: Vec<FoundRecord>,
    logs: Vec<LogLine>,
    attempts: Vec<String>,
}

fn run_scan(cfg: ScanConfig, wordlists: Wordlists) -> ScanOutcome {
    let mut handle = start_scan(cfg, wordlists).unwrap();
    let mut records = Vec::new();
    let mut logs = Vec::new();
    let mut attempts = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    let summary = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "scan did not finish in time");
        match handle.events.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(EngineEvent::Found(r)) => records.push(r),
            Ok(EngineEvent::Log(l)) => logs.push(l),
            Ok(EngineEvent::BruteAttempt { credentials, .. }) => attempts.push(credentials),
            Ok(EngineEvent::Done(summary)) => break summary,
            Ok(_) => {}
            Err(_) => {}
        }
    };
    ScanOutcome {
        summary,
        records,
        logs,
        attempts,
    }
}

#[test]
fn http_scan_detects_other_camera_and_local_geo() {
    let dir = tempfile::tempdir().unwrap();
    let other = MockHttp::start(|_| {
        http_response(
            "200 OK",
            "",
            "<html><head><title>Generic Device</title></head><body>hello</body></html>",
        )
    });
    let camera = MockHttp::start(|_| {
        http_response(
            "200 OK",
            "",
            "<html><head><title>Hikvision DVR</title></head><body>login</body></html>",
        )
    });
    let mut cfg = base_config(&dir, ScanMode::Ip, "127.0.0.1", vec![other.port, camera.port]);
    cfg.threads = 2;
    let out = run_scan(cfg, empty_lists());
    let stats = out.summary.stats;
    assert_eq!(stats.processed_targets, 1);
    assert_eq!(stats.alive, 1);
    assert_eq!(stats.offline, 0);
    assert_eq!(stats.cameras, 1);
    assert_eq!(stats.other, 1);
    assert_eq!(stats.found, 2);
    assert_eq!(stats.saved, 2);
    assert_eq!(stats.total_targets, 1);
    assert_eq!(out.records.len(), 2);
    assert!(out.records.iter().any(|r| r.category == Category::Camera
        && r.detail.to_ascii_lowercase().contains("hikvision")));
    assert!(out.records.iter().any(|r| r.category == Category::Other));
    // 127.0.0.1 is always classified as local network, independent of the geo API.
    for r in &out.records {
        assert_eq!(r.target, "127.0.0.1");
        assert_eq!(r.country_code, "LOC");
        assert_eq!(r.country_name, "Local network");
    }
    // Finding log lines carry a clickable record for the UI.
    assert!(out.logs.iter().any(|l| l.record.as_ref().is_some_and(|r| r.category == Category::Camera)));
    let results_dir: PathBuf = out.summary.results_dir.clone().expect("results dir");
    assert!(results_dir.join("other.html").is_file());
    assert!(results_dir.join("camera.html").is_file());
    let cam_html = std::fs::read_to_string(results_dir.join("camera.html")).unwrap();
    assert!(cam_html.contains("Hikvision"));
    let other_html = std::fs::read_to_string(results_dir.join("other.html")).unwrap();
    assert!(other_html.contains(&format!("http://127.0.0.1:{}", other.port)));
}

#[test]
fn meta_refresh_camera_page_is_followed_and_classified() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockHttp::start(|req| {
        if req.starts_with("GET /view/index.shtml") {
            http_response(
                "200 OK",
                "",
                "<html><head><title>Live view - AXIS 211 Network Camera</title></head><body>viewer</body></html>",
            )
        } else {
            http_response(
                "200 OK",
                "",
                r#"<HTML><HEAD><META HTTP-EQUIV="Refresh" CONTENT="0; URL=/view/index.shtml"></HEAD><BODY></BODY></HTML>"#,
            )
        }
    });
    let cfg = base_config(&dir, ScanMode::Ip, "127.0.0.1", vec![server.port]);
    let out = run_scan(cfg, empty_lists());
    assert_eq!(out.summary.stats.cameras, 1, "logs: {:?}", out.logs.iter().map(|l| &l.text).collect::<Vec<_>>());
    let rec = out.records.iter().find(|r| r.category == Category::Camera).expect("camera record");
    assert!(rec.title.contains("AXIS") || rec.detail.contains("IP Camera"), "record: {rec:?}");
}

#[test]
fn auth_challenge_camera_without_credentials_is_still_saved() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockHttp::start(|_| {
        http_response(
            "401 Unauthorized",
            "WWW-Authenticate: Basic realm=\"Hikvision\"\r\n",
            "Hikvision login required",
        )
    });
    let cfg = base_config(&dir, ScanMode::Ip, "127.0.0.1", vec![server.port]);
    let out = run_scan(cfg, empty_lists());
    assert_eq!(out.summary.stats.cameras, 1);
    assert_eq!(out.summary.stats.basic_auth, 0);
    let rec = &out.records[0];
    assert_eq!(rec.category, Category::Camera);
    assert!(rec.login.is_none());
    assert!(rec.detail.to_ascii_lowercase().contains("hikvision"));
}

#[test]
fn basic_and_webform_brute_are_reported() {
    use base64::Engine as _;
    let dir = tempfile::tempdir().unwrap();
    let expected = base64::engine::general_purpose::STANDARD.encode("admin:secret");
    let basic = MockHttp::start(move |req| {
        let ok = req
            .lines()
            .any(|l| l.trim().eq_ignore_ascii_case(&format!("Authorization: Basic {expected}")));
        if ok {
            http_response(
                "200 OK",
                "",
                "<html><head><title>Admin Panel</title></head><body>ok</body></html>",
            )
        } else {
            http_response(
                "401 Unauthorized",
                "WWW-Authenticate: Basic realm=\"test\"\r\n",
                "auth required",
            )
        }
    });
    let form = "<html><head><title>Device Login</title></head><body><form method=\"POST\" action=\"/login\"><input name=\"user\" type=\"text\"><input name=\"pw\" type=\"password\"></form> invalid</body></html>";
    let webform = MockHttp::start(move |req| {
        let ok = req.starts_with("POST ") && req.contains("user=admin") && req.contains("pw=secret");
        if ok {
            http_response(
                "200 OK",
                "",
                "<html><head><title>Welcome</title></head><body>Welcome</body></html>",
            )
        } else {
            http_response("200 OK", "", form)
        }
    });
    let mut cfg = base_config(&dir, ScanMode::Ip, "127.0.0.1", vec![basic.port, webform.port]);
    cfg.max_brute_threads = 1;
    cfg.threads = 2;
    let wl = Wordlists::from_lists(
        vec!["admin".into()],
        vec!["wrong".into(), "secret".into()],
        Vec::new(),
        Vec::new(),
        vec!["admin".into()],
        vec!["wrong".into(), "secret".into()],
        Vec::new(),
        Vec::new(),
    );
    let out = run_scan(cfg, wl);
    let stats = out.summary.stats;
    assert_eq!(stats.basic_auth, 2, "logs: {:?}", out.logs.iter().map(|l| &l.text).collect::<Vec<_>>());
    assert_eq!(stats.saved, 2);
    assert_eq!(stats.found, 2);
    assert!(out.records.iter().all(|r| r.category == Category::BasicAuth));
    assert!(out.records.iter().any(|r| r.login.as_deref() == Some("admin")
        && r.password.as_deref() == Some("secret")));
    assert!(out.attempts.iter().any(|c| c == "admin:secret"));
    let results_dir = out.summary.results_dir.clone().unwrap();
    let html = std::fs::read_to_string(results_dir.join("auth.html")).unwrap();
    assert!(html.contains("admin"));
}

#[test]
fn negative_response_is_filtered_and_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let negative = MockHttp::start(|_| {
        http_response(
            "200 OK",
            "",
            "<html><head><title>Honeypot ForbiddenBanner</title></head><body>login page</body></html>",
        )
    });
    let cfg = base_config(&dir, ScanMode::Ip, "127.0.0.1", vec![negative.port]);
    let wl = Wordlists::from_lists(
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec!["ForbiddenBanner".into()],
    );
    let out = run_scan(cfg, wl);
    assert_eq!(out.summary.stats.found, 1);
    assert_eq!(out.summary.stats.filtered, 1);
    assert_eq!(out.summary.stats.saved, 0);
    assert_eq!(out.summary.stats.other, 0);
    assert_eq!(out.summary.stats.alive, 1);
    let results_dir = out.summary.results_dir.clone().unwrap();
    assert!(!results_dir.join("other.html").exists());
    let done = out.logs.iter().find(|l| l.text.starts_with("Done.")).unwrap();
    assert!(done.text.contains("Saved 0 of 1 nodes."), "log: {}", done.text);
    assert!(!done.text.contains('<'), "raw markup in Done log: {}", done.text);
}

#[test]
fn generic_body_words_in_negative_list_do_not_hide_titled_page() {
    let dir = tempfile::tempdir().unwrap();
    let page = MockHttp::start(|_| {
        http_response(
            "200 OK",
            "",
            "<html><head><title>Firing Range</title></head><body>support product privacy blog commercial</body></html>",
        )
    });
    let cfg = base_config(&dir, ScanMode::Ip, "127.0.0.1", vec![page.port]);
    let out = run_scan(cfg, Wordlists::embedded());
    assert_eq!(out.summary.stats.filtered, 0, "logs: {:?}", out.logs.iter().map(|l| &l.text).collect::<Vec<_>>());
    assert_eq!(out.summary.stats.saved, 1);
    assert_eq!(out.records.len(), 1);
    assert_eq!(out.records[0].title, "Firing Range");
}

#[test]
fn ip_scan_comma_list_builds_multiple_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = base_config(
        &dir,
        ScanMode::Ip,
        "10.0.0.1, 10.0.0.4-10.0.0.6, 10.0.0.0/30",
        vec![80],
    );
    let info = inspect_targets(&cfg).unwrap();
    assert_eq!(info.total, 8);
    assert_eq!(info.ranges.len(), 3);
    assert_eq!(info.jobs.len(), 3);
    assert_eq!(info.jobs[0].start_ip, "10.0.0.1");
    assert_eq!(info.jobs[0].count, 1);
    assert_eq!(info.jobs[1].start_ip, "10.0.0.4");
    assert_eq!(info.jobs[1].count, 3);
    assert_eq!(info.jobs[2].start_ip, "10.0.0.0");
    assert_eq!(info.jobs[2].count, 4);
}

#[test]
fn import_entries_can_be_hostnames_with_jobs_and_totals() {
    let dir = tempfile::tempdir().unwrap();
    let list_path = dir.path().join("hosts.txt");
    std::fs::write(
        &list_path,
        "# public test hosts\nscanme.nmap.org\n10.0.0.1-10.0.0.2\n194.108.117.16\n",
    )
    .unwrap();
    let cfg = base_config(&dir, ScanMode::Import, list_path.to_str().unwrap(), vec![80]);
    let info = inspect_targets(&cfg).unwrap();
    assert_eq!(info.total, 4);
    assert_eq!(info.label, "hosts.txt");
    assert_eq!(info.jobs.len(), 3);
    let host_jobs: Vec<&str> = info
        .jobs
        .iter()
        .filter(|job| job.start_ip.contains(char::is_alphabetic))
        .map(|job| job.start_ip.as_str())
        .collect();
    assert_eq!(host_jobs, vec!["scanme.nmap.org"]);
    let range_job = info.jobs.iter().find(|job| job.start_ip == "10.0.0.1").unwrap();
    assert_eq!(range_job.count, 2);
    let single_job = info.jobs.iter().find(|job| job.start_ip == "194.108.117.16").unwrap();
    assert_eq!(single_job.count, 1);
}

#[test]
fn inspect_targets_supports_ipv6_ranges_and_cidr() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = base_config(&dir, ScanMode::Ip, "2001:db8::/127", vec![80]);
    let info = inspect_targets(&cfg).unwrap();
    assert_eq!(info.total, 2);
    assert_eq!(info.jobs.len(), 1);
    assert_eq!(info.jobs[0].start_ip, "2001:db8::");
    assert_eq!(info.jobs[0].end_ip, "2001:db8::1");
    assert_eq!(info.jobs[0].count, 2);

    let cfg = base_config(&dir, ScanMode::Ip, "2001:db8::1-2001:db8::3", vec![80]);
    let info = inspect_targets(&cfg).unwrap();
    assert_eq!(info.total, 3);
    assert_eq!(info.jobs[0].start_ip, "2001:db8::1");
    assert_eq!(info.jobs[0].end_ip, "2001:db8::3");
}

#[test]
fn ipv6_http_scan_uses_bracketed_host_and_url() {
    let dir = tempfile::tempdir().unwrap();
    let seen = Arc::new(Mutex::new(String::new()));
    let seen_server = Arc::clone(&seen);
    let Some(server) = MockHttp::start_v6(move |req| {
        *seen_server.lock().unwrap() = req.to_string();
        http_response(
            "200 OK",
            "",
            "<html><head><title>IPv6 Device</title></head><body>v6</body></html>",
        )
    }) else {
        eprintln!("IPv6 loopback unavailable; skipping IPv6 mock scan");
        return;
    };
    let cfg = base_config(&dir, ScanMode::Ip, "::1", vec![server.port]);
    let out = run_scan(cfg, empty_lists());
    assert_eq!(out.summary.stats.processed_targets, 1);
    assert_eq!(out.summary.stats.saved, 1);
    let rec = &out.records[0];
    assert_eq!(rec.target, "::1");
    assert_eq!(rec.country_code, "LOC");
    let url = rec.url.as_deref().unwrap_or("");
    assert!(url.starts_with(&format!("http://[::1]:{}", server.port)), "url: {url}");
    let req = seen.lock().unwrap().clone();
    assert!(req.contains(&format!("Host: [::1]:{}\r\n", server.port)), "request: {req}");
    let results_dir = out.summary.results_dir.clone().unwrap();
    let html = std::fs::read_to_string(results_dir.join("other.html")).unwrap();
    assert!(html.contains("http://[::1]:"));
}

#[test]
fn import_file_scans_mixed_ipv4_ipv6_targets() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockHttp::start(|_| {
        http_response(
            "200 OK",
            "",
            "<html><head><title>Import Device</title></head><body>hi</body></html>",
        )
    });
    let import = dir.path().join("targets.txt");
    std::fs::write(&import, "# comment\n127.0.0.1\n2001:db8::1\n").unwrap();
    let mut cfg = base_config(&dir, ScanMode::Import, import.to_str().unwrap(), vec![server.port]);
    cfg.threads = 2;
    let out = run_scan(cfg, empty_lists());
    assert_eq!(out.summary.stats.total_targets, 2);
    assert_eq!(out.summary.stats.processed_targets, 2);
    assert_eq!(out.summary.stats.saved, 1);
    assert_eq!(out.summary.stats.alive, 1);
    assert_eq!(out.summary.stats.offline, 1);
    assert_eq!(out.records[0].target, "127.0.0.1");
}

#[test]
fn dns_mask_scan_resolves_localhost() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockHttp::start(|_| {
        http_response(
            "200 OK",
            "",
            "<html><head><title>DNS Device</title></head><body>dns</body></html>",
        )
    });
    let mut cfg = base_config(&dir, ScanMode::Dns, "localhost", vec![server.port]);
    cfg.tld = String::new();
    cfg.threads = 1;
    let out = run_scan(cfg, empty_lists());
    assert_eq!(out.summary.stats.total_targets, 1);
    assert_eq!(out.summary.stats.saved, 1, "logs: {:?}", out.logs.iter().map(|l| &l.text).collect::<Vec<_>>());
    assert_eq!(out.records[0].target, "localhost");
}

#[test]
fn stop_scan_cancels_blocked_probe_quickly() {
    let dir = tempfile::tempdir().unwrap();
    let server = MockHttp::start(|_| {
        thread::sleep(Duration::from_secs(2));
        http_response("200 OK", "", "<html><title>slow</title></html>")
    });
    let mut cfg = base_config(&dir, ScanMode::Ip, "127.0.0.1", vec![server.port]);
    cfg.timeout = Duration::from_secs(10);
    cfg.threads = 1;
    let mut handle = start_scan(cfg, empty_lists()).unwrap();
    thread::sleep(Duration::from_millis(150));
    let requested = Instant::now();
    handle.request_stop();
    let done = loop {
        match handle.events.recv_timeout(Duration::from_millis(250)) {
            Ok(EngineEvent::Done(s)) => break s,
            Ok(_) => {}
            Err(_) => {
                assert!(requested.elapsed() < Duration::from_secs(4), "stop did not finish");
            }
        }
    };
    assert!(done.stats.finished);
    assert!(
        requested.elapsed() < Duration::from_millis(1500),
        "cancel took {:?}",
        requested.elapsed()
    );
    drop(server);
}

#[test]
fn http_digest_brute_detects_hikvision_camera_category() {
    let dir = tempfile::tempdir().unwrap();
    let challenge = "Digest realm=\"Hikvision\", nonce=\"abc123\", qop=\"auth\", opaque=\"op1\"";
    let server = MockHttp::start(move |req| {
        let cnonce = req
            .split("cnonce=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or("");
        let expected = nesca_rs::auth::digest_authorization_with_cnonce(
            "admin", "secret", "GET", "/", challenge, cnonce,
        )
        .unwrap();
        let ok = req.contains(&format!("Authorization: {expected}"));
        if ok {
            http_response(
                "200 OK",
                "",
                "<html><head><title>Hikvision DVR</title></head><body>ok</body></html>",
            )
        } else {
            http_response(
                "401 Unauthorized",
                &format!("WWW-Authenticate: {challenge}\r\n"),
                "auth required",
            )
        }
    });
    let mut cfg = base_config(&dir, ScanMode::Ip, "127.0.0.1", vec![server.port]);
    cfg.max_brute_threads = 1;
    let wl = Wordlists::from_lists(
        vec!["admin".into()],
        vec!["wrong".into(), "secret".into()],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let out = run_scan(cfg, wl);
    assert_eq!(out.summary.stats.saved, 1, "logs: {:?}", out.logs.iter().map(|l| &l.text).collect::<Vec<_>>());
    assert_eq!(out.summary.stats.cameras, 1);
    assert_eq!(out.summary.stats.basic_auth, 0);
    let rec = &out.records[0];
    assert_eq!(rec.category, Category::Camera);
    assert_eq!(rec.login.as_deref(), Some("admin"));
    assert_eq!(rec.password.as_deref(), Some("secret"));
    assert!(rec.detail.to_ascii_lowercase().contains("hikvision"), "detail: {}", rec.detail);
    assert!(out.attempts.iter().any(|c| c == "admin:secret"));
}
