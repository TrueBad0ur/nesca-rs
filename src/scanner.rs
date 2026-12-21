//! Concurrent scan engine: target planning, worker pool, HTTP/FTP/SSH/RTSP
//! probing, brute forcing, statistics, logging and result persistence.

use crate::brute::{self, BruteLimiter};
use crate::camera;
use crate::fingerprint::{
    self, decode_text, extract_title, parse_ftp_banner, parse_http_response, parse_ssh_banner,
    resolve_redirect_path, response_summary, Category, HttpResponse,
};
use crate::geo::GeoResolver;
use crate::ip::{
    bracket_host, format_ip, parse_import_entries_file, parse_ip_expr_list, DnsMask,
    DnsMaskIter, ImportEntry, IpRange,
};
use crate::model::{
    FoundRecord, JobContract, LogLevel, LogLine, ProbeExchange, ScanStats, ScanSummary,
};
use crate::net::{self, NetConfig};
use crate::results::ResultsWriter;
use crate::terminal;
use crate::tracker::{self, TrackerConfig};
use crate::wordlists::Wordlists;
use chrono::Local;
use rand::RngExt;
use serde::Serialize;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    Ip,
    Dns,
    Import,
}

impl ScanMode {
    pub fn label(self) -> &'static str {
        match self {
            ScanMode::Ip => "IP",
            ScanMode::Dns => "DNS",
            ScanMode::Import => "Import",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub mode: ScanMode,
    /// IP expression, DNS mask, or import file path depending on `mode`.
    pub target: String,
    pub tld: String,
    pub ports: Vec<u16>,
    pub threads: usize,
    pub timeout: Duration,
    pub max_brute_threads: usize,
    pub thread_delay_ms: u64,
    pub ping: bool,
    pub shuffle: bool,
    pub proxy: Option<(String, u16)>,
    pub tracker: TrackerConfig,
    pub output_root: PathBuf,
    pub data_dir: PathBuf,
    pub geo_lookup: bool,
    /// Base URL for the HTTP geolocation fallback, e.g. `https://ipwho.is/{ip}`.
    pub geo_api_base: String,
    /// Verify HTTPS certificates during probes (off preserves self-signed scanning).
    pub tls_verify: bool,
}

#[derive(Debug)]
pub enum EngineEvent {
    Log(LogLine),
    Found(FoundRecord),
    Exchange(ProbeExchange),
    BruteAttempt {
        target: String,
        port: u16,
        credentials: String,
        result: String,
    },
    TrackerStatus(bool),
    Done(ScanSummary),
}

pub struct ScanHandle {
    pub stats: Arc<Mutex<ScanStats>>,
    pub cancel: Arc<AtomicBool>,
    pub events: Receiver<EngineEvent>,
}

impl ScanHandle {
    pub fn request_stop(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn stats(&self) -> ScanStats {
        self.stats.lock().unwrap().clone()
    }
}

struct Plan {
    total: u64,
    label: String,
    iter: TargetIter,
    ranges: Vec<IpRange>,
    hosts: Vec<String>,
}

enum TargetIter {
    Ranges {
        ranges: Vec<IpRange>,
        range_idx: usize,
        next: u128,
        buffer: VecDeque<String>,
        shuffle: bool,
    },
    Import {
        entries: Vec<ImportEntry>,
        idx: usize,
        range_next: Option<u128>,
        buffer: VecDeque<String>,
        shuffle: bool,
    },
    Dns {
        buffer: Vec<String>,
        pos: usize,
        iter: Option<DnsMaskIter>,
    },
}

fn shuffle_vec<T>(values: &mut [T]) {
    if values.len() < 2 {
        return;
    }
    let mut rng = rand::rng();
    for i in (1..values.len()).rev() {
        let j = rng.random_range(0..=i);
        values.swap(i, j);
    }
}

impl TargetIter {
    fn ranges(ranges: Vec<IpRange>, shuffle: bool) -> Self {
        let next = ranges.first().map(|r| r.start).unwrap_or(0);
        Self::Ranges {
            ranges,
            range_idx: 0,
            next,
            buffer: VecDeque::new(),
            shuffle,
        }
    }

    fn import(entries: Vec<ImportEntry>, shuffle: bool) -> Self {
        Self::Import {
            entries,
            idx: 0,
            range_next: None,
            buffer: VecDeque::new(),
            shuffle,
        }
    }

    fn dns(mask: DnsMask, shuffle: bool) -> Self {
        if shuffle && mask.total() <= 50_000 {
            let mut buffer: Vec<String> = mask.iter().collect();
            shuffle_vec(&mut buffer);
            Self::Dns {
                buffer,
                pos: 0,
                iter: None,
            }
        } else {
            Self::Dns {
                buffer: Vec::new(),
                pos: 0,
                iter: Some(mask.iter()),
            }
        }
    }

    fn next(&mut self) -> Option<String> {
        match self {
            TargetIter::Ranges {
                ranges,
                range_idx,
                next,
                buffer,
                shuffle,
            } => loop {
                if let Some(host) = buffer.pop_front() {
                    return Some(host);
                }
                if *range_idx >= ranges.len() {
                    return None;
                }
                let range = ranges[*range_idx];
                let end = range.end;
                if *next > end {
                    *range_idx += 1;
                    if *range_idx < ranges.len() {
                        *next = ranges[*range_idx].start;
                    }
                    continue;
                }
                let remaining = end.saturating_sub(*next).saturating_add(1);
                let take = remaining.min(10_000);
                let start = *next;
                let mut batch: Vec<String> = (0..take)
                    .map(|offset| format_ip(start + offset, range.version))
                    .collect();
                if *shuffle {
                    shuffle_vec(&mut batch);
                }
                buffer.extend(batch);
                let overflow = start.checked_add(take).is_none();
                *next = start.saturating_add(take);
                if overflow || *next > end {
                    *range_idx += 1;
                    if *range_idx < ranges.len() {
                        *next = ranges[*range_idx].start;
                    }
                }
            },
            TargetIter::Import {
                entries,
                idx,
                range_next,
                buffer,
                shuffle,
            } => loop {
                if let Some(host) = buffer.pop_front() {
                    return Some(host);
                }
                let entry = entries.get(*idx)?;
                match entry {
                    ImportEntry::Host(host) => {
                        let host = host.clone();
                        *idx += 1;
                        return Some(host);
                    }
                    ImportEntry::Range(range) => {
                        let range = *range;
                        let cursor = range_next.unwrap_or(range.start);
                        if cursor > range.end {
                            *range_next = None;
                            *idx += 1;
                            continue;
                        }
                        let remaining = range.end.saturating_sub(cursor).saturating_add(1);
                        let take = remaining.min(10_000);
                        let mut batch: Vec<String> = (0..take)
                            .map(|offset| format_ip(cursor + offset, range.version))
                            .collect();
                        if *shuffle {
                            shuffle_vec(&mut batch);
                        }
                        buffer.extend(batch);
                        let overflow = cursor.checked_add(take).is_none();
                        let next_cursor = cursor.saturating_add(take);
                        if overflow || next_cursor > range.end {
                            *range_next = None;
                            *idx += 1;
                        } else {
                            *range_next = Some(next_cursor);
                        }
                    }
                }
            },
            TargetIter::Dns { buffer, pos, iter } => {
                if *pos < buffer.len() {
                    let host = buffer[*pos].clone();
                    *pos += 1;
                    return Some(host);
                }
                iter.as_mut().and_then(|it| it.next())
            }
        }
    }
}

fn build_plan(config: &ScanConfig) -> Result<Plan, String> {
    match config.mode {
        ScanMode::Ip => {
            let ranges = parse_ip_expr_list(&config.target)?;
            let total: u64 = ranges
                .iter()
                .fold(0u64, |acc, range| acc.saturating_add(range.len_u64()));
            if total == 0 {
                return Err("Empty target range.".to_string());
            }
            Ok(Plan {
                total,
                label: config.target.trim().to_string(),
                iter: TargetIter::ranges(ranges.clone(), config.shuffle),
                ranges,
                hosts: Vec::new(),
            })
        }
        ScanMode::Dns => {
            let mask = DnsMask::new(config.target.trim(), config.tld.trim())?;
            let total = mask.total();
            if total == 0 {
                return Err("Empty DNS mask.".to_string());
            }
            Ok(Plan {
                total,
                label: format!("{}{}", config.target.trim(), config.tld.trim()),
                iter: TargetIter::dns(mask, config.shuffle),
                ranges: Vec::new(),
                hosts: Vec::new(),
            })
        }
        ScanMode::Import => {
            let direct = Path::new(&config.target);
            let path: PathBuf = if direct.exists() {
                direct.to_path_buf()
            } else {
                let joined = config.data_dir.join(&config.target);
                if joined.exists() {
                    joined
                } else {
                    return Err(format!(
                        "[IP Loader] Cannot open IP list {}",
                        direct.display()
                    ));
                }
            };
            let entries = parse_import_entries_file(&path)?;
            let mut ranges = Vec::new();
            let mut hosts = Vec::new();
            let mut total = 0u64;
            for entry in &entries {
                match entry {
                    ImportEntry::Range(range) => {
                        ranges.push(*range);
                        total = total.saturating_add(range.len_u64());
                    }
                    ImportEntry::Host(host) => {
                        hosts.push(host.clone());
                        total = total.saturating_add(1);
                    }
                }
            }
            if total == 0 {
                return Err("Empty IP list.".to_string());
            }
            let label = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("import")
                .to_string();
            Ok(Plan {
                total,
                label,
                iter: TargetIter::import(entries, config.shuffle),
                ranges,
                hosts,
            })
        }
    }
}

#[derive(Debug, Clone)]
pub struct TargetInfo {
    pub total: u64,
    pub label: String,
    pub ranges: Vec<IpRange>,
    pub jobs: Vec<JobContract>,
}

/// Describes targets and splits IP ranges into jobs (chunks of up to 1000 IPs).
pub fn inspect_targets(config: &ScanConfig) -> Result<TargetInfo, String> {
    let plan = build_plan(config)?;
    let mut jobs = Vec::new();
    let mut index = 0usize;
    const MAX_JOBS: usize = 256;
    const JOB_CHUNK: u64 = 1000;
    for range in &plan.ranges {
        if jobs.len() >= MAX_JOBS {
            break;
        }
        let mut cursor = range.start;
        let end = range.end;
        while cursor <= end && jobs.len() < MAX_JOBS {
            let chunk_end = cursor.saturating_add((JOB_CHUNK - 1) as u128).min(end);
            jobs.push(JobContract {
                index,
                start_ip: range.format_addr(cursor),
                end_ip: range.format_addr(chunk_end),
                count: (chunk_end - cursor + 1).min(u64::MAX as u128) as u64,
                status: "WANTED".to_string(),
            });
            index += 1;
            if chunk_end >= end {
                break;
            }
            cursor = chunk_end + 1;
        }
    }
    for host in &plan.hosts {
        if jobs.len() >= MAX_JOBS {
            break;
        }
        jobs.push(JobContract {
            index,
            start_ip: host.clone(),
            end_ip: String::new(),
            count: 1,
            status: "WANTED".to_string(),
        });
        index += 1;
    }
    if jobs.is_empty() {
        jobs.push(JobContract {
            index: 0,
            start_ip: plan.label.clone(),
            end_ip: String::new(),
            count: plan.total,
            status: "WANTED".to_string(),
        });
    }
    Ok(TargetInfo {
        total: plan.total,
        label: plan.label,
        ranges: plan.ranges,
        jobs,
    })
}

struct Shared {
    cfg: ScanConfig,
    wordlists: Arc<Wordlists>,
    net: NetConfig,
    limiter: Arc<BruteLimiter>,
    stats: Arc<Mutex<ScanStats>>,
    cancel: Arc<AtomicBool>,
    tx: Sender<EngineEvent>,
    writer: Arc<ResultsWriter>,
    geo: Arc<GeoResolver>,
    start: Instant,
}

fn emit_log(shared: &Shared, level: LogLevel, text: impl Into<String>) {
    let _ = shared.tx.send(EngineEvent::Log(LogLine::new(level, text)));
}

fn save_record(
    shared: &Shared,
    record: FoundRecord,
    log_text: String,
    category: Category,
) -> bool {
    match shared.writer.record(&record) {
        Ok(()) => {
            {
                let mut stats = shared.stats.lock().unwrap();
                stats.saved += 1;
                stats.activity += 1;
            }
            let log_line = LogLine::new(LogLevel::Found, log_text)
                .with_category(category)
                .with_record(record.clone());
            let _ = shared.tx.send(EngineEvent::Log(log_line));
            let _ = shared.tx.send(EngineEvent::Found(record));
            true
        }
        Err(e) => {
            emit_log(
                shared,
                LogLevel::Error,
                format!("[Saver] Cannot write result: {e}"),
            );
            false
        }
    }
}

fn resolve_display_ip(host: &str, port: u16) -> String {
    if host.parse::<std::net::IpAddr>().is_ok() {
        host.to_string()
    } else {
        net::resolve_first(host, port, Duration::from_millis(1)).unwrap_or_else(|| host.to_string())
    }
}

fn detect_charset(resp: &HttpResponse) -> String {
    if let Some(ct) = resp.header("content-type") {
        let lower = ct.to_ascii_lowercase();
        if let Some(pos) = lower.find("charset=") {
            let value = ct[pos + 8..]
                .split(|c: char| c == ';' || c == ' ' || c == '"' || c == '\'')
                .next()
                .unwrap_or("")
                .trim();
            if !value.is_empty() {
                return value.to_ascii_uppercase();
            }
        }
    }
    let body_text = resp.body_text();
    let lower = body_text.to_ascii_lowercase();
    if let Some(pos) = lower.find("charset=") {
        let value = body_text[pos + 8..]
            .split(|c: char| c == ';' || c == ' ' || c == '"' || c == '\'' || c == '>')
            .next()
            .unwrap_or("")
            .trim();
        if !value.is_empty() {
            return value.to_ascii_uppercase();
        }
    }
    "UTF-8".to_string()
}

fn timestamp_now() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

struct PortScanOutcome {
    responded: bool,
    fail_hit: bool,
}

fn scan_http_port(shared: &Shared, host: &str, port: u16) -> PortScanOutcome {
    let cancel = &shared.cancel;
    let use_tls = port == 443 || port == 8443;
    let started = Instant::now();
    let _ = started;
    let mut path = "/".to_string();
    let mut last_req = String::new();
    let mut last_raw = Vec::new();
    let mut last_resp: Option<HttpResponse> = None;
    let mut got_any = false;

    for hop in 0..4 {
        match net::http_exchange(
            host,
            port,
            "GET",
            &path,
            &[],
            None,
            use_tls,
            &shared.net,
            Some(cancel),
        ) {
            Ok((req, raw)) => {
                last_req = req;
                last_raw = raw;
                let resp = parse_http_response(&last_raw);
                let redirect = resp.as_ref().and_then(|r| {
                    if r.is_redirect() {
                        r.header("location").and_then(resolve_redirect_path)
                    } else if hop < 3 {
                        fingerprint::meta_refresh_path(&r.body_text())
                    } else {
                        None
                    }
                });
                last_resp = resp;
                got_any = true;
                if let Some(next_path) = redirect {
                    if hop < 3 && !next_path.is_empty() && next_path != path {
                        path = next_path;
                        continue;
                    }
                }
                break;
            }
            Err(_) => {
                if hop == 0 || !got_any {
                    return PortScanOutcome {
                        responded: false,
                        fail_hit: false,
                    };
                }
                break;
            }
        }
    }

    if !got_any || last_raw.is_empty() {
        return PortScanOutcome {
            responded: false,
            fail_hit: false,
        };
    }

    let _ = shared.tx.send(EngineEvent::Exchange(ProbeExchange {
        time: timestamp_now(),
        target: host.to_string(),
        port,
        request: truncate_chars(&last_req, 4096),
        response: truncate_lossy(&last_raw, 8192),
    }));

    {
        let mut stats = shared.stats.lock().unwrap();
        stats.found += 1;
        stats.bytes_recv += last_raw.len() as u64;
        stats.activity += 1;
    }

    let raw_text = decode_text(&last_raw);
    // Only use the HTML <title> for negative matching when present; matching
    // the full body against the embedded list produces false positives on
    // ordinary pages (e.g. "support" contains "sport").
    let negative_text = match last_resp.as_ref() {
        Some(resp) => {
            let body = resp.body_text();
            extract_title(&body).unwrap_or(body)
        }
        None => decode_text(&last_raw),
    };
    if let Some(needle) = shared.wordlists.negative_match_strict(&negative_text) {
        let mut stats = shared.stats.lock().unwrap();
        stats.filtered += 1;
        drop(stats);
        emit_log(
            shared,
            LogLevel::Debug,
            format!("[{host}] Negative hit: \"{}\"", needle),
        );
        return PortScanOutcome {
            responded: true,
            fail_hit: false,
        };
    }

    let Some(mut resp) = last_resp else {
        // Non-HTTP response: still a reportable "other" service.
        let summary = response_summary(&last_raw);
        let record = build_record(
            shared,
            host,
            port,
            Category::Other,
            String::new(),
            summary.clone(),
            String::new(),
            None,
            None,
            Some(format!("http://{}:{port}/", bracket_host(host))),
            last_raw.len(),
            "UTF-8".to_string(),
        );
        {
            let mut stats = shared.stats.lock().unwrap();
            stats.other += 1;
        }
        save_record(
            shared,
            record,
            format!("[Other] {host}:{port} {summary}"),
            Category::Other,
        );
        return PortScanOutcome {
            responded: true,
            fail_hit: false,
        };
    };

    if last_raw.len() > 180_000 {
        {
            let mut stats = shared.stats.lock().unwrap();
            stats.overloads += 1;
        }
        let record = build_record(
            shared,
            host,
            port,
            Category::Other,
            "[Overflow]".to_string(),
            resp.summary(),
            "stream too large".to_string(),
            None,
            None,
            None,
            last_raw.len(),
            detect_charset(&resp),
        );
        save_record(
            shared,
            record,
            format!("[Overflow] {host}:{port} ({})", resp.summary()),
            Category::Other,
        );
        return PortScanOutcome {
            responded: true,
            fail_hit: false,
        };
    }

    let initial_summary = resp.summary();
    let initial_title = extract_title(&resp.body_text()).unwrap_or_default();
    let encoding = detect_charset(&resp);

    // Basic/Digest auth-protected service.
    let auth_scheme = resp.auth_scheme();
    if resp.status == 401
        && matches!(
            auth_scheme,
            Some(crate::fingerprint::AuthScheme::Basic) | Some(crate::fingerprint::AuthScheme::Digest)
        )
    {
        let mut creds = None;
        if shared.limiter.max() > 0 && !shared.wordlists.login.is_empty() && !shared.wordlists.pass.is_empty() {
            let tx = &shared.tx;
            let target_label = format!("{host}:{port}");
            let mut report = |attempt: brute::BruteAttempt| {
                if attempt.result == "OK" {
                    let _ = tx.send(EngineEvent::BruteAttempt {
                        target: target_label.clone(),
                        port,
                        credentials: format!("{}:{}", attempt.user, attempt.pass),
                        result: attempt.result,
                    });
                }
            };
            creds = match auth_scheme {
                Some(crate::fingerprint::AuthScheme::Basic) => brute::brute_basic(
                    host,
                    port,
                    use_tls,
                    &path,
                    &shared.wordlists.login,
                    &shared.wordlists.pass,
                    &shared.net,
                    &shared.limiter,
                    cancel,
                    &mut report,
                ),
                Some(crate::fingerprint::AuthScheme::Digest) => {
                    if let Some(challenge) = resp.header("www-authenticate") {
                        brute::brute_digest(
                            host,
                            port,
                            use_tls,
                            &path,
                            challenge,
                            &shared.wordlists.login,
                            &shared.wordlists.pass,
                            &shared.net,
                            &shared.limiter,
                            cancel,
                            &mut report,
                        )
                    } else {
                        None
                    }
                }
                _ => None,
            };
        }
        if let Some((user, pass)) = creds {
            let vendor = fingerprint::detect_camera(&raw_text);
            let category = if vendor.is_some() {
                Category::Camera
            } else {
                Category::BasicAuth
            };
            {
                let mut stats = shared.stats.lock().unwrap();
                if category == Category::Camera {
                    stats.cameras += 1;
                } else {
                    stats.basic_auth += 1;
                }
            }
            let display_title = if initial_title.is_empty() {
                vendor.unwrap_or("NULL").to_string()
            } else {
                initial_title.clone()
            };
            let detail = if let Some(vendor) = vendor {
                format!("{vendor} Pass: {user}:{pass}")
            } else {
                format!("Pass: {user}:{pass}")
            };
            let record = build_record(
                shared,
                host,
                port,
                category,
                if initial_title.is_empty() {
                    vendor.unwrap_or("NULL").to_string()
                } else {
                    initial_title.clone()
                },
                initial_summary.clone(),
                detail,
                Some(user.clone()),
                Some(pass.clone()),
                Some(format!("http://{}:{port}/", bracket_host(host))),
                last_raw.len(),
                encoding.clone(),
            );
            let log = if category == Category::Camera {
                format!(
                    "[CAM] {host}:{port} Title: \"{display_title}\" {initial_summary} {user}:{pass}"
                )
            } else {
                format!(
                    "[BA] {host}:{port} Title: \"{display_title}\":{initial_summary} Pass: {user}:{pass}"
                )
            };
            save_record(shared, record, log, category);
            return PortScanOutcome {
                responded: true,
                fail_hit: false,
            };
        } else {
            if let Some(vendor) = fingerprint::detect_camera(&raw_text) {
                shared.stats.lock().unwrap().cameras += 1;
                let record = build_record(
                    shared,
                    host,
                    port,
                    Category::Camera,
                    if initial_title.is_empty() {
                        vendor.to_string()
                    } else {
                        initial_title.clone()
                    },
                    initial_summary.clone(),
                    vendor.to_string(),
                    None,
                    None,
                    Some(format!("http://{}:{port}/", bracket_host(host))),
                    last_raw.len(),
                    encoding.clone(),
                );
                save_record(
                    shared,
                    record,
                    format!(
                        "[CAM] {host}:{port} Title: \"{}\" Vendor: {vendor} ({initial_summary}, auth required)",
                        if initial_title.is_empty() { "NULL" } else { initial_title.as_str() }
                    ),
                    Category::Camera,
                );
                return PortScanOutcome {
                    responded: true,
                    fail_hit: false,
                };
            }
            emit_log(
                shared,
                LogLevel::Debug,
                format!("[BA] {host}:{port} Title: \"{initial_title}\" - no credentials found"),
            );
            return PortScanOutcome {
                responded: true,
                fail_hit: false,
            };
        }
    }

    // Camera / router signatures.
    if let Some(vendor) = fingerprint::detect_camera(&raw_text) {
        {
            let mut stats = shared.stats.lock().unwrap();
            stats.cameras += 1;
        }
        let record = build_record(
            shared,
            host,
            port,
            Category::Camera,
            if initial_title.is_empty() {
                vendor.to_string()
            } else {
                initial_title.clone()
            },
            initial_summary.clone(),
            vendor.to_string(),
            None,
            None,
            Some(format!("http://{}:{port}/", bracket_host(host))),
            last_raw.len(),
            encoding.clone(),
        );
        let log = format!(
            "[CAM] {host}:{port} Title: \"{}\" Vendor: {vendor} ({initial_summary})",
            if initial_title.is_empty() {
                "NULL"
            } else {
                initial_title.as_str()
            }
        );
        save_record(shared, record, log, Category::Camera);
        return PortScanOutcome {
            responded: true,
            fail_hit: false,
        };
    }

    // Web login form brute force.
    let body_text = resp.body_text();
    if let Some(_form) = brute::parse_login_form(&body_text) {
        if shared.limiter.max() > 0 && !shared.wordlists.wf_login.is_empty() && !shared.wordlists.wf_pass.is_empty() {
            let tx = &shared.tx;
            let target_label = format!("{host}:{port}");
            let creds = brute::brute_webform(
                host,
                port,
                &body_text,
                &path,
                use_tls,
                &shared.wordlists.wf_login,
                &shared.wordlists.wf_pass,
                &shared.net,
                &shared.limiter,
                cancel,
                |attempt| {
                    if attempt.result == "OK" {
                        let _ = tx.send(EngineEvent::BruteAttempt {
                            target: target_label.clone(),
                            port,
                            credentials: format!("{}:{}", attempt.user, attempt.pass),
                            result: attempt.result,
                        });
                    }
                },
            );
            if let Some((user, pass)) = creds {
                {
                    let mut stats = shared.stats.lock().unwrap();
                    stats.basic_auth += 1;
                }
                let record = build_record(
                    shared,
                    host,
                    port,
                    Category::BasicAuth,
                    initial_title.clone(),
                    initial_summary.clone(),
                    format!("Web Form Pass: {user}:{pass}"),
                    Some(user.clone()),
                    Some(pass.clone()),
                    Some(format!("http://{}:{port}/", bracket_host(host))),
                    last_raw.len(),
                    encoding.clone(),
                );
                save_record(
                    shared,
                    record,
                    format!(
                        "[WF] {host}:{port} Title: \"{}\" Pass: {user}:{pass}",
                        if initial_title.is_empty() {
                            "NULL"
                        } else {
                            initial_title.as_str()
                        }
                    ),
                    Category::BasicAuth,
                );
                return PortScanOutcome {
                    responded: true,
                    fail_hit: false,
                };
            }
        }
    }

    // Anything else with a title/status is "other".
    if !initial_title.is_empty() || resp.status > 0 {
        {
            let mut stats = shared.stats.lock().unwrap();
            stats.other += 1;
        }
        let detail = resp
            .header("server")
            .map(|s| format!("Server: {s}"))
            .unwrap_or_default();
        let record = build_record(
            shared,
            host,
            port,
            Category::Other,
            initial_title.clone(),
            initial_summary.clone(),
            detail,
            None,
            None,
            Some(format!("http://{}:{port}/", bracket_host(host))),
            last_raw.len(),
            encoding.clone(),
        );
        let log = format!(
            "[Other] {host}:{port} Title: \"{}\" {initial_summary}",
            if initial_title.is_empty() {
                "NULL"
            } else {
                initial_title.as_str()
            }
        );
        save_record(shared, record, log, Category::Other);
    }
    // Silence unused warning for mut resp in future edits.
    resp.status = resp.status.max(0);
    PortScanOutcome {
        responded: true,
        fail_hit: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_record(
    shared: &Shared,
    host: &str,
    port: u16,
    category: Category,
    title: String,
    summary: String,
    detail: String,
    login: Option<String>,
    password: Option<String>,
    url: Option<String>,
    size: usize,
    encoding: String,
) -> FoundRecord {
    let ip = resolve_display_ip(host, port);
    let geo = shared.geo.resolve(&ip, &shared.net);
    FoundRecord {
        timestamp: timestamp_now(),
        target: host.to_string(),
        ip,
        port,
        category,
        title,
        summary,
        detail,
        login,
        password,
        url,
        size,
        encoding,
        mode: shared.cfg.mode.label().to_string(),
        country_code: geo.country_code,
        country_name: geo.country_name,
        city: geo.city,
    }
}

fn scan_ftp_port(shared: &Shared, host: &str, port: u16) -> PortScanOutcome {
    let cancel = &shared.cancel;
    let raw = match net::probe_banner(host, port, &shared.net, Some(cancel)) {
        Ok(raw) => raw,
        Err(_) => {
            return PortScanOutcome {
                responded: false,
                fail_hit: false,
            };
        }
    };
    let raw_text = decode_text(&raw);
    let Some(banner) = parse_ftp_banner(&raw_text) else {
        return PortScanOutcome {
            responded: false,
            fail_hit: false,
        };
    };
    {
        let mut stats = shared.stats.lock().unwrap();
        stats.found += 1;
        stats.bytes_recv += raw.len() as u64;
        stats.activity += 1;
    }
    let mut recorded = false;
    if shared.limiter.max() > 0 && !shared.wordlists.ftp_login.is_empty() && !shared.wordlists.ftp_pass.is_empty() {
        let tx = &shared.tx;
        let target_label = format!("{host}:{port}");
        let found = brute::brute_ftp(
            host,
            port,
            &banner,
            &shared.wordlists.ftp_login,
            &shared.wordlists.ftp_pass,
            shared.net.timeout,
            &shared.limiter,
            cancel,
            |attempt| {
                if attempt.result == "OK" {
                    let _ = tx.send(EngineEvent::BruteAttempt {
                        target: target_label.clone(),
                        port,
                        credentials: format!("{}:{}", attempt.user, attempt.pass),
                        result: attempt.result,
                    });
                }
            },
        );
        if let Some((user, pass, ftp_banner)) = found {
            {
                let mut stats = shared.stats.lock().unwrap();
                stats.ftp += 1;
            }
            let record = build_record(
                shared,
                host,
                port,
                Category::Ftp,
                ftp_banner.clone(),
                "FTP login".to_string(),
                ftp_banner.clone(),
                Some(user.clone()),
                Some(pass.clone()),
                Some(format!("ftp://{}:{port}/", bracket_host(host))),
                raw.len(),
                "UTF-8".to_string(),
            );
            save_record(
                shared,
                record,
                format!("[FTP]: ftp://{user}:{pass}@{host}:{port} ({ftp_banner})"),
                Category::Ftp,
            );
            recorded = true;
        }
    }
    if !recorded {
        shared.stats.lock().unwrap().ftp += 1;
        let record = build_record(
            shared,
            host,
            port,
            Category::Ftp,
            banner.clone(),
            "FTP service".to_string(),
            banner.clone(),
            None,
            None,
            Some(format!("ftp://{}:{port}/", bracket_host(host))),
            raw.len(),
            "UTF-8".to_string(),
        );
        save_record(
            shared,
            record,
            format!("[FTP] {host}:{port} Banner: {banner} (no credentials)"),
            Category::Ftp,
        );
    }
    PortScanOutcome {
        responded: true,
        fail_hit: false,
    }
}

fn scan_ssh_port(shared: &Shared, host: &str, port: u16) -> PortScanOutcome {
    let cancel = &shared.cancel;
    let raw = match net::probe_banner(host, port, &shared.net, Some(cancel)) {
        Ok(raw) => raw,
        Err(_) => {
            return PortScanOutcome {
                responded: false,
                fail_hit: false,
            };
        }
    };
    let raw_text = decode_text(&raw);
    let Some(banner) = parse_ssh_banner(&raw_text) else {
        return PortScanOutcome {
            responded: false,
            fail_hit: false,
        };
    };
    {
        let mut stats = shared.stats.lock().unwrap();
        stats.found += 1;
        stats.bytes_recv += raw.len() as u64;
        stats.activity += 1;
    }
    let creds = shared.wordlists.ssh_credentials();
    let mut recorded = false;
    if shared.limiter.max() > 0 && !creds.is_empty() {
        let tx = &shared.tx;
        let target_label = format!("{host}:{port}");
        let outcome = brute::brute_ssh(
            host,
            port,
            &creds,
            shared.net.timeout.max(Duration::from_millis(500)),
            &shared.limiter,
            cancel,
            |attempt| {
                if attempt.result == "OK" {
                    let _ = tx.send(EngineEvent::BruteAttempt {
                        target: target_label.clone(),
                        port,
                        credentials: format!("{}:{}", attempt.user, attempt.pass),
                        result: attempt.result,
                    });
                }
            },
        );
        match outcome {
            brute::SshBruteOutcome::Success { user, pass } => {
                {
                    let mut stats = shared.stats.lock().unwrap();
                    stats.ssh += 1;
                }
                let record = build_record(
                    shared,
                    host,
                    port,
                    Category::Ssh,
                    banner.clone(),
                    "SSH login".to_string(),
                    banner.clone(),
                    Some(user.clone()),
                    Some(pass.clone()),
                    None,
                    raw.len(),
                    "UTF-8".to_string(),
                );
                let _ = save_record(
                    shared,
                    record,
                    format!("[SSH] {user}:{pass}@{host}:{port} Banner: {banner}"),
                    Category::Ssh,
                );
                recorded = true;
            }
            brute::SshBruteOutcome::FailHit => {
                emit_log(
                    shared,
                    LogLevel::Notify,
                    format!("[SSH] FAILHIT on {host}:{port}, stopping target"),
                );
                return PortScanOutcome {
                    responded: true,
                    fail_hit: true,
                };
            }
            brute::SshBruteOutcome::Failed => {}
        }
    }
    if !recorded {
        {
            let mut stats = shared.stats.lock().unwrap();
            stats.ssh += 1;
        }
        let record = build_record(
            shared,
            host,
            port,
            Category::Ssh,
            banner.clone(),
            "SSH service".to_string(),
            banner.clone(),
            None,
            None,
            None,
            raw.len(),
            "UTF-8".to_string(),
        );
        let _ = save_record(
            shared,
            record,
            format!("[SSH] {host}:{port} Banner: {banner} (no credentials)"),
            Category::Ssh,
        );
    }
    PortScanOutcome {
        responded: true,
        fail_hit: false,
    }
}

fn scan_rtsp_port(shared: &Shared, host: &str, port: u16) -> PortScanOutcome {
    let cancel = &shared.cancel;
    let out = match net::probe_rtsp(host, port, &shared.net, Some(cancel)) {
        Ok(out) => out,
        Err(_) => {
            return PortScanOutcome {
                responded: false,
                fail_hit: false,
            };
        }
    };
    let _ = shared.tx.send(EngineEvent::Exchange(ProbeExchange {
        time: timestamp_now(),
        target: host.to_string(),
        port,
        request: truncate_chars(&out.request, 4096),
        response: truncate_lossy(&out.response, 8192),
    }));
    {
        let mut stats = shared.stats.lock().unwrap();
        stats.found += 1;
        stats.bytes_recv += out.response.len() as u64;
        stats.activity += 1;
    }
    let raw_text = decode_text(&out.response);
    if let Some(needle) = shared.wordlists.negative_match_strict(&raw_text) {
        shared.stats.lock().unwrap().filtered += 1;
        emit_log(
            shared,
            LogLevel::Debug,
            format!("[{host}] Negative hit: \"{needle}\""),
        );
        return PortScanOutcome {
            responded: true,
            fail_hit: false,
        };
    }
    let summary = response_summary(&out.response);
    let vendor = fingerprint::detect_camera(&raw_text);
    let category = if vendor.is_some() {
        Category::Camera
    } else {
        Category::Other
    };
    {
        let mut stats = shared.stats.lock().unwrap();
        if category == Category::Camera {
            stats.cameras += 1;
        } else {
            stats.other += 1;
        }
    }
    let detail = fingerprint::rtsp_server(&raw_text).unwrap_or_default();
    let title = vendor.unwrap_or("RTSP").to_string();
    let record = build_record(
        shared,
        host,
        port,
        category,
        title.clone(),
        summary.clone(),
        detail.clone(),
        None,
        None,
        Some(format!("rtsp://{}:{port}/", bracket_host(host))),
        out.response.len(),
        "UTF-8".to_string(),
    );
    let log = if category == Category::Camera {
        format!("[CAM] {host}:{port} RTSP {title} ({summary})")
    } else {
        format!("[Other] {host}:{port} {summary} {detail}")
    };
    save_record(shared, record, log, category);
    if shared.limiter.max() > 0 && !shared.wordlists.login.is_empty() && !shared.wordlists.pass.is_empty() {
        {
            let tx = &shared.tx;
            let target_label = format!("{host}:{port}");
            let mut found: Option<(String, String, String)> = None;
            'brute: for user in &shared.wordlists.login {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                for pass in &shared.wordlists.pass {
                    if cancel.load(Ordering::Relaxed) {
                        break 'brute;
                    }
                    let Some(_permit) = shared.limiter.acquire(cancel) else {
                        break 'brute;
                    };
                    let result = camera::probe_rtsp_credentials(host, port, user, pass, shared.net.timeout);
                    drop(_permit);
                    match result {
                        Ok(Some(path)) => {
                            let _ = tx.send(EngineEvent::BruteAttempt {
                                target: target_label.clone(),
                                port,
                                credentials: format!("{user}:{pass}"),
                                result: "OK".to_string(),
                            });
                            found = Some((user.clone(), pass.clone(), path));
                            break 'brute;
                        }
                        Ok(None) => {
                            let _ = tx.send(EngineEvent::BruteAttempt {
                                target: target_label.clone(),
                                port,
                                credentials: format!("{user}:{pass}"),
                                result: "FAIL".to_string(),
                            });
                        }
                        Err(e) => {
                            emit_log(shared, LogLevel::Debug, format!("[RTSP] {host}:{port} {e}"));
                            let _ = tx.send(EngineEvent::BruteAttempt {
                                target: target_label.clone(),
                                port,
                                credentials: format!("{user}:{pass}"),
                                result: "TIMEOUT".to_string(),
                            });
                        }
                    }
                }
            }
            if let Some((user, pass, path)) = found {
                shared.stats.lock().unwrap().cameras += 1;
                let vendor_name = fingerprint::detect_camera(&raw_text)
                    .unwrap_or("RTSP")
                    .to_string();
                let auth_url = format!(
                    "rtsp://{user}:{pass}@{}:{port}{path}",
                    bracket_host(host)
                );
                let record = build_record(
                    shared,
                    host,
                    port,
                    Category::Camera,
                    vendor_name.clone(),
                    "RTSP login".to_string(),
                    vendor_name.clone(),
                    Some(user.clone()),
                    Some(pass.clone()),
                    Some(auth_url),
                    out.response.len(),
                    "UTF-8".to_string(),
                );
                save_record(
                    shared,
                    record,
                    format!("[CAM] RTSP {user}:{pass}@{host}:{port}{path} ({vendor_name})"),
                    Category::Camera,
                );
            }
        }
    }
    PortScanOutcome {
        responded: true,
        fail_hit: false,
    }
}

fn scan_telnet_port(shared: &Shared, host: &str, port: u16) -> PortScanOutcome {
    let cancel = &shared.cancel;
    let raw = match net::probe_banner(host, port, &shared.net, Some(cancel)) {
        Ok(raw) => raw,
        Err(_) => {
            return PortScanOutcome {
                responded: false,
                fail_hit: false,
            };
        }
    };
    let banner = decode_text(&raw).trim().chars().take(200).collect::<String>();
    {
        let mut stats = shared.stats.lock().unwrap();
        stats.found += 1;
        stats.bytes_recv += raw.len() as u64;
        stats.activity += 1;
    }
    if shared.limiter.max() > 0 && !shared.wordlists.login.is_empty() && !shared.wordlists.pass.is_empty() {
        let tx = &shared.tx;
        let target_label = format!("{host}:{port}");
        let found = terminal::brute_telnet(
            host,
            port,
            &shared.wordlists.login,
            &shared.wordlists.pass,
            shared.net.timeout,
            &shared.limiter,
            cancel,
            |attempt| {
                if attempt.result == "OK" {
                    let _ = tx.send(EngineEvent::BruteAttempt {
                        target: target_label.clone(),
                        port,
                        credentials: format!("{}:{}", attempt.user, attempt.pass),
                        result: attempt.result,
                    });
                }
            },
        );
        if let Some((user, pass, t_banner, reply)) = found {
            {
                let mut stats = shared.stats.lock().unwrap();
                stats.telnet += 1;
            }
            let record = build_record(
                shared,
                host,
                port,
                Category::Telnet,
                t_banner.clone(),
                "Telnet login".to_string(),
                format!("{reply}; banner: {banner}"),
                Some(user.clone()),
                Some(pass.clone()),
                Some(format!("telnet://{}:{port}/", bracket_host(host))),
                raw.len(),
                "UTF-8".to_string(),
            );
            save_record(
                shared,
                record,
                format!("[Telnet] {user}:{pass}@{host}:{port} Banner: {banner}"),
                Category::Telnet,
            );
        }
    }
    PortScanOutcome {
        responded: true,
        fail_hit: false,
    }
}

fn scan_host(shared: &Shared, host: &str) -> (bool, bool) {
    let mut any_response = false;
    for &port in &shared.cfg.ports {
        if shared.cancel.load(Ordering::Relaxed) {
            break;
        }
        let outcome = match port {
            21 => scan_ftp_port(shared, host, port),
            22 => scan_ssh_port(shared, host, port),
            23 => scan_telnet_port(shared, host, port),
            554 => scan_rtsp_port(shared, host, port),
            8000 | 9000 | 34567 | 37777 => {
                if net::port_open(host, port, shared.net.timeout) {
                    let mut stats = shared.stats.lock().unwrap();
                    stats.found += 1;
                    stats.activity += 1;
                    drop(stats);
                    emit_log(
                        shared,
                        LogLevel::Debug,
                        format!("[Port] {host}:{port} open (content probe skipped)"),
                    );
                    PortScanOutcome {
                        responded: true,
                        fail_hit: false,
                    }
                } else {
                    PortScanOutcome {
                        responded: false,
                        fail_hit: false,
                    }
                }
            }
            _ => scan_http_port(shared, host, port),
        };
        if outcome.responded {
            any_response = true;
        }
        if outcome.fail_hit {
            break;
        }
    }
    (any_response, false)
}

fn worker_loop(
    shared: Arc<Shared>,
    targets: Arc<Mutex<TargetIter>>,
    active_workers: Arc<AtomicUsize>,
) {
    loop {
        if shared.cancel.load(Ordering::Relaxed) {
            break;
        }
        let next_host = {
            let mut iter = targets.lock().unwrap();
            iter.next()
        };
        let Some(host) = next_host else {
            break;
        };
        {
            let mut stats = shared.stats.lock().unwrap();
            stats.running_threads += 1;
            stats.current_ip = host.clone();
        }
        let (any_response, _fail_hit) = scan_host(&shared, &host);
        {
            let mut stats = shared.stats.lock().unwrap();
            stats.running_threads = stats.running_threads.saturating_sub(1);
            stats.processed_targets += 1;
            if any_response {
                stats.alive += 1;
            } else {
                stats.offline += 1;
            }
            stats.elapsed_secs = shared.start.elapsed().as_secs_f64();
            if stats.elapsed_secs > 0.0 {
                stats.ips_per_sec = stats.processed_targets as f64 / stats.elapsed_secs;
            }
            stats.activity += 1;
        }
        if shared.cfg.thread_delay_ms > 0 {
            let mut remaining = shared.cfg.thread_delay_ms;
            while remaining > 0 && !shared.cancel.load(Ordering::Relaxed) {
                let step = remaining.min(50);
                thread::sleep(Duration::from_millis(step));
                remaining -= step;
            }
        }
    }
    active_workers.fetch_sub(1, Ordering::SeqCst);
}

#[derive(Serialize)]
struct TrackerCursorMeta<'a> {
    key: &'a str,
    mode: &'a str,
    target: &'a str,
    tld: &'a str,
    saved: u64,
    found: u64,
    processed: u64,
    total: u64,
    version: &'a str,
}

/// Starts a scan in a background controller thread.
pub fn start_scan(config: ScanConfig, wordlists: Wordlists) -> Result<ScanHandle, String> {
    if config.ports.is_empty() {
        return Err("No ports specified!".to_string());
    }
    if config.threads == 0 {
        return Err("Threads must be at least 1".to_string());
    }
    if config.timeout.is_zero() {
        return Err("Timeout must be at least 1 second".to_string());
    }
    let plan = build_plan(&config)?;
    std::fs::create_dir_all(&config.output_root).map_err(|e| {
        format!(
            "Cannot create results directory {}: {e}",
            config.output_root.display()
        )
    })?;
    let writer = Arc::new(
        ResultsWriter::create(&config.output_root, &plan.label, Local::now())
            .map_err(|e| format!("Cannot create results directory: {e}"))?,
    );
    let started_at = Local::now().format("%d.%m.%Y %H:%M:%S").to_string();
    let stats = Arc::new(Mutex::new(ScanStats {
        mode_label: config.mode.label().to_string(),
        total_targets: plan.total,
        max_threads: config.threads,
        max_brute_threads: config.max_brute_threads,
        current_ip: config.target.clone(),
        started_at: Some(started_at),
        ..Default::default()
    }));
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let limiter = BruteLimiter::new(config.max_brute_threads);
    let net = NetConfig {
        timeout: config.timeout,
        proxy: config.proxy.clone(),
        max_response: net::MAX_RESPONSE_SIZE,
        tls_verify: config.tls_verify,
    };
    let geo = Arc::new(GeoResolver::new(
        &config.data_dir,
        if config.geo_api_base.trim().is_empty() {
            None
        } else {
            Some(config.geo_api_base.clone())
        },
        config.geo_lookup,
        config.timeout.min(Duration::from_secs(4)),
    ));
    let worker_count = {
        let total = plan.total.min(10_000) as usize;
        config.threads.min(total.max(1)).clamp(1, 1024)
    };
    let shared = Arc::new(Shared {
        cfg: config,
        wordlists: Arc::new(wordlists),
        net,
        limiter: Arc::clone(&limiter),
        stats: Arc::clone(&stats),
        cancel: Arc::clone(&cancel),
        tx: tx.clone(),
        writer: Arc::clone(&writer),
        geo,
        start: Instant::now(),
    });

    let targets = Arc::new(Mutex::new(plan.iter));
    let active_workers = Arc::new(AtomicUsize::new(worker_count));
    let _controller = thread::spawn(move || {
        emit_log(&shared, LogLevel::Ok, "Ready to go! Scanning...");
        let mut handles = Vec::new();
        for _ in 0..worker_count {
            let worker_shared = Arc::clone(&shared);
            let worker_targets = Arc::clone(&targets);
            let worker_active = Arc::clone(&active_workers);
            handles.push(thread::spawn(move || {
                worker_loop(worker_shared, worker_targets, worker_active)
            }));
        }
        while active_workers.load(Ordering::SeqCst) > 0 {
            {
                let mut stats = shared.stats.lock().unwrap();
                stats.bruting_threads = limiter.active();
                stats.elapsed_secs = shared.start.elapsed().as_secs_f64();
                if stats.elapsed_secs > 0.0 {
                    stats.ips_per_sec = stats.processed_targets as f64 / stats.elapsed_secs;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        for handle in handles {
            let _ = handle.join();
        }
        emit_log(&shared, LogLevel::Notify, "Stopping threads...");
        let elapsed_secs = shared.start.elapsed().as_secs_f64();
        let final_stats = {
            let mut stats = shared.stats.lock().unwrap();
            stats.finished = true;
            stats.running_threads = 0;
            stats.bruting_threads = 0;
            stats.elapsed_secs = elapsed_secs;
            if elapsed_secs > 0.0 {
                stats.ips_per_sec = stats.processed_targets as f64 / elapsed_secs;
            }
            stats.clone()
        };
        let summary = ScanSummary {
            stats: final_stats.clone(),
            results_dir: Some(writer.dir().to_path_buf()),
            elapsed_secs,
        };

        if shared.cfg.tracker.enabled {
            if !tracker::valid_personal_key(&shared.cfg.tracker.personal_key) {
                emit_log(
                    &shared,
                    LogLevel::Error,
                    "[NS-Track] Invalid personal key. Upload skipped.",
                );
                let _ = shared.tx.send(EngineEvent::TrackerStatus(false));
            } else {
                if shared.cfg.tracker.port != 443
                    && !shared.cfg.tracker.server.trim_start().starts_with("https://")
                {
                    emit_log(
                        &shared,
                        LogLevel::Notify,
                        "[NS-Track] Warning: plaintext HTTP sends personal key; use port 443/HTTPS.",
                    );
                }
                let payload = serde_json::to_value(TrackerCursorMeta {
                    key: &shared.cfg.tracker.personal_key,
                    mode: shared.cfg.mode.label(),
                    target: &shared.cfg.target,
                    tld: &shared.cfg.tld,
                    saved: final_stats.saved,
                    found: final_stats.found,
                    processed: final_stats.processed_targets,
                    total: final_stats.total_targets,
                    version: env!("CARGO_PKG_VERSION"),
                })
                .unwrap_or_default();
                match tracker::send_batch(&shared.cfg.tracker, &payload, shared.net.timeout) {
                    Ok(_) => {
                        emit_log(
                            &shared,
                            LogLevel::Ok,
                            "[NS-Track] - OK: Data saved!",
                        );
                        let _ = shared.tx.send(EngineEvent::TrackerStatus(true));
                    }
                    Err(e) => {
                        emit_log(
                            &shared,
                            LogLevel::Error,
                            format!("[NS-Track] - {e}"),
                        );
                        let _ = shared.tx.send(EngineEvent::TrackerStatus(false));
                    }
                }
            }
        }

        if let Err(e) = writer.write_summary(&summary) {
            emit_log(&shared, LogLevel::Error, format!("[Saver] summary error: {e}"));
        }
        emit_log(
            &shared,
            LogLevel::Ok,
            format!(
                "Done. Saved {} of {} nodes.",
                summary.stats.saved, summary.stats.found
            ),
        );
        let _ = shared.tx.send(EngineEvent::Done(summary));
    });

    Ok(ScanHandle {
        stats,
        cancel,
        events: rx,
    })
}

fn truncate_chars(input: &str, max: usize) -> String {
    if input.chars().count() <= max {
        input.to_string()
    } else {
        input.chars().take(max).collect()
    }
}

fn truncate_lossy(bytes: &[u8], max: usize) -> String {
    let slice = &bytes[..bytes.len().min(max)];
    let mut text = String::from_utf8_lossy(slice).to_string();
    if bytes.len() > max {
        text.push_str("\n...[truncated]");
    }
    text
}

/// Convenience for tests/UI: parses "a.b.c.d-e.f.g.h" style targets without scanning.
pub fn preview_ranges(config: &ScanConfig) -> Result<TargetInfo, String> {
    inspect_targets(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use std::io::{Read, Write};
    use crate::tracker::TrackerConfig;
    use crate::wordlists::Wordlists;
    use std::net::TcpListener;
    use std::sync::mpsc::Receiver;

    fn lists(ftp: bool, telnet: bool) -> Wordlists {
        if ftp {
            Wordlists::from_lists(
                Vec::new(),
                Vec::new(),
                vec!["admin".into()],
                vec!["wrong".into(), "secret".into()],
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        } else if telnet {
            Wordlists::from_lists(
                vec!["admin".into()],
                vec!["wrong".into(), "secret".into()],
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        } else {
            Wordlists::default()
        }
    }

    fn test_shared(
        dir: &tempfile::TempDir,
        port: u16,
        wordlists: Wordlists,
        max_brute: usize,
    ) -> (Arc<Shared>, Receiver<EngineEvent>, PathBuf) {
        let output_root = dir.path().join("results");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&output_root).unwrap();
        let writer = Arc::new(ResultsWriter::create(&output_root, "test", Local::now()).unwrap());
        let results_dir = writer.dir().to_path_buf();
        let (tx, rx) = mpsc::channel();
        let cfg = ScanConfig {
            mode: ScanMode::Ip,
            target: "127.0.0.1".to_string(),
            tld: String::new(),
            ports: vec![port],
            threads: 1,
            timeout: Duration::from_secs(2),
            max_brute_threads: max_brute,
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
            output_root,
            data_dir: data_dir.clone(),
            geo_lookup: false,
            geo_api_base: String::new(),
            tls_verify: false,
        };
        let shared = Arc::new(Shared {
            cfg,
            wordlists: Arc::new(wordlists),
            net: NetConfig {
                timeout: Duration::from_secs(2),
                proxy: None,
                max_response: net::MAX_RESPONSE_SIZE,
                tls_verify: false,
            },
            limiter: BruteLimiter::new(max_brute),
            stats: Arc::new(Mutex::new(ScanStats::default())),
            cancel: Arc::new(AtomicBool::new(false)),
            tx,
            writer,
            geo: Arc::new(GeoResolver::new(&data_dir, None, false, Duration::from_secs(1))),
            start: Instant::now(),
        });
        (shared, rx, results_dir)
    }

    fn collect(rx: &Receiver<EngineEvent>) -> Vec<EngineEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            out.push(ev);
        }
        out
    }

    #[test]
    fn ftp_handler_brutes_and_saves_record() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let server = thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            listener.set_nonblocking(true).unwrap();
            while !stop_s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
                        let _ = stream.write_all(b"220 NESCA FTP ready\r\n");
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            if let Some(user) = line.strip_prefix("USER ") {
                                let _ = stream.write_all(
                                    format!("331 password for {}\r\n", user.trim()).as_bytes(),
                                );
                            } else if line.starts_with("PASS ") {
                                let reply = if line.trim() == "PASS secret" {
                                    "230 Logged in\r\n"
                                } else {
                                    "530 Login incorrect\r\n"
                                };
                                let _ = stream.write_all(reply.as_bytes());
                            } else if line.starts_with("QUIT") {
                                let _ = stream.write_all(b"221 Bye\r\n");
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let (shared, rx, results_dir) = test_shared(&dir, port, lists(true, false), 1);
        let outcome = scan_ftp_port(&shared, "127.0.0.1", port);
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
        assert!(outcome.responded);
        let events = collect(&rx);
        assert!(events.iter().any(|e| matches!(e, EngineEvent::Found(r)
            if r.category == Category::Ftp
                && r.login.as_deref() == Some("admin")
                && r.password.as_deref() == Some("secret"))));
        assert!(events.iter().any(|e| matches!(e, EngineEvent::Log(l) if l.record.is_some())));
        assert_eq!(shared.stats.lock().unwrap().ftp, 1);
        assert!(results_dir.join("ftp.html").is_file());
    }

    #[test]
    fn ftp_service_handler_saves_banner_without_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let server = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.write_all(b"220 NESCA FTP ready\r\n");
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let (shared, rx, _) = test_shared(&dir, port, lists(false, false), 0);
        let outcome = scan_ftp_port(&shared, "127.0.0.1", port);
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
        assert!(outcome.responded);
        let events = collect(&rx);
        assert!(events.iter().any(|e| matches!(e, EngineEvent::Found(r)
            if r.category == Category::Ftp
                && r.login.is_none()
                && r.summary == "FTP service"
                && r.detail.contains("NESCA FTP"))));
        assert_eq!(shared.stats.lock().unwrap().ftp, 1);
    }

    #[test]
    fn ssh_service_handler_saves_banner_without_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6p1 Mock\r\n");
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(100));
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let (shared, rx, results_dir) = test_shared(&dir, port, Wordlists::default(), 0);
        let outcome = scan_ssh_port(&shared, "127.0.0.1", port);
        server.join().unwrap();
        assert!(outcome.responded);
        let events = collect(&rx);
        assert!(events.iter().any(|e| matches!(e, EngineEvent::Found(r)
            if r.category == Category::Ssh
                && r.login.is_none()
                && r.password.is_none()
                && r.summary == "SSH service"
                && r.detail.contains("SSH-2.0-OpenSSH"))));
        assert_eq!(shared.stats.lock().unwrap().ssh, 1);
        assert!(results_dir.join("ssh.html").is_file());
    }

    #[test]
    fn telnet_handler_brutes_and_saves_record() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let server = thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            listener.set_nonblocking(true).unwrap();
            while !stop_s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
                        let _ = stream.write_all(b"login: ");
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let _ = stream.write_all(b"Password: ");
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            continue;
                        }
                        if line.trim() == "secret" {
                            let _ = stream.write_all(b"Welcome\r\n# ");
                        } else {
                            let _ = stream.write_all(b"Login incorrect\r\nlogin: ");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let (shared, rx, results_dir) = test_shared(&dir, port, lists(false, true), 1);
        let outcome = scan_telnet_port(&shared, "127.0.0.1", port);
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
        assert!(outcome.responded);
        let events = collect(&rx);
        assert!(events.iter().any(|e| matches!(e, EngineEvent::Found(r)
            if r.category == Category::Telnet
                && r.login.as_deref() == Some("admin")
                && r.password.as_deref() == Some("secret"))));
        assert_eq!(shared.stats.lock().unwrap().telnet, 1);
        assert!(results_dir.join("telnet.html").is_file());
    }

    #[test]
    fn rtsp_handler_detects_camera_vendor() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision RTSP\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n",
            );
        });
        let dir = tempfile::tempdir().unwrap();
        let (shared, rx, results_dir) = test_shared(&dir, port, Wordlists::default(), 0);
        let outcome = scan_rtsp_port(&shared, "127.0.0.1", port);
        server.join().unwrap();
        assert!(outcome.responded);
        let events = collect(&rx);
        assert!(events.iter().any(|e| matches!(e, EngineEvent::Found(r)
            if r.category == Category::Camera && r.detail.contains("Hikvision"))));
        assert_eq!(shared.stats.lock().unwrap().cameras, 1);
        assert!(results_dir.join("camera.html").is_file());
    }
    #[test]
    fn rtsp_handler_brutes_credentials_and_saves_camera_record() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_s = Arc::clone(&stop);
        let expected = base64::engine::general_purpose::STANDARD.encode("admin:secret");
        let server = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_s.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 2048];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let resp = if req.starts_with("OPTIONS") {
                            "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hikvision RTSP\r\n\r\n".to_string()
                        } else if req.contains(&format!("Authorization: Basic {expected}")) {
                            let body = "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n";
                            format!("RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n{}", body.len(), body)
                        } else {
                            "RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm=\"cam\"\r\n\r\n".to_string()
                        };
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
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
        let dir = tempfile::tempdir().unwrap();
        let (shared, rx, results_dir) = test_shared(&dir, port, wl, 1);
        let outcome = scan_rtsp_port(&shared, "127.0.0.1", port);
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
        assert!(outcome.responded);
        let events = collect(&rx);
        assert!(events.iter().any(|e| matches!(e, EngineEvent::Found(r)
            if r.category == Category::Camera
                && r.login.as_deref() == Some("admin")
                && r.password.as_deref() == Some("secret")
                && r.url.as_deref().is_some_and(|u| u.contains("rtsp://admin:secret@")))));
        assert!(shared.stats.lock().unwrap().cameras >= 2);
        assert!(results_dir.join("camera.html").is_file());
    }

}
