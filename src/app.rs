//! Testable application model shared by the egui frontend.
//!
//! All button actions and state transitions live here so the UI can stay a
//! thin rendering layer and integration tests can exercise behaviour headlessly.

use crate::analytics::MapService;
use crate::brute::{self, BruteLimiter, SshBruteOutcome};
use crate::camera::{self, StreamCandidate};
use crate::fingerprint::Category;
use crate::ftp::{self, FtpClient, FtpEntry};
use crate::config::{ScanInputMode, SessionData};
use crate::ip::DnsMask;
use crate::model::{
    FoundRecord, JobContract, LogLevel, LogLine, ProbeExchange, ScanStats, StatsHistory, VisualMode,
};
use crate::player::{EmbeddedPlayer, PlayerEvent, RgbaFrame};
use crate::ports::parse_ports;
use crate::scanner::{self, EngineEvent, ScanConfig, ScanHandle, ScanMode};
use crate::ssh::{self, SshExecOutput};
use crate::terminal::TelnetClient;
use crate::tracker;
use crate::wordlists::{Wordlists, WORDLIST_KINDS};
use chrono::Local;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanStatus {
    Idle,
    Running,
    Stopping,
}

#[derive(Clone, Debug)]
pub struct BruteRow {
    pub time: String,
    pub target: String,
    pub port: u16,
    pub credentials: String,
    pub result: String,
}

#[derive(Clone, Debug)]
pub struct CameraProbeRow {
    pub url: String,
    pub label: String,
    pub status: Option<u16>,
    pub codec: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct CameraView {
    pub record: FoundRecord,
    pub candidates: Vec<StreamCandidate>,
    pub probe_rows: Vec<CameraProbeRow>,
    pub probing: bool,
    pub selected_stream: Option<String>,
    pub message: Option<String>,
}

enum CameraProbeEvent {
    Row(CameraProbeRow),
}

#[derive(Clone, Debug)]
pub struct SshConsole {
    pub record: FoundRecord,
    pub output: String,
    pub command: String,
    pub busy: bool,
    pub history: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SshServiceView {
    pub record: FoundRecord,
    pub status: String,
    pub busy: bool,
    pub attempts: usize,
    pub total: usize,
}

#[derive(Debug)]
enum ManualSshBruteEvent {
    Attempt { attempts: usize },
    Done(SshBruteOutcome),
}

pub struct TelnetView {
    pub record: FoundRecord,
    pub client: TelnetClient,
    pub output: String,
    pub input: String,
    pub sent_user: bool,
    pub sent_pass: bool,
}

#[derive(Clone, Debug)]
pub enum FtpPreview {
    Text(String),
    Image { name: String, data: Vec<u8> },
    Info(String),
}

pub struct FtpView {
    pub record: FoundRecord,
    pub user_input: String,
    pub password_input: String,
    pub cwd: String,
    pub entries: Vec<FtpEntry>,
    pub selected: Option<usize>,
    pub preview: Option<FtpPreview>,
    pub preview_seq: u64,
    pub message: Option<String>,
    pub busy: bool,
}

enum FtpEvent {
    Listing { cwd: String, entries: Vec<FtpEntry> },
    Preview(FtpPreview),
    Downloaded { name: String, path: PathBuf, size: u64 },
    Error(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverlayPanel {
    Jobs,
    Map,
    Net,
    Dataflow,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub output_dir: PathBuf,
    pub session: SessionData,
    pub wordlists: Wordlists,
    pub logs: Vec<LogLine>,
    pub stats: ScanStats,
    pub found: Vec<FoundRecord>,
    pub brute_rows: Vec<BruteRow>,
    pub history: StatsHistory,
    pub visual_mode: VisualMode,
    pub show_brute_table: bool,
    pub status: ScanStatus,
    pub handle: Option<ScanHandle>,
    pub last_exchange: Option<ProbeExchange>,
    pub dataflow_send: String,
    pub dataflow_recv: String,
    pub job_window: bool,
    pub dataflow_window: bool,
    return_overlay: Option<OverlayPanel>,
    pub edit_filter_open: bool,
    pub filter_text: String,
    pub wordlist_import_open: bool,
    pub wordlist_import_path: String,
    pub wordlist_import_target: usize,
    pub wordlist_import_status: Option<(bool, String)>,
    pub file_picker_open: bool,
    pub import_files: Vec<String>,
    pub secret_bits: [bool; 8],
    pub debug_mode: bool,
    pub tags_in_chat: bool,
    pub neg_debug_mode: bool,
    pub html_debug_mode: bool,
    pub tracker_ok: bool,
    pub jobs: Vec<JobContract>,
    pub last_sample: Instant,
    pub version: String,
    pub map_window: bool,
    pub net_window: bool,
    pub map_service: MapService,
    pub map_selected_country: Option<String>,
    pub camera_window: Option<CameraView>,
    camera_probe_rx: Option<Receiver<CameraProbeEvent>>,
    pub ssh_window: Option<SshConsole>,
    ssh_rx: Option<Receiver<Result<SshExecOutput, String>>>,
    pub ssh_service_window: Option<SshServiceView>,
    manual_ssh_brute_rx: Option<Receiver<ManualSshBruteEvent>>,
    manual_ssh_cancel: Option<Arc<AtomicBool>>,
    pub telnet_window: Option<TelnetView>,
    pub ftp_window: Option<FtpView>,
    ftp_rx: Option<Receiver<FtpEvent>>,
    pub player: Option<EmbeddedPlayer>,
    pub latest_frame: Option<RgbaFrame>,
    pub frame_seq: u64,
    pub player_error: Option<String>,
    pub player_url: Option<String>,
}

const MAX_LOGS: usize = 5000;
const MAX_BRUTE_ROWS: usize = 1000;
const MAX_DATAFLOW_CHARS: usize = 200_000;

impl AppState {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        Self::with_dirs(data_dir.clone(), data_dir)
    }

    pub fn with_dirs(data_dir: PathBuf, output_dir: PathBuf) -> Result<Self, String> {
        let mut session = SessionData::load(&data_dir).unwrap_or_default();
        // Old UI had separate IP (0) and DNS (1) tabs; both are now in Scan (0).
        if session.tab == 1 {
            session.tab = 0;
            session.scan_mode = ScanInputMode::Dns;
        }
        let active_ports = match session.scan_mode {
            ScanInputMode::Ip => session.ports_ip.trim(),
            ScanInputMode::Dns => session.ports_dns.trim(),
        };
        if session.port_presets == ["all"] && active_ports != crate::ports::DEFAULT_PORTS {
            // Legacy session had custom ports; serde filled presets with defaults.
            session.port_presets.clear();
        } else if session.port_presets.is_empty() && active_ports == crate::ports::DEFAULT_PORTS {
            session.port_presets = vec!["all".to_string()];
        }
        if session.geo_api_base.trim() == "https://ipwho.is/{ip}" {
            session.geo_api_base = crate::geo::DEFAULT_GEO_API_BASE.to_string();
        }
        if let Ok(api) = std::env::var("NESCA_GEO_API_URL") {
            session.geo_api_base = api;
        }
        if std::env::var("NESCA_GEO_LOOKUP").is_ok_and(|v| v == "0" || v.eq_ignore_ascii_case("false")) {
            session.geo_lookup = false;
        }
        if std::env::var("NESCA_TLS_VERIFY").is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        }) {
            session.tls_verify = true;
        }
        let wordlists = Wordlists::load(&data_dir);
        let mut app = Self {
            data_dir,
            output_dir,
            session,
            wordlists,
            logs: Vec::new(),
            stats: ScanStats::default(),
            found: Vec::new(),
            brute_rows: Vec::new(),
            history: StatsHistory::default(),
            visual_mode: VisualMode::Me2,
            show_brute_table: false,
            status: ScanStatus::Idle,
            handle: None,
            last_exchange: None,
            dataflow_send: String::new(),
            dataflow_recv: String::new(),
            job_window: false,
            dataflow_window: false,
            return_overlay: None,
            edit_filter_open: false,
            filter_text: String::new(),
            wordlist_import_open: false,
            wordlist_import_path: String::new(),
            wordlist_import_target: 0,
            wordlist_import_status: None,
            file_picker_open: false,
            import_files: Vec::new(),
            secret_bits: [false; 8],
            debug_mode: false,
            tags_in_chat: false,
            neg_debug_mode: false,
            html_debug_mode: false,
            tracker_ok: false,
            jobs: Vec::new(),
            last_sample: Instant::now(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            map_window: false,
            net_window: false,
            map_service: MapService::All,
            map_selected_country: None,
            camera_window: None,
            camera_probe_rx: None,
            ssh_window: None,
            ssh_rx: None,
            ssh_service_window: None,
            manual_ssh_brute_rx: None,
            manual_ssh_cancel: None,
            telnet_window: None,
            ftp_window: None,
            ftp_rx: None,
            player: None,
            latest_frame: None,
            frame_seq: 0,
            player_error: None,
            player_url: None,
        };
        if SessionData::restore_path(&app.data_dir).exists() {
            app.log(
                LogLevel::Notify,
                "Previous session file found! Restoring...",
            );
            app.log(LogLevel::Ok, "Previous session loaded.");
        }
        app.log(
            LogLevel::Ok,
            format!(
                "Password list loaded ({} entries)",
                app.wordlists.pass.len()
            ),
        );
        app.log(
            LogLevel::Ok,
            format!("Login list loaded ({} entries)", app.wordlists.login.len()),
        );
        let minutes = app.full_brute_minutes();
        app.log(
            LogLevel::Notify,
            format!("I need ~{minutes:.4} minutes for full brute of one service."),
        );
        app.log(
            LogLevel::Ok,
            format!(
                "Negative list loaded ({} entries)",
                app.wordlists.negatives.len()
            ),
        );
        Ok(app)
    }

    pub fn full_brute_minutes(&self) -> f64 {
        let delay_ms: f64 = self.session.thread_delay.parse().unwrap_or(10.0);
        let attempts = (self.wordlists.login.len() * self.wordlists.pass.len()) as f64;
        attempts * delay_ms / 60_000.0
    }

    pub fn log(&mut self, level: LogLevel, text: impl Into<String>) {
        self.logs.push(LogLine::new(level, text));
        if self.logs.len() > MAX_LOGS {
            let excess = self.logs.len() - MAX_LOGS;
            self.logs.drain(0..excess);
        }
    }

    pub fn proxy(&self) -> Option<(String, u16)> {
        let host = self.session.proxy_ip.trim();
        if host.is_empty() {
            return None;
        }
        let port: u16 = self.session.proxy_port.trim().parse().ok()?;
        if port == 0 || port >= 65535 {
            return None;
        }
        Some((host.to_string(), port))
    }

    fn int_setting(
        &mut self,
        name: &str,
        raw: &str,
        min: u64,
        max: u64,
        default: u64,
    ) -> u64 {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return default;
        }
        match trimmed.parse::<u64>() {
            Ok(value) if value >= min && value <= max => value,
            _ => {
                self.log(
                    LogLevel::Error,
                    format!("Malformed input: {name} must be {min}..{max}."),
                );
                default
            }
        }
    }

    /// Builds a validated scanner configuration for the active tab.
    pub fn build_scan_config(&mut self) -> Result<ScanConfig, String> {
        let (mode, target, tld, ports_raw, threads_raw, timeout_raw) = match self.session.tab {
            0 => match self.session.scan_mode {
                ScanInputMode::Ip => (
                    ScanMode::Ip,
                    self.session.ip_input.trim().to_string(),
                    String::new(),
                    self.session.ports_ip.clone(),
                    self.session.threads_ip.clone(),
                    self.session.timeout_ip.clone(),
                ),
                ScanInputMode::Dns => {
                    // Original behaviour: dots inside the DNS mask split off the TLD.
                    if self.session.dns_mask.contains('.') {
                        let mask_owned = self.session.dns_mask.clone();
                        let (mask, rest) = mask_owned
                            .split_once('.')
                            .unwrap_or((mask_owned.as_str(), ""));
                        self.session.dns_mask = mask.to_string();
                        self.session.dns_tld = format!(".{rest}");
                    }
                    let mask = self.session.dns_mask.trim().to_string();
                    let tld = self.session.dns_tld.trim().to_string();
                    DnsMask::new(&mask, &tld)
                        .map_err(|e| format!("DNS-Mode error: {e}"))?;
                    (
                        ScanMode::Dns,
                        mask,
                        tld,
                        self.session.ports_dns.clone(),
                        self.session.threads_dns.clone(),
                        self.session.timeout_dns.clone(),
                    )
                }
            },
            2 => {
                let path = self.session.import_path.trim().to_string();
                if path.is_empty() {
                    return Err("Empty filename.".to_string());
                }
                (
                    ScanMode::Import,
                    path,
                    String::new(),
                    self.session.ports_import.clone(),
                    self.session.threads_import.clone(),
                    self.session.timeout_import.clone(),
                )
            }
            other => return Err(format!("Unsupported tab index: {other}")),
        };

        if target.is_empty() {
            return Err(match mode {
                ScanMode::Ip => "Empty IP range".to_string(),
                ScanMode::Dns => "Wrong mask input.".to_string(),
                ScanMode::Import => "Empty filename.".to_string(),
            });
        }
        let ports = parse_ports(&ports_raw)?;
        let threads = self.int_setting("THREADS", &threads_raw, 1, 1024, 200) as usize;
        let timeout = self.int_setting("TIMEOUT", &timeout_raw, 1, 3600, 3);
        let raw_max_brute = self.session.max_brute_threads.clone();
        let _manual_brute_limit = self.int_setting(
            "Max bruting threads",
            &raw_max_brute,
            0,
            1024,
            200,
        ) as usize;
        let raw_delay = self.session.thread_delay.clone();
        let delay = self.int_setting(
            "Thread delay",
            &raw_delay,
            0,
            60_000,
            10,
        );
        let raw_ping = self.session.ping_timeout.clone();
        let _ping_timeout = self.int_setting(
            "Ping timeout",
            &raw_ping,
            1,
            300,
            2,
        );
        let tracker_port = {
            let raw = self.session.tracker_port.trim();
            if raw.is_empty() {
                80
            } else {
                raw.parse::<u16>()
                    .map_err(|_| "Malformed input: tracker port.".to_string())?
            }
        };

        let tracker_cfg = tracker::TrackerConfig {
            enabled: self.session.tracker_enabled,
            server: self.session.tracker_server.trim().to_string(),
            script: self.session.tracker_script.trim().to_string(),
            port: tracker_port,
            personal_key: self.session.personal_key.trim().to_string(),
        };

        Ok(ScanConfig {
            mode,
            target,
            tld,
            ports,
            threads,
            timeout: Duration::from_secs(timeout),
            // UI scans are discovery-only. Credential brute force is started
            // explicitly from a finding panel (see start_manual_ssh_brute).
            max_brute_threads: 0,
            thread_delay_ms: delay,
            ping: self.session.ping,
            shuffle: self.session.shuffle,
            proxy: self.proxy(),
            tracker: tracker_cfg,
            output_root: self.output_dir.clone(),
            data_dir: self.data_dir.clone(),
            geo_lookup: self.session.geo_lookup,
            geo_api_base: self.session.geo_api_base.clone(),
            tls_verify: self.session.tls_verify,
        })
    }

    /// Starts a scan, or stops the current one when already running.
    pub fn start_scan(&mut self) -> Result<(), String> {
        if self.status != ScanStatus::Idle {
            self.stop_scan();
            return Ok(());
        }
        let config = match self.build_scan_config() {
            Ok(c) => c,
            Err(e) => {
                self.log(LogLevel::Error, e.clone());
                return Err(e);
            }
        };
        // Validate target shape before spawning threads (jobs need inspect).
        let info = match scanner::inspect_targets(&config) {
            Ok(info) => info,
            Err(e) => {
                self.log(LogLevel::Error, e.clone());
                return Err(e);
            }
        };
        let _ = self.session.save(&self.data_dir);
        match scanner::start_scan(config, self.wordlists.clone()) {
            Ok(handle) => {
                self.stats = handle.stats();
                self.jobs = info.jobs;
                self.wanted_jobs_status();
                self.brute_rows.clear();
                self.history.clear();
                self.last_exchange = None;
                self.dataflow_send.clear();
                self.dataflow_recv.clear();
                self.handle = Some(handle);
                self.status = ScanStatus::Running;
                self.last_sample = Instant::now();
                self.log(
                    LogLevel::Notify,
                    "Discovery mode: automatic brute force is off. Click a finding to run manual brute.",
                );
                Ok(())
            }
            Err(e) => {
                self.log(LogLevel::Error, e.clone());
                Err(e)
            }
        }
    }

    fn wanted_jobs_status(&mut self) {
        for job in &mut self.jobs {
            job.status = "WANTED".to_string();
        }
    }

    pub fn stop_scan(&mut self) {
        if let Some(handle) = &self.handle {
            handle.request_stop();
            self.status = ScanStatus::Stopping;
            self.log(LogLevel::Notify, "Trying to stop. Please, wait...");
        }
    }

    /// Drains engine and background events and refreshes local statistics.
    /// Call every frame while the UI is visible.
    pub fn poll_events(&mut self) {
        let mut events = Vec::new();
        let mut disconnected = false;
        if let Some(handle) = &self.handle {
            loop {
                match handle.events.try_recv() {
                    Ok(ev) => {
                        let done = matches!(ev, EngineEvent::Done(_));
                        events.push(ev);
                        if done {
                            break;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        let mut done_summary = None;
        for event in events {
            match event {
                EngineEvent::Log(line) => {
                    let show = match line.level {
                        LogLevel::Debug => {
                            self.debug_mode
                                || (self.neg_debug_mode && line.text.contains("Negative hit"))
                                || (self.html_debug_mode && line.text.contains("HTML"))
                        }
                        _ => true,
                    };
                    if show {
                        self.logs.push(line);
                        if self.logs.len() > MAX_LOGS {
                            let excess = self.logs.len() - MAX_LOGS;
                            self.logs.drain(0..excess);
                        }
                    }
                }
                EngineEvent::Found(record) => {
                    if let Some(existing) = self.found.iter_mut().find(|r| {
                        r.ip == record.ip && r.port == record.port && r.category == record.category
                    }) {
                        *existing = record;
                    } else {
                        self.found.push(record);
                    }
                }
                EngineEvent::Exchange(exchange) => {
                    self.dataflow_send.push_str(&format!(
                        "[{}] {}:{}\n>>>\n{}\n\n",
                        exchange.time, exchange.target, exchange.port, exchange.request
                    ));
                    self.dataflow_recv.push_str(&format!(
                        "[{}] {}:{}\n<<<\n{}\n\n",
                        exchange.time, exchange.target, exchange.port, exchange.response
                    ));
                    trim_front(&mut self.dataflow_send, MAX_DATAFLOW_CHARS);
                    trim_front(&mut self.dataflow_recv, MAX_DATAFLOW_CHARS);
                    self.last_exchange = Some(exchange);
                }
                EngineEvent::BruteAttempt {
                    target,
                    port,
                    credentials,
                    result,
                } => {
                    self.brute_rows.push(BruteRow {
                        time: Local::now().format("%H:%M:%S").to_string(),
                        target,
                        port,
                        credentials,
                        result,
                    });
                    if self.brute_rows.len() > MAX_BRUTE_ROWS {
                        let excess = self.brute_rows.len() - MAX_BRUTE_ROWS;
                        self.brute_rows.drain(0..excess);
                    }
                }
                EngineEvent::TrackerStatus(ok) => {
                    self.tracker_ok = ok;
                }
                EngineEvent::Done(summary) => {
                    done_summary = Some(summary);
                }
            }
        }
        if let Some(summary) = done_summary {
            self.stats = summary.stats;
            self.handle = None;
            self.status = ScanStatus::Idle;
            self.update_jobs_progress();
            self.history.push(&self.stats);
            let _ = self.session.save(&self.data_dir);
        } else if let Some(handle) = &self.handle {
            self.stats = handle.stats();
            self.update_jobs_progress();
            if self.last_sample.elapsed() >= Duration::from_millis(100) {
                self.history.push(&self.stats);
                self.last_sample = Instant::now();
            }
        } else if disconnected {
            self.status = ScanStatus::Idle;
            self.handle = None;
        }
        if self.player.is_some()
            || self.camera_window.is_some()
            || self.ssh_window.is_some()
            || self.ssh_service_window.is_some()
            || self.manual_ssh_brute_rx.is_some()
            || self.telnet_window.is_some()
            || self.ftp_window.is_some()
        {
            self.poll_background();
        }
    }

    /// Services GUI background helpers (camera probes, player frames, SSH/Telnet output).
    pub fn poll_background(&mut self) {
        // Manual SSH brute events.
        let mut manual_events = Vec::new();
        let mut manual_disconnected = false;
        if let Some(rx) = &self.manual_ssh_brute_rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => manual_events.push(ev),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        manual_disconnected = true;
                        break;
                    }
                }
            }
        }
        if manual_disconnected && manual_events.is_empty() {
            self.manual_ssh_brute_rx = None;
            self.manual_ssh_cancel = None;
            if let Some(view) = &mut self.ssh_service_window {
                view.busy = false;
                view.status = "Brute worker ended without a result.".to_string();
            }
        }
        for event in manual_events {
            match event {
                ManualSshBruteEvent::Attempt { attempts } => {
                    if let Some(view) = &mut self.ssh_service_window {
                        view.attempts = attempts;
                        view.status = format!(
                            "Trying SSH credentials... {}/{}",
                            attempts, view.total
                        );
                    }
                }
                ManualSshBruteEvent::Done(outcome) => {
                    self.manual_ssh_brute_rx = None;
                    self.manual_ssh_cancel = None;
                    self.complete_manual_ssh_brute(outcome);
                }
            }
        }
        // Camera candidate probes.
        let mut camera_done = false;
        if let Some(rx) = &self.camera_probe_rx {
            loop {
                match rx.try_recv() {
                    Ok(CameraProbeEvent::Row(row)) => {
                        if let Some(view) = &mut self.camera_window {
                            if view.selected_stream.is_none() && row.status == Some(200) && row.error.is_none() {
                                view.selected_stream = Some(row.url.clone());
                            }
                            view.probe_rows.push(row);
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        camera_done = true;
                        break;
                    }
                }
            }
        }
        if camera_done {
            self.camera_probe_rx = None;
            if let Some(view) = &mut self.camera_window {
                view.probing = false;
                if view.selected_stream.is_none() {
                    view.probe_rows
                        .iter()
                        .find(|r| r.error.is_none() && r.status.is_some())
                        .map(|r| r.url.clone())
                        .map(|u| view.selected_stream = Some(u));
                }
            }
        }
        // SSH command results.
        let mut ssh_result = None;
        if let Some(rx) = &self.ssh_rx {
            match rx.try_recv() {
                Ok(res) => ssh_result = Some(res),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => ssh_result = Some(Err("ssh session ended".to_string())),
            }
        }
        if let Some(result) = ssh_result {
            self.ssh_rx = None;
            if let Some(view) = &mut self.ssh_window {
                view.busy = false;
                match result {
                    Ok(out) => {
                        view.output.push_str(&out.stdout);
                        if !out.stderr.is_empty() {
                            view.output.push_str(&out.stderr);
                        }
                        if let Some(code) = out.exit_status {
                            view.output.push_str(&format!("\n[exit {code}]\n"));
                        }
                    }
                    Err(e) => view.output.push_str(&format!("\n[error] {e}\n")),
                }
                if view.output.len() > MAX_DATAFLOW_CHARS {
                    trim_front(&mut view.output, MAX_DATAFLOW_CHARS);
                }
            }
        }
        // Telnet stream and automatic login.
        let telnet_close = false;
        if let Some(view) = &mut self.telnet_window {
            if let Some(chunk) = view.client.poll_output() {
                view.output.push_str(&chunk);
            }
            let lower = view.output.to_ascii_lowercase();
            if !view.sent_user
                && (lower.contains("login:") || lower.contains("username:") || lower.contains("user name:"))
            {
                let user = view.record.login.clone().unwrap_or_default();
                let _ = view.client.send_line(&user);
                view.sent_user = true;
            }
            if view.sent_user
                && !view.sent_pass
                && (lower.contains("password:") || lower.contains("passwd:"))
            {
                let pass = view.record.password.clone().unwrap_or_default();
                let _ = view.client.send_line(&pass);
                view.sent_pass = true;
            }
            if view.output.len() > MAX_DATAFLOW_CHARS {
                trim_front(&mut view.output, MAX_DATAFLOW_CHARS);
            }
            let _ = telnet_close;
        }
        // FTP browser results.
        let mut ftp_events: Vec<FtpEvent> = Vec::new();
        let mut ftp_disconnected = false;
        if let Some(rx) = &self.ftp_rx {
            loop {
                match rx.try_recv() {
                    Ok(ev) => ftp_events.push(ev),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        ftp_disconnected = true;
                        break;
                    }
                }
            }
        }
        if ftp_disconnected {
            self.ftp_rx = None;
        }
        let mut ftp_logs: Vec<(LogLevel, String)> = Vec::new();
        let had_events = !ftp_events.is_empty();
        for ev in ftp_events {
            match ev {
                FtpEvent::Listing { cwd, entries } => {
                    if let Some(view) = &mut self.ftp_window {
                        let n = entries.len();
                        view.cwd = cwd.clone();
                        view.entries = entries;
                        view.selected = None;
                        view.preview = None;
                        view.busy = false;
                        view.message = Some(format!("{n} entries in {cwd}"));
                    }
                }
                FtpEvent::Preview(preview) => {
                    if let Some(view) = &mut self.ftp_window {
                        let desc = match &preview {
                            FtpPreview::Text(text) => format!("text, {} chars", text.chars().count()),
                            FtpPreview::Image { name, data } => format!("image {name}, {} bytes", data.len()),
                            FtpPreview::Info(info) => info.clone(),
                        };
                        view.preview = Some(preview);
                        view.preview_seq = view.preview_seq.wrapping_add(1);
                        view.busy = false;
                        view.message = Some(format!("Preview: {desc}"));
                    }
                }
                FtpEvent::Downloaded { name, path, size } => {
                    if let Some(view) = &mut self.ftp_window {
                        view.busy = false;
                        view.message = Some(format!("Downloaded {name} ({size} bytes) -> {}", path.display()));
                    }
                    ftp_logs.push((
                        LogLevel::Ok,
                        format!("[FTP] Downloaded {name} ({size} bytes) -> {}", path.display()),
                    ));
                }
                FtpEvent::Error(err) => {
                    if let Some(view) = &mut self.ftp_window {
                        view.busy = false;
                        view.message = Some(err.clone());
                    }
                    ftp_logs.push((LogLevel::Error, err));
                }
            }
        }
        if ftp_disconnected && !had_events {
            if let Some(view) = &mut self.ftp_window {
                if view.busy {
                    view.busy = false;
                    view.message = Some("FTP operation ended without a response".to_string());
                }
            }
        }
        for (level, msg) in ftp_logs {
            self.log(level, msg);
        }
        // Embedded camera player.
        let mut messages = Vec::new();
        let mut ended = false;
        if let Some(player) = &self.player {
            loop {
                match player.frames.try_recv() {
                    Ok(PlayerEvent::Frame(frame)) => {
                        self.latest_frame = Some(frame);
                        self.frame_seq = self.frame_seq.wrapping_add(1);
                        self.player_error = None;
                    }
                    Ok(PlayerEvent::Error(err)) => {
                        self.player_error = Some(err.clone());
                        messages.push((LogLevel::Error, format!("[Player] {err}")));
                    }
                    Ok(PlayerEvent::Ended) => {
                        ended = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        ended = true;
                        break;
                    }
                }
            }
        }
        if ended {
            self.player = None;
        }
        for (level, msg) in messages {
            self.log(level, msg);
        }
    }

    fn close_overlay_panels(&mut self) {
        self.job_window = false;
        self.dataflow_window = false;
        self.map_window = false;
        self.net_window = false;
        self.edit_filter_open = false;
        self.wordlist_import_open = false;
        self.wordlist_import_status = None;
        self.file_picker_open = false;
    }

    fn close_all_windows_for_navigation(&mut self) {
        self.return_overlay = None;
        self.close_overlay_panels();
        self.close_record_window();
    }

    fn active_overlay_panel(&self) -> Option<OverlayPanel> {
        if self.job_window {
            Some(OverlayPanel::Jobs)
        } else if self.map_window {
            Some(OverlayPanel::Map)
        } else if self.net_window {
            Some(OverlayPanel::Net)
        } else if self.dataflow_window {
            Some(OverlayPanel::Dataflow)
        } else {
            None
        }
    }

    /// Switches the main Scan/Import/NS-Track page and dismisses any open
    /// overlay panels or console windows so the page is actually visible.
    pub fn switch_tab(&mut self, tab: usize) {
        if !matches!(tab, 0 | 2 | 3) {
            return;
        }
        self.session.tab = tab;
        self.close_all_windows_for_navigation();
    }

    pub fn open_map(&mut self) {
        let open = !self.map_window;
        self.close_all_windows_for_navigation();
        self.map_window = open;
    }

    pub fn toggle_net_window(&mut self) {
        let open = !self.net_window;
        self.close_all_windows_for_navigation();
        self.net_window = open;
    }

    pub fn select_map_service(&mut self, service: MapService) {
        self.map_service = service;
    }

    pub fn select_map_country(&mut self, code: Option<String>) {
        self.map_selected_country = code;
    }

    /// Opens the appropriate action window for a clickable finding.
    pub fn open_record(&mut self, record: &FoundRecord) {
        self.return_overlay = self.active_overlay_panel();
        self.dismiss_ssh_service();
        self.close_overlay_panels();
        match record.category {
            Category::Camera => self.open_camera_record(record.clone()),
            Category::Ssh => self.open_ssh_service_record(record.clone()),
            Category::Telnet => self.open_telnet_console(record.clone()),
            Category::Ftp => self.open_ftp_console(record.clone()),
            _ => {}
        }
    }

    fn dismiss_ssh_service(&mut self) {
        self.ssh_service_window = None;
        if let Some(cancel) = self.manual_ssh_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.manual_ssh_brute_rx = None;
    }

    /// Opens the SSH finding panel (banner, credentials, manual Brute button).
    /// Does not start a brute force or open a console automatically.
    pub fn open_ssh_service_record(&mut self, record: FoundRecord) {
        self.stop_player();
        self.camera_window = None;
        self.camera_probe_rx = None;
        self.ssh_window = None;
        self.ssh_rx = None;
        self.telnet_window = None;
        self.ftp_window = None;
        self.ftp_rx = None;
        let current = self
            .found
            .iter()
            .find(|r| {
                r.category == Category::Ssh
                    && r.target == record.target
                    && r.port == record.port
            })
            .cloned()
            .unwrap_or(record);
        let total = self.wordlists.ssh_credentials().len();
        let has_creds = current.login.is_some() && current.password.is_some();
        let status = if has_creds {
            "Credentials available. Click Open SSH console.".to_string()
        } else {
            "Discovery only. Click Brute SSH to try the credential list.".to_string()
        };
        self.ssh_service_window = Some(SshServiceView {
            record: current,
            status,
            busy: false,
            attempts: 0,
            total,
        });
    }

    /// Starts a manual SSH brute force for the finding shown in the panel.
    pub fn start_manual_ssh_brute(&mut self) {
        let Some(view) = &self.ssh_service_window else {
            return;
        };
        if view.busy {
            return;
        }
        let creds = self.wordlists.ssh_credentials();
        if creds.is_empty() {
            if let Some(view) = &mut self.ssh_service_window {
                view.status = "No SSH credentials in the loaded wordlist.".to_string();
            }
            return;
        }
        let host = view.record.target.clone();
        let port = view.record.port;
        let total = creds.len();
        let limit = self
            .session
            .max_brute_threads
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|v| (1..=64).contains(v))
            .unwrap_or(8);
        let timeout_secs = self
            .session
            .timeout_ip
            .trim()
            .parse::<u64>()
            .unwrap_or(3)
            .clamp(1, 10);
        if let Some(view) = &mut self.ssh_service_window {
            view.busy = true;
            view.attempts = 0;
            view.total = total;
            view.status = format!("Trying SSH credentials... 0/{total}");
        }
        let cancel = Arc::new(AtomicBool::new(false));
        if let Some(old) = self
            .manual_ssh_cancel
            .replace(Arc::clone(&cancel))
        {
            old.store(true, Ordering::Relaxed);
        }
        let limiter = BruteLimiter::new(limit);
        let (tx, rx) = mpsc::channel();
        self.manual_ssh_brute_rx = Some(rx);
        std::thread::spawn(move || {
            let attempt_tx = tx.clone();
            let mut attempts = 0usize;
            let outcome = brute::brute_ssh(
                &host,
                port,
                &creds,
                Duration::from_secs(timeout_secs),
                &limiter,
                &cancel,
                |_attempt| {
                    attempts += 1;
                    let _ = attempt_tx.send(ManualSshBruteEvent::Attempt { attempts });
                },
            );
            let _ = tx.send(ManualSshBruteEvent::Done(outcome));
        });
    }

    fn complete_manual_ssh_brute(&mut self, outcome: SshBruteOutcome) {
        let mut success: Option<(String, String, FoundRecord)> = None;
        let mut message: Option<(LogLevel, String)> = None;
        if let Some(view) = &mut self.ssh_service_window {
            view.busy = false;
            match outcome {
                SshBruteOutcome::Success { user, pass } => {
                    view.record.login = Some(user.clone());
                    view.record.password = Some(pass.clone());
                    view.record.summary = "SSH login".to_string();
                    view.status =
                        format!("Found credentials: {user}:{pass}. Click Open SSH console.");
                    success = Some((user, pass, view.record.clone()));
                }
                SshBruteOutcome::FailHit => {
                    view.status =
                        "Brute stopped: honeypot canary succeeded (FAILHIT).".to_string();
                    message = Some((
                        LogLevel::Notify,
                        format!(
                            "[SSH] Brute FAILHIT on {}:{}",
                            view.record.target, view.record.port
                        ),
                    ));
                }
                SshBruteOutcome::Failed => {
                    view.status = "Brute finished: no SSH credentials found.".to_string();
                    message = Some((
                        LogLevel::Notify,
                        format!(
                            "[SSH] Brute finished: no credentials for {}:{}",
                            view.record.target, view.record.port
                        ),
                    ));
                }
            }
        }
        if let Some((user, pass, record)) = success {
            let target = record.target.clone();
            let port = record.port;
            for r in &mut self.found {
                if r.category == Category::Ssh && r.target == target && r.port == port {
                    r.login = Some(user.clone());
                    r.password = Some(pass.clone());
                    r.summary = "SSH login".to_string();
                }
            }
            for line in &mut self.logs {
                if let Some(r) = &mut line.record {
                    if r.category == Category::Ssh && r.target == target && r.port == port {
                        r.login = Some(user.clone());
                        r.password = Some(pass.clone());
                        r.summary = "SSH login".to_string();
                    }
                }
            }
            self.brute_rows.push(BruteRow {
                time: Local::now().format("%H:%M:%S").to_string(),
                target: target.clone(),
                port,
                credentials: format!("{user}:{pass}"),
                result: "OK".to_string(),
            });
            if self.brute_rows.len() > MAX_BRUTE_ROWS {
                let excess = self.brute_rows.len() - MAX_BRUTE_ROWS;
                self.brute_rows.drain(0..excess);
            }
            self.log(
                LogLevel::Ok,
                format!("[SSH] Brute found {user}:{pass}@{target}:{port}"),
            );
        } else if let Some((level, text)) = message {
            self.log(level, text);
        }
    }

    pub fn open_camera_record(&mut self, record: FoundRecord) {
        self.ssh_window = None;
        self.ssh_rx = None;
        self.telnet_window = None;
        self.ftp_window = None;
        self.ftp_rx = None;
        self.camera_probe_rx = None;
        let vendor = format!("{} {}", record.title, record.detail);
        let candidates = camera::candidate_stream_urls(
            &vendor,
            &record.target,
            record.port,
            record.login.as_deref(),
            record.password.as_deref(),
        );
        let mut view = CameraView {
            record,
            candidates: candidates.clone(),
            probe_rows: Vec::new(),
            probing: false,
            selected_stream: candidates.first().map(|c| c.url.clone()),
            message: None,
        };
        let timeout = Duration::from_secs(
            self.session
                .timeout_ip
                .parse::<u64>()
                .unwrap_or(2)
                .clamp(1, 2),
        );
        // Probe RTSP candidates in parallel, capped to avoid flooding.
        let rtsp: Vec<StreamCandidate> = candidates
            .into_iter()
            .filter(|c| c.url.starts_with("rtsp://"))
            .take(8)
            .collect();
        if !rtsp.is_empty() {
            view.probing = true;
            let (tx, rx) = std::sync::mpsc::channel();
            for cand in rtsp {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let res = camera::probe_candidate(&cand.url, timeout);
                    let row = match res {
                        Ok(r) => CameraProbeRow {
                            url: cand.url,
                            label: cand.label,
                            status: Some(r.status),
                            codec: r.codec,
                            error: None,
                        },
                        Err(e) => CameraProbeRow {
                            url: cand.url,
                            label: cand.label,
                            status: None,
                            codec: None,
                            error: Some(e),
                        },
                    };
                    let _ = tx.send(CameraProbeEvent::Row(row));
                });
            }
            self.camera_probe_rx = Some(rx);
        }
        self.camera_window = Some(view);
        self.stop_player();
        self.latest_frame = None;
        self.player_error = None;
        self.player_url = None;
    }

    pub fn play_selected_stream(&mut self) {
        let Some(view) = &self.camera_window else {
            return;
        };
        let Some(url) = view.selected_stream.clone() else {
            self.log(LogLevel::Error, "[Player] No stream selected");
            return;
        };
        self.stop_player();
        self.latest_frame = None;
        self.player_error = None;
        match EmbeddedPlayer::start(&url) {
            Ok(player) => {
                self.player = Some(player);
                self.player_url = Some(url.clone());
                self.log(LogLevel::Notify, format!("[Player] Opening stream {url}"));
                if let Some(view) = &mut self.camera_window {
                    view.message = Some(format!("Playing {url}"));
                }
            }
            Err(e) => {
                self.player_error = Some(e.clone());
                self.log(LogLevel::Error, format!("[Player] {e}"));
            }
        }
    }

    pub fn stop_player(&mut self) {
        if let Some(player) = self.player.take() {
            player.stop();
        }
        self.latest_frame = None;
    }

    pub fn open_ssh_console(&mut self, record: FoundRecord) {
        self.dismiss_ssh_service();
        self.stop_player();
        self.camera_window = None;
        self.camera_probe_rx = None;
        self.telnet_window = None;
        self.ftp_window = None;
        self.ftp_rx = None;
        let has_creds = record.login.is_some() && record.password.is_some();
        let output = if has_creds {
            String::new()
        } else {
            format!(
                "SSH service banner:\n{}\n\nNo credentials found during scan (banner-only discovery).",
                if record.detail.is_empty() {
                    &record.title
                } else {
                    &record.detail
                }
            )
        };
        self.ssh_window = Some(SshConsole {
            record,
            output,
            command: "id".to_string(),
            busy: false,
            history: Vec::new(),
        });
        if has_creds {
            self.run_ssh_command("id");
        }
    }

    /// Runs one command in the opened SSH console (auto starts with `id`).
    pub fn run_ssh_command(&mut self, command: &str) {
        let Some(view) = &mut self.ssh_window else {
            return;
        };
        let cmd = command.trim().to_string();
        if cmd.is_empty() || view.busy {
            return;
        }
        if view.record.login.is_none() || view.record.password.is_none() {
            view.output
                .push_str("\n[ssh] no credentials for this service; open it with known credentials.\n");
            return;
        }
        view.busy = true;
        view.output.push_str(&format!("$ {cmd}\n"));
        if view.output.len() > MAX_DATAFLOW_CHARS {
            trim_front(&mut view.output, MAX_DATAFLOW_CHARS);
        }
        view.history.push(cmd.clone());
        let host = view.record.target.clone();
        let port = view.record.port;
        let user = view.record.login.clone().unwrap_or_default();
        let pass = view.record.password.clone().unwrap_or_default();
        let timeout = Duration::from_secs(8);
        let known_hosts = self.data_dir.join("ssh_known_hosts");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = ssh::exec_command(&host, port, timeout, &user, &pass, &cmd, &known_hosts);
            let _ = tx.send(res);
        });
        self.ssh_rx = Some(rx);
    }

    pub fn open_telnet_console(&mut self, record: FoundRecord) {
        let host = record.target.clone();
        let port = record.port;
        let timeout = Duration::from_secs(4);
        match TelnetClient::connect(&host, port, timeout) {
            Ok(client) => {
                self.stop_player();
                self.camera_window = None;
                self.camera_probe_rx = None;
                self.ssh_window = None;
                self.ssh_rx = None;
                self.ftp_window = None;
                self.ftp_rx = None;
                self.telnet_window = Some(TelnetView {
                    record,
                    client,
                    output: String::new(),
                    input: String::new(),
                    sent_user: false,
                    sent_pass: false,
                });
            }
            Err(e) => self.log(LogLevel::Error, format!("[Telnet] {e}")),
        }
    }

    pub fn send_telnet_line(&mut self, line: &str) {
        let mut err = None;
        if let Some(view) = &mut self.telnet_window {
            if let Err(e) = view.client.send_line(line) {
                err = Some(e);
            }
        }
        if let Some(e) = err {
            self.log(LogLevel::Error, format!("[Telnet] {e}"));
        }
    }

    pub fn open_ftp_console(&mut self, record: FoundRecord) {
        self.stop_player();
        self.camera_window = None;
        self.camera_probe_rx = None;
        self.ssh_window = None;
        self.ssh_rx = None;
        self.telnet_window = None;
        self.ftp_rx = None;
        let user = record
            .login
            .clone()
            .unwrap_or_else(|| "anonymous".to_string());
        let pass = record
            .password
            .clone()
            .unwrap_or_else(|| "guest".to_string());
        let host = record.target.clone();
        let port = record.port;
        self.log(
            LogLevel::Notify,
            format!("[FTP] Opening browser: ftp://{user}@{host}:{port}/"),
        );
        self.ftp_window = Some(FtpView {
            record,
            user_input: user,
            password_input: pass,
            cwd: "/".to_string(),
            entries: Vec::new(),
            selected: None,
            preview: None,
            preview_seq: 0,
            message: Some("Loading directory...".to_string()),
            busy: true,
        });
        self.spawn_ftp_list("/".to_string());
    }

    fn ftp_fields(&self) -> Option<(String, u16, String, String)> {
        let view = self.ftp_window.as_ref()?;
        Some((
            view.record.target.clone(),
            view.record.port,
            view.user_input.trim().to_string(),
            view.password_input.clone(),
        ))
    }

    pub fn ftp_connect(&mut self) {
        if let Some(view) = &mut self.ftp_window {
            let user = view.user_input.trim().to_string();
            view.record.login = (!user.is_empty()).then_some(user);
            view.record.password = (!view.password_input.is_empty()).then(|| view.password_input.clone());
            view.cwd = "/".to_string();
            view.entries.clear();
            view.selected = None;
            view.preview = None;
            view.preview_seq = view.preview_seq.wrapping_add(1);
            view.message = Some("Connecting...".to_string());
        }
        self.spawn_ftp_list("/".to_string());
    }

    fn spawn_ftp_list(&mut self, cwd: String) {
        let Some((host, port, user, pass)) = self.ftp_fields() else {
            return;
        };
        if let Some(view) = &mut self.ftp_window {
            view.busy = true;
            view.message = Some(format!("Listing {cwd}..."));
        }
        let (tx, rx) = mpsc::channel();
        self.ftp_rx = Some(rx);
        std::thread::spawn(move || {
            let timeout = Duration::from_secs(8);
            let result = (|| -> Result<(String, Vec<FtpEntry>), String> {
                let mut client = FtpClient::connect(&host, port, timeout)?;
                client.login(&user, &pass)?;
                if !cwd.is_empty() && cwd != "/" {
                    let _ = client.cwd(&cwd);
                }
                let actual = client.pwd().unwrap_or_else(|_| {
                    if cwd.is_empty() { "/".to_string() } else { cwd.clone() }
                });
                let entries = client.list("")?;
                client.quit();
                Ok((actual, entries))
            })();
            let _ = match result {
                Ok((cwd, entries)) => tx.send(FtpEvent::Listing { cwd, entries }),
                Err(e) => tx.send(FtpEvent::Error(format!("[FTP] {e}"))),
            };
        });
    }

    pub fn ftp_refresh(&mut self) {
        if let Some(view) = &self.ftp_window {
            if !view.busy {
                let cwd = view.cwd.clone();
                self.spawn_ftp_list(cwd);
            }
        }
    }

    pub fn ftp_up(&mut self) {
        let parent = self
            .ftp_window
            .as_ref()
            .map(|v| ftp::parent_ftp_path(&v.cwd));
        if let Some(parent) = parent {
            if let Some(view) = &mut self.ftp_window {
                if view.busy {
                    return;
                }
                view.cwd = parent.clone();
                view.selected = None;
                view.preview = None;
                view.entries.clear();
            }
            self.spawn_ftp_list(parent);
        }
    }

    pub fn ftp_open_selected(&mut self) {
        let action = {
            let Some(view) = &self.ftp_window else {
                return;
            };
            if view.busy {
                return;
            }
            let Some(entry) = view.selected.and_then(|i| view.entries.get(i)).cloned() else {
                if let Some(view) = &mut self.ftp_window {
                    view.message = Some("Select an item first".to_string());
                }
                return;
            };
            let remote = ftp::join_ftp_path(&view.cwd, &entry.name);
            if entry.is_dir {
                (Some(remote), None)
            } else {
                (None, Some((remote, entry.name)))
            }
        };
        if let (Some(dir), None) = &action {
            if let Some(view) = &mut self.ftp_window {
                view.cwd = dir.clone();
                view.selected = None;
                view.preview = None;
                view.entries.clear();
            }
            self.spawn_ftp_list(dir.clone());
        } else if let Some((remote, name)) = action.1 {
            self.spawn_ftp_preview(remote, name);
        }
    }

    fn spawn_ftp_preview(&mut self, remote: String, name: String) {
        let Some((host, port, user, pass)) = self.ftp_fields() else {
            return;
        };
        if let Some(view) = &mut self.ftp_window {
            view.busy = true;
            view.message = Some(format!("Downloading preview of {name}..."));
        }
        let (tx, rx) = mpsc::channel();
        self.ftp_rx = Some(rx);
        std::thread::spawn(move || {
            let timeout = Duration::from_secs(10);
            let result = (|| -> Result<Vec<u8>, String> {
                let mut client = FtpClient::connect(&host, port, timeout)?;
                client.login(&user, &pass)?;
                let data = client.retr(&remote, 2 * 1024 * 1024)?;
                client.quit();
                Ok(data)
            })();
            let event = match result {
                Ok(data) => FtpEvent::Preview(classify_ftp_preview(&name, data)),
                Err(e) => FtpEvent::Error(format!("[FTP] Preview failed: {e}")),
            };
            let _ = tx.send(event);
        });
    }

    pub fn ftp_download_selected(&mut self) {
        let download = {
            let Some(view) = &self.ftp_window else {
                return;
            };
            if view.busy {
                return;
            }
            let Some(entry) = view.selected.and_then(|i| view.entries.get(i)).cloned() else {
                if let Some(view) = &mut self.ftp_window {
                    view.message = Some("Select a file to download".to_string());
                }
                return;
            };
            if entry.is_dir {
                if let Some(view) = &mut self.ftp_window {
                    view.message = Some("Select a file, not a directory".to_string());
                }
                return;
            }
            Some((ftp::join_ftp_path(&view.cwd, &entry.name), entry.name, view.record.target.clone(), view.record.port))
        };
        let Some((remote, name, host, port)) = download else {
            return;
        };
        let Some((_host_c, _port_c, user, pass)) = self.ftp_fields() else {
            return;
        };
        let dest_dir = self
            .output_dir
            .join("downloads")
            .join(format!("{}_{}", sanitize_file_name(&host), port));
        if let Some(view) = &mut self.ftp_window {
            view.busy = true;
            view.message = Some(format!("Downloading {name}..."));
        }
        let (tx, rx) = mpsc::channel();
        self.ftp_rx = Some(rx);
        std::thread::spawn(move || {
            let timeout = Duration::from_secs(30);
            let result = (|| -> Result<(PathBuf, u64), String> {
                let mut client = FtpClient::connect(&host, port, timeout)?;
                client.login(&user, &pass)?;
                let data = client.retr(&remote, 64 * 1024 * 1024)?;
                client.quit();
                std::fs::create_dir_all(&dest_dir)
                    .map_err(|e| format!("cannot create {}: {e}", dest_dir.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &dest_dir,
                        std::fs::Permissions::from_mode(0o700),
                    );
                }
                let safe_name = sanitize_file_name(&name);
                let mut path = dest_dir.join(&safe_name);
                let mut counter = 1u32;
                while path.exists() {
                    path = dest_dir.join(format!("{safe_name}.{counter}"));
                    counter += 1;
                }
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create(true).truncate(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                {
                    use std::io::Write as _;
                    let mut file = options
                        .open(&path)
                        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                    file.write_all(&data)
                        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
                }
                Ok((path, data.len() as u64))
            })();
            let event = match result {
                Ok((path, size)) => FtpEvent::Downloaded { name, path, size },
                Err(e) => FtpEvent::Error(format!("[FTP] Download failed: {e}")),
            };
            let _ = tx.send(event);
        });
    }

    pub fn clear_logs(&mut self) {
        self.logs.clear();
    }

    /// Clears accumulated findings, statistics, jobs and map filters without
    /// touching the scan settings or saved session inputs.
    pub fn clear_results(&mut self) {
        if self.status != ScanStatus::Idle {
            self.log(LogLevel::Notify, "Stop the scan before clearing results.");
            return;
        }
        self.found.clear();
        self.brute_rows.clear();
        self.history.clear();
        self.logs.clear();
        self.jobs.clear();
        self.stats = ScanStats::default();
        self.last_exchange = None;
        self.dataflow_send.clear();
        self.dataflow_recv.clear();
        self.map_selected_country = None;
        self.map_service = MapService::All;
        self.log(LogLevel::Notify, "Results cleared.");
    }

    pub fn close_record_window(&mut self) {
        self.stop_player();
        self.camera_window = None;
        self.camera_probe_rx = None;
        self.ssh_window = None;
        self.ssh_rx = None;
        self.dismiss_ssh_service();
        self.telnet_window = None;
        self.ftp_window = None;
        self.ftp_rx = None;
        self.latest_frame = None;
        if let Some(panel) = self.return_overlay.take() {
            match panel {
                OverlayPanel::Jobs => self.job_window = true,
                OverlayPanel::Map => self.map_window = true,
                OverlayPanel::Net => self.net_window = true,
                OverlayPanel::Dataflow => self.dataflow_window = true,
            }
        }
    }

    fn update_jobs_progress(&mut self) {
        let processed = self.stats.processed_targets;
        let mut cumulative = 0u64;
        for job in &mut self.jobs {
            let is_current = processed >= cumulative && processed < cumulative + job.count;
            if processed >= cumulative + job.count {
                job.status = "DONE".to_string();
            } else if is_current {
                job.status = "ACTIVE".to_string();
            } else {
                job.status = "WANTED".to_string();
            }
            cumulative += job.count;
        }
    }

    pub fn check_key(&mut self) {
        let key = self.session.personal_key.trim();
        if key.is_empty() {
            self.log(LogLevel::Error, "Empty \"Personal key\" field.");
        } else if tracker::valid_personal_key(key) {
            self.log(
                LogLevel::Ok,
                "[Key check] Personal key format is valid (32 alphanumeric characters).",
            );
        } else {
            self.log(
                LogLevel::Error,
                "[Key check] Invalid key. Expected 32 alphanumeric characters.",
            );
        }
    }

    pub fn secret_click(&mut self, index: usize) {
        if index >= self.secret_bits.len() {
            return;
        }
        self.secret_bits[index] = !self.secret_bits[index];
        let b = self.secret_bits;
        let new_debug = b.iter().all(|v| *v);
        let new_tags = b[0] && !b[1] && b[2] && !b[3] && !b[4] && !b[5] && !b[6] && !b[7];
        let new_neg = !b[0] && !b[1] && !b[2] && !b[3] && !b[4] && !b[5] && b[6] && b[7];
        let new_html = !b[0] && b[1] && b[2] && b[3] && b[4] && b[5] && b[6] && b[7];
        let transitions = [
            (self.debug_mode, new_debug, "Debug mode"),
            (self.tags_in_chat, new_tags, "Tags-in-chat mode"),
            (self.neg_debug_mode, new_neg, "Negative-hit mode"),
            (self.html_debug_mode, new_html, "HTML Debug mode"),
        ];
        for (was, now, label) in transitions {
            if !was && now {
                self.log(LogLevel::Notify, format!("[{label} ON]"));
            } else if was && !now {
                self.log(LogLevel::Notify, format!("[{label} OFF]"));
            }
        }
        self.debug_mode = new_debug;
        self.tags_in_chat = new_tags;
        self.neg_debug_mode = new_neg;
        self.html_debug_mode = new_html;
    }

    pub fn toggle_visual_mode(&mut self, mode: VisualMode) {
        self.visual_mode = mode;
    }

    pub fn toggle_data_fields(&mut self) {
        self.show_brute_table = !self.show_brute_table;
        if !self.show_brute_table {
            self.brute_rows.clear();
        }
    }

    pub fn toggle_job_window(&mut self) {
        let open = !self.job_window;
        self.close_all_windows_for_navigation();
        self.job_window = open;
    }

    pub fn toggle_dataflow_window(&mut self) {
        let open = !self.dataflow_window;
        self.close_all_windows_for_navigation();
        self.dataflow_window = open;
    }

    pub fn open_edit_filter(&mut self) {
        if self.edit_filter_open {
            self.cancel_edit_filter();
            return;
        }
        self.close_all_windows_for_navigation();
        self.filter_text = self.wordlists.negatives_text();
        self.edit_filter_open = true;
    }

    pub fn cancel_edit_filter(&mut self) {
        self.edit_filter_open = false;
    }

    pub fn save_filter(&mut self) -> Result<(), String> {
        let dir = self.data_dir.join("pwd_lists");
        std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create pwd_lists: {e}"))?;
        ensure_private_dir(&dir).map_err(|e| format!("Cannot secure pwd_lists: {e}"))?;
        let path = dir.join("negatives.txt");
        write_private_file(&path, self.filter_text.as_bytes())
            .map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
        self.wordlists = Wordlists::load(&self.data_dir);
        self.log(
            LogLevel::Ok,
            format!(
                "Negative list updated ({} entries)",
                self.wordlists.negatives.len()
            ),
        );
        self.edit_filter_open = false;
        Ok(())
    }

    pub fn open_wordlist_import(&mut self) {
        if self.wordlist_import_open {
            self.close_wordlist_import();
            return;
        }
        self.close_all_windows_for_navigation();
        self.wordlist_import_open = true;
        self.wordlist_import_path.clear();
        self.wordlist_import_target = 0;
        self.wordlist_import_status = None;
    }

    pub fn close_wordlist_import(&mut self) {
        self.wordlist_import_open = false;
        self.wordlist_import_status = None;
    }

    pub fn import_wordlist_from_path(&mut self) -> Result<String, String> {
        let source = self.wordlist_import_path.clone();
        let target = self.wordlist_import_target;
        match self.import_wordlist(&source, target) {
            Ok(message) => {
                self.wordlist_import_status = Some((true, message.clone()));
                Ok(message)
            }
            Err(error) => {
                self.wordlist_import_status = Some((false, error.clone()));
                Err(error)
            }
        }
    }

    /// Copies a user-supplied UTF-8 wordlist into `<data_dir>/pwd_lists/<slot>.txt`
    /// with private permissions and reloads all override lists immediately.
    pub fn import_wordlist(&mut self, source: &str, slot: usize) -> Result<String, String> {
        let Some(kind) = WORDLIST_KINDS.get(slot) else {
            return Err("Unknown wordlist slot.".to_string());
        };
        let raw = source.trim();
        if raw.is_empty() {
            return Err("Specify a wordlist file path first.".to_string());
        }
        let mut src = PathBuf::from(raw);
        if !src.exists() {
            let relative = self.data_dir.join(raw);
            if relative.exists() {
                src = relative;
            }
        }
        let metadata = std::fs::metadata(&src)
            .map_err(|e| format!("Cannot open {}: {e}", src.display()))?;
        if !metadata.is_file() {
            return Err(format!("{} is not a regular file.", src.display()));
        }
        const MAX_WORDLIST_BYTES: u64 = 64 * 1024 * 1024;
        if metadata.len() > MAX_WORDLIST_BYTES {
            return Err(format!(
                "{} is too large ({} bytes; limit {} MiB).",
                src.display(),
                metadata.len(),
                MAX_WORDLIST_BYTES / (1024 * 1024)
            ));
        }
        let bytes = std::fs::read(&src)
            .map_err(|e| format!("Cannot read {}: {e}", src.display()))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("{} is not valid UTF-8 text.", src.display()))?;
        let valid_lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && *line != "[FAIL]")
            .collect();
        if valid_lines.is_empty() {
            return Err(format!("{} contains no entries.", src.display()));
        }
        if kind.id == "ssh" {
            for (idx, line) in valid_lines.iter().enumerate() {
                let valid = line
                    .split_once(':')
                    .is_some_and(|(user, pass)| !user.trim().is_empty() && !pass.is_empty());
                if !valid {
                    let preview: String = line.chars().take(48).collect();
                    return Err(format!(
                        "SSH wordlist line {} must be user:pass (got '{}').",
                        idx + 1,
                        preview
                    ));
                }
            }
        }
        let dir = self.data_dir.join("pwd_lists");
        std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create pwd_lists: {e}"))?;
        ensure_private_dir(&dir).map_err(|e| format!("Cannot secure pwd_lists: {e}"))?;
        let dest = dir.join(kind.file);
        write_private_file(&dest, text.as_bytes())
            .map_err(|e| format!("Cannot write {}: {e}", dest.display()))?;
        self.wordlists = Wordlists::load(&self.data_dir);
        let count = self.wordlists.count_kind(slot);
        let message = format!(
            "{}: imported {} entries -> pwd_lists/{}",
            kind.label, count, kind.file
        );
        self.log(LogLevel::Ok, message.clone());
        Ok(message)
    }

    pub fn open_file_picker(&mut self) {
        self.close_all_windows_for_navigation();
        let mut entries = Vec::new();
        if let Ok(read_dir) = std::fs::read_dir(&self.data_dir) {
            for entry in read_dir.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("txt"))
                {
                    entries.push(path.to_string_lossy().to_string());
                }
            }
        }
        entries.sort();
        entries.truncate(200);
        self.import_files = entries;
        self.file_picker_open = true;
    }

    pub fn choose_import_file(&mut self, path: &str) {
        self.session.import_path = path.to_string();
        self.file_picker_open = false;
        if let Ok(cfg) = self.build_scan_config() {
            if let Ok(info) = crate::scanner::inspect_targets(&cfg) {
                self.jobs = info.jobs;
            }
        }
    }

    pub fn close_file_picker(&mut self) {
        self.file_picker_open = false;
    }

    pub fn current_dir_display(&self) -> String {
        self.data_dir.display().to_string()
    }

    pub fn status_text(&self) -> &'static str {
        match self.status {
            ScanStatus::Idle => "Idle",
            ScanStatus::Running => "Running",
            ScanStatus::Stopping => "Stopping...",
        }
    }

    pub fn is_running(&self) -> bool {
        self.status != ScanStatus::Idle
    }
}

fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn trim_front(s: &mut String, max_chars: usize) {
    let count = s.chars().count();
    if count <= max_chars {
        return;
    }
    let drop = count - max_chars;
    let byte_idx = s
        .char_indices()
        .nth(drop)
        .map(|(idx, _)| idx)
        .unwrap_or(s.len());
    s.drain(..byte_idx);
}

/// Strips path separators, control characters and leading/trailing dots.
fn sanitize_file_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "download.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

fn classify_ftp_preview(name: &str, data: Vec<u8>) -> FtpPreview {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    if matches!(ext, "jpg" | "jpeg" | "png") {
        return FtpPreview::Image { name: name.to_string(), data };
    }
    let text_like = matches!(
        ext,
        "txt" | "cfg" | "conf" | "ini" | "log" | "html" | "htm" | "xml" | "json" | "md" | "sh" | "py" | "js" | "css" | "csv" | "yaml" | "yml" | "php" | "asp" | "aspx"
    );
    let utf8_text = std::str::from_utf8(&data).ok().map(|s| s.to_string());
    if let Some(text) = utf8_text {
        if !text.contains('\0')
            && (text_like || data.iter().all(|b| *b >= 0x20 || matches!(*b, b'\n' | b'\r' | b'\t')))
        {
            let truncated: String = text.chars().take(60_000).collect();
            let suffix = if truncated.len() < text.len() { "\n...[preview truncated]" } else { "" };
            return FtpPreview::Text(format!("{truncated}{suffix}"));
        }
    }
    if text_like {
        let text = String::from_utf8_lossy(&data);
        let truncated: String = text.chars().take(60_000).collect();
        return FtpPreview::Text(format!("{truncated}\n...[decoded as lossy UTF-8]"));
    }
    FtpPreview::Info(format!(
        "Binary file '{}' ({} bytes). Use Download to save it.",
        name,
        data.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::VisualMode;

    fn temp_app() -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let app = AppState::with_dirs(dir.path().to_path_buf(), dir.path().to_path_buf()).unwrap();
        (dir, app)
    }

    #[test]
    fn startup_logs_lists() {
        let (_dir, app) = temp_app();
        assert!(app.logs.iter().any(|l| l.text.contains("Password list loaded")));
        assert!(app.logs.iter().any(|l| l.text.contains("Login list loaded")));
        assert!(app.logs.iter().any(|l| l.text.contains("Negative list loaded")));
        assert_eq!(app.session.tab, 3);
        assert_eq!(app.status, ScanStatus::Idle);
    }

    #[test]
    fn validates_empty_inputs() {
        let (_dir, mut app) = temp_app();
        app.session.tab = 0;
        app.session.ip_input = "".to_string();
        let err = app.build_scan_config().unwrap_err();
        assert!(err.contains("Empty IP range"));
        app.session.ip_input = "10.0.0.1-10.0.0.3".to_string();
        app.session.ports_ip = "".to_string();
        let err = app.build_scan_config().unwrap_err();
        assert_eq!(err, "No ports specified!");
        app.session.ports_ip = "abc".to_string();
        assert!(app.build_scan_config().unwrap_err().contains("Malformed port"));
    }

    #[test]
    fn legacy_dns_tab_and_custom_ports_session_migrates() {
        let dir = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        std::fs::write(
            SessionData::restore_path(dir.path()),
            r#"{"tab":1,"ports_dns":"22,80"}"#,
        )
        .unwrap();
        let app = AppState::with_dirs(dir.path().to_path_buf(), out.path().to_path_buf()).unwrap();
        assert_eq!(app.session.tab, 0);
        assert_eq!(app.session.scan_mode, ScanInputMode::Dns);
        assert_eq!(app.session.ports_dns, "22,80");
        assert!(app.session.port_presets.is_empty());
    }

    #[test]
    fn merged_scan_tab_switches_between_ip_and_dns_config() {
        let (_dir, mut app) = temp_app();
        app.session.tab = 0;
        app.session.scan_mode = ScanInputMode::Ip;
        app.session.ip_input = "10.0.0.1, 10.0.0.2".to_string();
        let cfg = app.build_scan_config().unwrap();
        assert_eq!(cfg.mode, ScanMode::Ip);
        assert_eq!(cfg.target, "10.0.0.1, 10.0.0.2");

        app.session.scan_mode = ScanInputMode::Dns;
        app.session.dns_mask = "[09][az]".to_string();
        app.session.dns_tld = ".mobi".to_string();
        let cfg = app.build_scan_config().unwrap();
        assert_eq!(cfg.mode, ScanMode::Dns);
        assert_eq!(cfg.target, "[09][az]");
        assert_eq!(cfg.tld, ".mobi");
    }

    #[test]
    fn dns_dot_splits_tld_and_validates_mask() {
        let (_dir, mut app) = temp_app();
        app.session.tab = 0;
        app.session.scan_mode = ScanInputMode::Dns;
        app.session.dns_mask = "[09][az].mobi".to_string();
        app.session.dns_tld = ".old".to_string();
        let cfg = app.build_scan_config().unwrap();
        assert_eq!(cfg.mode, ScanMode::Dns);
        assert_eq!(cfg.target, "[09][az]");
        assert_eq!(cfg.tld, ".mobi");
        assert_eq!(app.session.dns_mask, "[09][az]");
        assert_eq!(app.session.dns_tld, ".mobi");

        app.session.dns_mask = "[za]".to_string();
        let err = app.build_scan_config().unwrap_err();
        assert!(err.contains("DNS-Mode error"));
    }

    #[test]
    fn import_file_validation_and_picker() {
        let (dir, mut app) = temp_app();
        app.session.tab = 2;
        app.session.import_path = "".to_string();
        assert_eq!(app.build_scan_config().unwrap_err(), "Empty filename.");
        let file = dir.path().join("targets.txt");
        std::fs::write(&file, "127.0.0.1-127.0.0.2\n").unwrap();
        std::fs::write(dir.path().join("note.md"), "x").unwrap();
        app.open_file_picker();
        assert!(app.file_picker_open);
        assert_eq!(app.import_files.len(), 1);
        assert!(app.import_files[0].ends_with("targets.txt"));
        app.choose_import_file(file.to_str().unwrap());
        assert!(!app.file_picker_open);
        assert_eq!(app.status, ScanStatus::Idle);
        let cfg = app.build_scan_config().unwrap();
        assert_eq!(cfg.mode, ScanMode::Import);
        assert_eq!(app.jobs.len(), 1);
    }

    #[test]
    fn settings_parse_and_proxy_rules() {
        let (_dir, mut app) = temp_app();
        app.session.tab = 0;
        app.session.ip_input = "127.0.0.1".to_string();
        app.session.threads_ip = "0".to_string();
        app.session.ports_ip = "80".to_string();
        app.logs.clear();
        let cfg = app.build_scan_config().unwrap();
        assert_eq!(cfg.threads, 200); // falls back with an error log
        assert_eq!(cfg.max_brute_threads, 0); // discovery-only scans
        assert!(app.logs.iter().any(|l| l.level == LogLevel::Error));

        app.session.max_brute_threads = "0".to_string();
        app.session.thread_delay = "25".to_string();
        app.session.timeout_ip = "2".to_string();
        app.session.proxy_ip = "127.0.0.1".to_string();
        app.session.proxy_port = "3128".to_string();
        let cfg = app.build_scan_config().unwrap();
        assert_eq!(cfg.max_brute_threads, 0);
        assert_eq!(cfg.thread_delay_ms, 25);
        assert_eq!(cfg.timeout, Duration::from_secs(2));
        assert_eq!(cfg.proxy, Some(("127.0.0.1".to_string(), 3128)));

        app.session.proxy_port = "0".to_string();
        assert!(app.build_scan_config().unwrap().proxy.is_none());
    }

    #[test]
    fn start_invalid_logs_error_and_stays_idle() {
        let (_dir, mut app) = temp_app();
        app.session.tab = 0;
        app.session.ip_input = "bad".to_string();
        let err = app.start_scan().unwrap_err();
        assert!(err.contains("Invalid IP"));
        assert_eq!(app.status, ScanStatus::Idle);
        assert!(app.handle.is_none());
        assert!(app.logs.iter().any(|l| l.level == LogLevel::Error));
    }

    #[test]
    fn check_key_validates_format() {
        let (_dir, mut app) = temp_app();
        app.check_key();
        assert!(app.logs.iter().any(|l| l.text.contains("Empty \"Personal key\"")));
        app.session.personal_key = "abc".to_string();
        app.check_key();
        assert!(app.logs.iter().any(|l| l.text.contains("Invalid key")));
        app.session.personal_key = "abcdefghijklmnopqrstuvwxyz012345".to_string();
        app.check_key();
        assert!(app.logs.iter().any(|l| l.text.contains("format is valid")));
    }

    #[test]
    fn clear_results_resets_findings_stats_and_map_filters() {
        let (_dir, mut app) = temp_app();
        let rec = FoundRecord {
            timestamp: "00:00:00".into(),
            target: "127.0.0.1".into(),
            ip: "127.0.0.1".into(),
            port: 80,
            category: Category::Other,
            title: "Mock".into(),
            summary: "HTTP 200 OK".into(),
            detail: String::new(),
            login: None,
            password: None,
            url: None,
            size: 10,
            encoding: "UTF-8".into(),
            mode: "IP".into(),
            country_code: "LOC".into(),
            country_name: "Local network".into(),
            city: None,
        };
        app.found.push(rec);
        app.stats.saved = 1;
        app.stats.found = 2;
        app.select_map_service(MapService::Ssh);
        app.select_map_country(Some("RU".into()));
        app.clear_results();
        assert!(app.found.is_empty());
        assert_eq!(app.stats.saved, 0);
        assert_eq!(app.stats.found, 0);
        assert_eq!(app.map_service, MapService::All);
        assert!(app.map_selected_country.is_none());
        assert!(app.logs.iter().any(|l| l.text == "Results cleared."));
    }

    #[test]
    fn manual_ssh_brute_success_updates_finding_without_console_popup() {
        let (_dir, mut app) = temp_app();
        let rec = FoundRecord {
            timestamp: "00:00:00".into(),
            target: "127.0.0.1".into(),
            ip: "127.0.0.1".into(),
            port: 22,
            category: Category::Ssh,
            title: "SSH-2.0-OpenSSH_Mock".into(),
            summary: "SSH service".into(),
            detail: "SSH-2.0-OpenSSH_Mock".into(),
            login: None,
            password: None,
            url: None,
            size: 120,
            encoding: "UTF-8".into(),
            mode: "IP".into(),
            country_code: "LOC".into(),
            country_name: "Local network".into(),
            city: None,
        };
        app.found.push(rec.clone());
        app.open_record(&rec);
        assert!(app.ssh_service_window.is_some());
        assert!(app.ssh_window.is_none());
        app.complete_manual_ssh_brute(SshBruteOutcome::Success {
            user: "admin".into(),
            pass: "secret".into(),
        });
        assert!(app.ssh_window.is_none());
        let panel = app.ssh_service_window.as_ref().unwrap();
        assert_eq!(panel.record.creds().as_deref(), Some("admin:secret"));
        assert!(panel.status.contains("Found credentials"));
        let found = app
            .found
            .iter()
            .find(|r| r.category == Category::Ssh && r.target == "127.0.0.1")
            .unwrap();
        assert_eq!(found.creds().as_deref(), Some("admin:secret"));
    }

    #[test]
    fn secret_button_combinations_toggle_debug_modes() {
        let (_dir, mut app) = temp_app();
        // Tags-in-chat: bits 1 and 3.
        app.secret_click(0);
        app.secret_click(2);
        assert!(app.tags_in_chat);
        assert!(app.logs.iter().any(|l| l.text.contains("[Tags-in-chat mode ON]")));
        app.secret_click(2);
        app.secret_click(0);
        assert!(!app.tags_in_chat);

        // Negative-hit mode: bits 7 and 8.
        app.secret_click(6);
        app.secret_click(7);
        assert!(app.neg_debug_mode);
        assert!(app.logs.iter().any(|l| l.text.contains("[Negative-hit mode ON]")));

        // All 8: debug mode.
        for i in 0..8 {
            if !app.secret_bits[i] {
                app.secret_click(i);
            }
        }
        assert!(app.debug_mode);
        assert!(!app.neg_debug_mode);
    }

    #[test]
    fn switcher_job_dataflow_and_visual_modes() {
        let (_dir, mut app) = temp_app();
        app.brute_rows.push(BruteRow {
            time: "00:00:00".to_string(),
            target: "x".to_string(),
            port: 1,
            credentials: "a:b".to_string(),
            result: "OK".to_string(),
        });
        app.toggle_data_fields();
        assert!(app.show_brute_table);
        app.toggle_data_fields();
        assert!(!app.show_brute_table);
        assert!(app.brute_rows.is_empty());

        app.toggle_job_window();
        assert!(app.job_window);
        app.toggle_job_window();
        assert!(!app.job_window);

        app.toggle_dataflow_window();
        assert!(app.dataflow_window);
        app.toggle_visual_mode(VisualMode::Pie);
        assert_eq!(app.visual_mode, VisualMode::Pie);
    }

    #[test]
    fn edit_filter_writes_and_reloads() {
        let (dir, mut app) = temp_app();
        app.open_edit_filter();
        assert!(app.edit_filter_open);
        assert!(app.filter_text.contains("DrayTek"));
        app.filter_text = "OnlyBadThing\n".to_string();
        app.save_filter().unwrap();
        assert!(!app.edit_filter_open);
        assert!(app.wordlists.is_negative("xxonlybadthingyy"));
        let path = dir.path().join("pwd_lists").join("negatives.txt");
        assert_eq!(std::fs::read_to_string(path).unwrap(), "OnlyBadThing\n");
        app.open_edit_filter();
        app.cancel_edit_filter();
        assert!(!app.edit_filter_open);
    }

    #[test]
    fn closing_record_restores_previous_overlay() {
        let (_dir, mut app) = temp_app();
        let rec = FoundRecord {
            timestamp: "00:00:00".into(),
            target: "127.0.0.1".into(),
            ip: "127.0.0.1".into(),
            port: 80,
            category: Category::Camera,
            title: "IP Camera".into(),
            summary: "IP Camera".into(),
            detail: "IP Camera".into(),
            login: None,
            password: None,
            url: None,
            size: 64,
            encoding: "UTF-8".into(),
            mode: "IP".into(),
            country_code: "LOC".into(),
            country_name: "Local network".into(),
            city: None,
        };
        // Jobs -> camera -> close restores Jobs.
        app.job_window = true;
        app.open_record(&rec);
        assert!(app.camera_window.is_some());
        assert!(!app.job_window);
        app.close_record_window();
        assert!(app.camera_window.is_none());
        assert!(app.job_window);
        assert!(!app.map_window);

        // Map -> camera -> close restores Map.
        app.job_window = false;
        app.map_window = true;
        app.open_record(&rec);
        assert!(!app.map_window && app.camera_window.is_some());
        app.close_record_window();
        assert!(app.map_window);
        assert!(!app.job_window);

        // Explicit navigation clears the restore target.
        app.open_record(&rec);
        assert!(app.camera_window.is_some());
        app.switch_tab(0);
        assert!(app.camera_window.is_none());
        assert!(!app.map_window);
        assert!(!app.job_window);
        assert!(!app.net_window);
    }

    #[test]
    fn wordlist_import_copies_override_and_reloads() {
        let (dir, mut app) = temp_app();
        let src = dir.path().join("my_logins.txt");
        std::fs::write(&src, "alice\nbob\n").unwrap();
        app.open_wordlist_import();
        assert!(app.wordlist_import_open);
        app.wordlist_import_target = 0;
        app.wordlist_import_path = src.to_string_lossy().to_string();
        let message = app.import_wordlist_from_path().unwrap();
        assert!(message.contains("Login"));
        assert!(message.contains("2 entries"));
        assert_eq!(app.wordlists.login, vec!["alice", "bob"]);
        let path = dir.path().join("pwd_lists").join("login.txt");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "alice\nbob\n");
        assert_eq!(Wordlists::load(dir.path()).login, vec!["alice", "bob"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(dir.path().join("pwd_lists"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        app.close_wordlist_import();
        assert!(!app.wordlist_import_open);
    }

    #[test]
    fn wordlist_import_validates_ssh_and_accepts_relative_paths() {
        let (dir, mut app) = temp_app();
        let bad = dir.path().join("bad_ssh.txt");
        std::fs::write(&bad, "alice\nbob:secret\n").unwrap();
        app.open_wordlist_import();
        app.wordlist_import_target = 6;
        app.wordlist_import_path = bad.to_string_lossy().to_string();
        let err = app.import_wordlist_from_path().unwrap_err();
        assert!(err.contains("user:pass"));
        assert!(!dir.path().join("pwd_lists").join("sshpass.txt").exists());

        let relative = dir.path().join("ssh.txt");
        std::fs::write(&relative, "alice:secret\nbob:hunter2\n").unwrap();
        app.wordlist_import_path = "ssh.txt".to_string();
        app.import_wordlist_from_path().unwrap();
        assert_eq!(app.wordlists.count_kind(6), 2);
        assert_eq!(
            app.wordlists.ssh_credentials()[0],
            ("alice".to_string(), "secret".to_string())
        );
        let status = app.wordlist_import_status.as_ref().unwrap();
        assert!(status.0);
    }

    #[test]
    fn session_saved_on_start_and_model_poll_handles_done() {
        let (dir, mut app) = temp_app();
        // Bind a local closed port with a short timeout so the scan finishes quickly.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        app.session.tab = 0;
        app.session.ip_input = "127.0.0.1".to_string();
        app.session.ports_ip = port.to_string();
        app.session.threads_ip = "1".to_string();
        app.session.timeout_ip = "1".to_string();
        app.session.max_brute_threads = "0".to_string();
        app.session.shuffle = false;
        app.start_scan().unwrap();
        assert_eq!(app.status, ScanStatus::Running);
        assert_eq!(app.jobs.len(), 1);
        assert!(SessionData::restore_path(dir.path()).exists());
        let deadline = Instant::now() + Duration::from_secs(8);
        while app.status != ScanStatus::Idle && Instant::now() < deadline {
            app.poll_events();
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(app.status, ScanStatus::Idle);
        assert!(app.handle.is_none());
        assert_eq!(app.stats.processed_targets, 1);
        assert_eq!(app.stats.offline, 1);
        assert_eq!(app.jobs[0].status, "DONE");
    }
}
