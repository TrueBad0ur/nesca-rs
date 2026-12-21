//! Shared data structures used by the core engine, result writer and UI model.

use crate::fingerprint::Category;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Default,
    Ok,
    Notify,
    Error,
    Found,
    Debug,
}

impl LogLevel {
    pub fn tag(self) -> &'static str {
        match self {
            LogLevel::Default => "",
            LogLevel::Ok => "[OK] ",
            LogLevel::Notify => "[*] ",
            LogLevel::Error => "",
            LogLevel::Found => "",
            LogLevel::Debug => "[DEBUG] ",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    pub time: String,
    pub level: LogLevel,
    pub text: String,
    pub category: Option<Category>,
    /// Attached finding for clickable log lines (camera viewer, SSH/Telnet console).
    #[serde(default)]
    pub record: Option<FoundRecord>,
}

impl LogLine {
    pub fn new(level: LogLevel, text: impl Into<String>) -> Self {
        Self {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            level,
            text: text.into(),
            category: None,
            record: None,
        }
    }

    pub fn with_time(level: LogLevel, time: &str, text: impl Into<String>) -> Self {
        Self {
            time: time.to_string(),
            level,
            text: text.into(),
            category: None,
            record: None,
        }
    }

    pub fn with_category(mut self, category: Category) -> Self {
        self.category = Some(category);
        self
    }

    pub fn with_record(mut self, record: FoundRecord) -> Self {
        self.record = Some(record);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoundRecord {
    pub timestamp: String,
    pub target: String,
    pub ip: String,
    pub port: u16,
    pub category: Category,
    pub title: String,
    pub summary: String,
    pub detail: String,
    pub login: Option<String>,
    pub password: Option<String>,
    pub url: Option<String>,
    pub size: usize,
    pub encoding: String,
    pub mode: String,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub country_name: String,
    #[serde(default)]
    pub city: Option<String>,
}

impl FoundRecord {
    pub fn creds(&self) -> Option<String> {
        match (&self.login, &self.password) {
            (Some(u), Some(p)) => Some(format!("{u}:{p}")),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub mode_label: String,
    pub total_targets: u64,
    pub processed_targets: u64,
    pub current_ip: String,
    pub running_threads: usize,
    pub max_threads: usize,
    pub bruting_threads: usize,
    pub max_brute_threads: usize,
    pub alive: u64,
    pub found: u64,
    pub saved: u64,
    pub cameras: u64,
    pub basic_auth: u64,
    pub other: u64,
    pub ftp: u64,
    pub ssh: u64,
    pub telnet: u64,
    pub overloads: u64,
    pub filtered: u64,
    pub offline: u64,
    pub ips_per_sec: f64,
    pub bytes_recv: u64,
    pub activity: u64,
    pub started_at: Option<String>,
    pub elapsed_secs: f64,
    pub finished: bool,
}

impl ScanStats {
    pub fn progress_percent(&self) -> f64 {
        if self.total_targets == 0 {
            0.0
        } else {
            (self.processed_targets as f64 * 100.0 / self.total_targets as f64).min(100.0)
        }
    }

    pub fn eta_seconds(&self) -> Option<f64> {
        if self.ips_per_sec <= 0.0 || self.processed_targets >= self.total_targets {
            return None;
        }
        Some((self.total_targets - self.processed_targets) as f64 / self.ips_per_sec)
    }
}

/// Raw counter snapshot used to compute per-tick deltas for the graphs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatSample {
    pub alive: u64,
    pub cameras: u64,
    pub basic_auth: u64,
    pub other: u64,
    pub ftp: u64,
    pub ssh: u64,
    pub telnet: u64,
    pub overloads: u64,
    pub filtered: u64,
    pub saved: u64,
    pub found: u64,
    pub running_threads: u64,
    pub bruting_threads: u64,
    pub activity: u64,
}

impl StatSample {
    pub fn from_stats(s: &ScanStats) -> Self {
        Self {
            alive: s.alive,
            cameras: s.cameras,
            basic_auth: s.basic_auth,
            other: s.other,
            ftp: s.ftp,
            ssh: s.ssh,
            telnet: s.telnet,
            overloads: s.overloads,
            filtered: s.filtered,
            saved: s.saved,
            found: s.found,
            running_threads: s.running_threads as u64,
            bruting_threads: s.bruting_threads as u64,
            activity: s.activity,
        }
    }

    pub fn delta_from(&self, previous: &StatSample) -> Self {
        Self {
            alive: self.alive.saturating_sub(previous.alive),
            cameras: self.cameras.saturating_sub(previous.cameras),
            basic_auth: self.basic_auth.saturating_sub(previous.basic_auth),
            other: self.other.saturating_sub(previous.other),
            ftp: self.ftp.saturating_sub(previous.ftp),
            ssh: self.ssh.saturating_sub(previous.ssh),
            telnet: self.telnet.saturating_sub(previous.telnet),
            overloads: self.overloads.saturating_sub(previous.overloads),
            filtered: self.filtered.saturating_sub(previous.filtered),
            saved: self.saved.saturating_sub(previous.saved),
            found: self.found.saturating_sub(previous.found),
            running_threads: self.running_threads,
            bruting_threads: self.bruting_threads,
            activity: self.activity.saturating_sub(previous.activity),
        }
    }
}

/// Ring buffer of per-tick deltas feeding ME2/QoS/Voice/Pie visualizers.
/// The original code keeps up to 140 samples.
pub const HISTORY_CAPACITY: usize = 140;

#[derive(Debug, Clone, Default)]
pub struct StatsHistory {
    pub samples: VecDeque<StatSample>,
    last: Option<StatSample>,
}

impl StatsHistory {
    pub fn push(&mut self, stats: &ScanStats) -> StatSample {
        let raw = StatSample::from_stats(stats);
        let delta = match &self.last {
            Some(prev) => raw.delta_from(prev),
            None => raw.clone(),
        };
        self.last = Some(raw);
        self.samples.push_back(delta.clone());
        while self.samples.len() > HISTORY_CAPACITY {
            self.samples.pop_front();
        }
        delta
    }

    pub fn clear(&mut self) {
        self.samples.clear();
        self.last = None;
    }

    pub fn max_value(&self) -> u64 {
        self.samples
            .iter()
            .map(|s| {
                s.alive
                    .max(s.cameras)
                    .max(s.basic_auth)
                    .max(s.other)
                    .max(s.ftp)
                    .max(s.ssh)
                    .max(s.telnet)
                    .max(s.overloads)
                    .max(s.activity)
            })
            .max()
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone)]
pub struct ProbeExchange {
    pub time: String,
    pub target: String,
    pub port: u16,
    pub request: String,
    pub response: String,
}

#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub stats: ScanStats,
    pub results_dir: Option<PathBuf>,
    pub elapsed_secs: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobContract {
    pub index: usize,
    pub start_ip: String,
    pub end_ip: String,
    pub count: u64,
    pub status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VisualMode {
    Me2,
    Qos,
    Voice,
    Pie,
}

impl VisualMode {
    pub fn label(self) -> &'static str {
        match self {
            VisualMode::Me2 => ":ME2 mode",
            VisualMode::Qos => ":QoS  mode",
            VisualMode::Voice => ":Voice mode",
            VisualMode::Pie => ":Pie statistics",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_computes_deltas_and_caps_at_140() {
        let mut history = StatsHistory::default();
        let mut stats = ScanStats::default();
        stats.cameras = 2;
        stats.other = 1;
        let first = history.push(&stats);
        assert_eq!(first.cameras, 2);
        assert_eq!(first.other, 1);

        stats.cameras = 5;
        let second = history.push(&stats);
        assert_eq!(second.cameras, 3);
        assert_eq!(second.other, 0);

        for _ in 0..200 {
            history.push(&stats);
        }
        assert_eq!(history.samples.len(), HISTORY_CAPACITY);
        assert_eq!(history.max_value(), 0);
        stats.cameras = 10;
        let latest = history.push(&stats);
        assert_eq!(latest.cameras, 5);
        assert_eq!(history.max_value(), 5);
    }

    #[test]
    fn stats_progress_and_eta() {
        let mut s = ScanStats::default();
        assert_eq!(s.progress_percent(), 0.0);
        assert!(s.eta_seconds().is_none());
        s.total_targets = 100;
        s.processed_targets = 25;
        s.ips_per_sec = 5.0;
        assert_eq!(s.progress_percent(), 25.0);
        assert_eq!(s.eta_seconds(), Some(15.0));
    }
}
