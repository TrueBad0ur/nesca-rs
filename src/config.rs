//! Session restore: persists UI inputs to `<data_dir>/restore.json`.
//!
//! The original stored a line-oriented `restore` file; the Rust port keeps the
//! same fields in JSON so a crashed scan session can be restored on startup.

use crate::ports::DEFAULT_PORTS;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ScanInputMode {
    #[default]
    Ip,
    Dns,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SessionData {
    pub tab: usize,
    pub scan_mode: ScanInputMode,
    pub port_presets: Vec<String>,
    pub ip_input: String,
    pub ports_ip: String,
    pub threads_ip: String,
    pub timeout_ip: String,
    pub dns_mask: String,
    pub dns_tld: String,
    pub ports_dns: String,
    pub threads_dns: String,
    pub timeout_dns: String,
    pub import_path: String,
    pub ports_import: String,
    pub threads_import: String,
    pub timeout_import: String,
    pub max_brute_threads: String,
    pub thread_delay: String,
    pub ping: bool,
    pub ping_timeout: String,
    pub shuffle: bool,
    pub proxy_ip: String,
    pub proxy_port: String,
    pub tracker_enabled: bool,
    pub tracker_server: String,
    pub tracker_script: String,
    pub tracker_port: String,
    pub personal_key: String,
    pub geo_lookup: bool,
    pub geo_api_base: String,
    pub tls_verify: bool,
}

impl Default for SessionData {
    fn default() -> Self {
        Self {
            tab: 3, // original UI opens on NS/Track tab
            scan_mode: ScanInputMode::Ip,
            port_presets: vec!["all".to_string()],
            ip_input: "1.1.1.1-255.255.255.255".to_string(),
            ports_ip: DEFAULT_PORTS.to_string(),
            threads_ip: "200".to_string(),
            timeout_ip: "3".to_string(),
            dns_mask: "\\d\\l".to_string(),
            dns_tld: ".mobi".to_string(),
            ports_dns: DEFAULT_PORTS.to_string(),
            threads_dns: "30".to_string(),
            timeout_dns: "2".to_string(),
            import_path: String::new(),
            ports_import: DEFAULT_PORTS.to_string(),
            threads_import: "200".to_string(),
            timeout_import: "3".to_string(),
            max_brute_threads: "200".to_string(),
            thread_delay: "10".to_string(),
            ping: false,
            ping_timeout: "2".to_string(),
            shuffle: true,
            proxy_ip: String::new(),
            proxy_port: "3128".to_string(),
            tracker_enabled: false,
            tracker_server: "balancer.d3w.org".to_string(),
            tracker_script: "/go/".to_string(),
            tracker_port: "80".to_string(),
            personal_key: String::new(),
            geo_lookup: true,
            geo_api_base: crate::geo::DEFAULT_GEO_API_BASE.to_string(),
            tls_verify: false,
        }
    }
}

impl SessionData {
    pub fn restore_path(data_dir: &Path) -> std::path::PathBuf {
        data_dir.join("restore.json")
    }

    pub fn load(data_dir: &Path) -> Option<Self> {
        let path = Self::restore_path(data_dir);
        let metadata = std::fs::metadata(&path).ok()?;
        if metadata.len() > 512 * 1024 {
            return None;
        }
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&text).ok()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let path = Self::restore_path(data_dir);
        let tmp = data_dir.join(".restore.json.tmp");
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let _ = std::fs::remove_file(&tmp);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&data)?;
        file.sync_all().ok();
        drop(file);
        std::fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).ok();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut data = SessionData::default();
        data.tab = 0;
        data.scan_mode = ScanInputMode::Dns;
        data.port_presets = vec!["ssh".to_string(), "cameras".to_string()];
        data.ip_input = "10.0.0.1-10.0.0.5".to_string();
        data.dns_mask = "[09][az][0-]".to_string();
        data.shuffle = false;
        data.tracker_enabled = true;
        data.save(dir.path()).unwrap();
        assert!(SessionData::restore_path(dir.path()).exists());
        let loaded = SessionData::load(dir.path()).unwrap();
        assert_eq!(loaded, data);
        let missing = tempfile::tempdir().unwrap();
        assert!(SessionData::load(missing.path()).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            data.save(dir.path()).unwrap();
            let mode = std::fs::metadata(SessionData::restore_path(dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn rejects_oversized_restore_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(SessionData::restore_path(dir.path()), vec![b' '; 600 * 1024]).unwrap();
        assert!(SessionData::load(dir.path()).is_none());
    }

    #[test]
    fn defaults_match_original_ui() {
        let d = SessionData::default();
        assert_eq!(d.ip_input, "1.1.1.1-255.255.255.255");
        assert_eq!(d.threads_ip, "200");
        assert_eq!(d.timeout_ip, "3");
        assert_eq!(d.threads_dns, "30");
        assert_eq!(d.timeout_dns, "2");
        assert_eq!(d.max_brute_threads, "200");
        assert_eq!(d.proxy_port, "3128");
        assert!(!d.tls_verify);
        assert!(d.geo_api_base.starts_with("https://"));
        assert_eq!(d.scan_mode, ScanInputMode::Ip);
        assert_eq!(d.port_presets, vec!["all".to_string()]);
    }
}
