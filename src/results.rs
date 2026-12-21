//! Result persistence: `results_<date>_<target>/` directory with one HTML log
//! per category (`camera.html`, `other.html`, `auth.html`, `ftp.html`,
//! `ssh.html`), plus `results.jsonl` and `summary.json`.

use crate::fingerprint::{html_escape, Category};
use crate::ip::bracket_host;
use crate::model::{FoundRecord, ScanSummary};
use chrono::{DateTime, Local};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn secure_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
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
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn open_private_append(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

const HTML_STYLE: &str = r#"
<style>
  body { background-color: #141414; color: #d8d8d8; font-family: monospace; font-size: 95%; }
  #tit { text-align: center; border: 1px solid #5d5d5d; padding: 4px; }
  a { color: gray; text-decoration: underline; }
  .row { margin: 2px 0; white-space: nowrap; overflow-x: auto; }
  .host { color: #0f62e2; }
  .title { color: goldenrod; }
  .creds { color: floralwhite; }
  .banner { color: #9cff00; }
  .muted { color: #a1a1a1; }
</style>
"#;

fn html_header(title: &str, target: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"UTF-8\"><title>{}</title>{style}</head><body>\n\
         <div id=\"tit\"><a href=\"camera.html\">.camera</a> <a href=\"other.html\">.other</a> \
         <a href=\"auth.html\">.auth</a> <a href=\"ftp.html\">.ftp</a> <a href=\"ssh.html\">.ssh</a> \
         <span class=\"muted\"> target: {}</span></div><br>\n",
        html_escape(title),
        html_escape(target),
        style = HTML_STYLE
    )
}

/// Thread-safe writer for scan findings.
pub struct ResultsWriter {
    dir: PathBuf,
    target_label: String,
    started: DateTime<Local>,
    state: Mutex<WriterState>,
}

#[derive(Default)]
struct WriterState {
    initialized: HashSet<Category>,
}

pub fn sanitize_target_label(target: &str) -> String {
    let base = target
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(target)
        .trim();
    let mut out = String::new();
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else if ch.is_whitespace() {
            out.push('_');
        } else {
            out.push('_');
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "target".to_string()
    } else {
        trimmed
    }
}

impl ResultsWriter {
    pub fn create(
        output_root: &Path,
        target_label: &str,
        started: DateTime<Local>,
    ) -> io::Result<Self> {
        let safe = sanitize_target_label(target_label);
        let dir_name = format!("results_{}_{}", started.format("%d.%m.%Y_%H-%M-%S"), safe);
        let dir = output_root.join(dir_name);
        fs::create_dir_all(&dir)?;
        secure_dir(&dir)?;
        Ok(Self {
            dir,
            target_label: target_label.to_string(),
            started,
            state: Mutex::new(WriterState::default()),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn started(&self) -> DateTime<Local> {
        self.started
    }

    fn ensure_header_locked(dir: &Path, state: &mut WriterState, category: Category, target: &str) {
        if state.initialized.insert(category) {
            let path = dir.join(category.file_name());
            let header = html_header(category.label(), target);
            let _ = write_private(&path, header.as_bytes());
        }
    }

    fn render_row(record: &FoundRecord) -> String {
        let target = html_escape(&record.target);
        let target_url = html_escape(&bracket_host(&record.target));
        let port = record.port;
        let title = html_escape(&record.title);
        let summary = html_escape(&record.summary);
        let detail = html_escape(&record.detail);
        let encoding = html_escape(&record.encoding);
        let host_link = match record.category {
            Category::Ftp => {
                if let (Some(u), Some(p)) = (&record.login, &record.password) {
                    format!(
                        "<a href=\"ftp://{}:{}@{target_url}:{port}/\"><span class=\"creds\">ftp://{}:{}@{target}:{port}</span></a>",
                        url_escape(u),
                        url_escape(p),
                        html_escape(u),
                        html_escape(p),
                    )
                } else {
                    format!("<span class=\"host\">{target}:{port}</span>")
                }
            }
            Category::BasicAuth => {
                if let (Some(u), Some(p)) = (&record.login, &record.password) {
                    let scheme = if port == 443 { "https" } else { "http" };
                    let user_esc = url_escape(u);
                    let pass_esc = url_escape(p);
                    format!(
                        "<a href=\"{scheme}://{user_esc}:{pass_esc}@{target_url}:{port}/\"><span class=\"host\">{target}:{port}</span></a>"
                    )
                } else {
                    format!("<span class=\"host\">{target}:{port}</span>")
                }
            }
            _ => format!(
                "<a href=\"http://{target_url}:{port}/\"><span class=\"host\">{target}:{port}</span></a>"
            ),
        };
        let creds = match (&record.login, &record.password) {
            (Some(u), Some(p)) => format!(
                " <span class=\"creds\">{}:{}</span>",
                html_escape(u),
                html_escape(p)
            ),
            _ => String::new(),
        };
        let label = match record.category {
            Category::Camera => "[CAM]",
            Category::BasicAuth => "[BA]",
            Category::Other => "[OTHER]",
            Category::Ftp => "[FTP]",
            Category::Ssh => "[SSH]",
            Category::Telnet => "[Telnet]",
        };
        let country = if record.country_code.is_empty() {
            String::new()
        } else {
            format!(
                " <span class=\"muted\">[{}]</span>",
                html_escape(&format!("{} / {}", record.country_code, record.country_name))
            )
        };
        format!(
            "<div class=\"row\">[{}] {label} {host_link}{creds}{country} T: <span class=\"title\">{title}</span> \
             <span class=\"muted\">({summary}, {detail}, {encoding}, Size: {})</span></div>\n",
            html_escape(&record.timestamp),
            record.size
        )
    }

    /// Appends one finding to the HTML log, JSONL file and returns the record path.
    pub fn record(&self, record: &FoundRecord) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        Self::ensure_header_locked(&self.dir, &mut state, record.category, &self.target_label);
        let row = Self::render_row(record);
        let html_path = self.dir.join(record.category.file_name());
        let mut file = open_private_append(&html_path)?;
        file.write_all(row.as_bytes())?;

        let json_path = self.dir.join("results.jsonl");
        let mut json_file = open_private_append(&json_path)?;
        serde_json::to_writer(&mut json_file, record)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        json_file.write_all(b"\n")?;
        Ok(())
    }

    pub fn write_summary(&self, summary: &ScanSummary) -> io::Result<()> {
        let path = self.dir.join("summary.json");
        let value = serde_json::json!({
            "target": self.target_label,
            "started": self.started.to_rfc3339(),
            "elapsed_secs": summary.elapsed_secs,
            "stats": summary.stats,
        });
        let data = serde_json::to_vec_pretty(&value)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        write_private(&path, &data)
    }
}

fn url_escape(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Convenience for tests and previews: renders one record as an HTML row.
pub fn render_record_preview(record: &FoundRecord) -> String {
    ResultsWriter::render_row(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(category: Category) -> FoundRecord {
        FoundRecord {
            timestamp: "12:08:37".to_string(),
            target: "g2.16.0.69".to_string(),
            ip: "1.2.3.4".to_string(),
            port: 80,
            category,
            title: "<RT-AC68U>".to_string(),
            summary: "HTTP 401 Unauthorized".to_string(),
            detail: "admin".to_string(),
            login: Some("admin".to_string()),
            password: Some("admin".to_string()),
            url: Some("http://g2.16.0.69:80/".to_string()),
            size: 1234,
            encoding: "UTF-8".to_string(),
            mode: "IP".to_string(),
            country_code: "RU".to_string(),
            country_name: "Russia".to_string(),
            city: None,
        }
    }

    #[test]
    fn writes_category_files_and_jsonl_with_escaping() {
        let tmp = tempfile::tempdir().unwrap();
        let started = Local::now();
        let writer = ResultsWriter::create(tmp.path(), "10.0.0.1-10.0.0.2", started).unwrap();
        let mut rec = sample_record(Category::BasicAuth);
        rec.title = "<script>alert(1)</script>".to_string();
        writer.record(&rec).unwrap();

        let mut other = sample_record(Category::Other);
        other.category = Category::Other;
        other.login = None;
        other.password = None;
        other.target = "10.0.0.1".to_string();
        writer.record(&other).unwrap();

        let auth = fs::read_to_string(writer.dir().join("auth.html")).unwrap();
        assert!(auth.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!auth.contains("<script>alert(1)</script>"));
        assert!(auth.contains("admin:admin"));
        assert!(auth.contains("HTTP 401 Unauthorized"));

        let other_html = fs::read_to_string(writer.dir().join("other.html")).unwrap();
        assert!(other_html.contains("10.0.0.1:80"));
        assert_eq!(
            fs::read_to_string(writer.dir().join("results.jsonl"))
                .unwrap()
                .lines()
                .count(),
            2
        );
        let summary = ScanSummary {
            stats: Default::default(),
            results_dir: Some(writer.dir().to_path_buf()),
            elapsed_secs: 1.5,
        };
        writer.write_summary(&summary).unwrap();
        assert!(writer.dir().join("summary.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn result_artifacts_use_private_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let writer = ResultsWriter::create(dir.path(), "127.0.0.1", Local::now()).unwrap();
        writer.record(&sample_record(Category::Camera)).unwrap();
        let dir_mode = fs::metadata(writer.dir()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        for name in ["camera.html", "results.jsonl"] {
            let mode = fs::metadata(writer.dir().join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
    }

    #[test]
    fn sanitizes_target_labels() {
        assert_eq!(sanitize_target_label("/tmp/foo bar.txt"), "foo_bar.txt");
        assert_eq!(sanitize_target_label("1.1.1.1-255.255.255.255"), "1.1.1.1-255.255.255.255");
        assert_eq!(sanitize_target_label("////"), "target");
        assert!(sanitize_target_label(&"a".repeat(100)).len() <= 64);
    }

    #[test]
    fn ftp_and_ssh_rows_render_escaped() {
        let mut rec = sample_record(Category::Ftp);
        rec.login = Some("admin".to_string());
        rec.password = Some("p&ss".to_string());
        let row = render_record_preview(&rec);
        assert!(row.contains("ftp://admin:p%26ss@"));
        assert!(row.contains("[FTP]"));
        assert!(!row.contains("p&ss@"));
    }
}
