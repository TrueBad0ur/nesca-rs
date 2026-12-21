//! SSH password authentication through a pure-Rust russh client.

use crate::ip::bracket_host;
use russh::client::AuthResult;
use russh::client::{self, Handler};
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use russh::Disconnect;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

/// Used for brute-force probes: arbitrary hosts are expected to present
/// unknown host keys, so scanner probing intentionally accepts any key.
struct AcceptAnyKey;

impl Handler for AcceptAnyKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Trust-on-first-use policy for the interactive SSH console. The first key
/// seen for a host is saved; any later key change rejects the connection.
struct TofuKeyHandler {
    host_id: String,
    known_hosts: PathBuf,
    observed: Arc<Mutex<Option<(String, bool)>>>,
}

impl Handler for TofuKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = server_public_key.public_key();
        let fingerprint = format!("{}", key.fingerprint(HashAlg::Sha256));
        let stored = read_known_host(&self.known_hosts, &self.host_id);
        let is_new = stored.is_none();
        let accepted = match stored {
            Some(existing) => existing == fingerprint,
            None => {
                let _ = remember_host(&self.known_hosts, &self.host_id, &fingerprint);
                true
            }
        };
        if accepted {
            if let Ok(mut slot) = self.observed.lock() {
                *slot = Some((fingerprint, is_new));
            }
        }
        Ok(accepted)
    }
}

fn read_known_host(path: &Path, host_id: &str) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > 1024 * 1024 {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    text.lines().find_map(|line| {
        let (id, fp) = line.split_once(' ')?;
        (id == host_id).then(|| fp.to_string())
    })
}

fn remember_host(path: &Path, host_id: &str, fingerprint: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    writeln!(file, "{host_id} {fingerprint}")
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .thread_name("nesca-ssh")
            .build()
            .expect("failed to build tokio runtime")
    });
    &RT
}

async fn authenticate_once(
    host: String,
    port: u16,
    user: String,
    pass: String,
) -> Result<AuthResult, russh::Error> {
    let config = Arc::new(client::Config::default());
    let mut handle = client::connect(config, (host.as_str(), port), AcceptAnyKey).await?;
    let result = handle.authenticate_password(user, pass).await;
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    result
}

/// Attempts password authentication against an SSH server.
/// Returns `Ok(true)` only for an accepted password.
pub fn try_password(
    host: &str,
    port: u16,
    timeout: Duration,
    user: &str,
    pass: &str,
) -> Result<bool, String> {
    let host = host.to_string();
    let user = user.to_string();
    let pass = pass.to_string();
    let result = runtime().block_on(async move {
        tokio::time::timeout(
            timeout,
            authenticate_once(host, port, user, pass),
        )
        .await
    });
    match result {
        Err(_) => Err("ssh attempt timed out".to_string()),
        Ok(Err(e)) => Err(format!("ssh error: {e}")),
        Ok(Ok(auth)) => Ok(auth.success()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn rejects_non_ssh_endpoint_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"SSH-2.0-Mock\r\n");
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        let res = try_password("127.0.0.1", port, Duration::from_millis(700), "root", "root");
        assert!(res.is_err() || res == Ok(false));
        handle.join().unwrap();
    }

    #[test]
    fn tofu_known_hosts_records_and_detects_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh_known_hosts");
        assert!(read_known_host(&path, "127.0.0.1:22").is_none());
        remember_host(&path, "127.0.0.1:22", "SHA256:first").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(
            read_known_host(&path, "127.0.0.1:22").as_deref(),
            Some("SHA256:first")
        );
        assert!(read_known_host(&path, "127.0.0.1:2222").is_none());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_status: Option<u32>,
}

async fn exec_once(
    host: String,
    port: u16,
    user: String,
    pass: String,
    command: String,
    known_hosts: PathBuf,
) -> Result<SshExecOutput, String> {
    use russh::ChannelMsg;
    const MAX_OUTPUT: usize = 4 * 1024 * 1024;
    let config = Arc::new(client::Config::default());
    let host_id = format!("{}:{}", bracket_host(&host), port);
    let observed = Arc::new(Mutex::new(None));
    let handler = TofuKeyHandler {
        host_id,
        known_hosts,
        observed: Arc::clone(&observed),
    };
    let mut handle = client::connect(config, (host.as_str(), port), handler)
        .await
        .map_err(|e| format!("ssh connect failed: {e}"))?;
    let auth = handle
        .authenticate_password(user, pass)
        .await
        .map_err(|e| format!("ssh auth error: {e}"))?;
    if !auth.success() {
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        return Err("authentication failed".to_string());
    }
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| format!("ssh session failed: {e}"))?;
    channel
        .exec(true, command.into_bytes())
        .await
        .map_err(|e| format!("ssh exec failed: {e}"))?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;
    let mut exceeded = false;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                if stdout.len() + stderr.len() + data.len() > MAX_OUTPUT {
                    exceeded = true;
                    break;
                }
                stdout.extend_from_slice(&data);
            }
            ChannelMsg::ExtendedData { data, ext } => {
                if stdout.len() + stderr.len() + data.len() > MAX_OUTPUT {
                    exceeded = true;
                    break;
                }
                if ext == 1 {
                    stderr.extend_from_slice(&data);
                } else {
                    stdout.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    if exceeded {
        return Err(format!("ssh output exceeded {MAX_OUTPUT} bytes limit"));
    }
    let mut stderr_text = String::from_utf8_lossy(&stderr).to_string();
    if let Some((fingerprint, is_new)) = observed.lock().ok().and_then(|g| g.clone()) {
        if is_new {
            stderr_text.push_str(&format!(
                "\n[ssh] new host key accepted (TOFU): {fingerprint}\n"
            ));
        } else {
            stderr_text.push_str(&format!("\n[ssh] host key verified: {fingerprint}\n"));
        }
    }
    Ok(SshExecOutput {
        stdout: String::from_utf8_lossy(&stdout).to_string(),
        stderr: stderr_text,
        exit_status,
    })
}

/// Opens an authenticated SSH session and runs one command (used by the
/// built-in SSH console window so found credentials can be used immediately).
pub fn exec_command(
    host: &str,
    port: u16,
    timeout: Duration,
    user: &str,
    pass: &str,
    command: &str,
    known_hosts: &Path,
) -> Result<SshExecOutput, String> {
    let host = host.to_string();
    let user = user.to_string();
    let pass = pass.to_string();
    let command = command.to_string();
    let known_hosts = known_hosts.to_path_buf();
    let result = runtime().block_on(async move {
        tokio::time::timeout(timeout, exec_once(host, port, user, pass, command, known_hosts)).await
    });
    match result {
        Err(_) => Err("ssh command timed out".to_string()),
        Ok(inner) => inner,
    }
}
