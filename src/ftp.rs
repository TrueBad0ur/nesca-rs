//! Minimal passive-mode FTP client used by the interactive FTP browser:
//! login, directory listings (MLSD/LIST), file download and text/binary preview.

use crate::net;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

fn read_bounded_ftp_line(
    reader: &mut BufReader<TcpStream>,
    max_line: usize,
) -> Result<String, String> {
    let mut line = Vec::new();
    loop {
        let mut eof = false;
        {
            let buf = reader
                .fill_buf()
                .map_err(|e| format!("FTP read failed: {e}"))?;
            if buf.is_empty() {
                eof = true;
            } else if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                if line.len() + pos + 1 > max_line {
                    return Err(format!("FTP reply line exceeds {max_line} bytes limit"));
                }
                line.extend_from_slice(&buf[..=pos]);
                reader.consume(pos + 1);
                return Ok(String::from_utf8_lossy(&line).into_owned());
            } else {
                let len = buf.len();
                if line.len() + len > max_line {
                    return Err(format!("FTP reply line exceeds {max_line} bytes limit"));
                }
                line.extend_from_slice(buf);
                reader.consume(len);
            }
        }
        if eof {
            break;
        }
    }
    if line.is_empty() {
        return Err("FTP server closed the control connection".to_string());
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpEntry {
    pub name: String,
    pub size: Option<u64>,
    pub is_dir: bool,
    pub modified: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FtpReply {
    pub code: u16,
    pub message: String,
}

pub struct FtpClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    host: String,
    timeout: Duration,
}

impl FtpClient {
    pub fn connect(host: &str, port: u16, timeout: Duration) -> Result<Self, String> {
        let stream = net::connect_tcp(host, port, timeout)
            .map_err(|e| format!("FTP connect {}:{} failed: {e}", host, port))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let writer = stream
            .try_clone()
            .map_err(|e| format!("FTP socket clone failed: {e}"))?;
        let mut client = Self {
            reader: BufReader::new(stream),
            writer,
            host: host.to_string(),
            timeout,
        };
        let greeting = client.read_reply()?;
        if greeting.code != 220 && greeting.code != 120 {
            return Err(format!("FTP greeting failed: {} {}", greeting.code, greeting.message));
        }
        Ok(client)
    }

    pub fn login(&mut self, user: &str, pass: &str) -> Result<(), String> {
        let reply = self.command(&format!("USER {}", user))?;
        if reply.code == 230 {
            return Ok(());
        }
        if reply.code != 331 && reply.code != 332 {
            return Err(format!("FTP login failed: {} {}", reply.code, reply.message));
        }
        let reply = self.command(&format!("PASS {}", pass))?;
        if reply.code == 230 || reply.code == 202 {
            Ok(())
        } else {
            Err(format!("FTP login failed: {} {}", reply.code, reply.message))
        }
    }

    pub fn command(&mut self, line: &str) -> Result<FtpReply, String> {
        let clean: String = line.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        self.writer
            .write_all(format!("{clean}\r\n").as_bytes())
            .map_err(|e| format!("FTP write failed: {e}"))?;
        self.writer.flush().map_err(|e| format!("FTP flush failed: {e}"))?;
        self.read_reply()
    }

    fn read_reply(&mut self) -> Result<FtpReply, String> {
        const MAX_LINE: usize = 8 * 1024;
        const MAX_REPLY: usize = 64 * 1024;
        let mut first = String::new();
        for _ in 0..64 {
            first = read_bounded_ftp_line(&mut self.reader, MAX_LINE)?;
            if first.trim().len() >= 3 {
                break;
            }
        }
        if first.trim().len() < 3 {
            return Err("FTP server sent no reply".to_string());
        }
        let first_trim = first.trim_end_matches(['\r', '\n']);
        let code: u16 = first_trim
            .get(..3)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("Malformed FTP reply: {first_trim}"))?;
        let mut message = first_trim.get(4..).unwrap_or("").to_string();
        if first_trim.as_bytes().get(3) == Some(&b'-') {
            loop {
                let line = read_bounded_ftp_line(&mut self.reader, MAX_LINE)?;
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.starts_with(&format!("{code} ")) {
                    message.push('\n');
                    message.push_str(trimmed.get(4..).unwrap_or(""));
                    break;
                }
                if message.len() + 1 + trimmed.len() > MAX_REPLY {
                    return Err(format!("FTP reply exceeds {MAX_REPLY} bytes limit"));
                }
                message.push('\n');
                message.push_str(trimmed);
            }
        }
        Ok(FtpReply { code, message })
    }

    pub fn pwd(&mut self) -> Result<String, String> {
        let reply = self.command("PWD")?;
        if reply.code != 257 {
            return Err(format!("PWD failed: {} {}", reply.code, reply.message));
        }
        Ok(parse_pwd(&reply.message).unwrap_or_else(|| "/".to_string()))
    }

    pub fn cwd(&mut self, path: &str) -> Result<(), String> {
        let reply = self.command(&format!("CWD {path}"))?;
        if reply.code == 250 || reply.code == 200 {
            Ok(())
        } else {
            Err(format!("CWD {path} failed: {} {}", reply.code, reply.message))
        }
    }

    fn passive(&mut self) -> Result<TcpStream, String> {
        if let Ok(reply) = self.command("EPSV") {
            if reply.code == 229 {
                if let Some(port) = parse_epsv_port(&reply.message) {
                    return net::connect_tcp(&self.host, port, self.timeout)
                        .map_err(|e| format!("FTP EPSV data connect failed: {e}"));
                }
            }
        }
        let reply = self.command("PASV")?;
        if reply.code != 227 {
            return Err(format!("PASV failed: {} {}", reply.code, reply.message));
        }
        let (_, port) = parse_pasv_address(&reply.message)
            .ok_or_else(|| format!("Malformed PASV reply: {}", reply.message))?;
        // Ignore the host advertised in PASV: a malicious server could point
        // the data connection at an internal address (RFC 2577 style SSRF).
        net::connect_tcp(&self.host, port, self.timeout)
            .map_err(|e| format!("FTP PASV data connect failed: {e}"))
    }

    fn transfer_command(&mut self, command_line: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut data = self.passive()?;
        let _ = data.set_read_timeout(Some(self.timeout));
        let reply = self.command(command_line)?;
        if reply.code != 125 && reply.code != 150 && reply.code != 1 {
            return Err(format!("{command_line} failed: {} {}", reply.code, reply.message));
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match data.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() + n > max_bytes {
                        return Err(format!("FTP transfer exceeds {max_bytes} bytes limit"));
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err("FTP data read timed out".to_string());
                }
                Err(e) => return Err(format!("FTP data read failed: {e}")),
            }
        }
        drop(data);
        let done = self.read_reply()?;
        if done.code / 100 != 2 {
            return Err(format!("{command_line} ended with {} {}", done.code, done.message));
        }
        Ok(out)
    }

    /// Lists a directory using MLSD when available, falling back to LIST.
    pub fn list(&mut self, path: &str) -> Result<Vec<FtpEntry>, String> {
        let list_path = if path.is_empty() || path == "." {
            String::new()
        } else {
            format!(" {path}")
        };
        let mut last_error = String::new();
        for (cmd, mlsd) in [("MLSD", true), ("LIST", false)] {
            let data = self.passive()?;
            let reply = self.command(&format!("{cmd}{list_path}"))?;
            if reply.code == 125 || reply.code == 150 || reply.code == 1 {
                // data connection is read below
            } else if reply.code >= 500 {
                last_error = format!("{cmd} not supported: {} {}", reply.code, reply.message);
                continue;
            } else {
                return Err(format!("{cmd} failed: {} {}", reply.code, reply.message));
            }
            let _ = data.set_read_timeout(Some(self.timeout));
            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            let mut data = data;
            loop {
                match data.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if raw.len() > 8 * 1024 * 1024 {
                            return Err("FTP listing exceeds 8 MiB".to_string());
                        }
                        raw.extend_from_slice(&buf[..n]);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Err("FTP listing timed out".to_string());
                    }
                    Err(e) => return Err(format!("FTP listing read failed: {e}")),
                }
            }
            drop(data);
            let done = self.read_reply()?;
            if done.code / 100 != 2 {
                return Err(format!("{cmd} ended with {} {}", done.code, done.message));
            }
            let text = String::from_utf8_lossy(&raw);
            let entries = if mlsd { parse_mlsd(&text) } else { parse_list(&text) };
            if !entries.is_empty() || mlsd {
                return Ok(entries);
            }
        }
        Err(if last_error.is_empty() {
            "FTP listing failed".to_string()
        } else {
            last_error
        })
    }

    pub fn retr(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        self.transfer_command(&format!("RETR {path}"), max_bytes)
    }

    pub fn quit(&mut self) {
        let _ = self.command("QUIT");
    }
}

pub fn parse_pwd(message: &str) -> Option<String> {
    let start = message.find('"')? + 1;
    let end = message[start..].find('"')? + start;
    Some(message[start..end].replace("\"\"", "\""))
}

pub fn parse_epsv_port(message: &str) -> Option<u16> {
    let open = message.find('(')?;
    let close = message[open + 1..].find(')')? + open + 1;
    let inner = &message[open + 1..close];
    let delim = inner.chars().next()?;
    inner
        .split(delim)
        .filter(|s| !s.is_empty())
        .next_back()
        .and_then(|s| s.parse::<u16>().ok())
}

pub fn parse_pasv_address(message: &str) -> Option<(String, u16)> {
    let open = message.find('(')?;
    let close = message[open + 1..].find(')')? + open + 1;
    let parts: Vec<u16> = message[open + 1..close]
        .split(',')
        .map(|p| p.trim().parse::<u16>().ok())
        .collect::<Option<Vec<_>>>()?;
    if parts.len() != 6 {
        return None;
    }
    let host = format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);
    let port = parts[4].checked_mul(256)?.checked_add(parts[5])?;
    Some((host, port))
}

pub fn parse_mlsd(text: &str) -> Vec<FtpEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let Some((facts, raw_name)) = line.split_once(' ') else {
            continue;
        };
        let name = raw_name.trim();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let mut kind_file = true;
        let mut size = None;
        let mut modified = None;
        for fact in facts.split(';') {
            if let Some((key, value)) = fact.split_once('=') {
                match key.to_ascii_lowercase().as_str() {
                    "type" => {
                        let v = value.to_ascii_lowercase();
                        kind_file = v.starts_with("file") || v.is_empty() || v == "os.unix=symlink";
                    }
                    "size" => size = value.parse::<u64>().ok(),
                    "modify" => modified = Some(value.to_string()),
                    _ => {}
                }
            }
        }
        out.push(FtpEntry {
            name: name.to_string(),
            size,
            is_dir: !kind_file,
            modified,
        });
    }
    out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    out
}

pub fn parse_list(text: &str) -> Vec<FtpEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with("total ") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // Unix style: perms links owner group size month day time name...
        if tokens.len() >= 9 && matches!(tokens[0].chars().next(), Some('d' | '-' | 'l')) {
            let is_dir = tokens[0].starts_with('d');
            let size = tokens[4].parse::<u64>().ok();
            let mut name = tokens[8..].join(" ");
            if tokens[0].starts_with('l') {
                if let Some((target, _)) = name.split_once(" -> ") {
                    name = target.to_string();
                }
            }
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            out.push(FtpEntry {
                name,
                size,
                is_dir,
                modified: Some(format!("{} {} {}", tokens[5], tokens[6], tokens[7])),
            });
            continue;
        }
        // DOS style: MM-DD-YY HH:MMPM <DIR> name or size
        if tokens.len() >= 4 && tokens[2] == "<DIR>" {
            let name = tokens[3..].join(" ");
            if name == "." || name == ".." {
                continue;
            }
            out.push(FtpEntry {
                name,
                size: None,
                is_dir: true,
                modified: Some(format!("{} {}", tokens[0], tokens[1])),
            });
        }
    }
    out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    out
}

pub fn join_ftp_path(cwd: &str, name: &str) -> String {
    let base = if cwd.is_empty() { "/" } else { cwd };
    if base == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", base.trim_end_matches('/'), name.trim_start_matches('/'))
    }
}

pub fn parent_ftp_path(cwd: &str) -> String {
    let trimmed = cwd.trim_end_matches('/');
    match trimmed.rfind('/') {
        None | Some(0) => "/".to_string(),
        Some(pos) => trimmed[..pos].to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parses_reply_helpers() {
        assert_eq!(parse_pwd("257 \"/pub/\" created"), Some("/pub/".to_string()));
        assert_eq!(parse_epsv_port("229 Entering Extended Passive Mode (|||52840|)"), Some(52840));
        assert_eq!(
            parse_pasv_address("227 Entering Passive Mode (127,0,0,1,206,104)"),
            Some(("127.0.0.1".to_string(), 52840))
        );
    }

    #[test]
    fn parses_mlsd_and_unix_list_formats() {
        let mlsd = "type=dir;modify=20260101120000; a\r\ntype=file;size=12; secret.txt\r\n";
        let entries = parse_mlsd(mlsd);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].name, "a");
        assert_eq!(entries[1].name, "secret.txt");
        assert_eq!(entries[1].size, Some(12));

        let unix = "total 8\ndrwxr-xr-x 2 root root 4096 Jan 01 12:00 pub\n-rw-r--r-- 1 root root 42 Feb 02 10:30 config.cfg\nlrwxrwxrwx 1 root root 7 Jan 01 12:00 link -> pub\n";
        let entries = parse_list(unix);
        assert_eq!(entries.len(), 3);
        assert!(entries[0].is_dir);
        assert!(entries.iter().any(|e| e.name == "config.cfg" && e.size == Some(42) && !e.is_dir));
        assert!(entries.iter().any(|e| e.name == "link"));
    }

    #[test]
    fn path_join_and_parent() {
        assert_eq!(join_ftp_path("/", "pub"), "/pub");
        assert_eq!(join_ftp_path("/pub", "file.txt"), "/pub/file.txt");
        assert_eq!(parent_ftp_path("/pub/sub"), "/pub");
        assert_eq!(parent_ftp_path("/pub"), "/");
        assert_eq!(parent_ftp_path("/"), "/");
    }

    #[test]
    fn connects_lists_and_downloads_from_mock_ftp() {
        use std::io::{BufRead, BufReader};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (control, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(control.try_clone().unwrap());
            let mut writer = control;
            let mut pending_data: Option<TcpListener> = None;
            writer.write_all(b"220 mock ftp ready\r\n").unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end_matches(['\r', '\n']);
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("USER ") {
                    writer.write_all(b"331 password required\r\n").unwrap();
                } else if upper.starts_with("PASS ") {
                    if line == "PASS secret" {
                        writer.write_all(b"230 logged in\r\n").unwrap();
                    } else {
                        writer.write_all(b"530 login incorrect\r\n").unwrap();
                    }
                } else if upper == "PWD" {
                    writer.write_all(b"257 \"/\" is current directory\r\n").unwrap();
                } else if upper == "EPSV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let dport = dl.local_addr().unwrap().port();
                    pending_data = Some(dl);
                    writer
                        .write_all(format!("229 Entering Extended Passive Mode (|||{dport}|)\r\n").as_bytes())
                        .unwrap();
                } else if upper.starts_with("MLSD") {
                    writer.write_all(b"150 opening data\r\n").unwrap();
                    if let Some(dl) = pending_data.take() {
                        let (mut data, _) = dl.accept().unwrap();
                        data.write_all(b"type=file;size=5; hello.txt\r\ntype=dir; secret\r\n").unwrap();
                    }
                    writer.write_all(b"226 transfer complete\r\n").unwrap();
                } else if upper == "RETR HELLO.TXT" {
                    writer.write_all(b"150 opening data\r\n").unwrap();
                    if let Some(dl) = pending_data.take() {
                        let (mut data, _) = dl.accept().unwrap();
                        data.write_all(b"hello").unwrap();
                    }
                    writer.write_all(b"226 transfer complete\r\n").unwrap();
                } else if upper == "QUIT" {
                    writer.write_all(b"221 bye\r\n").unwrap();
                    break;
                } else {
                    writer.write_all(b"500 unknown command\r\n").unwrap();
                }
            }
        });
        let timeout = Duration::from_secs(2);
        let mut bad = FtpClient::connect("127.0.0.1", port, timeout).unwrap();
        assert!(bad.login("admin", "wrong").is_err());
        drop(bad);
        let _ = server.join();
    }

    #[test]
    fn full_flow_lists_and_retr() {
        use std::io::{BufRead, BufReader};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (control, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(control.try_clone().unwrap());
            let mut writer = control;
            let mut pending_data: Option<TcpListener> = None;
            writer.write_all(b"220 mock ftp ready\r\n").unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end_matches(['\r', '\n']);
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("USER ") {
                    writer.write_all(b"331 password required\r\n").unwrap();
                } else if upper.starts_with("PASS ") {
                    writer.write_all(b"230 logged in\r\n").unwrap();
                } else if upper == "PWD" {
                    writer.write_all(b"257 \"/\" is current directory\r\n").unwrap();
                } else if upper == "EPSV" {
                    let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                    let dport = dl.local_addr().unwrap().port();
                    pending_data = Some(dl);
                    writer
                        .write_all(format!("229 Entering Extended Passive Mode (|||{dport}|)\r\n").as_bytes())
                        .unwrap();
                } else if upper.starts_with("MLSD") {
                    writer.write_all(b"150 opening data\r\n").unwrap();
                    if let Some(dl) = pending_data.take() {
                        let (mut data, _) = dl.accept().unwrap();
                        data.write_all(b"type=file;size=5; hello.txt\r\ntype=dir; secret\r\n").unwrap();
                    }
                    writer.write_all(b"226 transfer complete\r\n").unwrap();
                } else if upper == "RETR HELLO.TXT" {
                    writer.write_all(b"150 opening data\r\n").unwrap();
                    if let Some(dl) = pending_data.take() {
                        let (mut data, _) = dl.accept().unwrap();
                        data.write_all(b"hello").unwrap();
                    }
                    writer.write_all(b"226 transfer complete\r\n").unwrap();
                } else if upper == "QUIT" {
                    writer.write_all(b"221 bye\r\n").unwrap();
                    break;
                } else {
                    writer.write_all(b"500 unknown command\r\n").unwrap();
                }
            }
        });
        let timeout = Duration::from_secs(2);
        let mut client = FtpClient::connect("127.0.0.1", port, timeout).unwrap();
        client.login("admin", "secret").unwrap();
        assert_eq!(client.pwd().unwrap(), "/");
        let entries = client.list("/").unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| e.name == "hello.txt" && e.size == Some(5)));
        assert!(entries.iter().any(|e| e.name == "secret" && e.is_dir));
        let data = client.retr("hello.txt", 1024).unwrap();
        assert_eq!(data, b"hello");
        client.quit();
        server.join().unwrap();
    }

    #[test]
    fn pasv_ignores_advertised_host() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (control, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(control.try_clone().unwrap());
            let mut writer = control;
            let mut pending_data: Option<std::net::TcpListener> = None;
            writer.write_all(b"220 ready\r\n").unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let line = line.trim_end_matches(['\r', '\n']);
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("USER ") {
                    writer.write_all(b"331 pass required\r\n").unwrap();
                } else if upper.starts_with("PASS ") {
                    writer.write_all(b"230 logged in\r\n").unwrap();
                } else if upper == "EPSV" {
                    writer.write_all(b"500 EPSV unsupported\r\n").unwrap();
                } else if upper == "PASV" {
                    let dl = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let dport = dl.local_addr().unwrap().port();
                    pending_data = Some(dl);
                    // Advertise an unrelated host: the client must connect to the control peer.
                    writer
                        .write_all(
                            format!(
                                "227 Entering Passive Mode (10,0,0,1,{},{} )\r\n",
                                dport / 256,
                                dport % 256
                            )
                            .as_bytes(),
                        )
                        .unwrap();
                } else if upper.starts_with("MLSD") || upper.starts_with("LIST") {
                    writer.write_all(b"150 opening data\r\n").unwrap();
                    if let Some(dl) = pending_data.take() {
                        let (mut data, _) = dl.accept().unwrap();
                        data.write_all(b"type=file;size=1; x.txt\r\n").unwrap();
                    }
                    writer.write_all(b"226 transfer complete\r\n").unwrap();
                } else if upper == "QUIT" {
                    writer.write_all(b"221 bye\r\n").unwrap();
                    break;
                } else {
                    writer.write_all(b"500 unknown command\r\n").unwrap();
                }
            }
        });
        let timeout = Duration::from_secs(2);
        let mut client = FtpClient::connect("127.0.0.1", port, timeout).unwrap();
        client.login("admin", "pw").unwrap();
        let entries = client.list("/").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "x.txt");
        client.quit();
        server.join().unwrap();
    }

    #[test]
    fn rejects_oversized_ftp_reply_line() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.write_all(&vec![b'A'; 9000]);
        });
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let mut reader = BufReader::new(stream);
        assert!(read_bounded_ftp_line(&mut reader, 8192).is_err());
        server.join().unwrap();
    }
}
