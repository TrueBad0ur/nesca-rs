//! Telnet login brute force and a lightweight interactive Telnet console.

use crate::brute::{BruteAttempt, BruteLimiter};
use crate::net;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    let lower = haystack.to_ascii_lowercase();
    needles.iter().any(|n| lower.contains(n))
}

fn read_until_any(
    stream: &mut TcpStream,
    needles: &[&str],
    timeout: Duration,
) -> std::io::Result<String> {
    let deadline = Instant::now() + timeout;
    let mut out = String::new();
    let mut buf = [0u8; 1024];
    loop {
        if contains_any(&out, needles) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let _ = stream.set_read_timeout(Some((deadline - now).min(Duration::from_millis(150))));
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
        if out.len() > 8192 {
            break;
        }
    }
    // Strip common telnet negotiation bytes for readable prompts.
    Ok(strip_telnet_negotiation(&out))
}

fn strip_telnet_negotiation(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0xFF && i + 2 < bytes.len() {
            let cmd = bytes[i + 1];
            if cmd == 0xFB || cmd == 0xFC || cmd == 0xFD || cmd == 0xFE {
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

const LOGIN_PROMPTS: &[&str] = &[
    "login:",
    "username:",
    "user name:",
    "login as:",
    "user:",
];
const TELNET_FAILURE: &[&str] = &[
    "incorrect",
    "invalid",
    "denied",
    "failed",
    "try again",
    "login:",
    "username:",
];

fn check_telnet_credentials(
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    timeout: Duration,
) -> Option<(String, String)> {
    let mut stream = net::connect_tcp(host, port, timeout).ok()?;
    let _ = stream.set_write_timeout(Some(timeout));
    let banner = read_until_any(&mut stream, LOGIN_PROMPTS, timeout.min(Duration::from_secs(2))).ok()?;
    if !contains_any(&banner, LOGIN_PROMPTS) {
        return None;
    }
    stream
        .write_all(format!("{user}\r\n").as_bytes())
        .ok()?;
    let pass_prompt = read_until_any(&mut stream, &["password:", "passwd:"], timeout).ok()?;
    if !contains_any(&pass_prompt, &["password:", "passwd:"]) {
        return None;
    }
    stream
        .write_all(format!("{pass}\r\n").as_bytes())
        .ok()?;
    let reply = read_until_any(
        &mut stream,
        &["#", "$", ">", "welcome", "last login", "incorrect", "denied", "invalid"],
        timeout,
    )
    .ok()?;
    let lower = reply.to_ascii_lowercase();
    if TELNET_FAILURE.iter().any(|m| lower.contains(m)) && !contains_any(&reply, &["#", "$", ">", "welcome", "last login"]) {
        return None;
    }
    let prompt = reply.contains('#') || reply.contains('$') || reply.contains('>');
    if prompt || contains_any(&reply, &["welcome", "last login"]) {
        let clean_banner = banner.trim().chars().take(200).collect::<String>();
        Some((clean_banner, reply.trim().chars().take(200).collect::<String>()))
    } else {
        None
    }
}

/// Brute forces Telnet login (port 23). Returns credentials plus initial banner and reply.
pub fn brute_telnet(
    host: &str,
    port: u16,
    logins: &[String],
    passwords: &[String],
    timeout: Duration,
    limiter: &Arc<BruteLimiter>,
    cancel: &AtomicBool,
    mut on_attempt: impl FnMut(BruteAttempt),
) -> Option<(String, String, String, String)> {
    for user in logins {
        for pass in passwords {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let Some(_permit) = limiter.acquire(cancel) else {
                return None;
            };
            let result = check_telnet_credentials(host, port, user, pass, timeout);
            drop(_permit);
            match result {
                Some((banner, reply)) => {
                    on_attempt(BruteAttempt {
                        user: user.clone(),
                        pass: pass.clone(),
                        result: "OK".to_string(),
                    });
                    return Some((user.clone(), pass.clone(), banner, reply));
                }
                None => on_attempt(BruteAttempt {
                    user: user.clone(),
                    pass: pass.clone(),
                    result: "FAIL".to_string(),
                }),
            }
        }
    }
    None
}

/// Interactive Telnet session used by the "connect" console window.
pub struct TelnetClient {
    writer: TcpStream,
    output: Receiver<String>,
    stop: Arc<AtomicBool>,
}

impl TelnetClient {
    pub fn connect(host: &str, port: u16, timeout: Duration) -> Result<Self, String> {
        let stream = net::connect_tcp(host, port, timeout).map_err(|e| format!("telnet connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut reader = stream.try_clone().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let thread_stop = Arc::clone(&stop);
        thread::Builder::new()
            .name("nesca-telnet".to_string())
            .spawn(move || {
                let mut buf = [0u8; 1024];
                loop {
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let text = strip_telnet_negotiation(&String::from_utf8_lossy(&buf[..n]));
                            if tx.send(text).is_err() {
                                break;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut
                                    | std::io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            writer: stream,
            output: rx,
            stop,
        })
    }

    pub fn send_line(&mut self, line: &str) -> Result<(), String> {
        self.writer
            .write_all(format!("{line}\r\n").as_bytes())
            .map_err(|e| e.to_string())
    }

    pub fn poll_output(&self) -> Option<String> {
        let mut out = String::new();
        loop {
            match self.output.try_recv() {
                Ok(chunk) => out.push_str(&chunk),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for TelnetClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    #[test]
    fn brute_telnet_works_against_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                stream.write_all(b"Welcome to mock\r\nlogin: ").unwrap();
                let mut user = String::new();
                reader.read_line(&mut user).unwrap();
                stream.write_all(b"Password: ").unwrap();
                let mut pass = String::new();
                reader.read_line(&mut pass).unwrap();
                let ok = user.trim() == "admin" && pass.trim() == "secret";
                if ok {
                    stream.write_all(b"\r\nLast login: never\r\n# ").unwrap();
                    break;
                } else {
                    stream.write_all(b"\r\nLogin incorrect\r\nlogin: ").unwrap();
                }
            }
        });
        let limiter = BruteLimiter::new(1);
        let cancel = AtomicBool::new(false);
        let found = brute_telnet(
            "127.0.0.1",
            port,
            &["admin".to_string()],
            &["wrong".to_string(), "secret".to_string()],
            Duration::from_secs(2),
            &limiter,
            &cancel,
            |_| {},
        );
        let (user, pass, banner, ready) = found.unwrap();
        assert_eq!(user, "admin");
        assert_eq!(pass, "secret");
        assert!(banner.contains("mock"));
        assert!(ready.contains('#'));
        server.join().unwrap();
    }

    #[test]
    fn telnet_client_echoes_output() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"ready> ").unwrap();
            let mut buf = [0u8; 256];
            let n = stream.read(&mut buf).unwrap();
            stream.write_all(&buf[..n]).unwrap();
        });
        let mut client = TelnetClient::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(client.poll_output().unwrap_or_default().contains("ready>"));
        client.send_line("ping").unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(client.poll_output().unwrap_or_default().contains("ping"));
        server.join().unwrap();
    }
}
