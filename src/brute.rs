//! Credential brute force engines: HTTP Basic/Digest (Basic only), web forms,
//! FTP and SSH. Concurrency is bounded by a shared [`BruteLimiter`], mirroring
//! the original `MaxBrutingThrds` counter.

use crate::auth;
use crate::fingerprint::{parse_http_response, AuthScheme};
use crate::net::{self, NetConfig};
use crate::ssh;
use base64::Engine as _;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Limits the number of concurrent brute-force operations across all scanner threads.
pub struct BruteLimiter {
    active: Mutex<usize>,
    cv: Condvar,
    max: usize,
}

pub struct BrutePermit {
    limiter: Arc<BruteLimiter>,
}

impl Drop for BrutePermit {
    fn drop(&mut self) {
        let mut active = self.limiter.active.lock().unwrap();
        if *active > 0 {
            *active -= 1;
        }
        self.limiter.cv.notify_all();
    }
}

impl BruteLimiter {
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(0),
            cv: Condvar::new(),
            max,
        })
    }

    pub fn max(&self) -> usize {
        self.max
    }

    pub fn active(&self) -> usize {
        *self.active.lock().unwrap()
    }

    /// Waits for a slot. Returns `None` when brute forcing is disabled or cancelled.
    pub fn acquire(self: &Arc<Self>, cancel: &AtomicBool) -> Option<BrutePermit> {
        if self.max == 0 {
            return None;
        }
        let mut active = self.active.lock().unwrap();
        loop {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            if *active < self.max {
                *active += 1;
                return Some(BrutePermit {
                    limiter: Arc::clone(self),
                });
            }
            let (guard, _) = self
                .cv
                .wait_timeout(active, Duration::from_millis(50))
                .unwrap();
            active = guard;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BruteAttempt {
    pub user: String,
    pub pass: String,
    pub result: String,
}

#[allow(clippy::too_many_arguments)]
fn brute_http_auth(
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    logins: &[String],
    passwords: &[String],
    cfg: &NetConfig,
    limiter: &Arc<BruteLimiter>,
    cancel: &AtomicBool,
    mut on_attempt: impl FnMut(BruteAttempt),
    mut authorization: impl FnMut(&str, &str) -> Option<String>,
) -> Option<(String, String)> {
    let total = (logins.len() * passwords.len()).max(1);
    let mut done = 0usize;
    for user in logins {
        for pass in passwords {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            done += 1;
            // Limit concurrent attempts rather than holding a permit for a
            // whole target's credential list.
            let Some(_permit) = limiter.acquire(cancel) else {
                return None;
            };
            let Some(auth_header) = authorization(user, pass) else {
                return None;
            };
            let headers = vec![("Authorization".to_string(), auth_header)];
            let attempt = match net::http_exchange(
                host,
                port,
                "GET",
                path,
                &headers,
                None,
                use_tls,
                cfg,
                Some(cancel),
            ) {
                Ok((_, raw)) => match parse_http_response(&raw) {
                    Some(resp) => {
                        if resp.status != 401 && resp.status != 403 {
                            drop(_permit);
                            on_attempt(BruteAttempt {
                                user: user.clone(),
                                pass: pass.clone(),
                                result: "OK".to_string(),
                            });
                            return Some((user.clone(), pass.clone()));
                        }
                        BruteAttempt {
                            user: user.clone(),
                            pass: pass.clone(),
                            result: format!("{:.1}%", done as f64 * 100.0 / total as f64),
                        }
                    }
                    None => BruteAttempt {
                        user: user.clone(),
                        pass: pass.clone(),
                        result: "FAIL".to_string(),
                    },
                },
                Err(_) => BruteAttempt {
                    user: user.clone(),
                    pass: pass.clone(),
                    result: "FAIL".to_string(),
                },
            };
            drop(_permit);
            on_attempt(attempt);
        }
    }
    None
}

/// HTTP Basic auth brute force. Returns credentials that produced a non-401/403 response.
pub fn brute_basic(
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    logins: &[String],
    passwords: &[String],
    cfg: &NetConfig,
    limiter: &Arc<BruteLimiter>,
    cancel: &AtomicBool,
    on_attempt: impl FnMut(BruteAttempt),
) -> Option<(String, String)> {
    brute_http_auth(
        host,
        port,
        use_tls,
        path,
        logins,
        passwords,
        cfg,
        limiter,
        cancel,
        on_attempt,
        |user, pass| {
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
            Some(format!("Basic {token}"))
        },
    )
}

/// HTTP Digest auth brute force for an advertised `WWW-Authenticate: Digest` challenge.
#[allow(clippy::too_many_arguments)]
pub fn brute_digest(
    host: &str,
    port: u16,
    use_tls: bool,
    path: &str,
    challenge: &str,
    logins: &[String],
    passwords: &[String],
    cfg: &NetConfig,
    limiter: &Arc<BruteLimiter>,
    cancel: &AtomicBool,
    on_attempt: impl FnMut(BruteAttempt),
) -> Option<(String, String)> {
    brute_http_auth(
        host,
        port,
        use_tls,
        path,
        logins,
        passwords,
        cfg,
        limiter,
        cancel,
        on_attempt,
        |user, pass| auth::digest_authorization(user, pass, "GET", path, challenge),
    )
}

/// Basic auth brute only when the initial response advertises Basic authentication.
pub fn should_brute_basic(auth: Option<AuthScheme>) -> bool {
    matches!(auth, Some(AuthScheme::Basic))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginForm {
    pub action: String,
    pub method: String,
    pub user_field: Option<String>,
    pub pass_field: String,
    pub hidden_fields: Vec<(String, String)>,
}

fn parse_tag_attrs(tag: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = tag.as_bytes();
    let mut i = 0;
    // Skip tag name.
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = tag[start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = tag[val_start..i].to_string();
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let val_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = tag[val_start..i].to_string();
            }
        }
        if !name.is_empty() {
            out.push((name, value));
        }
    }
    out
}

/// Finds the first HTML form containing a password input.
pub fn parse_login_form(html: &str) -> Option<LoginForm> {
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(form_rel) = lower[search_from..].find("<form") {
        let form_start = search_from + form_rel;
        let tag_end = lower[form_start..].find('>')? + form_start;
        let form_tag = &html[form_start..=tag_end];
        let attrs = parse_tag_attrs(form_tag);
        let attr = |key: &str| {
            attrs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
        };
        let end_rel = lower[tag_end..].find("</form>").unwrap_or(lower.len() - tag_end);
        let form_end = (tag_end + end_rel).min(html.len());
        let body = &html[tag_end..form_end];
        let body_lower = body.to_ascii_lowercase();

        let mut pass_field = None;
        let mut user_field = None;
        let mut hidden = Vec::new();
        let mut pos = 0usize;
        while let Some(inp_rel) = body_lower[pos..].find("<input") {
            let start = pos + inp_rel;
            let Some(end_rel) = body_lower[start..].find('>') else {
                break;
            };
            let end = start + end_rel + 1;
            let tag = &body[start..end];
            let attrs = parse_tag_attrs(tag);
            let get = |key: &str| {
                attrs
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            };
            let input_type = get("type").to_ascii_lowercase();
            let name = get("name");
            let value = get("value");
            if name.is_empty() {
                pos = end;
                continue;
            }
            match input_type.as_str() {
                "password" => {
                    if pass_field.is_none() {
                        pass_field = Some(name);
                    }
                }
                "hidden" => hidden.push((name, value)),
                "text" | "email" | "" => {
                    if user_field.is_none() {
                        user_field = Some(name);
                    }
                }
                _ => {}
            }
            pos = end;
        }
        if let Some(pass_field) = pass_field {
            let method = attr("method").unwrap_or_else(|| "get".to_string());
            let action = attr("action").unwrap_or_default();
            return Some(LoginForm {
                action,
                method: method.to_ascii_lowercase(),
                user_field: user_field.or_else(|| Some("username".to_string())),
                pass_field,
                hidden_fields: hidden,
            });
        }
        search_from = tag_end + 1;
    }
    None
}

fn url_encode(input: &str) -> String {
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

fn form_failure_markers() -> &'static [&'static str] {
    &[
        "invalid",
        "denied",
        "incorrect",
        "authentication required",
        "access denied",
        "login failed",
        "try again",
        "forbidden",
        "501 not implemented",
        "404 not found",
        "busy",
        "later",
    ]
}

/// Submits one credential pair against a parsed login form.
pub fn submit_form_credentials(
    host: &str,
    port: u16,
    form: &LoginForm,
    base_path: &str,
    user: &str,
    pass: &str,
    use_tls: bool,
    cfg: &NetConfig,
    cancel: Option<&AtomicBool>,
) -> Result<bool, String> {
    let mut fields: Vec<(String, String)> = form.hidden_fields.clone();
    if let Some(user_field) = &form.user_field {
        fields.push((user_field.clone(), user.to_string()));
    }
    fields.push((form.pass_field.clone(), pass.to_string()));
    let encoded = fields
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let mut action = form.action.trim().to_string();
    if action.is_empty() {
        action = base_path.to_string();
    }
    // Keep only the path component if an absolute URL was supplied.
    if let Some(rest) = action
        .strip_prefix("http://")
        .or_else(|| action.strip_prefix("https://"))
    {
        let (_, path) = rest.split_once('/').unwrap_or((rest, ""));
        action = format!("/{path}");
    } else if !action.starts_with('/') {
        action = format!("/{action}");
    }
    let base_no_query = action.split('?').next().unwrap_or("/");

    let (method, path, body) = if form.method == "post" {
        ("POST", base_no_query.to_string(), Some(encoded))
    } else {
        let separator = if base_no_query.contains('?') { '&' } else { '?' };
        (
            "GET",
            format!("{base_no_query}{separator}{encoded}"),
            None,
        )
    };

    let (_, raw) = net::http_exchange(
        host,
        port,
        method,
        &path,
        &[],
        body.as_deref(),
        use_tls,
        cfg,
        cancel,
    )?;
    let resp = parse_http_response(&raw).ok_or_else(|| "not an HTTP response".to_string())?;
    let body_text = resp.body_text();
    let lower = body_text.to_ascii_lowercase();
    if resp.status >= 400 && !resp.is_redirect() {
        return Ok(false);
    }
    if form.pass_field.len() >= 3 && lower.contains(&form.pass_field.to_ascii_lowercase()) {
        return Ok(false);
    }
    if form_failure_markers().iter().any(|m| lower.contains(m)) {
        return Ok(false);
    }
    Ok(true)
}

/// Brute forces a web login form using the `wflogin`/`wfpass` lists.
pub fn brute_webform(
    host: &str,
    port: u16,
    html: &str,
    base_path: &str,
    use_tls: bool,
    logins: &[String],
    passwords: &[String],
    cfg: &NetConfig,
    limiter: &Arc<BruteLimiter>,
    cancel: &AtomicBool,
    mut on_attempt: impl FnMut(BruteAttempt),
) -> Option<(String, String)> {
    let form = parse_login_form(html)?;
    for user in logins {
        for pass in passwords {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let Some(_permit) = limiter.acquire(cancel) else {
                return None;
            };
            let result = submit_form_credentials(
                host,
                port,
                &form,
                base_path,
                user,
                pass,
                use_tls,
                cfg,
                Some(cancel),
            );
            drop(_permit);
            match result {
                Ok(true) => {
                    on_attempt(BruteAttempt {
                        user: user.clone(),
                        pass: pass.clone(),
                        result: "OK".to_string(),
                    });
                    return Some((user.clone(), pass.clone()));
                }
                _ => on_attempt(BruteAttempt {
                    user: user.clone(),
                    pass: pass.clone(),
                    result: "FAIL".to_string(),
                }),
            }
        }
    }
    None
}

fn ftp_read_reply(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut all = String::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        all.push_str(&String::from_utf8_lossy(&buf[..n]));
        // A complete reply ends with a line whose 4th byte is a space (or short line).
        if let Some(last_line) = all.lines().last() {
            if last_line.len() >= 4 && last_line.as_bytes().get(3) == Some(&b' ') {
                break;
            }
            if last_line.len() >= 3 && last_line.len() < 4 {
                break;
            }
        }
        if all.len() > 8192 {
            break;
        }
    }
    Ok(all)
}

fn ftp_command(stream: &mut TcpStream, cmd: &str) -> std::io::Result<String> {
    stream.write_all(format!("{cmd}\r\n").as_bytes())?;
    stream.flush()?;
    ftp_read_reply(stream)
}

fn is_code(reply: &str, code: &str) -> bool {
    reply.lines().any(|l| l.trim_start().starts_with(code))
}

/// FTP credential brute force on port 21.
pub fn brute_ftp(
    host: &str,
    port: u16,
    banner: &str,
    logins: &[String],
    passwords: &[String],
    timeout: Duration,
    limiter: &Arc<BruteLimiter>,
    cancel: &AtomicBool,
    mut on_attempt: impl FnMut(BruteAttempt),
) -> Option<(String, String, String)> {
    for user in logins {
        for pass in passwords {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let Some(_permit) = limiter.acquire(cancel) else {
                return None;
            };
            let attempt = (|| -> Option<(String, String, String)> {
                let mut stream = net::connect_tcp(host, port, timeout).ok()?;
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                let greeting = ftp_read_reply(&mut stream).ok()?;
                if !is_code(&greeting, "220") {
                    return None;
                }
                let user_reply = ftp_command(&mut stream, &format!("USER {user}")).ok()?;
                let pass_reply = if is_code(&user_reply, "331") || is_code(&user_reply, "230") {
                    if is_code(&user_reply, "230") {
                        user_reply
                    } else {
                        ftp_command(&mut stream, &format!("PASS {pass}")).ok()?
                    }
                } else {
                    return None;
                };
                let _ = ftp_command(&mut stream, "QUIT");
                if is_code(&pass_reply, "230") {
                    Some((user.clone(), pass.clone(), banner.to_string()))
                } else {
                    None
                }
            })();
            drop(_permit);
            match attempt {
                Some(found) => {
                    on_attempt(BruteAttempt {
                        user: found.0.clone(),
                        pass: found.1.clone(),
                        result: "OK".to_string(),
                    });
                    return Some(found);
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshBruteOutcome {
    Success { user: String, pass: String },
    /// The first credential in the list (canary) unexpectedly succeeded:
    /// NESCA treats this as a honeypot/fail-hit and stops probing the target.
    FailHit,
    Failed,
}

/// SSH password brute using `user:pass` entries. The first entry is a canary:
/// matching the original NESCA semantics, a success on it means `FailHit`.
pub fn brute_ssh(
    host: &str,
    port: u16,
    credentials: &[(String, String)],
    timeout: Duration,
    limiter: &Arc<BruteLimiter>,
    cancel: &AtomicBool,
    mut on_attempt: impl FnMut(BruteAttempt),
) -> SshBruteOutcome {
    for (idx, (user, pass)) in credentials.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Some(_permit) = limiter.acquire(cancel) else {
            return SshBruteOutcome::Failed;
        };
        let result = ssh::try_password(host, port, timeout, user, pass);
        drop(_permit);
        match result {
            Ok(true) => {
                on_attempt(BruteAttempt {
                    user: user.clone(),
                    pass: pass.clone(),
                    result: "OK".to_string(),
                });
                if idx == 0 {
                    return SshBruteOutcome::FailHit;
                }
                return SshBruteOutcome::Success {
                    user: user.clone(),
                    pass: pass.clone(),
                };
            }
            Ok(false) => on_attempt(BruteAttempt {
                user: user.clone(),
                pass: pass.clone(),
                result: "FAIL".to_string(),
            }),
            Err(_) => {
                on_attempt(BruteAttempt {
                    user: user.clone(),
                    pass: pass.clone(),
                    result: "FAIL".to_string(),
                });
                // Connection-level errors (refused/handshake) stop the loop.
                return SshBruteOutcome::Failed;
            }
        }
    }
    SshBruteOutcome::Failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_login_forms() {
        let html = r#"
            <html><body>
            <form method="POST" action="/login.cgi">
              <input type="hidden" name="csrf" value="xyz">
              <input name="usr" type="text">
              <input type="password" name="pwd">
              <input type="submit" value="Login">
            </form>
            </body></html>"#;
        let form = parse_login_form(html).unwrap();
        assert_eq!(form.method, "post");
        assert_eq!(form.action, "/login.cgi");
        assert_eq!(form.user_field.as_deref(), Some("usr"));
        assert_eq!(form.pass_field, "pwd");
        assert_eq!(form.hidden_fields, vec![("csrf".to_string(), "xyz".to_string())]);
        assert!(parse_login_form("<html><form><input type=text name=a></form></html>").is_none());
    }

    #[test]
    fn limiter_respects_max_and_cancel() {
        let limiter = BruteLimiter::new(1);
        let cancel = AtomicBool::new(false);
        let p1 = limiter.acquire(&cancel).unwrap();
        assert_eq!(limiter.active(), 1);
        let limiter2 = Arc::clone(&limiter);
        let c2 = Arc::new(AtomicBool::new(false));
        let c2clone = Arc::clone(&c2);
        let handle = std::thread::spawn(move || {
            let _p = limiter2.acquire(&c2clone);
        });
        // While p1 is held, the second acquirer blocks.
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(limiter.active(), 1);
        drop(p1);
        handle.join().unwrap();
        let disabled = BruteLimiter::new(0);
        assert!(disabled.acquire(&cancel).is_none());
        let cancel2 = AtomicBool::new(true);
        assert!(limiter.acquire(&cancel2).is_none());
    }

    #[test]
    fn basic_brute_works_against_mock_server() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let expected = base64::engine::general_purpose::STANDARD.encode("admin:secret");
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut auth = String::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("Authorization: Basic ") {
                        auth = value.trim().to_string();
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let ok = auth == expected;
                let response = if ok {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nConnection: close\r\n\r\nno"
                };
                stream.write_all(response.as_bytes()).unwrap();
                if ok {
                    break;
                }
            }
        });

        let cfg = NetConfig {
            timeout: Duration::from_millis(800),
            proxy: None,
            max_response: 8192,
            tls_verify: false,
        };
        let limiter = BruteLimiter::new(2);
        let cancel = AtomicBool::new(false);
        let mut attempts = Vec::new();
        let found = brute_basic(
            "127.0.0.1",
            port,
            false,
            "/",
            &["admin".to_string()],
            &["wrong".to_string(), "secret".to_string()],
            &cfg,
            &limiter,
            &cancel,
            |a| attempts.push(a),
        );
        assert_eq!(found, Some(("admin".to_string(), "secret".to_string())));
        assert!(attempts.last().unwrap().result == "OK");
        server.join().unwrap();
    }

    #[test]
    fn webform_brute_works_against_mock_server() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first_line = String::new();
                reader.read_line(&mut first_line).unwrap();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 {
                    reader.read_exact(&mut body).unwrap();
                }
                let req = format!("{first_line}{}", String::from_utf8_lossy(&body));
                let ok = req.contains("user=admin") && req.contains("pw=secret");
                let resp = if ok {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nWelcome"
                } else {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<form method=POST action=/login><input name=user><input type=password name=pw></form> invalid"
                };
                stream.write_all(resp.as_bytes()).unwrap();
                if ok {
                    break;
                }
            }
        });
        let html = r#"<form method="POST" action="/login"><input name="user" type="text"><input name="pw" type="password"></form>"#;
        let cfg = NetConfig {
            timeout: Duration::from_millis(800),
            proxy: None,
            max_response: 8192,
            tls_verify: false,
        };
        let limiter = BruteLimiter::new(1);
        let cancel = AtomicBool::new(false);
        let found = brute_webform(
            "127.0.0.1",
            port,
            html,
            "/",
            false,
            &["admin".to_string()],
            &["wrong".to_string(), "secret".to_string()],
            &cfg,
            &limiter,
            &cancel,
            |_| {},
        );
        assert_eq!(found, Some(("admin".to_string(), "secret".to_string())));
        server.join().unwrap();
    }

    #[test]
    fn ftp_brute_works_against_mock_server() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                stream.write_all(b"220 mock FTP ready\r\n").unwrap();
                let mut user = String::new();
                let mut line = String::new();
                let mut ok = false;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap() == 0 {
                        break;
                    }
                    let cmd = line.trim_end();
                    if let Some(u) = cmd.strip_prefix("USER ") {
                        user = u.to_string();
                        stream.write_all(b"331 password required\r\n").unwrap();
                    } else if let Some(p) = cmd.strip_prefix("PASS ") {
                        if user == "admin" && p == "secret" {
                            stream.write_all(b"230 logged in\r\n").unwrap();
                            ok = true;
                        } else {
                            stream.write_all(b"530 login incorrect\r\n").unwrap();
                            break;
                        }
                    } else if cmd == "QUIT" {
                        stream.write_all(b"221 bye\r\n").unwrap();
                        break;
                    }
                }
                if ok {
                    break;
                }
            }
        });
        let limiter = BruteLimiter::new(1);
        let cancel = AtomicBool::new(false);
        let found = brute_ftp(
            "127.0.0.1",
            port,
            "220 mock FTP ready",
            &["admin".to_string()],
            &["wrong".to_string(), "secret".to_string()],
            Duration::from_millis(800),
            &limiter,
            &cancel,
            |_| {},
        );
        assert_eq!(
            found,
            Some((
                "admin".to_string(),
                "secret".to_string(),
                "220 mock FTP ready".to_string()
            ))
        );
        server.join().unwrap();
    }
}
