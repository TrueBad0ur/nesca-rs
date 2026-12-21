//! HTTP/RTSP Basic and Digest authentication helpers.

use md5::compute;

fn md5_hex(input: &str) -> String {
    format!("{:x}", compute(input.as_bytes()))
}

fn escape_quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Parses `key="value", key=value` challenge parameters into lowercase keys.
pub fn parse_challenge_params(challenge: &str) -> Vec<(String, String)> {
    let body = challenge
        .trim()
        .split_once(' ')
        .map(|(_, rest)| rest)
        .unwrap_or("");
    let mut out = Vec::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        while i < chars.len() && (chars[i] == ',' || chars[i].is_whitespace()) {
            i += 1;
        }
        let key_start = i;
        while i < chars.len() && chars[i] != '=' && chars[i] != ',' {
            i += 1;
        }
        let key: String = chars[key_start..i].iter().collect::<String>().trim().to_ascii_lowercase();
        if i >= chars.len() || chars[i] != '=' {
            continue;
        }
        i += 1;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < chars.len() && chars[i] == '"' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    value.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == '"' {
                    i += 1;
                    break;
                }
                value.push(chars[i]);
                i += 1;
            }
        } else {
            while i < chars.len() && chars[i] != ',' {
                value.push(chars[i]);
                i += 1;
            }
            value = value.trim().to_string();
        }
        if !key.is_empty() {
            out.push((key, value));
        }
    }
    out
}

fn param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

/// Builds a `Digest ...` Authorization header value.
///
/// Supports RFC 2617 / 7616 MD5 (with and without `qop=auth`). A fresh random
/// client nonce is generated for every request.
pub fn digest_authorization(
    username: &str,
    password: &str,
    method: &str,
    uri: &str,
    challenge: &str,
) -> Option<String> {
    let cnonce = format!("{:016x}", rand::random::<u64>());
    digest_authorization_with_cnonce(username, password, method, uri, challenge, &cnonce)
}

pub fn digest_authorization_with_cnonce(
    username: &str,
    password: &str,
    method: &str,
    uri: &str,
    challenge: &str,
    cnonce: &str,
) -> Option<String> {
    if !challenge.trim().to_ascii_lowercase().starts_with("digest") {
        return None;
    }
    let params = parse_challenge_params(challenge);
    let realm = param(&params, "realm")?;
    let nonce = param(&params, "nonce")?;
    let algorithm = param(&params, "algorithm").unwrap_or("MD5");
    if !algorithm.eq_ignore_ascii_case("MD5") {
        return None;
    }
    let qop_raw = param(&params, "qop");
    let qop = qop_raw.and_then(|list| {
        list.split(',')
            .map(|s| s.trim())
            .find(|s| s.eq_ignore_ascii_case("auth"))
    });
    let opaque = param(&params, "opaque");
    let nc = "00000001";
    let ha1 = md5_hex(&format!("{username}:{realm}:{password}"));
    let ha2 = md5_hex(&format!("{method}:{uri}"));
    let response = if qop.is_some() {
        md5_hex(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"))
    } else {
        md5_hex(&format!("{ha1}:{nonce}:{ha2}"))
    };
    let mut header = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\", algorithm=MD5",
        escape_quoted(username),
        escape_quoted(realm),
        escape_quoted(nonce),
        escape_quoted(uri),
        response
    );
    if qop.is_some() {
        header.push_str(&format!(", qop=auth, nc={nc}, cnonce=\"{cnonce}\""));
    }
    if let Some(opaque) = opaque {
        header.push_str(&format!(", opaque=\"{}\"", escape_quoted(opaque)));
    }
    Some(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2617_md5_digest_vector() {
        let challenge = "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"";
        let header = digest_authorization_with_cnonce(
            "Mufasa",
            "Circle Of Life",
            "GET",
            "/dir/index.html",
            challenge,
            "0a4f113b",
        )
        .unwrap();
        assert!(header.contains("response=\"6629fae49393a05397450978507c4ef1\""), "{header}");
        assert!(header.contains("qop=auth"));
        assert!(header.contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""));
    }

    #[test]
    fn digest_cnonce_is_unique_per_request() {
        let challenge = "Digest realm=\"cam\", nonce=\"abc\", qop=\"auth\"";
        let first = digest_authorization("admin", "pw", "DESCRIBE", "rtsp://x/live", challenge).unwrap();
        let second = digest_authorization("admin", "pw", "DESCRIBE", "rtsp://x/live", challenge).unwrap();
        assert_ne!(first, second);
        assert!(first.contains("qop=auth"));
        assert!(second.contains("qop=auth"));
    }

    #[test]
    fn digest_without_qop_and_bad_algorithm() {
        let challenge = "Digest realm=\"cam\", nonce=\"abc\"";
        let header = digest_authorization("admin", "pw", "DESCRIBE", "rtsp://x/live", challenge).unwrap();
        assert!(header.contains("response=\""));
        assert!(!header.contains("qop="));
        assert!(digest_authorization("a", "b", "GET", "/", "Digest realm=\"x\", nonce=\"y\", algorithm=SHA-256").is_none());
        assert!(digest_authorization("a", "b", "GET", "/", "Basic realm=\"x\"").is_none());
    }
}
