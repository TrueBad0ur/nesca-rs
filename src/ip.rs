//! Target parsing and generation for IPv4 and IPv6: ranges, CIDR, DNS masks
//! and import files.
//!
//! Supported IP Scan inputs (both address families):
//! * single address: `1.2.3.4`, `2001:db8::1`
//! * inclusive range: `a-b` (`192.168.1.1-192.168.1.20`, `2001:db8::1-2001:db8::ff`)
//! * CIDR: `192.168.1.0/24`, `2001:db8::/64`
//!
//! DNS Scan masks use `[xy]` character ranges and `\d`, `\w`, `\l` shorthands
//! from the original NESCA 3 scanner. Import files accept one IP, range or CIDR
//! per line (`#` and `//` comments are ignored).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpVersion {
    V4,
    V6,
}

impl IpVersion {
    pub fn bit_width(self) -> u32 {
        match self {
            IpVersion::V4 => 32,
            IpVersion::V6 => 128,
        }
    }
}

/// Inclusive IP range stored as host-order integers (`u32` in the low bits for IPv4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpRange {
    pub start: u128,
    pub end: u128,
    pub version: IpVersion,
}

impl IpRange {
    pub fn new(start: u128, end: u128, version: IpVersion) -> Result<Self, String> {
        if start > end {
            return Err(format!(
                "Malformed range: {} > {}",
                format_ip(start, version),
                format_ip(end, version)
            ));
        }
        Ok(Self {
            start,
            end,
            version,
        })
    }

    pub fn single(addr: u128, version: IpVersion) -> Self {
        Self {
            start: addr,
            end: addr,
            version,
        }
    }

    /// Number of addresses in the range (saturates at `u128::MAX` for a full IPv6 space).
    pub fn len(&self) -> u128 {
        if self.start == 0 && self.end == u128::MAX {
            u128::MAX
        } else {
            self.end - self.start + 1
        }
    }

    pub fn len_u64(&self) -> u64 {
        self.len().min(u64::MAX as u128) as u64
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn contains(&self, addr: u128) -> bool {
        self.start <= addr && addr <= self.end
    }

    pub fn format_start(&self) -> String {
        format_ip(self.start, self.version)
    }

    pub fn format_end(&self) -> String {
        format_ip(self.end, self.version)
    }

    pub fn format_addr(&self, addr: u128) -> String {
        format_ip(addr, self.version)
    }
}

pub fn format_ip(addr: u128, version: IpVersion) -> String {
    match version {
        IpVersion::V4 => Ipv4Addr::from(addr as u32).to_string(),
        IpVersion::V6 => Ipv6Addr::from(addr).to_string(),
    }
}

pub fn parse_ipv4(input: &str) -> Result<u32, String> {
    let trimmed = input.trim().trim_start_matches('[').trim_end_matches(']');
    let addr: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| format!("Invalid IPv4 address: {}", input.trim()))?;
    Ok(u32::from(addr))
}

pub fn parse_ip_literal(input: &str) -> Result<(u128, IpVersion), String> {
    let trimmed = input
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        return Ok((u32::from(v4) as u128, IpVersion::V4));
    }
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return Ok((u128::from(v6), IpVersion::V6));
    }
    Err(format!("Invalid IP address: {}", input.trim()))
}

fn mask_for(version: IpVersion, prefix: u32) -> Result<(u128, u128), String> {
    let bits = version.bit_width();
    if prefix > bits {
        return Err(format!("Invalid CIDR prefix: /{prefix}"));
    }
    let full = match version {
        IpVersion::V4 => u32::MAX as u128,
        IpVersion::V6 => u128::MAX,
    };
    let mask = if prefix == 0 {
        0
    } else if prefix == bits {
        full
    } else {
        (u128::MAX << (bits - prefix)) & full
    };
    Ok((mask, full))
}

/// Parses `addr/prefix` into an inclusive range (IPv4 or IPv6).
pub fn parse_cidr(input: &str) -> Result<IpRange, String> {
    let (addr_part, prefix_part) = input
        .trim()
        .split_once('/')
        .ok_or_else(|| format!("Not a CIDR notation: {}", input.trim()))?;
    let (addr, version) = parse_ip_literal(addr_part)?;
    let prefix: u32 = prefix_part
        .trim()
        .parse()
        .map_err(|_| format!("Invalid CIDR prefix: {}", prefix_part.trim()))?;
    let (mask, full) = mask_for(version, prefix)?;
    let start = addr & mask;
    let end = addr | (!mask & full);
    Ok(IpRange {
        start,
        end,
        version,
    })
}

/// Parses a single IP, an inclusive range, or a CIDR block.
pub fn parse_ip_expr(input: &str) -> Result<IpRange, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("Empty IP range".to_string());
    }
    if s.contains('/') {
        return parse_cidr(s);
    }
    if let Some((a, b)) = s.split_once('-') {
        let (start, va) = parse_ip_literal(a)?;
        let (end, vb) = parse_ip_literal(b)?;
        if va != vb {
            return Err("Range mixes IPv4 and IPv6 addresses".to_string());
        }
        return IpRange::new(start, end, va);
    }
    let (addr, version) = parse_ip_literal(s)?;
    Ok(IpRange::single(addr, version))
}

/// Parses an IP Scan input: one IP/range/CIDR or a comma-separated list.
pub fn parse_ip_expr_list(input: &str) -> Result<Vec<IpRange>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Empty IP range".to_string());
    }
    if !trimmed.contains(',') {
        return Ok(vec![parse_ip_expr(trimmed)?]);
    }
    let mut ranges = Vec::new();
    for (idx, raw) in trimmed.split(',').enumerate() {
        let part = raw.trim();
        if part.is_empty() {
            return Err(format!("Empty item {} in IP list", idx + 1));
        }
        ranges.push(
            parse_ip_expr(part).map_err(|e| format!("Item {}: {e}", idx + 1))?,
        );
    }
    Ok(ranges)
}

/// Parses an import file, skipping comments and blank lines.
pub fn parse_import_text(text: &str) -> Result<Vec<IpRange>, String> {
    let mut ranges = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let range = parse_ip_expr(line)
            .map_err(|e| format!("[IP Loader] Wrong list format at line {}: {e}", idx + 1))?;
        ranges.push(range);
    }
    if ranges.is_empty() {
        return Err("Empty IP list.".to_string());
    }
    Ok(ranges)
}

pub fn parse_import_file(path: &std::path::Path) -> Result<Vec<IpRange>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("[IP Loader] Cannot open IP list {}: {e}", path.display()))?;
    parse_import_text(&text)
}

/// An entry in an Import list: an IP range/CIDR or a DNS hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportEntry {
    Range(IpRange),
    Host(String),
}

fn parse_hostname_token(line: &str) -> Option<String> {
    let trimmed = line.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') || !trimmed.is_ascii() {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'))
    {
        return None;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2
        || labels
            .iter()
            .any(|label| label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-'))
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Parses an import file. Each line may be an IP, IP range, CIDR block or a
/// DNS hostname; comments (`#`, `//`) and blank lines are ignored.
pub fn parse_import_entries_text(text: &str) -> Result<Vec<ImportEntry>, String> {
    let mut entries = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        match parse_ip_expr(line) {
            Ok(range) => entries.push(ImportEntry::Range(range)),
            Err(ip_err) => match parse_hostname_token(line) {
                Some(host) => entries.push(ImportEntry::Host(host)),
                None => {
                    return Err(format!(
                        "[IP Loader] Wrong list format at line {}: {ip_err}",
                        idx + 1
                    ));
                }
            },
        }
    }
    if entries.is_empty() {
        return Err("Empty IP list.".to_string());
    }
    Ok(entries)
}

pub fn parse_import_entries_file(path: &std::path::Path) -> Result<Vec<ImportEntry>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("[IP Loader] Cannot open IP list {}: {e}", path.display()))?;
    parse_import_entries_text(&text)
}

/// Wraps bare IPv6 literals in brackets for URL/Host usage.
pub fn bracket_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
        return trimmed.to_string();
    }
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        format!("[{trimmed}]")
    } else {
        trimmed.to_string()
    }
}

/// Character alphabet of NESCA DNS masks: digits, `_`, `-`, lowercase a-z.
pub const DNS_ALPHABET: &str = "0123456789_-abcdefghijklmnopqrstuvwxyz";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskToken {
    Literal(char),
    Class(Vec<char>),
}

/// Converts a single-character shorthand escape (`\d`, `\w`, `\l`) to a class.
fn shorthand(c: char) -> Option<&'static str> {
    match c {
        'd' => Some("09"),
        'w' => Some("0z"),
        'l' => Some("az"),
        _ => None,
    }
}

fn class_from_range(range: &str) -> Result<Vec<char>, String> {
    let mut chars = range.chars();
    let first = chars
        .next()
        .ok_or_else(|| "Empty character class".to_string())?;
    let second = chars
        .next()
        .ok_or_else(|| "Character class needs two characters, e.g. [09]".to_string())?;
    if chars.next().is_some() {
        return Err(format!(
            "Character class '[{range}]' must contain exactly two characters"
        ));
    }
    let alpha: Vec<char> = DNS_ALPHABET.chars().collect();
    let a = alpha
        .iter()
        .position(|c| *c == first)
        .ok_or_else(|| format!("Unsupported character '{first}' in mask class"))?;
    let b = alpha
        .iter()
        .position(|c| *c == second)
        .ok_or_else(|| format!("Unsupported character '{second}' in mask class"))?;
    if a > b {
        return Err(format!(
            "Wrong letter sequence in mask class '[{first}{second}]'"
        ));
    }
    Ok(alpha[a..=b].to_vec())
}

/// Parses a DNS mask with `[xy]` classes and `\d`/`\w`/`\l` shorthands.
pub fn parse_dns_mask(pattern: &str) -> Result<Vec<MaskToken>, String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                let next = chars
                    .get(i + 1)
                    .ok_or_else(|| format!("Error at mask (Position: {}): dangling '\\'", i + 1))?;
                let range = shorthand(*next).ok_or_else(|| {
                    format!(
                        "Error at mask (Position: {}): unknown escape '\\{}'",
                        i + 1,
                        next
                    )
                })?;
                tokens.push(MaskToken::Class(class_from_range(range)?));
                i += 2;
            }
            '[' => {
                let end = chars
                    .iter()
                    .enumerate()
                    .skip(i + 1)
                    .find(|(_, c)| **c == ']')
                    .map(|(pos, _)| pos)
                    .ok_or_else(|| format!("Error at mask (Position: {}): unclosed '['", i + 1))?;
                let range: String = chars[i + 1..end].iter().collect();
                tokens.push(MaskToken::Class(class_from_range(&range)?));
                i = end + 1;
            }
            ']' => {
                return Err(format!("Error at mask (Position: {}): unexpected ']'", i + 1));
            }
            c => {
                if c.is_whitespace() {
                    return Err(format!(
                        "Error at mask (Position: {}): whitespace is not allowed",
                        i + 1
                    ));
                }
                tokens.push(MaskToken::Literal(c));
                i += 1;
            }
        }
    }
    Ok(tokens)
}

#[derive(Debug, Clone)]
pub struct DnsMask {
    tokens: Vec<MaskToken>,
    total: u64,
    tld: String,
}

impl DnsMask {
    pub fn new(pattern: &str, tld: &str) -> Result<Self, String> {
        let tokens = parse_dns_mask(pattern)?;
        let mut total: u64 = 1;
        for token in &tokens {
            if let MaskToken::Class(chars) = token {
                total = total
                    .checked_mul(chars.len() as u64)
                    .ok_or_else(|| "DNS mask is too large".to_string())?;
            }
        }
        Ok(Self {
            tokens,
            total,
            tld: tld.to_string(),
        })
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn tld(&self) -> &str {
        &self.tld
    }

    pub fn iter(&self) -> DnsMaskIter {
        let class_lens: Vec<usize> = self
            .tokens
            .iter()
            .filter_map(|t| match t {
                MaskToken::Class(chars) => Some(chars.len()),
                MaskToken::Literal(_) => None,
            })
            .collect();
        DnsMaskIter {
            tokens: self.tokens.clone(),
            indices: vec![0usize; class_lens.len()],
            class_lens,
            tld: self.tld.clone(),
            done: self.total == 0,
        }
    }
}

pub struct DnsMaskIter {
    tokens: Vec<MaskToken>,
    indices: Vec<usize>,
    class_lens: Vec<usize>,
    tld: String,
    done: bool,
}

impl DnsMaskIter {
    fn current(&self) -> String {
        let mut out = String::new();
        let mut class_idx = 0;
        for token in &self.tokens {
            match token {
                MaskToken::Literal(c) => out.push(*c),
                MaskToken::Class(chars) => {
                    out.push(chars[self.indices[class_idx]]);
                    class_idx += 1;
                }
            }
        }
        out.push_str(&self.tld);
        out
    }
}

impl Iterator for DnsMaskIter {
    type Item = String;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let result = self.current();
        let mut pos = self.indices.len();
        let mut carry = true;
        while pos > 0 && carry {
            pos -= 1;
            self.indices[pos] += 1;
            if self.indices[pos] >= self.class_lens[pos] {
                self.indices[pos] = 0;
            } else {
                carry = false;
            }
        }
        if carry {
            self.done = true;
        }
        Some(result)
    }
}

impl fmt::Display for MaskToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MaskToken::Literal(c) => write!(f, "{c}"),
            MaskToken::Class(chars) => write!(f, "[{}]", chars.iter().collect::<String>()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_single_range_cidr() {
        assert_eq!(parse_ipv4("1.2.3.4").unwrap(), 0x01020304);
        let r = parse_ip_expr("1.2.3.4").unwrap();
        assert_eq!(r.version, IpVersion::V4);
        assert_eq!(r.start, 0x01020304);
        assert_eq!(r.len(), 1);

        let r = parse_ip_expr("192.168.1.10-192.168.1.12").unwrap();
        assert_eq!(r.start, u32::from(Ipv4Addr::new(192, 168, 1, 10)) as u128);
        assert_eq!(r.end, u32::from(Ipv4Addr::new(192, 168, 1, 12)) as u128);
        assert_eq!(r.len(), 3);

        let cidr = parse_cidr("192.168.1.130/26").unwrap();
        assert_eq!(cidr.start, u32::from(Ipv4Addr::new(192, 168, 1, 128)) as u128);
        assert_eq!(cidr.end, u32::from(Ipv4Addr::new(192, 168, 1, 191)) as u128);
        assert_eq!(cidr.len(), 64);

        let all = parse_cidr("10.0.0.1/0").unwrap();
        assert_eq!(all.start, 0);
        assert_eq!(all.end, u32::MAX as u128);
        assert_eq!(all.len(), 1u128 << 32);
    }

    #[test]
    fn parses_ipv6_single_range_cidr() {
        let single = parse_ip_expr("2001:db8::1").unwrap();
        assert_eq!(single.version, IpVersion::V6);
        assert_eq!(single.format_start(), "2001:db8::1");
        assert_eq!(single.len(), 1);

        let range = parse_ip_expr("2001:db8::1 - 2001:db8::4").unwrap();
        assert_eq!(range.version, IpVersion::V6);
        assert_eq!(range.len(), 4);
        assert_eq!(range.format_start(), "2001:db8::1");
        assert_eq!(range.format_end(), "2001:db8::4");

        let cidr = parse_cidr("2001:db8::10/126").unwrap();
        assert_eq!(cidr.version, IpVersion::V6);
        assert_eq!(cidr.format_start(), "2001:db8::10");
        assert_eq!(cidr.format_end(), "2001:db8::13");
        assert_eq!(cidr.len(), 4);

        let loopback = parse_ip_expr("[::1]").unwrap();
        assert_eq!(loopback.version, IpVersion::V6);
        assert_eq!(loopback.format_start(), "::1");

        // /0 covers the whole IPv6 space.
        let all = parse_cidr("::/0").unwrap();
        assert_eq!(all.start, 0);
        assert_eq!(all.end, u128::MAX);
    }

    #[test]
    fn rejects_bad_ranges() {
        assert!(parse_ip_expr("").is_err());
        assert!(parse_ip_expr("1.2.3.999").is_err());
        assert!(parse_ip_expr("10.0.0.5-10.0.0.1").is_err());
        assert!(parse_cidr("10.0.0.1/33").is_err());
        assert!(parse_cidr("::1/129").is_err());
        assert!(parse_ip_expr("10.0.0.1-::1").is_err());
        assert!(parse_ip_expr("10.0.0.1-").is_err());
    }

    #[test]
    fn brackets_ipv6_hosts() {
        assert_eq!(bracket_host("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(bracket_host("[::1]"), "[::1]");
        assert_eq!(bracket_host("example.com"), "example.com");
        assert_eq!(bracket_host("1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn import_skips_comments_and_parses_v4_v6() {
        let text = "\n# comment\n// another\n10.0.0.1-10.0.0.3\n192.168.0.0/30 # subnet\n 127.0.0.1  \n2001:db8::/127\n::1\n";
        let ranges = parse_import_text(text).unwrap();
        assert_eq!(ranges.len(), 5);
        assert_eq!(ranges[0].len(), 3);
        assert_eq!(ranges[1].len(), 4);
        assert_eq!(ranges[2].len(), 1);
        assert_eq!(ranges[3].len(), 2);
        assert_eq!(ranges[3].version, IpVersion::V6);
        assert!(parse_import_text("# only comments\n").is_err());
        assert!(parse_import_text("10.0.0.1-10.0.0.3\nnot-an-ip").is_err());
    }

    #[test]
    fn ip_scan_accepts_comma_separated_targets() {
        let ranges = parse_ip_expr_list(
            "10.0.0.1, 10.0.0.4-10.0.0.6, 192.168.1.0/30, 2001:db8::1",
        )
        .unwrap();
        assert_eq!(ranges.len(), 4);
        assert_eq!(ranges.iter().map(|r| r.len()).sum::<u128>(), 1 + 3 + 4 + 1);
        assert_eq!(parse_ip_expr_list("10.0.0.1").unwrap().len(), 1);
        assert!(parse_ip_expr_list("10.0.0.1,").is_err());
        assert!(parse_ip_expr_list(",10.0.0.1").is_err());
        assert!(parse_ip_expr_list("10.0.0.1, bad").is_err());
        assert!(parse_ip_expr_list("").is_err());
    }

    #[test]
    fn import_entries_accept_hostnames_and_mixed_lists() {
        let text = "# public hosts\nscanme.nmap.org\nbadssl.com # tls demo\n10.0.0.1-10.0.0.2\n2001:db8::1\n";
        let entries = parse_import_entries_text(text).unwrap();
        assert_eq!(
            entries,
            vec![
                ImportEntry::Host("scanme.nmap.org".to_string()),
                ImportEntry::Host("badssl.com".to_string()),
                ImportEntry::Range(parse_ip_expr("10.0.0.1-10.0.0.2").unwrap()),
                ImportEntry::Range(parse_ip_expr("2001:db8::1").unwrap()),
            ]
        );
        assert!(parse_import_entries_text("not-an-ip").is_err());
        assert!(parse_import_entries_text("-bad.example.com").is_err());
        assert!(parse_import_entries_text("http://example.com").is_err());
        assert!(parse_import_entries_text("# only comments\n").is_err());
    }

    #[test]
    fn dns_mask_classes_and_iteration() {
        let mask = DnsMask::new("[09][az]", ".mobi").unwrap();
        assert_eq!(mask.total(), 10 * 26);
        let items: Vec<String> = mask.iter().take(3).collect();
        assert_eq!(items, vec!["0a.mobi", "0b.mobi", "0c.mobi"]);
        let all: Vec<String> = mask.iter().collect();
        assert_eq!(all.len(), 260);
        assert_eq!(all.last().unwrap(), "9z.mobi");
    }

    #[test]
    fn dns_shorthand_and_original_class_order() {
        let mask = DnsMask::new("\\d\\l", ".net").unwrap();
        assert_eq!(mask.total(), 260);
        let first: Vec<String> = mask.iter().take(2).collect();
        assert_eq!(first, vec!["0a.net", "0b.net"]);

        let mask = DnsMask::new("[0-]", "").unwrap();
        assert_eq!(mask.total(), 12);
        let items: Vec<String> = mask.iter().collect();
        assert_eq!(items[0], "0");
        assert_eq!(items[9], "9");
        assert_eq!(items[10], "_");
        assert_eq!(items[11], "-");
    }

    #[test]
    fn dns_mask_errors() {
        assert!(DnsMask::new("[za]", "").is_err());
        assert!(DnsMask::new("[0", "").is_err());
        assert!(DnsMask::new("a b", "").is_err());
        assert!(DnsMask::new("\\d", "").is_ok());
        assert!(DnsMask::new("\\q", "").is_err());
        assert!(DnsMask::new("]", "").is_err());
    }
}
