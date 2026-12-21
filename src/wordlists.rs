//! Credential lists and negative-response filter.
//!
//! Embedded defaults come from the original NESCA 3 lists (`assets/pwd_lists`).
//! Files in `<data_dir>/pwd_lists/*.txt` override the embedded versions so users
//! can edit lists without rebuilding the binary.

use std::path::Path;

const EMB_LOGIN: &str = include_str!("../assets/pwd_lists/login.txt");
const EMB_PASS: &str = include_str!("../assets/pwd_lists/pass.txt");
const EMB_FTP_LOGIN: &str = include_str!("../assets/pwd_lists/ftplogin.txt");
const EMB_FTP_PASS: &str = include_str!("../assets/pwd_lists/ftppass.txt");
const EMB_WF_LOGIN: &str = include_str!("../assets/pwd_lists/wflogin.txt");
const EMB_WF_PASS: &str = include_str!("../assets/pwd_lists/wfpass.txt");
const EMB_SSH: &str = include_str!("../assets/pwd_lists/sshpass.txt");
const EMB_NEGATIVES: &str = include_str!("../assets/pwd_lists/negatives.txt");


/// Brute-force wordlist override slots exposed by the UI import picker.
#[derive(Clone, Copy, Debug)]
pub struct WordlistKind {
    pub id: &'static str,
    pub label: &'static str,
    pub file: &'static str,
    pub hint: &'static str,
}

pub const WORDLIST_KINDS: [WordlistKind; 7] = [
    WordlistKind {
        id: "login",
        label: "Login",
        file: "login.txt",
        hint: "HTTP auth / RTSP / Telnet logins",
    },
    WordlistKind {
        id: "pass",
        label: "Password",
        file: "pass.txt",
        hint: "HTTP auth / RTSP / Telnet passwords",
    },
    WordlistKind {
        id: "ftp_login",
        label: "FTP login",
        file: "ftplogin.txt",
        hint: "FTP usernames",
    },
    WordlistKind {
        id: "ftp_pass",
        label: "FTP pass",
        file: "ftppass.txt",
        hint: "FTP passwords",
    },
    WordlistKind {
        id: "wf_login",
        label: "WF login",
        file: "wflogin.txt",
        hint: "HTML form logins",
    },
    WordlistKind {
        id: "wf_pass",
        label: "WF pass",
        file: "wfpass.txt",
        hint: "HTML form passwords",
    },
    WordlistKind {
        id: "ssh",
        label: "SSH",
        file: "sshpass.txt",
        hint: "SSH user:pass pairs (one per line)",
    },
];

#[derive(Debug, Clone, Default)]
pub struct Wordlists {
    pub login: Vec<String>,
    pub pass: Vec<String>,
    pub ftp_login: Vec<String>,
    pub ftp_pass: Vec<String>,
    pub wf_login: Vec<String>,
    pub wf_pass: Vec<String>,
    pub ssh: Vec<String>,
    pub negatives: Vec<String>,
    negatives_lower: Vec<String>,
}

fn parse_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim().trim_end_matches('\r').to_string())
        .filter(|l| !l.is_empty() && l != "[FAIL]")
        .collect()
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    let starts_alnum = needle
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric());
    let ends_alnum = needle
        .chars()
        .last()
        .is_some_and(|c| c.is_alphanumeric());
    for (idx, _) in haystack.match_indices(needle) {
        let before_ok = !starts_alnum
            || haystack[..idx]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = !ends_alnum
            || haystack[idx + needle.len()..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

impl Wordlists {
    pub fn embedded() -> Self {
        Self::from_parts(
            parse_lines(EMB_LOGIN),
            parse_lines(EMB_PASS),
            parse_lines(EMB_FTP_LOGIN),
            parse_lines(EMB_FTP_PASS),
            parse_lines(EMB_WF_LOGIN),
            parse_lines(EMB_WF_PASS),
            parse_lines(EMB_SSH),
            parse_lines(EMB_NEGATIVES),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        login: Vec<String>,
        pass: Vec<String>,
        ftp_login: Vec<String>,
        ftp_pass: Vec<String>,
        wf_login: Vec<String>,
        wf_pass: Vec<String>,
        ssh: Vec<String>,
        negatives: Vec<String>,
    ) -> Self {
        let negatives_lower = negatives.iter().map(|s| s.to_lowercase()).collect();
        Self {
            login,
            pass,
            ftp_login,
            ftp_pass,
            wf_login,
            wf_pass,
            ssh,
            negatives,
            negatives_lower,
        }
    }

    /// Builds custom wordlists (used by tests and embedders).
    #[allow(clippy::too_many_arguments)]
    pub fn from_lists(
        login: Vec<String>,
        pass: Vec<String>,
        ftp_login: Vec<String>,
        ftp_pass: Vec<String>,
        wf_login: Vec<String>,
        wf_pass: Vec<String>,
        ssh: Vec<String>,
        negatives: Vec<String>,
    ) -> Self {
        Self::from_parts(login, pass, ftp_login, ftp_pass, wf_login, wf_pass, ssh, negatives)
    }

    /// Loads embedded lists and overrides them with files found in
    /// `<data_dir>/pwd_lists/`. A missing or unreadable override is ignored.
    pub fn load(data_dir: &Path) -> Self {
        let dir = data_dir.join("pwd_lists");
        let override_list = |file: &str, embedded: &str| -> Vec<String> {
            let path = dir.join(file);
            match std::fs::read_to_string(path) {
                Ok(text) => parse_lines(&text),
                Err(_) => parse_lines(embedded),
            }
        };
        Self::from_parts(
            override_list("login.txt", EMB_LOGIN),
            override_list("pass.txt", EMB_PASS),
            override_list("ftplogin.txt", EMB_FTP_LOGIN),
            override_list("ftppass.txt", EMB_FTP_PASS),
            override_list("wflogin.txt", EMB_WF_LOGIN),
            override_list("wfpass.txt", EMB_WF_PASS),
            override_list("sshpass.txt", EMB_SSH),
            override_list("negatives.txt", EMB_NEGATIVES),
        )
    }

    /// Case-insensitive substring test against the negative response list.
    pub fn is_negative(&self, text: &str) -> bool {
        if self.negatives_lower.is_empty() || text.is_empty() {
            return false;
        }
        let haystack = text.to_lowercase();
        self.negatives_lower
            .iter()
            .any(|needle| !needle.is_empty() && haystack.contains(needle))
    }

    /// Finds the first negative entry that matches, for debug logging.
    pub fn negative_match<'a>(&'a self, text: &str) -> Option<&'a str> {
        if self.negatives.is_empty() || text.is_empty() {
            return None;
        }
        let haystack = text.to_lowercase();
        self.negatives
            .iter()
            .zip(self.negatives_lower.iter())
            .find(|(_, lower)| !lower.is_empty() && haystack.contains(lower.as_str()))
            .map(|(orig, _)| orig.as_str())
    }

    /// Stricter negative matching for titles: ignores generic entries shorter
    /// than five characters and requires alphanumeric needles to start/end on
    /// word boundaries (so "sport" does not match "support" and "shop" does
    /// not hide "OWASP Juice Shop").
    pub fn negative_match_strict<'a>(&'a self, text: &str) -> Option<&'a str> {
        if self.negatives.is_empty() || text.is_empty() {
            return None;
        }
        let haystack = text.to_lowercase();
        self.negatives
            .iter()
            .zip(self.negatives_lower.iter())
            .find(|(_, lower)| {
                lower.chars().count() >= 5 && contains_word_bounded(&haystack, lower)
            })
            .map(|(orig, _)| orig.as_str())
    }

    /// Entry count for one UI wordlist slot (see `WORDLIST_KINDS`).
    pub fn count_kind(&self, slot: usize) -> usize {
        match slot {
            0 => self.login.len(),
            1 => self.pass.len(),
            2 => self.ftp_login.len(),
            3 => self.ftp_pass.len(),
            4 => self.wf_login.len(),
            5 => self.wf_pass.len(),
            6 => self.ssh.len(),
            _ => 0,
        }
    }

    pub fn ssh_credentials(&self) -> Vec<(String, String)> {
        self.ssh
            .iter()
            .filter_map(|line| line.split_once(':').map(|(u, p)| (u.to_string(), p.to_string())))
            .collect()
    }

    pub fn negatives_text(&self) -> String {
        self.negatives.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_lists_have_expected_entries() {
        let w = Wordlists::embedded();
        assert_eq!(w.login.len(), 35);
        assert_eq!(w.pass.len(), 53);
        assert_eq!(w.ftp_login.len(), 5);
        assert_eq!(w.wf_login.len(), 2);
        assert_eq!(w.wf_pass.len(), 9);
        assert_eq!(w.ssh_credentials().len(), 30);
        assert!(w.negatives.len() > 700);
        assert_eq!(w.ssh_credentials()[0].0, "hw230f8034t");
    }

    #[test]
    fn negative_filter_is_case_insensitive() {
        let w = Wordlists::embedded();
        assert!(w.is_negative("Sorry, There Are Already ..."));
        assert!(w.is_negative("hello. goodbye."));
        assert!(!w.is_negative("Welcome to the administration panel"));
        assert_eq!(
            w.negative_match("blah DrayTek blah"),
            Some("DrayTek")
        );
    }

    #[test]
    fn strict_negative_filter_avoids_generic_words() {
        let w = Wordlists::embedded();
        assert!(w.negative_match_strict("OWASP Juice Shop").is_none());
        assert!(w.negative_match_strict("Firing Range").is_none());
        assert!(w.negative_match_strict("Test.Rebex.Net - services for testing network communication").is_none());
        assert!(w.negative_match_strict("support product privacy").is_none());
        assert_eq!(w.negative_match_strict("Router DrayTek login"), Some("DrayTek"));
        assert!(w.negative_match_strict("HTTP 404 Not Found").is_some());
    }

    #[test]
    fn override_from_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let lists = dir.path().join("pwd_lists");
        std::fs::create_dir_all(&lists).unwrap();
        std::fs::write(lists.join("login.txt"), "alice\nbob\n").unwrap();
        std::fs::write(lists.join("negatives.txt"), "FooBar\n").unwrap();
        let w = Wordlists::load(dir.path());
        assert_eq!(w.login, vec!["alice", "bob"]);
        assert!(w.is_negative("xxfoobarxx"));
        // Other lists stay embedded.
        assert_eq!(w.pass.len(), 53);
    }
}
