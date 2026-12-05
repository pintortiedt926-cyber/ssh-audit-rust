// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! SSH protocol identification string (banner) parsing matching RFC 4253 and upstream `Banner`.

use std::fmt;
use std::sync::OnceLock;

use regex::Regex;

/// Returns `true` if every character in `s` is printable ASCII (`0x20..=0x7e`).
#[must_use]
pub fn is_print_ascii(s: &str) -> bool {
    s.chars().all(|c| {
        let code = u32::from(c);
        (32..=126).contains(&code)
    })
}

/// Replaces any non-printable-ASCII Unicode scalar with `'?'`, matching upstream `Utils.to_print_ascii`.
#[must_use]
pub fn to_print_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let code = u32::from(c);
        if (32..=126).contains(&code) {
            out.push(c);
        } else {
            out.push('?');
        }
    }
    out
}

/// Parsed SSH protocol identification banner (`SSH-protoversion-softwareversion comments`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub protocol: (u32, u32),
    pub software: Option<String>,
    pub comments: Option<String>,
    pub valid_ascii: bool,
}

fn rx_banner() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"^(SSH-\d\.\s*?\d+(?:-SSH-\d\.\s*?\d+)*)(-\s*([^\s]*)(?:\s+(.*))?)?$").ok()
    })
    .as_ref()
}

fn rx_protocol() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"SSH-(\d)\.\s*?(\d+)").ok())
        .as_ref()
}

fn rx_whitespace() -> Option<&'static Regex> {
    static CELL: OnceLock<Option<Regex>> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"\s+").ok()).as_ref()
}

impl Banner {
    /// Parses a single SSH identification line (with trailing `\r`/`\n` already removed).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let valid_ascii = is_print_ascii(raw);
        let ascii_banner = to_print_ascii(raw);
        let caps = rx_banner()?.captures(&ascii_banner)?;
        let proto_section = caps.get(1)?.as_str();

        // Upstream selects min(re.findall(RX_PROTOCOL, group(1))) on string tuples.
        let mut best: Option<(&str, &str)> = None;
        for pcap in rx_protocol()?.captures_iter(proto_section) {
            let maj = pcap.get(1)?.as_str();
            let min = pcap.get(2)?.as_str();
            match best {
                None => best = Some((maj, min)),
                Some(prev) if (maj, min) < prev => best = Some((maj, min)),
                _ => {}
            }
        }
        let (maj_s, min_s) = best?;
        let maj = maj_s.parse::<u32>().ok()?;
        let min = min_s.parse::<u32>().ok()?;

        let grp2 = caps.get(2).map_or("", |m| m.as_str());
        let grp3 = caps.get(3).map_or("", |m| m.as_str()).trim();
        let software = if !grp3.is_empty() {
            Some(grp3.to_owned())
        } else if grp2.starts_with('-') {
            Some(String::new())
        } else {
            None
        };

        let grp4 = caps.get(4).map_or("", |m| m.as_str()).trim();
        let comments = if grp4.is_empty() {
            None
        } else {
            let collapsed = rx_whitespace()?.replace_all(grp4, " ").into_owned();
            Some(collapsed)
        };

        Some(Self {
            protocol: (maj, min),
            software,
            comments,
            valid_ascii,
        })
    }

    /// Formats the protocol tuple as `"major.minor"`.
    #[must_use]
    pub fn protocol_string(&self) -> String {
        format!("{}.{}", self.protocol.0, self.protocol.1)
    }

    /// Returns an upstream-style `<Banner(...)>` representation.
    #[must_use]
    pub fn repr_string(&self) -> String {
        let mut r = format!("protocol={}.{}", self.protocol.0, self.protocol.1);
        if let Some(ref sw) = self.software {
            r.push_str(&format!(", software={sw}"));
        }
        if let Some(ref c) = self.comments {
            if !c.is_empty() {
                r.push_str(&format!(", comments={c}"));
            }
        }
        format!("<Banner({r})>")
    }
}

impl fmt::Display for Banner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SSH-{}.{}", self.protocol.0, self.protocol.1)?;
        if let Some(ref sw) = self.software {
            write!(f, "-{sw}")?;
        }
        if let Some(ref c) = self.comments {
            if !c.is_empty() {
                write!(f, " {c}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_and_invalid_banners() {
        let b = Banner::parse("SSH-2.0-OpenSSH_7.3").unwrap();
        assert_eq!(b.protocol, (2, 0));
        assert_eq!(b.software.as_deref(), Some("OpenSSH_7.3"));
        assert_eq!(b.comments, None);
        assert!(b.valid_ascii);
        assert_eq!(b.to_string(), "SSH-2.0-OpenSSH_7.3");

        let b = Banner::parse("SSH-1.99-Sun_SSH_1.1.3").unwrap();
        assert_eq!(b.protocol, (1, 99));
        assert_eq!(b.to_string(), "SSH-1.99-Sun_SSH_1.1.3");

        assert!(Banner::parse("Something").is_none());
        assert!(Banner::parse("SSH-XXX-OpenSSH_7.3").is_none());
    }

    #[test]
    fn whitespace_and_empty_software() {
        assert_eq!(
            Banner::parse("SSH-2.0-  OpenSSH_4.3p2  ")
                .unwrap()
                .to_string(),
            "SSH-2.0-OpenSSH_4.3p2"
        );
        assert_eq!(
            Banner::parse("SSH-2.0-  OpenSSH_4.3p2 Debian-9etch3   on   i686-pc-linux-gnu  ")
                .unwrap()
                .to_string(),
            "SSH-2.0-OpenSSH_4.3p2 Debian-9etch3 on i686-pc-linux-gnu"
        );

        let b = Banner::parse("SSH-2.0").unwrap();
        assert_eq!(b.software, None);
        assert_eq!(b.to_string(), "SSH-2.0");

        let b = Banner::parse("SSH-2.0-").unwrap();
        assert_eq!(b.software.as_deref(), Some(""));
        assert_eq!(b.to_string(), "SSH-2.0-");
    }

    #[test]
    fn multiple_protocols_and_non_ascii() {
        assert_eq!(
            Banner::parse("SSH-2.0-SSH-1.99-OpenSSH_4.2p1 SSH Secure Shell (non-commercial)")
                .unwrap()
                .to_string(),
            "SSH-1.99-OpenSSH_4.2p1 SSH Secure Shell (non-commercial)"
        );
        let b = Banner::parse("SSH-2.0-ssh-audit-test\u{00fc}").unwrap();
        assert!(!b.valid_ascii);
        assert_eq!(b.to_string(), "SSH-2.0-ssh-audit-test?");
    }

    #[test]
    fn overflow_minor_version_returns_none() {
        assert!(Banner::parse("SSH-2.9999999999999999999999999-OpenSSH_9.0").is_none());
    }
}
