// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! SSH software/product identification and version comparison matching upstream `Software`.

use std::cmp::Ordering;
use std::fmt;
use std::sync::OnceLock;

use regex::Regex;

use crate::protocol::banner::Banner;

/// Known SSH implementation names matching upstream `Product`.
pub mod product {
    pub const OPENSSH: &str = "OpenSSH";
    pub const DROPBEAR_SSH: &str = "Dropbear SSH";
    pub const LIBSSH: &str = "libssh";
    pub const TINYSSH: &str = "TinySSH";
    pub const PUTTY: &str = "PuTTY";
}

/// Identified SSH server or client software and optional OS metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Software {
    pub vendor: Option<String>,
    pub product: String,
    pub version: String,
    pub patch: Option<String>,
    pub os: Option<String>,
}

fn compile_once(cell: &'static OnceLock<Option<Regex>>, pattern: &str) -> Option<&'static Regex> {
    cell.get_or_init(|| Regex::new(pattern).ok()).as_ref()
}

fn fix_patch(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches(['-', '_', '.']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn fix_date(d: Option<&str>) -> Option<String> {
    let s = d?;
    if s.len() == 8 && s.is_ascii() {
        Some(format!("{}-{}-{}", &s[..4], &s[4..6], &s[6..8]))
    } else {
        None
    }
}

fn extract_os_version(comments: Option<&str>) -> Option<String> {
    let c = comments?;
    static RX_NETBSD: OnceLock<Option<Regex>> = OnceLock::new();
    static RX_FREEBSD1: OnceLock<Option<Regex>> = OnceLock::new();
    static RX_FREEBSD2: OnceLock<Option<Regex>> = OnceLock::new();
    static RX_WIN_RA: OnceLock<Option<Regex>> = OnceLock::new();
    static RX_WIN_DA: OnceLock<Option<Regex>> = OnceLock::new();
    static RX_WIN_RSM: OnceLock<Option<Regex>> = OnceLock::new();

    if let Some(caps) = compile_once(
        &RX_NETBSD,
        r"^NetBSD(?:_Secure_Shell)?(?:[\s-]+(\d{8})(.*))?$",
    )?
    .captures(c)
    {
        return Some(match fix_date(caps.get(1).map(|m| m.as_str())) {
            None => "NetBSD".to_owned(),
            Some(d) => format!("NetBSD ({d})"),
        });
    }

    let fb_caps = compile_once(
        &RX_FREEBSD1,
        r"^FreeBSD(?:\slocalisations)?[\s-]+(\d{8})(.*)$",
    )?
    .captures(c)
    .or_else(|| {
        compile_once(&RX_FREEBSD2, r"^[^@]+@FreeBSD\.org[\s-]+(\d{8})(.*)$")
            .and_then(|rx| rx.captures(c))
    });
    if let Some(caps) = fb_caps {
        return Some(match fix_date(caps.get(1).map(|m| m.as_str())) {
            None => "FreeBSD".to_owned(),
            Some(d) => format!("FreeBSD ({d})"),
        });
    }

    let win_patterns: [(&'static OnceLock<Option<Regex>>, &str, &str); 3] = [
        (
            &RX_WIN_RA,
            "RemotelyAnywhere",
            r"^in RemotelyAnywhere ([\d.]+\d)$",
        ),
        (
            &RX_WIN_DA,
            "DesktopAuthority",
            r"^in DesktopAuthority ([\d.]+\d)$",
        ),
        (
            &RX_WIN_RSM,
            "RemoteSupportManager",
            r"^in RemoteSupportManager ([\d.]+\d)$",
        ),
    ];
    for (cell, name, pat) in win_patterns {
        if let Some(caps) = compile_once(cell, pat)?.captures(c) {
            if let Some(ver) = caps.get(1) {
                return Some(format!("Microsoft Windows ({name} {})", ver.as_str()));
            }
        }
    }

    for generic in ["NetBSD", "FreeBSD"] {
        if c.starts_with(generic) || c.endswith_compat(generic) {
            return Some(generic.to_owned());
        }
    }

    None
}

trait StrCompat {
    fn endswith_compat(&self, suffix: &str) -> bool;
}

impl StrCompat for str {
    fn endswith_compat(&self, suffix: &str) -> bool {
        self.ends_with(suffix)
    }
}

impl Software {
    /// Creates a new `Software` record.
    #[must_use]
    pub fn new(
        vendor: Option<String>,
        product: impl Into<String>,
        version: impl Into<String>,
        patch: Option<String>,
        os: Option<String>,
    ) -> Self {
        Self {
            vendor,
            product: product.into(),
            version: version.into(),
            patch,
            os,
        }
    }

    /// Parses software information from a parsed SSH [`Banner`].
    #[must_use]
    pub fn parse(banner: &Banner) -> Option<Self> {
        let software = banner.software.as_deref()?;
        static RX_DROPBEAR: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_OPENSSH: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_LIBSSH_DASH: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_LIBSSH_UNDER: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_ROMSSHELL: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_MPSSH: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_CISCO: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_TINYSSH: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_PUTTY: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_LANCOM: OnceLock<Option<Regex>> = OnceLock::new();

        if let Some(caps) =
            compile_once(&RX_DROPBEAR, r"^dropbear_([\d.]+\d+)(.*)")?.captures(software)
        {
            return Some(Self::new(
                None,
                product::DROPBEAR_SSH,
                caps.get(1)?.as_str(),
                fix_patch(caps.get(2).map_or("", |m| m.as_str())),
                None,
            ));
        }

        if let Some(caps) =
            compile_once(&RX_OPENSSH, r"^OpenSSH[_.\-]+([\d.]+\d+)(.*)")?.captures(software)
        {
            return Some(Self::new(
                None,
                product::OPENSSH,
                caps.get(1)?.as_str(),
                fix_patch(caps.get(2).map_or("", |m| m.as_str())),
                extract_os_version(banner.comments.as_deref()),
            ));
        }

        if let Some(caps) =
            compile_once(&RX_LIBSSH_DASH, r"^libssh-([\d.]+\d+)(.*)")?.captures(software)
        {
            return Some(Self::new(
                None,
                product::LIBSSH,
                caps.get(1)?.as_str(),
                fix_patch(caps.get(2).map_or("", |m| m.as_str())),
                extract_os_version(banner.comments.as_deref()),
            ));
        }

        if let Some(caps) =
            compile_once(&RX_LIBSSH_UNDER, r"^libssh_([\d.]+\d+)(.*)")?.captures(software)
        {
            return Some(Self::new(
                None,
                product::LIBSSH,
                caps.get(1)?.as_str(),
                fix_patch(caps.get(2).map_or("", |m| m.as_str())),
                extract_os_version(banner.comments.as_deref()),
            ));
        }

        if let Some(caps) =
            compile_once(&RX_ROMSSHELL, r"^RomSShell_([\d.]+\d+)(.*)")?.captures(software)
        {
            return Some(Self::new(
                Some("Allegro Software".to_owned()),
                "RomSShell",
                caps.get(1)?.as_str(),
                fix_patch(caps.get(2).map_or("", |m| m.as_str())),
                None,
            ));
        }

        if let Some(caps) = compile_once(&RX_MPSSH, r"^mpSSH_([\d.]+\d+)")?.captures(software) {
            return Some(Self::new(
                Some("HP".to_owned()),
                "iLO (Integrated Lights-Out) sshd",
                caps.get(1)?.as_str(),
                None,
                None,
            ));
        }

        if let Some(caps) = compile_once(&RX_CISCO, r"^Cisco-([\d.]+\d+)")?.captures(software) {
            return Some(Self::new(
                Some("Cisco".to_owned()),
                "IOS/PIX sshd",
                caps.get(1)?.as_str(),
                None,
                None,
            ));
        }

        if let Some(caps) = compile_once(&RX_TINYSSH, r"^tinyssh_(.*)")?.captures(software) {
            return Some(Self::new(
                None,
                product::TINYSSH,
                caps.get(1)?.as_str(),
                None,
                None,
            ));
        }

        if let Some(caps) = compile_once(&RX_PUTTY, r"^PuTTY_Release_(.*)")?.captures(software) {
            return Some(Self::new(
                None,
                product::PUTTY,
                caps.get(1)?.as_str(),
                None,
                None,
            ));
        }

        if let Some(caps) = compile_once(&RX_LANCOM, r"^lancom(.*)")?.captures(software) {
            return Some(Self::new(
                Some("LANcom".to_owned()),
                "LCOS sshd",
                caps.get(1)?.as_str(),
                None,
                None,
            ));
        }

        None
    }

    /// Compares this software's version with another version string using upstream semantics.
    ///
    /// Matches upstream `Software.compare_version`:
    /// - `None` compares less than `self` (`Ordering::Greater`).
    /// - Numeric two-part versions (e.g. `9.6` vs `10.4`) are compared as finite floats so `9.6 < 10.4`.
    /// - Multi-dot versions (e.g. `3.7.1`) fall back to lexicographic comparison matching upstream.
    /// - Dropbear `testN` patchlevels sort before release versions.
    /// - OpenSSH OpenBSD (`""`) and portable `p1` versions compare equal.
    #[must_use]
    pub fn compare_version(&self, other: Option<&str>) -> Ordering {
        let Some(other_str) = other else {
            return Ordering::Greater;
        };

        static RX_VER: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_DB_TEST: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_OSSH_P: OnceLock<Option<Regex>> = OnceLock::new();

        let (oversion, mut opatch) = if let Some(caps) =
            compile_once(&RX_VER, r"^([\d.]+\d+)(.*)$").and_then(|r| r.captures(other_str))
        {
            (
                caps.get(1).map_or(other_str, |m| m.as_str()).to_owned(),
                caps.get(2).map_or("", |m| m.as_str()).trim().to_owned(),
            )
        } else {
            (other_str.to_owned(), String::new())
        };

        let self_float = self.version.parse::<f64>().ok().filter(|v| v.is_finite());
        let other_float = oversion.parse::<f64>().ok().filter(|v| v.is_finite());

        match (self_float, other_float) {
            (Some(sf), Some(of)) => {
                if sf < of {
                    return Ordering::Less;
                }
                if sf > of {
                    return Ordering::Greater;
                }
            }
            _ => match self.version.cmp(&oversion) {
                Ordering::Equal => {}
                non_eq => return non_eq,
            },
        }

        let mut spatch = self.patch.clone().unwrap_or_default();
        if self.product == product::DROPBEAR_SSH {
            if let Some(rx) = compile_once(&RX_DB_TEST, r"^test\d.*$") {
                if !rx.is_match(&opatch) {
                    opatch = format!("z{opatch}");
                }
                if !rx.is_match(&spatch) {
                    spatch = format!("z{spatch}");
                }
            }
        } else if self.product == product::OPENSSH {
            if let Some(rx) = compile_once(&RX_OSSH_P, r"^p(\d).*") {
                let mx1 = rx
                    .captures(&opatch)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_owned());
                let mx2 = rx
                    .captures(&spatch)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_owned());
                if !(mx1.is_some() && mx2.is_some()) {
                    if let Some(d) = mx1 {
                        opatch = d;
                    }
                    if let Some(d) = mx2 {
                        spatch = d;
                    }
                }
                if (spatch.is_empty() && opatch == "1") || (spatch == "1" && opatch.is_empty()) {
                    return Ordering::Equal;
                }
            }
        }

        spatch.cmp(&opatch)
    }

    /// Compares this software's version against another [`Software`] instance.
    #[must_use]
    pub fn compare_software(&self, other: &Self) -> Ordering {
        let combined = format!("{}{}", other.version, other.patch.as_deref().unwrap_or(""));
        self.compare_version(Some(&combined))
    }

    /// Returns `true` if `vfrom <= self <= vtill` (empty bounds are unconstrained).
    #[must_use]
    pub fn between_versions(&self, vfrom: &str, vtill: &str) -> bool {
        if !vfrom.is_empty() && self.compare_version(Some(vfrom)) == Ordering::Less {
            return false;
        }
        if !vtill.is_empty() && self.compare_version(Some(vtill)) == Ordering::Greater {
            return false;
        }
        true
    }

    /// Formats the software string; when `full` is `false`, omits patch and OS suffix.
    #[must_use]
    pub fn display(&self, full: bool) -> String {
        static RX_OSSH_DISP: OnceLock<Option<Regex>> = OnceLock::new();
        let mut r = match self.vendor.as_deref() {
            Some(v) if !v.is_empty() => format!("{v} "),
            _ => String::new(),
        };
        r.push_str(&self.product);
        if !self.version.is_empty() {
            r.push_str(&format!(" {}", self.version));
        }
        if full {
            let mut patch = self.patch.clone().unwrap_or_default();
            if self.product == product::OPENSSH {
                if let Some(caps) =
                    compile_once(&RX_OSSH_DISP, r"^(p\d)(.*)$").and_then(|rx| rx.captures(&patch))
                {
                    let p_part = caps.get(1).map_or("", |m| m.as_str()).to_owned();
                    let rest = caps.get(2).map_or("", |m| m.as_str()).trim().to_owned();
                    r.push_str(&p_part);
                    patch = rest;
                }
            }
            if !patch.is_empty() {
                r.push_str(&format!(" ({patch})"));
            }
            if let Some(ref os) = self.os {
                if !os.is_empty() {
                    r.push_str(&format!(" running on {os}"));
                }
            }
        }
        r
    }
}

impl fmt::Display for Software {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display(true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Option<Software> {
        Software::parse(&Banner::parse(raw)?)
    }

    #[test]
    fn parses_known_products_and_os() {
        assert_eq!(
            parse("SSH-2.0-OpenSSH_7.2p1").unwrap().display(true),
            "OpenSSH 7.2p1"
        );
        assert_eq!(
            parse("SSH-2.0-OpenSSH_7.2p1").unwrap().display(false),
            "OpenSSH 7.2"
        );
        assert_eq!(
            parse("SSH-2.0-OpenSSH_7.2-hpn14v5").unwrap().to_string(),
            "OpenSSH 7.2 (hpn14v5)"
        );
        assert_eq!(
            parse("SSH-2.0-dropbear_0.44test4").unwrap().to_string(),
            "Dropbear SSH 0.44 (test4)"
        );
        assert_eq!(
            parse("SSH-2.0-libssh_0.10.6").unwrap().to_string(),
            "libssh 0.10.6"
        );
        assert_eq!(
            parse("SSH-2.0-RomSShell_5.40").unwrap().to_string(),
            "Allegro Software RomSShell 5.40"
        );
        assert_eq!(
            parse("SSH-2.0-mpSSH_0.2.1").unwrap().to_string(),
            "HP iLO (Integrated Lights-Out) sshd 0.2.1"
        );
        assert_eq!(
            parse("SSH-1.5-Cisco-1.25").unwrap().to_string(),
            "Cisco IOS/PIX sshd 1.25"
        );
        assert_eq!(
            parse("SSH-2.0-tinyssh_20190101").unwrap().to_string(),
            "TinySSH 20190101"
        );
        assert_eq!(
            parse("SSH-2.0-PuTTY_Release_0.81").unwrap().to_string(),
            "PuTTY 0.81"
        );
        assert_eq!(
            parse("SSH-2.0-lancom_10.80").unwrap().to_string(),
            "LANcom LCOS sshd _10.80"
        );
        assert_eq!(
            parse("SSH-1.99-OpenSSH_2.5.1 NetBSD_Secure_Shell-20010614")
                .unwrap()
                .to_string(),
            "OpenSSH 2.5.1 running on NetBSD (2001-06-14)"
        );
        assert_eq!(
            parse("SSH-2.0-OpenSSH_7.2 FreeBSD-20160310")
                .unwrap()
                .to_string(),
            "OpenSSH 7.2 running on FreeBSD (2016-03-10)"
        );
        assert_eq!(
            parse("SSH-2.0-OpenSSH_3.7.1 in RemotelyAnywhere 5.21.422")
                .unwrap()
                .to_string(),
            "OpenSSH 3.7.1 running on Microsoft Windows (RemotelyAnywhere 5.21.422)"
        );
        assert!(parse("SSH-2.0-BetaMegaServer 0.0.1").is_none());
    }

    #[test]
    fn compares_versions_including_openssh_10() {
        let s96 = parse("SSH-2.0-OpenSSH_9.6p1").unwrap();
        assert_eq!(s96.compare_version(Some("10.4")), Ordering::Less);
        let s104 = parse("SSH-2.0-OpenSSH_10.4p1").unwrap();
        assert_eq!(s104.compare_version(Some("9.6")), Ordering::Greater);

        let s_openbsd = parse("SSH-2.0-OpenSSH_2.1.1").unwrap();
        assert_eq!(s_openbsd.compare_version(Some("2.1.1p1")), Ordering::Equal);
        assert_ne!(s_openbsd.compare_version(Some("2.1.1p2")), Ordering::Equal);

        let db_rel = parse("SSH-2.0-dropbear_0.44").unwrap();
        let db_test = parse("SSH-2.0-dropbear_0.44test3").unwrap();
        assert_eq!(db_rel.compare_software(&db_test), Ordering::Greater);
        assert_eq!(db_test.compare_software(&db_rel), Ordering::Less);
        assert!(db_rel.between_versions("0.44test4", "0.45"));
    }
}
