// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Parsing of compact algorithm introduction/removal version descriptors (`7.4,d2018.76,l10.6.0`).

use crate::protocol::software::product;

/// Decodes a single upstream version descriptor into `(product, version, is_client_only)`.
#[must_use]
pub fn get_ssh_version(version_desc: &str) -> (&'static str, &str, bool) {
    let (desc, is_client) = match version_desc.strip_suffix('C') {
        Some(stripped) => (stripped, true),
        None => (version_desc, false),
    };
    if let Some(rest) = desc.strip_prefix('d') {
        (product::DROPBEAR_SSH, rest, is_client)
    } else if let Some(rest) = desc.strip_prefix("l1") {
        (product::LIBSSH, rest, is_client)
    } else {
        (product::OPENSSH, desc, is_client)
    }
}

/// Formats the `"available since ..."` note matching upstream `Algorithm.get_since_text`.
#[must_use]
pub fn get_since_text(versions: &[Option<String>]) -> Option<String> {
    let first = versions.first()?.as_deref()?;
    let mut parts = Vec::new();
    for token in first.split(',') {
        let (prod, ver, is_cli) = get_ssh_version(token);
        if ver.is_empty() || prod == product::LIBSSH {
            continue;
        }
        if is_cli {
            parts.push(format!("{prod} {ver} (client only)"));
        } else {
            parts.push(format!("{prod} {ver}"));
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(", ");
    let trimmed = joined.trim_end_matches([',', ' ']);
    Some(format!("available since {trimmed}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_version_descriptors() {
        assert_eq!(get_ssh_version("7.5"), ("OpenSSH", "7.5", false));
        assert_eq!(get_ssh_version("7.5C"), ("OpenSSH", "7.5", true));
        assert_eq!(
            get_ssh_version("d2016.74"),
            ("Dropbear SSH", "2016.74", false)
        );
        assert_eq!(get_ssh_version("l10.7.4"), ("libssh", "0.7.4", false));
        assert_eq!(get_ssh_version("").1, "");
    }

    #[test]
    fn formats_since_text() {
        assert_eq!(
            get_since_text(&[Some("7.5".to_owned())]).as_deref(),
            Some("available since OpenSSH 7.5")
        );
        assert_eq!(
            get_since_text(&[Some("7.5C".to_owned())]).as_deref(),
            Some("available since OpenSSH 7.5 (client only)")
        );
        assert_eq!(
            get_since_text(&[Some("7.5,d2016.73".to_owned())]).as_deref(),
            Some("available since OpenSSH 7.5, Dropbear SSH 2016.73")
        );
        assert_eq!(get_since_text(&[Some("l10.7.4".to_owned())]), None);
        assert_eq!(get_since_text(&[]), None);
    }
}
