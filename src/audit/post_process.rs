// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)

//! Post-processing rules for OpenSSH GEX fallback notes and Terrapin (CVE-2023-48795).

use crate::algorithms::db::{AlgCategory, AlgorithmDb};
use crate::protocol::banner::Banner;
use crate::protocol::kex::Ssh2Kex;

const TERRAPIN_WARNING: &str =
    "vulnerable to the Terrapin attack (CVE-2023-48795), allowing message prefix truncation";

const OPENSSH_GEX_BUG_NOTE: &str = "A bug in OpenSSH causes it to fall back to a 2048-bit modulus regardless of server configuration (https://bugzilla.mindrot.org/show_bug.cgi?id=2793)";

/// Result of post-processing a target's KEX algorithms and database annotations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostProcessResult {
    /// Algorithms suppressed from recommendations.
    pub suppress_list: Vec<String>,
    /// Additional informational notes appended to `# additional info` and JSON `additional_notes`.
    pub additional_notes: Vec<String>,
}

fn is_chacha_cipher(cipher: &str) -> bool {
    cipher.starts_with("chacha20-poly1305")
}

fn is_cbc_cipher(cipher: &str) -> bool {
    cipher.ends_with("-cbc")
        || cipher.ends_with("-cbc@openssh.org")
        || cipher.ends_with("-cbc@ssh.com")
        || cipher == "rijndael-cbc@lysator.liu.se"
}

fn is_etm_mac(mac: &str) -> bool {
    mac.ends_with("-etm@openssh.com")
}

/// Applies upstream `post_process_findings` rules against an isolated per-audit [`AlgorithmDb`].
pub fn post_process_findings(
    db: &mut AlgorithmDb,
    banner: Option<&Banner>,
    kex: Option<&Ssh2Kex>,
    client_audit: bool,
) -> PostProcessResult {
    let mut suppress_list: Vec<String> = Vec::new();
    let mut algs_to_note: Vec<String> = Vec::new();
    let mut additional_notes: Vec<String> = Vec::new();

    // OpenSSH 2048-bit GEX fallback bug (#2793).
    if let Some(k) = kex {
        let is_openssh_banner = banner
            .and_then(|b| b.software.as_deref())
            .is_some_and(|sw| sw.contains("OpenSSH"));
        if is_openssh_banner
            && k.kex_algorithms
                .iter()
                .any(|a| a == "diffie-hellman-group-exchange-sha256")
            && k.dh_modulus_sizes()
                .get("diffie-hellman-group-exchange-sha256")
                == Some(&2048)
        {
            db.push_info(
                AlgCategory::Kex,
                "diffie-hellman-group-exchange-sha256",
                OPENSSH_GEX_BUG_NOTE,
            );
            suppress_list.push("diffie-hellman-group-exchange-sha256".to_owned());
        }
    }

    // Strict KEX marker check for Terrapin (CVE-2023-48795).
    let kex_strict_marker = kex.is_some_and(|k| {
        let marker = if client_audit {
            "kex-strict-c-v00@openssh.com"
        } else {
            "kex-strict-s-v00@openssh.com"
        };
        k.kex_algorithms.iter().any(|a| a == marker)
    });

    let ciphers_supported: &[String] = kex.map_or(&[], |k| {
        if client_audit {
            &k.client.encryption
        } else {
            &k.server.encryption
        }
    });
    let macs_supported: &[String] = kex.map_or(&[], |k| {
        if client_audit {
            &k.client.mac
        } else {
            &k.server.mac
        }
    });

    let chacha_enabled: Vec<String> = ciphers_supported
        .iter()
        .filter(|c| is_chacha_cipher(c))
        .cloned()
        .collect();
    let cbc_enabled: Vec<String> = ciphers_supported
        .iter()
        .filter(|c| is_cbc_cipher(c))
        .cloned()
        .collect();
    let etm_enabled: Vec<String> = macs_supported
        .iter()
        .filter(|m| is_etm_mac(m))
        .cloned()
        .collect();

    for chacha in &chacha_enabled {
        if kex_strict_marker {
            algs_to_note.push(chacha.clone());
        } else {
            db.push_warn(AlgCategory::Enc, chacha, TERRAPIN_WARNING);
        }
    }

    if !cbc_enabled.is_empty() && !etm_enabled.is_empty() {
        for cipher in &cbc_enabled {
            if kex_strict_marker {
                algs_to_note.push(cipher.clone());
            } else {
                db.push_warn(AlgCategory::Enc, cipher, TERRAPIN_WARNING);
            }
        }
        for mac in &etm_enabled {
            if kex_strict_marker {
                algs_to_note.push(mac.clone());
            } else {
                db.push_warn(AlgCategory::Mac, mac, TERRAPIN_WARNING);
            }
        }
    }

    if !algs_to_note.is_empty() {
        additional_notes.push(format!(
            "Be aware that, while this target properly supports the strict key exchange method (via the kex-strict-?-v00@openssh.com marker) needed to protect against the Terrapin vulnerability (CVE-2023-48795), all peers must also support this feature as well, otherwise the vulnerability will still be present.  The following algorithms would allow an unpatched peer to create vulnerable SSH channels with this target: {}.  If any CBC ciphers are in this list, you may remove them while leaving the *-etm@openssh.com MACs in place; these MACs are fine while paired with non-CBC cipher types.",
            algs_to_note.join(", ")
        ));
    }

    // Suppress disabled chacha, CBC, and ETM algorithms from "append" recommendations.
    for rec in db.iter(AlgCategory::Enc) {
        if is_chacha_cipher(&rec.name) && !chacha_enabled.iter().any(|c| c == &rec.name) {
            suppress_list.push(rec.name.clone());
        }
    }
    for rec in db.iter(AlgCategory::Enc) {
        if is_cbc_cipher(&rec.name) && !cbc_enabled.iter().any(|c| c == &rec.name) {
            suppress_list.push(rec.name.clone());
        }
    }
    for rec in db.iter(AlgCategory::Mac) {
        if is_etm_mac(&rec.name) && !etm_enabled.iter().any(|m| m == &rec.name) {
            suppress_list.push(rec.name.clone());
        }
    }

    PostProcessResult {
        suppress_list,
        additional_notes,
    }
}
