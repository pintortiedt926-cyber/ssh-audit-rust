// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2020-2025 Joe Testa (jtesta@positronsecurity.com)

//! Policy comparison logic and human-readable mismatch formatting matching upstream `Policy.evaluate`.

use crate::policy::{Policy, PolicyEvaluation, PolicyMismatch};
use crate::protocol::kex::Ssh2Kex;

fn append_error(
    errors: &mut Vec<PolicyMismatch>,
    mismatched_field: &str,
    expected_required: Option<&[String]>,
    expected_optional: Option<&[String]>,
    actual: Vec<String>,
) {
    let req = expected_required.map_or_else(|| vec![String::new()], |s| s.to_vec());
    let opt = expected_optional.map_or_else(|| vec![String::new()], |s| s.to_vec());
    errors.push(PolicyMismatch {
        actual,
        expected_optional: opt,
        expected_required: req,
        mismatched_field: mismatched_field.to_owned(),
    });
}

fn normalize_error_field(field: &[String]) -> String {
    if field.len() == 1 {
        if let Ok(num) = field[0].parse::<i64>() {
            return num.to_string();
        }
        return field[0].clone();
    }
    field.join(", ")
}

/// Evaluates `banner_str` and optional `kex` against `policy`.
#[must_use]
pub fn evaluate_policy(
    policy: &Policy,
    banner_str: &str,
    kex: Option<&Ssh2Kex>,
) -> PolicyEvaluation {
    let mut passed = true;
    let mut errors: Vec<PolicyMismatch> = Vec::new();

    if let Some(ref expected_banner) = policy.banner {
        if banner_str != expected_banner {
            passed = false;
            append_error(
                &mut errors,
                "Banner",
                Some(std::slice::from_ref(expected_banner)),
                None,
                vec![banner_str.to_owned()],
            );
        }
    }

    if let Some(kex) = kex {
        if let Some(ref expected_comp) = policy.compressions {
            if &kex.server.compression != expected_comp {
                passed = false;
                append_error(
                    &mut errors,
                    "Compression",
                    Some(expected_comp),
                    None,
                    kex.server.compression.clone(),
                );
            }
        }

        let pruned_host_keys: Vec<String> = match policy.optional_host_keys.as_ref() {
            Some(opt) => kex
                .key_algorithms
                .iter()
                .filter(|x| !opt.contains(x))
                .cloned()
                .collect(),
            None => kex.key_algorithms.clone(),
        };

        if let Some(ref expected_hk) = policy.host_keys {
            if policy.allow_hostkey_subset_and_reordering {
                // Note: checks pruned_host_keys so declared optional host keys are also honored;
                // when optional_host_keys is None, pruned_host_keys == kex.key_algorithms (identical to upstream).
                let mismatch = pruned_host_keys.iter().any(|hk| !expected_hk.contains(hk));
                if mismatch {
                    passed = false;
                    append_error(
                        &mut errors,
                        "Host keys",
                        Some(expected_hk),
                        policy.optional_host_keys.as_deref(),
                        kex.key_algorithms.clone(),
                    );
                }
            } else if &pruned_host_keys != expected_hk {
                passed = false;
                append_error(
                    &mut errors,
                    "Host keys",
                    Some(expected_hk),
                    policy.optional_host_keys.as_deref(),
                    kex.key_algorithms.clone(),
                );
            }
        }

        if let Some(ref expected_hk_sizes) = policy.hostkey_sizes {
            let server_hk = kex.host_keys();
            // BTreeMap iterates in sorted key order matching upstream hostkey_types.sort().
            for (hk_type, expected) in expected_hk_sizes {
                if let Some(actual) = server_hk.get(hk_type) {
                    let size_bad = if policy.allow_larger_keys {
                        actual.hostkey_size < expected.hostkey_size
                    } else {
                        actual.hostkey_size != expected.hostkey_size
                    };
                    if size_bad {
                        passed = false;
                        append_error(
                            &mut errors,
                            &format!("Host key ({hk_type}) sizes"),
                            Some(&[expected.hostkey_size.to_string()]),
                            None,
                            vec![actual.hostkey_size.to_string()],
                        );
                    }

                    if !expected.ca_key_type.is_empty() && expected.ca_key_size > 0 {
                        if actual.ca_key_type != expected.ca_key_type {
                            passed = false;
                            append_error(
                                &mut errors,
                                "CA signature type",
                                Some(std::slice::from_ref(&expected.ca_key_type)),
                                None,
                                vec![actual.ca_key_type.clone()],
                            );
                        } else {
                            let ca_bad = if policy.allow_larger_keys {
                                actual.ca_key_size < expected.ca_key_size
                            } else {
                                actual.ca_key_size != expected.ca_key_size
                            };
                            if ca_bad {
                                passed = false;
                                append_error(
                                    &mut errors,
                                    &format!("CA signature size ({})", actual.ca_key_type),
                                    Some(&[expected.ca_key_size.to_string()]),
                                    None,
                                    vec![actual.ca_key_size.to_string()],
                                );
                            }
                        }
                    }
                }
            }
        }

        if let Some(ref expected_kex) = policy.kex {
            if policy.allow_algorithm_subset_and_reordering {
                if kex.kex_algorithms.iter().any(|k| !expected_kex.contains(k)) {
                    passed = false;
                    append_error(
                        &mut errors,
                        "Key exchanges",
                        Some(expected_kex),
                        None,
                        kex.kex_algorithms.clone(),
                    );
                }
                let missing_strict_s = expected_kex
                    .iter()
                    .any(|k| k == "kex-strict-s-v00@openssh.com")
                    && !kex
                        .kex_algorithms
                        .iter()
                        .any(|k| k == "kex-strict-s-v00@openssh.com");
                let missing_strict_c = expected_kex
                    .iter()
                    .any(|k| k == "kex-strict-c-v00@openssh.com")
                    && !kex
                        .kex_algorithms
                        .iter()
                        .any(|k| k == "kex-strict-c-v00@openssh.com");
                if missing_strict_s || missing_strict_c {
                    passed = false;
                    append_error(
                        &mut errors,
                        "Key exchanges",
                        Some(expected_kex),
                        None,
                        kex.kex_algorithms.clone(),
                    );
                }
            } else if &kex.kex_algorithms != expected_kex {
                passed = false;
                append_error(
                    &mut errors,
                    "Key exchanges",
                    Some(expected_kex),
                    None,
                    kex.kex_algorithms.clone(),
                );
            }
        }

        if let Some(ref expected_ciphers) = policy.ciphers {
            if policy.allow_algorithm_subset_and_reordering {
                if kex
                    .server
                    .encryption
                    .iter()
                    .any(|c| !expected_ciphers.contains(c))
                {
                    passed = false;
                    append_error(
                        &mut errors,
                        "Ciphers",
                        Some(expected_ciphers),
                        None,
                        kex.server.encryption.clone(),
                    );
                }
            } else if &kex.server.encryption != expected_ciphers {
                passed = false;
                append_error(
                    &mut errors,
                    "Ciphers",
                    Some(expected_ciphers),
                    None,
                    kex.server.encryption.clone(),
                );
            }
        }

        if let Some(ref expected_macs) = policy.macs {
            if policy.allow_algorithm_subset_and_reordering {
                if kex.server.mac.iter().any(|m| !expected_macs.contains(m)) {
                    passed = false;
                    append_error(
                        &mut errors,
                        "MACs",
                        Some(expected_macs),
                        None,
                        kex.server.mac.clone(),
                    );
                }
            } else if &kex.server.mac != expected_macs {
                passed = false;
                append_error(
                    &mut errors,
                    "MACs",
                    Some(expected_macs),
                    None,
                    kex.server.mac.clone(),
                );
            }
        }

        if let Some(ref expected_dh) = policy.dh_modulus_sizes {
            let actual_dh = kex.dh_modulus_sizes();
            for (dh_type, &expected_size) in expected_dh {
                if let Some(&actual_size) = actual_dh.get(dh_type) {
                    let bad = if policy.allow_larger_keys {
                        actual_size < expected_size
                    } else {
                        actual_size != expected_size
                    };
                    if bad {
                        passed = false;
                        append_error(
                            &mut errors,
                            &format!("Group exchange ({dh_type}) modulus sizes"),
                            Some(&[expected_size.to_string()]),
                            None,
                            vec![actual_size.to_string()],
                        );
                    }
                }
            }
        }
    }

    let error_text = format_error_strings(policy, &errors);
    PolicyEvaluation {
        passed,
        errors,
        error_text,
    }
}

fn format_error_strings(policy: &Policy, errors: &[PolicyMismatch]) -> String {
    let all_semi = if policy.allow_algorithm_subset_and_reordering {
        "; subset and/or reordering allowed"
    } else {
        "; exact match"
    };
    let all_parens = if policy.allow_algorithm_subset_and_reordering {
        " (subset and/or reordering allowed)"
    } else {
        ""
    };
    let hk_semi = if policy.allow_hostkey_subset_and_reordering {
        "; subset and/or reordering allowed"
    } else {
        "; exact match"
    };
    let hk_parens = if policy.allow_hostkey_subset_and_reordering {
        " (subset and/or reordering allowed)"
    } else {
        ""
    };

    let mut formatted: Vec<String> = Vec::with_capacity(errors.len());
    for e in errors {
        let is_hk = e.mismatched_field == "Host keys";
        let semi = if is_hk { hk_semi } else { all_semi };
        let parens = if is_hk { hk_parens } else { all_parens };

        let mut s = format!("  * {} did not match.\n", e.mismatched_field);
        let has_opt = !(e.expected_optional.len() == 1 && e.expected_optional[0].is_empty());
        let spacer = if has_opt {
            s.push_str(&format!(
                "    - Expected (required{semi}): {}\n    - Expected (optional): {}\n",
                normalize_error_field(&e.expected_required),
                normalize_error_field(&e.expected_optional),
            ));
            "              "
        } else {
            s.push_str(&format!(
                "    - Expected{parens}: {}\n",
                normalize_error_field(&e.expected_required),
            ));
            "   "
        };
        s.push_str(&format!(
            "    - Actual:{spacer}{}\n",
            normalize_error_field(&e.actual),
        ));
        formatted.push(s);
    }

    formatted.sort();
    formatted.join("\n")
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use crate::policy::Policy;
    use crate::protocol::kex::{Ssh2Kex, Ssh2KexParty};

    fn sample_kex() -> Ssh2Kex {
        let p = Ssh2KexParty {
            encryption: vec![
                "cipher_alg1".into(),
                "cipher_alg2".into(),
                "cipher_alg3".into(),
            ],
            mac: vec!["mac_alg1".into(), "mac_alg2".into(), "mac_alg3".into()],
            compression: vec!["comp_alg1".into(), "comp_alg2".into()],
            languages: vec![String::new()],
        };
        Ssh2Kex::new(
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            vec!["kex_alg1".into(), "kex_alg2".into()],
            vec!["key_alg1".into(), "key_alg2".into()],
            p.clone(),
            p,
            false,
            0,
        )
    }

    #[test]
    fn policy_create_matches_upstream_sha256_exactly() {
        let kex = sample_kex();
        let text =
            Policy::create_with_date("www.l0l.com", "bannerX", Some(&kex), false, "[todays date]");
        let digest = Sha256::digest(text.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "3862e56ea60c1ecba6dffbf724216c4391b6fe00a790b0075617477d4addf761"
        );
    }

    #[test]
    fn subset_enforces_kex_strict_markers() {
        let policy_text = "\
name = \"Test Policy\"
version = 1
allow_algorithm_subset_and_reordering = true
host keys = key_alg2, key_alg1, key_alg0
key exchanges = kex_alg3, kex_alg1, kex_alg2, kex-strict-s-v00@openssh.com
ciphers = cipher_alg3, cipher_alg2, cipher_alg1
macs = mac_alg3, mac_alg2, mac_alg1
";
        let pol = Policy::from_str_data(policy_text).unwrap();
        let res = pol.evaluate_banner_str("SSH-2.0-Test", Some(&sample_kex()));
        assert!(!res.passed);
        assert_eq!(res.errors.len(), 1);
        assert_eq!(res.errors[0].mismatched_field, "Key exchanges");
    }

    #[test]
    fn deprecated_directives_emit_warnings_and_parse_sizes() {
        let policy_text = "\
name = \"Legacy Policy\"
version = 1
hostkey_size_ssh-rsa-cert-v01@openssh.com = 4096
cakey_size_ssh-rsa-cert-v01@openssh.com = 4096
dh_modulus_size_diffie-hellman-group-exchange-sha256 = 3072
";
        let pol = Policy::from_str_data(policy_text).unwrap();
        assert_eq!(pol.load_warnings().len(), 3);
        let hk = pol.hostkey_sizes.unwrap();
        let entry = hk.get("ssh-rsa-cert-v01@openssh.com").unwrap();
        assert_eq!(entry.hostkey_size, 4096);
        assert_eq!(entry.ca_key_type, "ssh-rsa");
        assert_eq!(entry.ca_key_size, 4096);
    }
}
