// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2025 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Software-aware algorithm recommendations (`add`, `del`, `chg`) matching upstream `ssh-audit`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use serde::Serialize;

use crate::algorithms::db::{AlgCategory, AlgorithmDb};
use crate::algorithms::version::get_ssh_version;
use crate::protocol::kex::Ssh2Kex;
use crate::protocol::software::{Software, product};

const VERSIONED_PRODUCTS: [&str; 4] = [
    product::OPENSSH,
    product::DROPBEAR_SSH,
    product::LIBSSH,
    product::TINYSSH,
];

const CHANGE_MODULUS_ALGS: [&str; 5] = [
    "diffie-hellman-group-exchange-sha256",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "rsa-sha2-256-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
];

/// Single recommendation entry serialized inside JSON `recommendations[level][action][alg_type]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecommendationEntry {
    pub name: String,
    pub notes: String,
}

/// Nested recommendation map: `level -> action -> alg_type -> Vec<RecommendationEntry>`.
///
/// Keys use `BTreeMap` so JSON serialization is always sorted identically to Python `sort_keys=True`.
pub type Recommendations =
    BTreeMap<String, BTreeMap<String, BTreeMap<String, Vec<RecommendationEntry>>>>;

/// Computes algorithm recommendations matching upstream `get_algorithm_recommendations`.
#[must_use]
pub fn compute_recommendations(
    db: &AlgorithmDb,
    kex: Option<&Ssh2Kex>,
    suppress_list: &[String],
    software: Option<&Software>,
    for_server: bool,
) -> Recommendations {
    let mut ret: Recommendations = BTreeMap::new();
    let (Some(kex), Some(sw)) = (kex, software) else {
        return ret;
    };

    let unknown_software = !VERSIONED_PRODUCTS.contains(&sw.product.as_str());
    let suppressed: HashSet<&str> = suppress_list.iter().map(String::as_str).collect();

    let offered_by_cat: [(AlgCategory, &[String]); 4] = [
        (AlgCategory::Kex, &kex.kex_algorithms),
        (AlgCategory::Key, &kex.key_algorithms),
        (AlgCategory::Enc, &kex.server.encryption),
        (AlgCategory::Mac, &kex.server.mac),
    ];

    for (cat, alg_list) in offered_by_cat {
        let mut add_items: Vec<(&str, usize)> = Vec::new();
        let mut del_items: Vec<(&str, usize)> = Vec::new();
        let mut chg_items: Vec<(&str, usize)> = Vec::new();

        for rec in db.iter(cat) {
            let empty_version = match rec.versions.first().and_then(|v| v.as_deref()) {
                None => true,
                Some(first) => {
                    let mut matches = unknown_software;
                    if !matches {
                        for token in first.split(',') {
                            let (ssh_prefix, ssh_ver, is_cli) = get_ssh_version(token);
                            if ssh_ver.is_empty() {
                                continue;
                            }
                            if ssh_prefix != sw.product {
                                continue;
                            }
                            if is_cli && for_server {
                                continue;
                            }
                            if sw.compare_version(Some(ssh_ver)) == Ordering::Less {
                                continue;
                            }
                            matches = true;
                            break;
                        }
                    }
                    if !matches {
                        continue;
                    }
                    false
                }
            };

            let faults = rec.fail.len() * 10 + rec.warn.len();
            let is_present = alg_list.iter().any(|a| a == &rec.name);

            if !is_present {
                if faults > 0
                    || (cat == AlgCategory::Key
                        && (rec.name.contains("-cert-") || rec.name.starts_with("sk-")))
                    || (cat == AlgCategory::Kex
                        && (rec.name.starts_with("ext-info-")
                            || rec.name.starts_with("kex-strict-")))
                    || empty_version
                {
                    continue;
                }
                if !unknown_software {
                    add_items.push((rec.name.as_str(), 0));
                }
            } else if faults > 0 {
                if CHANGE_MODULUS_ALGS.contains(&rec.name.as_str()) {
                    chg_items.push((rec.name.as_str(), faults));
                } else {
                    del_items.push((rec.name.as_str(), faults));
                }
            }
        }

        let actions: [(&str, Vec<(&str, usize)>); 3] =
            [("del", del_items), ("add", add_items), ("chg", chg_items)];
        for (action, items) in actions {
            for (name, points) in items {
                if suppressed.contains(name) {
                    continue;
                }
                let level = if points >= 10 {
                    "critical"
                } else if points >= 1 {
                    "warning"
                } else {
                    "informational"
                };
                let notes = if action == "chg" {
                    "increase modulus size to 3072 bits or larger".to_owned()
                } else {
                    String::new()
                };
                ret.entry(level.to_owned())
                    .or_default()
                    .entry(action.to_owned())
                    .or_default()
                    .entry(cat.as_str().to_owned())
                    .or_default()
                    .push(RecommendationEntry {
                        name: name.to_owned(),
                        notes,
                    });
            }
        }
    }

    ret
}
