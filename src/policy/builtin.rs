// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2020-2026 Joe Testa (jtesta@positronsecurity.com)

//! Embedded official built-in policies loaded from `data/builtin_policies.json`.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use serde::Deserialize;

use crate::algorithms::db::DatasetMetadata;
use crate::error::PolicyError;
use crate::policy::{Policy, PolicyHostKeySize};

const EMBEDDED_POLICIES_JSON: &str = include_str!("../../data/builtin_policies.json");

/// Raw built-in policy entry as exported from upstream `builtin_policies.py`.
#[derive(Debug, Clone, Deserialize)]
pub struct BuiltinPolicyRecord {
    pub full_name: String,
    pub version: String,
    pub changelog: String,
    pub banner: Option<String>,
    pub compressions: Option<Vec<String>>,
    pub host_keys: Option<Vec<String>>,
    pub optional_host_keys: Option<Vec<String>>,
    pub kex: Option<Vec<String>>,
    pub ciphers: Option<Vec<String>>,
    pub macs: Option<Vec<String>>,
    pub hostkey_sizes: Option<BTreeMap<String, PolicyHostKeySize>>,
    pub dh_modulus_sizes: Option<BTreeMap<String, u32>>,
    #[serde(default)]
    pub allow_hostkey_subset_and_reordering: bool,
    #[serde(default)]
    pub allow_algorithm_subset_and_reordering: bool,
    #[serde(default)]
    pub allow_larger_keys: bool,
    pub server_policy: bool,
}

#[derive(Debug, Deserialize)]
struct RawPoliciesFile {
    metadata: DatasetMetadata,
    policies: Vec<BuiltinPolicyRecord>,
}

/// Immutable index of all embedded built-in policies.
#[derive(Debug)]
pub struct BuiltinPoliciesDb {
    pub metadata: DatasetMetadata,
    pub records: Vec<BuiltinPolicyRecord>,
    index: HashMap<String, usize>,
}

impl BuiltinPoliciesDb {
    /// Returns the lazily initialized global built-in policies table.
    pub fn master() -> Result<&'static Self, PolicyError> {
        static CELL: OnceLock<Result<BuiltinPoliciesDb, String>> = OnceLock::new();
        CELL.get_or_init(|| {
            let raw: RawPoliciesFile = serde_json::from_str(EMBEDDED_POLICIES_JSON)
                .map_err(|e| format!("failed to parse embedded builtin_policies.json: {e}"))?;
            let mut index = HashMap::with_capacity(raw.policies.len());
            for (i, rec) in raw.policies.iter().enumerate() {
                index.insert(rec.full_name.clone(), i);
            }
            Ok(Self {
                metadata: raw.metadata,
                records: raw.policies,
                index,
            })
        })
        .as_ref()
        .map_err(|e| PolicyError::Parse(e.clone()))
    }

    /// Finds a built-in policy by exact full name.
    #[must_use]
    pub fn get(&self, full_name: &str) -> Option<&BuiltinPolicyRecord> {
        self.index.get(full_name).and_then(|&i| self.records.get(i))
    }
}

/// Lists built-in `(server_policy_lines, client_policy_lines)` matching upstream `Policy.list_builtin_policies`.
pub fn list_builtin_policies(verbose: bool) -> Result<(Vec<String>, Vec<String>), PolicyError> {
    let db = BuiltinPoliciesDb::master()?;
    let mut server_list: Vec<String> = Vec::new();
    let mut client_list: Vec<String> = Vec::new();

    if verbose {
        for rec in &db.records {
            let desc = format!("\"{}\": {}", rec.full_name, rec.changelog);
            if rec.server_policy {
                server_list.push(desc);
            } else {
                client_list.push(desc);
            }
        }
    } else {
        let mut latest_srv: HashMap<&str, (u32, String)> = HashMap::new();
        let mut latest_cli: HashMap<&str, (u32, String)> = HashMap::new();

        for rec in &db.records {
            let desc = format!("\"{}\"", rec.full_name);
            let (base_name, ver) = match rec.full_name.find(" (version ") {
                Some(pos) => (
                    &rec.full_name[..pos],
                    rec.version.parse::<u32>().unwrap_or(0),
                ),
                None => ("", 0),
            };
            let target = if rec.server_policy {
                &mut latest_srv
            } else {
                &mut latest_cli
            };
            match target.get_mut(base_name) {
                None => {
                    target.insert(base_name, (ver, desc));
                }
                Some((prev_ver, prev_desc)) if ver > *prev_ver => {
                    *prev_ver = ver;
                    *prev_desc = desc;
                }
                _ => {}
            }
        }

        server_list.extend(latest_srv.into_values().map(|(_, d)| d));
        client_list.extend(latest_cli.into_values().map(|(_, d)| d));
    }

    server_list.sort();
    client_list.sort();
    Ok((server_list, client_list))
}

/// Loads a built-in policy by exact name, flagging if `version + 1` also exists.
pub fn load_builtin_policy(policy_name: &str) -> Result<Option<Policy>, PolicyError> {
    let db = BuiltinPoliciesDb::master()?;
    let Some(rec) = db.get(policy_name) else {
        return Ok(None);
    };

    let base_name = match policy_name.rfind(" (") {
        Some(pos) => policy_name[..pos].to_owned(),
        None => policy_name.to_owned(),
    };

    let mut updated_available = false;
    if let (Ok(ver_num), Some(ver_pos)) =
        (rec.version.parse::<u32>(), policy_name.find("(version "))
    {
        let next_name = format!(
            "{}(version {})",
            &policy_name[..ver_pos],
            ver_num.saturating_add(1)
        );
        if db.get(&next_name).is_some() {
            updated_available = true;
        }
    }

    let name_and_version = format!("{base_name} (version {})", rec.version);
    Ok(Some(Policy {
        name: base_name,
        version: rec.version.clone(),
        banner: rec.banner.clone(),
        compressions: rec.compressions.clone(),
        host_keys: rec.host_keys.clone(),
        optional_host_keys: rec.optional_host_keys.clone(),
        kex: rec.kex.clone(),
        ciphers: rec.ciphers.clone(),
        macs: rec.macs.clone(),
        hostkey_sizes: rec.hostkey_sizes.clone(),
        dh_modulus_sizes: rec.dh_modulus_sizes.clone(),
        server_policy: rec.server_policy,
        allow_algorithm_subset_and_reordering: rec.allow_algorithm_subset_and_reordering,
        allow_hostkey_subset_and_reordering: rec.allow_hostkey_subset_and_reordering,
        allow_larger_keys: rec.allow_larger_keys,
        updated_builtin_policy_available: updated_available,
        name_and_version,
        load_warnings: Vec::new(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_60_builtin_policies_are_consistent_and_loadable() {
        let db = BuiltinPoliciesDb::master().unwrap();
        assert_eq!(db.records.len(), 60);

        for rec in &db.records {
            assert!(
                rec.full_name
                    .ends_with(&format!(" (version {})", rec.version))
            );
            assert!(rec.version.parse::<u32>().is_ok());
            assert!(!rec.changelog.is_empty());
            assert!(!rec.host_keys.as_ref().unwrap().is_empty());
            assert!(!rec.kex.as_ref().unwrap().is_empty());
            assert!(!rec.ciphers.as_ref().unwrap().is_empty());
            assert!(!rec.macs.as_ref().unwrap().is_empty());

            if rec.server_policy {
                let hk = rec.hostkey_sizes.as_ref().unwrap();
                assert!(!hk.is_empty());
                let dh = rec.dh_modulus_sizes.as_ref().unwrap();
                if rec
                    .kex
                    .as_ref()
                    .unwrap()
                    .iter()
                    .any(|k| k == "diffie-hellman-group-exchange-sha256")
                {
                    assert!(*dh.get("diffie-hellman-group-exchange-sha256").unwrap() >= 2048);
                }
            } else {
                assert!(rec.hostkey_sizes.is_none());
                assert!(rec.dh_modulus_sizes.is_none());
            }

            assert!(load_builtin_policy(&rec.full_name).unwrap().is_some());
        }

        let (srv, cli) = list_builtin_policies(false).unwrap();
        assert!(!srv.is_empty());
        assert!(!cli.is_empty());

        let old = load_builtin_policy("Hardened Debian 12 (version 1)")
            .unwrap()
            .unwrap();
        assert!(old.is_outdated_builtin_policy());
        let latest = load_builtin_policy("Hardened Debian 12 (version 3)")
            .unwrap()
            .unwrap();
        assert!(!latest.is_outdated_builtin_policy());
    }
}
