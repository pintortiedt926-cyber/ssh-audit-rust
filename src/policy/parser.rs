// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2020-2025 Joe Testa (jtesta@positronsecurity.com)

//! Custom policy text parser matching upstream `Policy.__init__`.

use std::collections::BTreeMap;

use crate::error::PolicyError;
use crate::policy::{Policy, PolicyHostKeySize, WARNING_DEPRECATED_DIRECTIVES};

const ALLOWED_KEYS: [&str; 15] = [
    "name",
    "version",
    "banner",
    "compressions",
    "host keys",
    "optional host keys",
    "key exchanges",
    "ciphers",
    "macs",
    "client policy",
    "host_key_sizes",
    "dh_modulus_sizes",
    "allow_algorithm_subset_and_reordering",
    "allow_hostkey_subset_and_reordering",
    "allow_larger_keys",
];

/// Parses a custom policy file's UTF-8 contents into a validated [`Policy`].
pub fn parse_policy_data(data: &str) -> Result<Policy, PolicyError> {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut banner: Option<String> = None;
    let mut compressions: Option<Vec<String>> = None;
    let mut host_keys: Option<Vec<String>> = None;
    let mut optional_host_keys: Option<Vec<String>> = None;
    let mut kex: Option<Vec<String>> = None;
    let mut ciphers: Option<Vec<String>> = None;
    let mut macs: Option<Vec<String>> = None;
    let mut hostkey_sizes: Option<BTreeMap<String, PolicyHostKeySize>> = None;
    let mut dh_modulus_sizes: Option<BTreeMap<String, u32>> = None;
    let mut server_policy = true;
    let mut allow_algorithm_subset_and_reordering = false;
    let mut allow_hostkey_subset_and_reordering = false;
    let mut allow_larger_keys = false;
    let mut load_warnings: Vec<String> = Vec::new();
    let mut last_deprecated_hostkey_size: u32 = 0;

    for raw_line in data.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line.split('=').collect();
        if parts.len() != 2 {
            return Err(PolicyError::Parse(format!("could not parse line: {line}")));
        }

        let key = parts[0].trim();
        let val = parts[1].trim();

        let is_deprecated_hk = key.starts_with("hostkey_size_");
        let is_deprecated_ca = key.starts_with("cakey_size_");
        let is_deprecated_dh = key.starts_with("dh_modulus_size_");

        if !ALLOWED_KEYS.contains(&key)
            && !is_deprecated_hk
            && !is_deprecated_ca
            && !is_deprecated_dh
        {
            return Err(PolicyError::Parse(format!(
                "invalid field found in policy: {line}"
            )));
        }

        if key == "name" || key == "banner" {
            let effective = if val.len() < 2 { "\"\"" } else { val };
            if !effective.starts_with('"') || !effective.ends_with('"') {
                return Err(PolicyError::Parse(format!(
                    "the value for the {key} field must be enclosed in quotes: {effective}"
                )));
            }
            let inner = &effective[1..effective.len() - 1];
            let unescaped = inner.replace("\\\"", "\"").replace("\\n", "\n");
            if key == "name" {
                name = Some(unescaped);
            } else {
                banner = Some(unescaped);
            }
        } else if key == "version" {
            version = Some(val.to_owned());
        } else if matches!(
            key,
            "compressions"
                | "host keys"
                | "optional host keys"
                | "key exchanges"
                | "ciphers"
                | "macs"
        ) {
            let algs: Vec<String> = val.split(',').map(|s| s.trim().to_owned()).collect();
            match key {
                "compressions" => compressions = Some(algs),
                "host keys" => host_keys = Some(algs),
                "optional host keys" => optional_host_keys = Some(algs),
                "key exchanges" => kex = Some(algs),
                "ciphers" => ciphers = Some(algs),
                "macs" => macs = Some(algs),
                _ => {}
            }
        } else if let Some(hostkey_type) = key.strip_prefix("hostkey_size_") {
            load_warnings.push(WARNING_DEPRECATED_DIRECTIVES.to_owned());
            let size = val
                .parse::<u32>()
                .map_err(|_| PolicyError::Parse(format!("invalid integer for {key}: {val}")))?;
            last_deprecated_hostkey_size = size;
            let map = hostkey_sizes.get_or_insert_with(BTreeMap::new);
            map.insert(
                hostkey_type.to_owned(),
                PolicyHostKeySize {
                    hostkey_size: size,
                    ca_key_type: String::new(),
                    ca_key_size: 0,
                },
            );
        } else if let Some(hostkey_type) = key.strip_prefix("cakey_size_") {
            load_warnings.push(WARNING_DEPRECATED_DIRECTIVES.to_owned());
            let ca_size = val
                .parse::<u32>()
                .map_err(|_| PolicyError::Parse(format!("invalid integer for {key}: {val}")))?;
            let ca_type = if matches!(
                hostkey_type,
                "ssh-rsa-cert-v01@openssh.com"
                    | "rsa-sha2-256-cert-v01@openssh.com"
                    | "rsa-sha2-512-cert-v01@openssh.com"
            ) {
                "ssh-rsa"
            } else {
                "ssh-ed25519"
            };
            let map = hostkey_sizes.get_or_insert_with(BTreeMap::new);
            let existing_hk_size = map
                .get(hostkey_type)
                .map_or(last_deprecated_hostkey_size, |e| e.hostkey_size);
            map.insert(
                hostkey_type.to_owned(),
                PolicyHostKeySize {
                    hostkey_size: existing_hk_size,
                    ca_key_type: ca_type.to_owned(),
                    ca_key_size: ca_size,
                },
            );
        } else if key == "host_key_sizes" {
            let parsed: BTreeMap<String, PolicyHostKeySize> = serde_json::from_str(val)
                .map_err(|e| PolicyError::Parse(format!("invalid JSON in host_key_sizes: {e}")))?;
            hostkey_sizes = Some(parsed);
        } else if let Some(dh_type) = key.strip_prefix("dh_modulus_size_") {
            load_warnings.push(WARNING_DEPRECATED_DIRECTIVES.to_owned());
            let dh_size = val
                .parse::<u32>()
                .map_err(|_| PolicyError::Parse(format!("invalid integer for {key}: {val}")))?;
            let map = dh_modulus_sizes.get_or_insert_with(BTreeMap::new);
            map.insert(dh_type.to_owned(), dh_size);
        } else if key == "dh_modulus_sizes" {
            let parsed: BTreeMap<String, u32> = serde_json::from_str(val).map_err(|e| {
                PolicyError::Parse(format!("invalid JSON in dh_modulus_sizes: {e}"))
            })?;
            dh_modulus_sizes = Some(parsed);
        } else if key == "client policy" && val.eq_ignore_ascii_case("true") {
            server_policy = false;
        } else if key == "allow_algorithm_subset_and_reordering" && val.eq_ignore_ascii_case("true")
        {
            allow_algorithm_subset_and_reordering = true;
            allow_hostkey_subset_and_reordering = true;
        } else if key == "allow_hostkey_subset_and_reordering" && val.eq_ignore_ascii_case("true") {
            allow_hostkey_subset_and_reordering = true;
        } else if key == "allow_larger_keys" && val.eq_ignore_ascii_case("true") {
            allow_larger_keys = true;
        }
    }

    let name = name
        .ok_or_else(|| PolicyError::Parse("The policy does not have a name field.".to_owned()))?;
    let version = version.ok_or_else(|| {
        PolicyError::Parse("The policy does not have a version field.".to_owned())
    })?;
    let name_and_version = format!("{name} (version {version})");

    Ok(Policy {
        name,
        version,
        banner,
        compressions,
        host_keys,
        optional_host_keys,
        kex,
        ciphers,
        macs,
        hostkey_sizes,
        dh_modulus_sizes,
        server_policy,
        allow_algorithm_subset_and_reordering,
        allow_hostkey_subset_and_reordering,
        allow_larger_keys,
        updated_builtin_policy_available: false,
        name_and_version,
        load_warnings,
    })
}
