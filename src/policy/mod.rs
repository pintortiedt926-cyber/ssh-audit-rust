// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2020-2026 Joe Testa (jtesta@positronsecurity.com)

//! Built-in and custom SSH configuration policy loading, validation, evaluation, and creation.

pub mod builtin;
pub mod evaluate;
pub mod parser;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use jiff::ZonedDateTime;
use serde::{Deserialize, Serialize};

use crate::error::PolicyError;
use crate::protocol::banner::Banner;
use crate::protocol::kex::Ssh2Kex;
use crate::protocol::limits::MAX_POLICY_FILE_BYTES;
use crate::report::json::to_python_compact_json;

/// Deprecation warning emitted when legacy `hostkey_size_*`, `cakey_size_*`, or `dh_modulus_size_*` directives appear.
pub const WARNING_DEPRECATED_DIRECTIVES: &str = "\nWARNING: this policy is using deprecated features.  Future versions of ssh-audit may remove support for them.  Re-generating the policy file is perhaps the most straight-forward way of resolving this issue.  Manually converting the 'hostkey_size_*', 'cakey_size_*', and 'dh_modulus_size_*' directives into the new format is another option.\n";

/// Expected host key and optional CA signature constraints inside a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHostKeySize {
    pub hostkey_size: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca_key_type: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub ca_key_size: u32,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Structured mismatch returned by [`Policy::evaluate`] (matches upstream JSON schema).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyMismatch {
    pub actual: Vec<String>,
    pub expected_optional: Vec<String>,
    pub expected_required: Vec<String>,
    pub mismatched_field: String,
}

/// Result of evaluating a target's banner and `KEXINIT` against a [`Policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluation {
    pub passed: bool,
    pub errors: Vec<PolicyMismatch>,
    pub error_text: String,
}

/// Validated SSH server or client policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub name: String,
    pub version: String,
    pub banner: Option<String>,
    pub compressions: Option<Vec<String>>,
    pub host_keys: Option<Vec<String>>,
    pub optional_host_keys: Option<Vec<String>>,
    pub kex: Option<Vec<String>>,
    pub ciphers: Option<Vec<String>>,
    pub macs: Option<Vec<String>>,
    pub hostkey_sizes: Option<BTreeMap<String, PolicyHostKeySize>>,
    pub dh_modulus_sizes: Option<BTreeMap<String, u32>>,
    pub server_policy: bool,
    pub allow_algorithm_subset_and_reordering: bool,
    pub allow_hostkey_subset_and_reordering: bool,
    pub allow_larger_keys: bool,
    pub updated_builtin_policy_available: bool,
    name_and_version: String,
    load_warnings: Vec<String>,
}

impl Policy {
    /// Parses a custom policy directly from its UTF-8 text content.
    pub fn from_str_data(data: &str) -> Result<Self, PolicyError> {
        parser::parse_policy_data(data)
    }

    /// Loads a custom policy from a filesystem path (enforcing [`MAX_POLICY_FILE_BYTES`]).
    pub fn from_file(path: &Path) -> Result<Self, PolicyError> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(PolicyError::NotFound(path.display().to_string()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(PolicyError::PermissionDenied(e.to_string()));
            }
            Err(e) => return Err(PolicyError::Io(e)),
        };

        if meta.len() > MAX_POLICY_FILE_BYTES {
            return Err(PolicyError::Parse(format!(
                "policy file exceeds maximum allowed size ({MAX_POLICY_FILE_BYTES} bytes)"
            )));
        }

        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(PolicyError::NotFound(path.display().to_string()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(PolicyError::PermissionDenied(e.to_string()));
            }
            Err(e) => return Err(PolicyError::Io(e)),
        };
        Self::from_str_data(&content)
    }

    /// Resolves either an exact built-in policy name or falls back to loading a file from disk.
    pub fn load_by_name_or_path(spec: &str) -> Result<Self, PolicyError> {
        if let Some(p) = builtin::load_builtin_policy(spec)? {
            return Ok(p);
        }
        Self::from_file(Path::new(spec))
    }

    /// Returns `"<name> (version <version>)"`.
    #[must_use]
    pub fn name_and_version(&self) -> &str {
        &self.name_and_version
    }

    /// Returns `true` if this built-in policy has a newer version bundled.
    #[must_use]
    pub fn is_outdated_builtin_policy(&self) -> bool {
        self.updated_builtin_policy_available
    }

    /// Returns `true` for server policies and `false` for client policies.
    #[must_use]
    pub fn is_server_policy(&self) -> bool {
        self.server_policy
    }

    /// Returns any non-fatal warnings collected while parsing (e.g. deprecated directives).
    #[must_use]
    pub fn load_warnings(&self) -> &[String] {
        &self.load_warnings
    }

    /// Evaluates a scanned `banner` and optional `kex` against this policy.
    #[must_use]
    pub fn evaluate(&self, banner: Option<&Banner>, kex: Option<&Ssh2Kex>) -> PolicyEvaluation {
        let banner_str = match banner {
            Some(b) => b.to_string(),
            None => "None".to_owned(),
        };
        evaluate::evaluate_policy(self, &banner_str, kex)
    }

    /// Evaluates using an explicit banner string (matching upstream unit test signatures).
    #[must_use]
    pub fn evaluate_banner_str(&self, banner_str: &str, kex: Option<&Ssh2Kex>) -> PolicyEvaluation {
        evaluate::evaluate_policy(self, banner_str, kex)
    }

    /// Generates a custom policy text file using today's local date (`YYYY/MM/DD`).
    #[must_use]
    pub fn create(
        source: Option<&str>,
        banner: Option<&Banner>,
        kex: Option<&Ssh2Kex>,
        client_audit: bool,
    ) -> String {
        let today = ZonedDateTime::now().strftime("%Y/%m/%d").to_string();
        let banner_str = match banner {
            Some(b) => b.to_string(),
            None => "None".to_owned(),
        };
        Self::create_with_date(
            source.unwrap_or("None"),
            &banner_str,
            kex,
            client_audit,
            &today,
        )
    }

    /// Deterministic policy file generator accepting an explicit date string (`YYYY/MM/DD`).
    #[must_use]
    pub fn create_with_date(
        source: &str,
        banner_str: &str,
        kex: Option<&Ssh2Kex>,
        client_audit: bool,
        today: &str,
    ) -> String {
        let mut compressions = "None".to_owned();
        let mut host_keys = "None".to_owned();
        let mut kex_algs = "None".to_owned();
        let mut ciphers = "None".to_owned();
        let mut macs = "None".to_owned();
        let mut dh_modulus_sizes_str = String::new();
        let mut host_keys_json = String::new();

        let client_policy_str = if client_audit {
            "\n# Set to true to signify this is a policy for clients, not servers.\nclient policy = true\n"
        } else {
            ""
        };

        if let Some(kex) = kex {
            compressions = kex.server.compression.join(", ");
            host_keys = kex.key_algorithms.join(", ");
            kex_algs = kex.kex_algorithms.join(", ");
            ciphers = kex.server.encryption.join(", ");
            macs = kex.server.mac.join(", ");

            if !kex.host_keys().is_empty() {
                let mut trimmed: BTreeMap<String, PolicyHostKeySize> = BTreeMap::new();
                for (alg, info) in kex.host_keys() {
                    let (ca_type, ca_size) = if info.ca_key_type.is_empty() || info.ca_key_size == 0
                    {
                        (String::new(), 0)
                    } else {
                        (info.ca_key_type.clone(), info.ca_key_size)
                    };
                    trimmed.insert(
                        alg.clone(),
                        PolicyHostKeySize {
                            hostkey_size: info.hostkey_size,
                            ca_key_type: ca_type,
                            ca_key_size: ca_size,
                        },
                    );
                }
                if let Ok(json) = to_python_compact_json(&trimmed) {
                    host_keys_json = format!(
                        "\n# Dictionary containing all host key and size information.  Optionally contains the certificate authority's signature algorithm ('ca_key_type') and signature length ('ca_key_size'), if any.\nhost_key_sizes = {json}\n"
                    );
                }
            }

            if !kex.dh_modulus_sizes().is_empty() {
                if let Ok(json) = to_python_compact_json(kex.dh_modulus_sizes()) {
                    dh_modulus_sizes_str = format!(
                        "\n# Group exchange DH modulus sizes.\ndh_modulus_sizes = {json}\n"
                    );
                }
            }
        }

        format!(
            "#\n\
# Custom policy based on {source} (created on {today})\n\
#\n\
{client_policy_str}\n\
# The name of this policy (displayed in the output during scans).  Must be in quotes.\n\
name = \"Custom Policy (based on {source} on {today})\"\n\
\n\
# The version of this policy (displayed in the output during scans).  Not parsed, and may be any value, including strings.\n\
version = 1\n\
\n\
# When false, host keys, kex, ciphers, and MAC lists must match exactly.  When true, the target host may support a subset of the specified algorithms and/or algorithms may appear in a different order; this feature is useful for specifying a baseline and allowing some hosts the option to implement stricter controls.  A value of true automatically sets \"allow_hostkey_subset_and_reordering\" to true as well.\n\
allow_algorithm_subset_and_reordering = false\n\
\n\
# When false, the host key list must match exactly.  When true, the target host may support a subset of the specified host keys and/or the keys may appear in a different order.\n\
allow_hostkey_subset_and_reordering = true\n\
\n\
# When false, host keys, CA keys, and Diffie-Hellman key sizes must exactly match what's specified in this policy.  When true, target systems are allowed to have larger keys; this feature is useful for specifying a baseline and allowing some hosts the option to implement stricter controls.\n\
allow_larger_keys = false\n\
\n\
# The banner that must match exactly.  Commented out to ignore banners, since minor variability in the banner is sometimes normal.\n\
# banner = \"{banner_str}\"\n\
\n\
# The compression options that must match exactly (order matters).  Commented out to ignore by default.\n\
# compressions = {compressions}\n\
{host_keys_json}{dh_modulus_sizes_str}\n\
# The host key types that must match exactly (order matters).\n\
host keys = {host_keys}\n\
\n\
# Host key types that may optionally appear.\n\
#optional host keys = ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com\n\
\n\
# The key exchange algorithms that must match exactly (order matters).\n\
key exchanges = {kex_algs}\n\
\n\
# The ciphers that must match exactly (order matters).\n\
ciphers = {ciphers}\n\
\n\
# The MACs that must match exactly (order matters).\n\
macs = {macs}\n"
        )
    }

    /// Writes a newly generated policy using `create_new(true)` (matches Python `open(..., 'x')`).
    pub fn write_new_file(path: &Path, content: &str) -> Result<(), PolicyError> {
        let mut file = match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(PolicyError::AlreadyExists(path.display().to_string()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(PolicyError::PermissionDenied(e.to_string()));
            }
            Err(e) => return Err(PolicyError::Io(e)),
        };
        file.write_all(content.as_bytes())?;
        Ok(())
    }
}

fn fmt_opt_list(list: Option<&Vec<String>>) -> String {
    match list {
        Some(items) => items.join(", "),
        None => "{undefined}".to_owned(),
    }
}

fn py_bool(v: bool) -> &'static str {
    if v { "True" } else { "False" }
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let banner = match self.banner.as_deref() {
            Some(b) => format!("[{b}]"),
            None => "{undefined}".to_owned(),
        };
        let hk_sizes = match self.hostkey_sizes.as_ref() {
            Some(m) => format!("{m:?}"),
            None => "{undefined}".to_owned(),
        };
        let dh_sizes = match self.dh_modulus_sizes.as_ref() {
            Some(m) => format!("{m:?}"),
            None => "{undefined}".to_owned(),
        };
        write!(
            f,
            "Name: [{}]\nVersion: [{}]\nAllow Algorithm Subset and/or Reordering: {}\nAllow Host Key Subset and/or Reordering: {}\nBanner: {}\nCompressions: {}\nHost Keys: {}\nOptional Host Keys: {}\nKey Exchanges: {}\nCiphers: {}\nMACs: {}\nHost Key Sizes: {}\nDH Modulus Sizes: {}\nServer Policy: {}",
            self.name,
            self.version,
            py_bool(self.allow_algorithm_subset_and_reordering),
            py_bool(self.allow_hostkey_subset_and_reordering),
            banner,
            fmt_opt_list(self.compressions.as_ref()),
            fmt_opt_list(self.host_keys.as_ref()),
            fmt_opt_list(self.optional_host_keys.as_ref()),
            fmt_opt_list(self.kex.as_ref()),
            fmt_opt_list(self.ciphers.as_ref()),
            fmt_opt_list(self.macs.as_ref()),
            hk_sizes,
            dh_sizes,
            py_bool(self.server_policy),
        )
    }
}
