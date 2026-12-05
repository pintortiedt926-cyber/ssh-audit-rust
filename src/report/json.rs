// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)

//! JSON report builder and Python-compatible compact / 4-space pretty JSON serialization.

use std::collections::BTreeMap;
use std::io;

use serde::Serialize;
use serde_json::ser::{Formatter, PrettyFormatter, Serializer};

use crate::algorithms::db::{AlgCategory, AlgorithmDb};
use crate::algorithms::recommend::{Recommendations, compute_recommendations};
use crate::algorithms::version::get_since_text;
use crate::audit::hostkey::is_rsa_family;
use crate::protocol::banner::Banner;
use crate::protocol::fingerprint::Fingerprint;
use crate::protocol::kex::{HostKeyInfo, Ssh2Kex};
use crate::protocol::software::Software;

/// Compact JSON formatter matching Python `json.dumps` default separators `(", ", ": ")`.
struct PythonCompactFormatter;

impl Formatter for PythonCompactFormatter {
    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b", ")
        }
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b", ")
        }
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b": ")
    }
}

/// Serializes `value` using Python `json.dumps` compact spacing (`", "` and `": "`).
pub fn to_python_compact_json<T: Serialize + ?Sized>(
    value: &T,
) -> Result<String, serde_json::Error> {
    let mut buf = Vec::new();
    let mut ser = Serializer::with_formatter(&mut buf, PythonCompactFormatter);
    value.serialize(&mut ser)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Serializes `value` with 4-space indentation when `pretty` is `true`, else Python-compact JSON.
pub fn format_json_value<T: Serialize + ?Sized>(
    value: &T,
    pretty: bool,
) -> Result<String, serde_json::Error> {
    if pretty {
        let mut buf = Vec::new();
        let formatter = PrettyFormatter::with_indent(b"    ");
        let mut ser = Serializer::with_formatter(&mut buf, formatter);
        value.serialize(&mut ser)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    } else {
        to_python_compact_json(value)
    }
}

/// Banner sub-object matching upstream JSON schema (`sort_keys=True` field order).
#[derive(Debug, Clone, Serialize)]
pub struct BannerJson {
    pub comments: Option<String>,
    pub protocol: Option<String>,
    pub raw: String,
    pub software: Option<String>,
}

/// Algorithm object inside JSON `kex`, `key`, `enc`, `mac` arrays (alphabetical field order).
#[derive(Debug, Clone, Serialize)]
pub struct AlgorithmJson {
    pub algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub casize: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keysize: Option<u32>,
    pub notes: BTreeMap<String, Vec<String>>,
}

/// Host key fingerprint entry inside JSON `fingerprints` array (alphabetical field order).
#[derive(Debug, Clone, Serialize)]
pub struct FingerprintJson {
    pub hash: String,
    pub hash_alg: String,
    pub hostkey: String,
}

/// Top-level JSON report matching upstream `build_struct` with lexicographically ordered keys.
#[derive(Debug, Clone, Serialize)]
pub struct AuditReportJson {
    pub additional_notes: Vec<String>,
    pub banner: BannerJson,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compression: Option<Vec<String>>,
    pub cves: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enc: Option<Vec<AlgorithmJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprints: Option<Vec<FingerprintJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kex: Option<Vec<AlgorithmJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<Vec<AlgorithmJson>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<Vec<AlgorithmJson>>,
    pub recommendations: Recommendations,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

fn fetch_notes(
    db: &AlgorithmDb,
    cat: AlgCategory,
    algorithm: &str,
) -> BTreeMap<String, Vec<String>> {
    let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(rec) = db.get_with_gss_wildcard(cat, algorithm) {
        if !rec.fail.is_empty() {
            notes.insert("fail".to_owned(), rec.fail.clone());
        }
        if !rec.warn.is_empty() {
            notes.insert("warn".to_owned(), rec.warn.clone());
        }
        if !rec.info.is_empty() {
            notes.insert("info".to_owned(), rec.info.clone());
        }
        // Matches upstream build_struct: since_text is appended AFTER existing info notes in JSON.
        if let Some(since_text) = get_since_text(&rec.versions) {
            if !since_text.is_empty() {
                notes.entry("info".to_owned()).or_default().push(since_text);
            }
        }
    } else {
        notes.insert("fail".to_owned(), vec![db.fail_unknown().to_owned()]);
    }
    notes
}

/// Input references needed to construct an [`AuditReportJson`].
#[derive(Debug, Clone, Copy)]
pub struct AuditJsonInput<'a> {
    pub target_host_and_port: &'a str,
    pub db: &'a AlgorithmDb,
    pub banner: Option<&'a Banner>,
    pub kex: Option<&'a Ssh2Kex>,
    pub client_host: Option<&'a str>,
    pub software: Option<&'a Software>,
    pub suppress_list: &'a [String],
    pub additional_notes: &'a [String],
}

/// Builds the upstream-compatible JSON report structure.
#[must_use]
pub fn build_audit_json(input: &AuditJsonInput<'_>) -> AuditReportJson {
    let AuditJsonInput {
        target_host_and_port,
        db,
        banner,
        kex,
        client_host,
        software,
        suppress_list,
        additional_notes,
    } = *input;
    let banner_json = match banner {
        Some(b) => BannerJson {
            comments: b.comments.clone(),
            protocol: Some(b.protocol_string()),
            raw: b.to_string(),
            software: b.software.clone(),
        },
        None => BannerJson {
            comments: None,
            protocol: None,
            raw: String::new(),
            software: None,
        },
    };

    let (client_ip, target) = match client_host {
        Some(ip) => (Some(ip.to_owned()), None),
        None => (None, Some(target_host_and_port.to_owned())),
    };

    let mut compression = None;
    let mut kex_entries = None;
    let mut key_entries = None;
    let mut enc_entries = None;
    let mut mac_entries = None;
    let mut fingerprints = None;

    if let Some(k) = kex {
        compression = Some(k.server.compression.clone());

        let dh_sizes = k.dh_modulus_sizes();
        kex_entries = Some(
            k.kex_algorithms
                .iter()
                .map(|alg| AlgorithmJson {
                    algorithm: alg.clone(),
                    ca_algorithm: None,
                    casize: None,
                    keysize: dh_sizes.get(alg).copied(),
                    notes: fetch_notes(db, AlgCategory::Kex, alg),
                })
                .collect(),
        );

        let hk_map = k.host_keys();
        key_entries = Some(
            k.key_algorithms
                .iter()
                .map(|alg| {
                    let mut keysize = None;
                    let mut ca_algorithm = None;
                    let mut casize = None;
                    if let Some(info) = hk_map.get(alg) {
                        if is_rsa_family(alg) || alg.starts_with("ssh-rsa-cert-v0") {
                            keysize = Some(info.hostkey_size);
                        }
                        if info.ca_key_size > 0 {
                            ca_algorithm = Some(info.ca_key_type.clone());
                            casize = Some(info.ca_key_size);
                        }
                    }
                    AlgorithmJson {
                        algorithm: alg.clone(),
                        ca_algorithm,
                        casize,
                        keysize,
                        notes: fetch_notes(db, AlgCategory::Key, alg),
                    }
                })
                .collect(),
        );

        enc_entries = Some(
            k.server
                .encryption
                .iter()
                .map(|alg| AlgorithmJson {
                    algorithm: alg.clone(),
                    ca_algorithm: None,
                    casize: None,
                    keysize: None,
                    notes: fetch_notes(db, AlgCategory::Enc, alg),
                })
                .collect(),
        );

        mac_entries = Some(
            k.server
                .mac
                .iter()
                .map(|alg| AlgorithmJson {
                    algorithm: alg.clone(),
                    ca_algorithm: None,
                    casize: None,
                    keysize: None,
                    notes: fetch_notes(db, AlgCategory::Mac, alg),
                })
                .collect(),
        );

        // Normalize all RSA family keys under "ssh-rsa", sorted by key type.
        let mut normalized_hk: BTreeMap<String, &HostKeyInfo> = BTreeMap::new();
        for (hk_type, info) in hk_map {
            let key_name = if is_rsa_family(hk_type) {
                "ssh-rsa".to_owned()
            } else {
                hk_type.clone()
            };
            normalized_hk.insert(key_name, info);
        }

        let mut fps = Vec::new();
        for (hk_type, info) in normalized_hk {
            if hk_type.contains("-cert-") {
                continue;
            }
            let fp = Fingerprint::from_hostkey_blob(&info.raw_hostkey_bytes);
            fps.push(FingerprintJson {
                hash: fp.sha256_raw().to_owned(),
                hash_alg: "SHA256".to_owned(),
                hostkey: hk_type.clone(),
            });
            fps.push(FingerprintJson {
                hash: fp.md5_raw().to_owned(),
                hash_alg: "MD5".to_owned(),
                hostkey: hk_type,
            });
        }
        fingerprints = Some(fps);
    }

    let recommendations = compute_recommendations(db, kex, suppress_list, software, true);

    AuditReportJson {
        additional_notes: additional_notes.to_vec(),
        banner: banner_json,
        client_ip,
        compression,
        cves: Vec::new(),
        enc: enc_entries,
        fingerprints,
        kex: kex_entries,
        key: key_entries,
        mac: mac_entries,
        recommendations,
        target,
    }
}
