// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Embedded SSHv2 algorithm database loaded from `data/ssh2_kexdb.json`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

use serde::Deserialize;

const EMBEDDED_KEXDB_JSON: &str = include_str!("../../data/ssh2_kexdb.json");

/// Algorithm category inside `SSH2_KexDB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgCategory {
    Kex,
    Key,
    Enc,
    Mac,
}

impl AlgCategory {
    /// Upstream short key used in output prefixes and JSON keys.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kex => "kex",
            Self::Key => "key",
            Self::Enc => "enc",
            Self::Mac => "mac",
        }
    }

    /// Upstream section heading title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Kex => "key exchange algorithms",
            Self::Key => "host-key algorithms",
            Self::Enc => "encryption algorithms (ciphers)",
            Self::Mac => "message authentication code algorithms",
        }
    }

    /// Standard audit category order.
    pub const ALL_AUDIT_ORDER: [Self; 4] = [Self::Kex, Self::Key, Self::Enc, Self::Mac];

    /// Upstream `--lookup` display order (`kex`, `key`, `mac`, `enc`).
    pub const ALL_LOOKUP_ORDER: [Self; 4] = [Self::Kex, Self::Key, Self::Mac, Self::Enc];
}

/// Metadata recording upstream origin and license of embedded datasets.
#[derive(Debug, Clone, Deserialize)]
pub struct DatasetMetadata {
    pub source_repository: String,
    pub license: String,
    pub copyright: Vec<String>,
    pub upstream_version: String,
    pub upstream_commit: String,
}

/// Security and version-history description for one SSHv2 algorithm.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct AlgRecord {
    pub name: String,
    pub versions: Vec<Option<String>>,
    pub fail: Vec<String>,
    pub warn: Vec<String>,
    pub info: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawKexDb {
    metadata: DatasetMetadata,
    fail_unknown: String,
    kex: Vec<AlgRecord>,
    key: Vec<AlgRecord>,
    enc: Vec<AlgRecord>,
    mac: Vec<AlgRecord>,
}

/// Ordered category table preserving upstream dictionary insertion order.
#[derive(Debug, Clone)]
struct CategoryTable {
    records: Vec<AlgRecord>,
    index: HashMap<String, usize>,
}

impl CategoryTable {
    fn from_records(records: Vec<AlgRecord>) -> Self {
        let mut index = HashMap::with_capacity(records.len());
        for (idx, rec) in records.iter().enumerate() {
            index.insert(rec.name.clone(), idx);
        }
        Self { records, index }
    }

    fn get(&self, name: &str) -> Option<&AlgRecord> {
        self.index.get(name).and_then(|&idx| self.records.get(idx))
    }

    fn get_mut(&mut self, name: &str) -> Option<&mut AlgRecord> {
        let &idx = self.index.get(name)?;
        self.records.get_mut(idx)
    }

    fn iter(&self) -> std::slice::Iter<'_, AlgRecord> {
        self.records.iter()
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

/// Isolated per-audit copy of the embedded SSHv2 algorithm security database.
#[derive(Debug, Clone)]
pub struct AlgorithmDb {
    metadata: DatasetMetadata,
    fail_unknown: String,
    kex: CategoryTable,
    key: CategoryTable,
    enc: CategoryTable,
    mac: CategoryTable,
}

impl AlgorithmDb {
    /// Returns a reference to the immutable global master database compiled into the binary.
    ///
    /// Returns an error only if the embedded JSON asset is malformed (verified by unit tests).
    pub fn master() -> Result<&'static Self, &'static str> {
        static CELL: OnceLock<Result<AlgorithmDb, String>> = OnceLock::new();
        CELL.get_or_init(|| {
            let raw: RawKexDb = serde_json::from_str(EMBEDDED_KEXDB_JSON)
                .map_err(|e| format!("failed to parse embedded ssh2_kexdb.json: {e}"))?;
            Ok(Self {
                metadata: raw.metadata,
                fail_unknown: raw.fail_unknown,
                kex: CategoryTable::from_records(raw.kex),
                key: CategoryTable::from_records(raw.key),
                enc: CategoryTable::from_records(raw.enc),
                mac: CategoryTable::from_records(raw.mac),
            })
        })
        .as_ref()
        .map_err(String::as_str)
    }

    /// Creates a fresh isolated database clone for a single audit run (no cross-task pollution).
    pub fn new_for_audit() -> Result<Self, &'static str> {
        Self::master().cloned()
    }

    /// Returns dataset provenance metadata.
    #[must_use]
    pub fn metadata(&self) -> &DatasetMetadata {
        &self.metadata
    }

    /// Returns the upstream `FAIL_UNKNOWN` message used in JSON output.
    #[must_use]
    pub fn fail_unknown(&self) -> &str {
        &self.fail_unknown
    }

    fn table(&self, cat: AlgCategory) -> &CategoryTable {
        match cat {
            AlgCategory::Kex => &self.kex,
            AlgCategory::Key => &self.key,
            AlgCategory::Enc => &self.enc,
            AlgCategory::Mac => &self.mac,
        }
    }

    fn table_mut(&mut self, cat: AlgCategory) -> &mut CategoryTable {
        match cat {
            AlgCategory::Kex => &mut self.kex,
            AlgCategory::Key => &mut self.key,
            AlgCategory::Enc => &mut self.enc,
            AlgCategory::Mac => &mut self.mac,
        }
    }

    /// Number of entries in a category.
    #[must_use]
    pub fn len(&self, cat: AlgCategory) -> usize {
        self.table(cat).len()
    }

    /// Exact lookup by category and algorithm name.
    #[must_use]
    pub fn get(&self, cat: AlgCategory, name: &str) -> Option<&AlgRecord> {
        self.table(cat).get(name)
    }

    /// Lookup supporting upstream GSSAPI KEX wildcard normalization (`gss-...-<b64>` -> `gss-...-*`).
    #[must_use]
    pub fn get_with_gss_wildcard(&self, cat: AlgCategory, name: &str) -> Option<&AlgRecord> {
        let lookup_name = normalize_lookup_name(cat, name);
        self.table(cat).get(lookup_name.as_ref())
    }

    /// Mutable lookup by category and exact algorithm name.
    pub fn get_mut(&mut self, cat: AlgCategory, name: &str) -> Option<&mut AlgRecord> {
        self.table_mut(cat).get_mut(name)
    }

    /// Iterates over all records in `cat` in upstream insertion order.
    pub fn iter(&self, cat: AlgCategory) -> std::slice::Iter<'_, AlgRecord> {
        self.table(cat).iter()
    }

    /// Appends failure notes to an existing algorithm record.
    pub fn extend_fail(&mut self, cat: AlgCategory, name: &str, notes: &[String]) {
        if let Some(rec) = self.get_mut(cat, name) {
            rec.fail.extend(notes.iter().cloned());
        }
    }

    /// Replaces failure notes on an existing algorithm record (used by GEX < 2048-bit check).
    pub fn replace_fail(&mut self, cat: AlgCategory, name: &str, notes: Vec<String>) {
        if let Some(rec) = self.get_mut(cat, name) {
            rec.fail = notes;
        }
    }

    /// Appends warning notes to an existing algorithm record.
    pub fn extend_warn(&mut self, cat: AlgCategory, name: &str, notes: &[String]) {
        if let Some(rec) = self.get_mut(cat, name) {
            rec.warn.extend(notes.iter().cloned());
        }
    }

    /// Appends a single warning note to an existing record unconditionally.
    pub fn push_warn(&mut self, cat: AlgCategory, name: &str, note: impl Into<String>) {
        if let Some(rec) = self.get_mut(cat, name) {
            rec.warn.push(note.into());
        }
    }

    /// Appends a single warning note only if not already present.
    pub fn push_warn_unique(&mut self, cat: AlgCategory, name: &str, note: &str) {
        if let Some(rec) = self.get_mut(cat, name) {
            if !rec.warn.iter().any(|w| w == note) {
                rec.warn.push(note.to_owned());
            }
        }
    }

    /// Appends a single informational note unconditionally.
    pub fn push_info(&mut self, cat: AlgCategory, name: &str, note: impl Into<String>) {
        if let Some(rec) = self.get_mut(cat, name) {
            rec.info.push(note.into());
        }
    }

    /// Appends a single informational note only if not already present.
    pub fn push_info_unique(&mut self, cat: AlgCategory, name: &str, note: &str) {
        if let Some(rec) = self.get_mut(cat, name) {
            if !rec.info.iter().any(|i| i == note) {
                rec.info.push(note.to_owned());
            }
        }
    }
}

/// Normalizes GSSAPI KEX names (`gss-foo-bar-<oid>` -> `gss-foo-bar-*`) matching upstream.
#[must_use]
pub fn normalize_lookup_name(cat: AlgCategory, name: &str) -> Cow<'_, str> {
    if cat == AlgCategory::Kex && name.starts_with("gss-") {
        if let Some(last_dash) = name.rfind('-') {
            return Cow::Owned(format!("{}-*", &name[..last_dash]));
        }
    }
    Cow::Borrowed(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_database_counts_match_v3_9_0() {
        let db = AlgorithmDb::master().unwrap();
        assert_eq!(db.metadata().upstream_version, "v3.9.0");
        assert_eq!(db.len(AlgCategory::Kex), 114);
        assert_eq!(db.len(AlgCategory::Key), 96);
        assert_eq!(db.len(AlgCategory::Enc), 98);
        assert_eq!(db.len(AlgCategory::Mac), 65);
        assert_eq!(db.fail_unknown(), "using unknown algorithm");
    }

    #[test]
    fn gss_wildcard_lookup_matches_database() {
        let db = AlgorithmDb::master().unwrap();
        let rec = db
            .get_with_gss_wildcard(AlgCategory::Kex, "gss-gex-sha1-vz8J1E9PzLr8b1K+0remTg==")
            .unwrap();
        assert_eq!(rec.name, "gss-gex-sha1-*");
    }
}
