// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! SSH version compatibility timeframe computation matching upstream `Timeframe`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::algorithms::db::{AlgCategory, AlgorithmDb};
use crate::algorithms::version::get_ssh_version;
use crate::protocol::kex::Ssh2Kex;
use crate::protocol::software::{Software, product};

/// Tracks `[server_from, server_till, client_from, client_till]` per SSH implementation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Timeframe {
    storage: BTreeMap<String, [Option<String>; 4]>,
}

impl Timeframe {
    /// Creates an empty `Timeframe`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes compatibility timeframe across all advertised SSHv2 server algorithms.
    #[must_use]
    pub fn from_kex(db: &AlgorithmDb, kex: &Ssh2Kex, for_server: Option<bool>) -> Self {
        let mut tf = Self::new();
        let sets: [(AlgCategory, &[String]); 4] = [
            (AlgCategory::Kex, &kex.kex_algorithms),
            (AlgCategory::Key, &kex.key_algorithms),
            (AlgCategory::Enc, &kex.server.encryption),
            (AlgCategory::Mac, &kex.server.mac),
        ];
        for (cat, list) in sets {
            for alg_name in list {
                if let Some(rec) = db.get(cat, alg_name) {
                    tf.update(&rec.versions, for_server);
                }
            }
        }
        tf
    }

    /// Returns `true` if `product` has recorded bounds.
    #[must_use]
    pub fn contains(&self, prod: &str) -> bool {
        self.storage.contains_key(prod)
    }

    /// Earliest compatible version for `product`.
    #[must_use]
    pub fn get_from(&self, prod: &str, for_server: bool) -> Option<&str> {
        let idx = if for_server { 0 } else { 2 };
        self.storage.get(prod)?.get(idx)?.as_deref()
    }

    /// Latest compatible version for `product`.
    #[must_use]
    pub fn get_till(&self, prod: &str, for_server: bool) -> Option<&str> {
        let idx = if for_server { 1 } else { 3 };
        self.storage.get(prod)?.get(idx)?.as_deref()
    }

    fn update_slot(&mut self, versions: Option<&str>, pos: usize) {
        let mut ssh_versions: BTreeMap<&'static str, &str> = BTreeMap::new();
        let for_srv = pos < 2;
        let for_cli = pos > 1;
        for token in versions.unwrap_or("").split(',') {
            let (prod, ver, is_cli) = get_ssh_version(token);
            if ver.is_empty()
                || (is_cli && for_srv)
                || (!is_cli && for_cli && ssh_versions.contains_key(prod))
            {
                continue;
            }
            ssh_versions.insert(prod, ver);
        }
        for (prod, ver) in ssh_versions {
            let entry = self
                .storage
                .entry(prod.to_owned())
                .or_insert_with(|| [None, None, None, None]);
            let should_replace = match entry[pos].as_deref() {
                None => true,
                Some(prev) => (prev < ver && pos % 2 == 0) || (prev > ver && pos % 2 == 1),
            };
            if should_replace {
                entry[pos] = Some(ver.to_owned());
            }
        }
    }

    /// Updates this timeframe with one algorithm's version array (`[since, srv_till, cli_till]`).
    pub fn update(&mut self, versions: &[Option<String>], for_server: Option<bool>) -> &mut Self {
        let for_cli = matches!(for_server, None | Some(false));
        let for_srv = matches!(for_server, None | Some(true));
        let vlen = versions.len();
        for (i, ver_opt) in versions.iter().take(3).enumerate() {
            if for_srv && i < 2 {
                self.update_slot(ver_opt.as_deref(), i);
            }
            if for_cli && (i % 2 == 0 || vlen == 2) {
                let cli_pos = if i == 0 { 2 } else { 3 };
                self.update_slot(ver_opt.as_deref(), cli_pos);
            }
        }
        self
    }

    /// Formats the `(gen) compatibility: ...` string for OpenSSH and Dropbear SSH.
    #[must_use]
    pub fn format_compatibility(&self, for_server: bool) -> Option<String> {
        let mut comp_text = Vec::new();
        for prod in [product::OPENSSH, product::DROPBEAR_SSH] {
            if !self.contains(prod) {
                continue;
            }
            let Some(v_from) = self.get_from(prod, for_server) else {
                continue;
            };
            match self.get_till(prod, for_server) {
                None => comp_text.push(format!("{prod} {v_from}+")),
                Some(v_till) if v_till == v_from => comp_text.push(format!("{prod} {v_from}")),
                Some(v_till) => {
                    let sw = Software::new(None, prod, v_from, None, None);
                    if sw.compare_version(Some(v_till)) == Ordering::Greater {
                        comp_text.push(format!(
                            "{prod} {v_from}+ (some functionality from {v_till})"
                        ));
                    } else {
                        comp_text.push(format!("{prod} {v_from}-{v_till}"));
                    }
                }
            }
        }
        if comp_text.is_empty() {
            None
        } else {
            Some(comp_text.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opt_list(items: &[Option<&str>]) -> Vec<Option<String>> {
        items.iter().map(|s| s.map(str::to_owned)).collect()
    }

    #[test]
    fn timeframe_handles_client_only_and_removals() {
        let mut tf = Timeframe::new();
        tf.update(
            &opt_list(&[
                Some("6.1,d2016.72,6.2C"),
                Some("6.6,d2016.73"),
                Some("7.1,d2016.74"),
            ]),
            None,
        );
        assert_eq!(tf.get_from("OpenSSH", true), Some("6.1"));
        assert_eq!(tf.get_till("OpenSSH", true), Some("6.6"));
        assert_eq!(tf.get_from("OpenSSH", false), Some("6.2"));
        assert_eq!(tf.get_till("OpenSSH", false), Some("7.1"));
        assert_eq!(tf.get_from("Dropbear SSH", true), Some("2016.72"));
        assert_eq!(tf.get_till("Dropbear SSH", true), Some("2016.73"));
        assert_eq!(tf.get_from("Dropbear SSH", false), Some("2016.72"));
        assert_eq!(tf.get_till("Dropbear SSH", false), Some("2016.74"));

        let mut tf_srv = Timeframe::new();
        tf_srv.update(&opt_list(&[Some("6.2C")]), Some(true));
        assert!(!tf_srv.contains("OpenSSH"));
    }
}
