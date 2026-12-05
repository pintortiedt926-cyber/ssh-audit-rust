// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)

//! Offline algorithm lookup (`--lookup`) matching upstream `algorithm_lookup`.

use std::collections::HashSet;

use crate::algorithms::db::{AlgCategory, AlgorithmDb};
use crate::error::exitcodes;
use crate::report::output_buffer::OutputBuffer;
use crate::report::text::output_algorithms;

/// Looks up a comma-separated list of algorithm names in the embedded database without network I/O.
pub fn run_algorithm_lookup(out: &mut OutputBuffer, db: &AlgorithmDb, alg_names: &str) -> i32 {
    let mut retval = exitcodes::GOOD;
    let requested: Vec<&str> = alg_names.split(',').collect();
    let requested_set: HashSet<&str> = requested.iter().copied().collect();

    let padding = requested.iter().map(|s| s.len()).max().unwrap_or(0);
    let mut found_all: HashSet<String> = HashSet::new();
    let mut unknown_collector: Vec<String> = Vec::new();

    for cat in AlgCategory::ALL_LOOKUP_ORDER {
        let matches: Vec<String> = db
            .iter(cat)
            .filter(|rec| requested_set.contains(rec.name.as_str()))
            .map(|rec| rec.name.clone())
            .collect();
        if !matches.is_empty() {
            for m in &matches {
                found_all.insert(m.clone());
            }
            retval = output_algorithms(
                out,
                cat.title(),
                db,
                cat,
                &matches,
                &mut unknown_collector,
                false,
                retval,
                padding,
                None,
                None,
            );
        }
    }

    let not_found: Vec<&str> = requested
        .iter()
        .copied()
        .filter(|name| !found_all.contains(*name))
        .collect();

    let mut similar: Vec<String> = Vec::new();
    for unknown in &not_found {
        let needle = unknown.to_lowercase();
        for cat in AlgCategory::ALL_AUDIT_ORDER {
            for rec in db.iter(cat) {
                if rec.name.to_lowercase().contains(&needle) {
                    similar.push(format!("{unknown} --> ({}) {}", cat.as_str(), rec.name));
                }
            }
        }
    }

    if !not_found.is_empty() {
        retval = exitcodes::FAILURE;
        out.head("# unknown algorithms", true);
        for item in &not_found {
            out.fail(item, true, false, false);
        }
    }

    out.sep();

    if !similar.is_empty() {
        retval = exitcodes::FAILURE;
        out.head("# suggested similar algorithms", true);
        for item in &similar {
            out.warn(item, true, false);
        }
    }

    retval
}
