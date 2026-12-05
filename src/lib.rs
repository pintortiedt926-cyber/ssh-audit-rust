// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! `ssh-audit-rs` — independent native Rust port of `jtesta/ssh-audit` (`v3.9.0`).
//!
//! Provides safe, read-only configuration auditing of SSHv2 servers and clients without
//! authentication, Python, external `ssh`, or OpenSSL runtime dependencies. Active load-generation
//! and DoS features (`--dheat`, `--conn-rate-test`, automatic connection rate tests) are
//! intentionally excluded.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod algorithms;
pub mod audit;
pub mod cli;
pub mod error;
pub mod policy;
pub mod protocol;
pub mod report;
pub mod transport;

use tokio::sync::watch;

use crate::algorithms::db::AlgorithmDb;
use crate::algorithms::guides::HardeningGuidesDb;
use crate::algorithms::lookup::run_algorithm_lookup;
use crate::audit::config::AuditConfig;
use crate::audit::multi::audit_targets;
use crate::audit::runner::audit_single;
use crate::error::exitcodes;
use crate::report::manual::render_builtin_manual;
use crate::report::output_buffer::OutputBuffer;
use crate::report::policy::render_policy_list;

/// Executes a validated [`AuditConfig`] and returns the upstream-compatible exit code.
pub async fn execute(config: &AuditConfig, mut cancel_rx: watch::Receiver<bool>) -> i32 {
    let mut out = OutputBuffer::new(true);
    out.batch = config.batch;
    out.verbose = config.verbose;
    out.debug = config.debug;
    out.set_level(config.level);
    out.use_colors = config.colors && !config.json;
    out.json = config.json;

    if config.manual {
        let code = render_builtin_manual(&mut out);
        out.write_stdout();
        return code;
    }

    if let Some(ref lookup_spec) = config.lookup {
        let db = match AlgorithmDb::master() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("Error: {e}");
                return exitcodes::UNKNOWN_ERROR;
            }
        };
        let code = run_algorithm_lookup(&mut out, db, lookup_spec);
        out.write_stdout();
        return code;
    }

    if config.list_policies {
        let ok = render_policy_list(&mut out, config.verbose);
        out.write_stdout();
        return if ok {
            exitcodes::GOOD
        } else {
            exitcodes::FAILURE
        };
    }

    if config.list_hardening_guides {
        match HardeningGuidesDb::master() {
            Ok(db) => {
                db.list_guides(&mut out, config.verbose);
                out.write_stdout();
                return exitcodes::GOOD;
            }
            Err(e) => {
                eprintln!("Error: {e}");
                return exitcodes::UNKNOWN_ERROR;
            }
        }
    }

    if let Some(ref platform) = config.get_hardening_guide {
        match HardeningGuidesDb::master() {
            Ok(db) => {
                let _ = db.render_guide(&mut out, platform);
                out.write_stdout();
                // Matches upstream ssh_audit.py line 922-923 (exits GOOD after printing guide or error).
                return exitcodes::GOOD;
            }
            Err(e) => {
                eprintln!("Error: {e}");
                return exitcodes::UNKNOWN_ERROR;
            }
        }
    }

    if config.target_file.is_some() {
        let (code, output_text) = audit_targets(config, cancel_rx).await;
        if !output_text.is_empty() {
            use std::io::Write;
            let mut stdout = std::io::stdout().lock();
            let _ = write!(stdout, "{output_text}");
            let _ = stdout.flush();
        }
        return code;
    }

    let code = audit_single(&mut out, config, false, &mut cancel_rx).await;
    out.write_stdout();
    code
}
