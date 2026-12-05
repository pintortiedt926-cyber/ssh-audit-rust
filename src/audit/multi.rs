// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)

//! Concurrent multi-target auditing (`-T`/`--targets`) with bounded concurrency and cancellation.

use std::sync::Arc;

use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::audit::config::AuditConfig;
use crate::audit::runner::audit_single;
use crate::error::exitcodes;
use crate::report::output_buffer::OutputBuffer;
use crate::transport::target::parse_host_and_port;

/// Individual worker outcome for a single target host.
#[derive(Debug, Clone)]
pub struct TargetScanOutcome {
    pub host: String,
    pub port: u16,
    pub exit_code: i32,
    pub output: String,
}

/// Executes scans over `config.target_list` capped to `config.threads` concurrent tasks.
///
/// Returns `(overall_ranked_exit_code, formatted_stdout_output)`.
pub async fn audit_targets(
    config: &AuditConfig,
    cancel_rx: watch::Receiver<bool>,
) -> (i32, String) {
    let mut targets: Vec<(String, u16)> = Vec::with_capacity(config.target_list.len());
    for raw in &config.target_list {
        match parse_host_and_port(raw, config.port) {
            Ok((host, port)) if !host.is_empty() => targets.push((host, port)),
            Ok(_) => {
                return (
                    exitcodes::UNKNOWN_ERROR,
                    format!("Error: invalid target entry in targets file: {raw}"),
                );
            }
            Err(e) => {
                return (
                    exitcodes::UNKNOWN_ERROR,
                    format!("Error: invalid target entry '{raw}': {e}"),
                );
            }
        }
    }

    let total = targets.len();
    if total == 0 {
        return if config.json {
            (exitcodes::GOOD, "[]\n".to_owned())
        } else {
            (exitcodes::GOOD, String::new())
        };
    }

    if config.verbose || config.debug {
        let prefix = if config.threads > total {
            "(at most) "
        } else {
            ""
        };
        println!(
            "Scanning {total} targets with {prefix}{} threads...",
            config.threads
        );
    }

    let semaphore = Arc::new(Semaphore::new(config.threads.max(1)));
    let shared_cfg = Arc::new(config.clone());
    let mut join_set: JoinSet<TargetScanOutcome> = JoinSet::new();

    for (host, port) in targets {
        let sem = Arc::clone(&semaphore);
        let cfg = Arc::clone(&shared_cfg);
        let mut rx = cancel_rx.clone();
        join_set.spawn(async move {
            let permit = tokio::select! {
                p = sem.acquire_owned() => p.ok(),
                _ = rx.changed() => None,
            };
            let Some(_permit) = permit else {
                return TargetScanOutcome {
                    host,
                    port,
                    exit_code: exitcodes::CONNECTION_ERROR,
                    output: "[exception] operation cancelled".to_owned(),
                };
            };
            if *rx.borrow() {
                return TargetScanOutcome {
                    host,
                    port,
                    exit_code: exitcodes::CONNECTION_ERROR,
                    output: "[exception] operation cancelled".to_owned(),
                };
            }

            let worker_cfg = cfg.for_target(host.clone(), port);
            let mut out = OutputBuffer::new(true);
            out.verbose = worker_cfg.verbose;
            out.debug = worker_cfg.debug;
            if worker_cfg.json {
                out.json = true;
                out.use_colors = false;
            }
            out.v(&format!("Running against: {host}:{port}..."), true);

            let code = audit_single(&mut out, &worker_cfg, true, &mut rx).await;
            let text = out.take_buffer();
            TargetScanOutcome {
                host,
                port,
                exit_code: code,
                output: text,
            }
        });
    }

    let mut overall_code = exitcodes::GOOD;
    let mut combined = String::new();
    if config.json {
        combined.push('[');
    }

    let mut processed = 0usize;
    while let Some(joined) = join_set.join_next().await {
        let outcome = match joined {
            Ok(o) => o,
            Err(e) => TargetScanOutcome {
                host: String::new(),
                port: 0,
                exit_code: exitcodes::UNKNOWN_ERROR,
                output: format!("Worker task error: {e}"),
            },
        };
        overall_code = exitcodes::max_ranked(overall_code, outcome.exit_code);
        combined.push_str(&outcome.output);
        if !config.json {
            combined.push('\n');
        }
        processed += 1;
        if processed < total {
            if config.json {
                combined.push_str(", ");
            } else {
                combined.push_str(&"-".repeat(80));
                combined.push_str("\n\n");
            }
        }
    }

    if config.json {
        combined.push_str("]\n");
    }

    (overall_code, combined)
}
