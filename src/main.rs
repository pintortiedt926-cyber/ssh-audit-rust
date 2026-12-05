// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Thin CLI entrypoint for `ssh-audit`.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::io::{self, Write};
use std::process;

use ssh_audit_rs::cli::{CliAction, parse_args};
use ssh_audit_rs::execute;
use tokio::sync::watch;

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let no_color_env = std::env::var_os("NO_COLOR").is_some();

    let config = match parse_args(&raw_args, no_color_env) {
        CliAction::Exit {
            code,
            message,
            is_stderr,
        } => {
            if is_stderr {
                let mut err = io::stderr().lock();
                let _ = writeln!(err, "{message}");
            } else {
                let mut out = io::stdout().lock();
                let _ = writeln!(out, "{message}");
            }
            process::exit(code);
        }
        CliAction::Run(cfg) => cfg,
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error: failed to initialize async runtime: {e}");
            process::exit(ssh_audit_rs::error::exitcodes::UNKNOWN_ERROR);
        }
    };

    let exit_code = rt.block_on(async move {
        let (cancel_tx, cancel_rx) = watch::channel(false);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = cancel_tx.send(true);
            }
        });
        execute(&config, cancel_rx).await
    });

    process::exit(exit_code);
}
