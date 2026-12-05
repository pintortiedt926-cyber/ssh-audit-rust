// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Single-target SSH server and client audit execution flow.

use std::path::Path;

use tokio::sync::watch;

use crate::algorithms::db::AlgorithmDb;
use crate::audit::config::AuditConfig;
use crate::audit::gex::{run_gex_test, run_granular_gex_test};
use crate::audit::hostkey::run_hostkey_test;
use crate::error::{AuditError, PolicyError, exitcodes};
use crate::policy::Policy;
use crate::protocol::kex::Ssh2Kex;
use crate::protocol::msg;
use crate::report::output_buffer::OutputBuffer;
use crate::report::policy::render_policy_evaluation;
use crate::report::text::render_audit_output;
use crate::transport::listener::listen_and_accept;
use crate::transport::stream::{PacketRead, SshSession};
use crate::transport::target::is_ipv6_address;
use crate::transport::{connect_session, format_connect_exception};

/// Runs a complete audit for a single server or incoming client connection.
///
/// Never executes active connection rate tests or DoS probes (`--dheat`, `--conn-rate-test`).
pub async fn audit_single(
    out: &mut OutputBuffer,
    config: &AuditConfig,
    print_target: bool,
    cancel: &mut watch::Receiver<bool>,
) -> i32 {
    out.batch = config.batch;
    out.verbose = config.verbose;
    out.debug = config.debug;
    out.set_level(config.level);
    out.use_colors = config.colors && !config.json;
    out.json = config.json;

    let (session, client_host) = if config.client_audit {
        out.v(
            &format!("Listening for client connection on port {}...", config.port),
            true,
        );
        let listen_timeout = if config.timeout_set {
            Some(config.timeout)
        } else {
            None
        };
        match listen_and_accept(config.port, config.timeout, listen_timeout, out, cancel).await {
            Ok(accepted) => (accepted.session, Some(accepted.client_ip)),
            Err(AuditError::Timeout) => {
                println!("Timeout elapsed.  Terminating...");
                return exitcodes::CONNECTION_ERROR;
            }
            Err(AuditError::Cancelled) => {
                out.fail("[exception] operation cancelled", true, false, false);
                return exitcodes::CONNECTION_ERROR;
            }
            Err(AuditError::Connection(msg_str)) => {
                eprintln!("{msg_str}");
                return exitcodes::CONNECTION_ERROR;
            }
            Err(e) => {
                out.fail(&format_connect_exception(&e), true, false, false);
                return exitcodes::CONNECTION_ERROR;
            }
        }
    } else {
        let display_host = if is_ipv6_address(&config.host) {
            format!("[{}]", config.host)
        } else {
            config.host.clone()
        };
        out.v(
            &format!("Starting audit of {display_host}:{}...", config.port),
            true,
        );
        let opts = config.connect_options();
        match connect_session(&opts, out, cancel).await {
            Ok(s) => (s, None),
            Err(e) => {
                out.fail(&format_connect_exception(&e), true, false, false);
                return exitcodes::CONNECTION_ERROR;
            }
        }
    };

    audit_session(
        out,
        config,
        session,
        client_host,
        print_target,
        true,
        cancel,
    )
    .await
}

/// Runs the SSHv2 identification and `KEXINIT` audit over an already-connected [`SshSession`].
///
/// When `allow_active_probes` is `true` and `!config.client_audit`, also executes safe
/// host key extraction (`HostKeyTest`) and DH group exchange checks (`GEXTest` / `--gex-test`).
pub async fn audit_session(
    out: &mut OutputBuffer,
    config: &AuditConfig,
    mut session: SshSession,
    client_host: Option<String>,
    print_target: bool,
    allow_active_probes: bool,
    cancel: &mut watch::Receiver<bool>,
) -> i32 {
    out.batch = config.batch;
    out.verbose = config.verbose;
    out.debug = config.debug;
    out.set_level(config.level);
    out.use_colors = config.colors && !config.json;
    out.json = config.json;

    let mut db = match AlgorithmDb::new_for_audit() {
        Ok(d) => d,
        Err(e) => {
            out.fail(&format!("[exception] {e}"), true, false, false);
            return exitcodes::UNKNOWN_ERROR;
        }
    };

    let (banner, header, banner_err) = match session.get_banner(out, cancel).await {
        Ok(v) => v,
        Err(e) => {
            session.close().await;
            out.fail(&format_connect_exception(&e), true, false, false);
            return exitcodes::CONNECTION_ERROR;
        }
    };

    let mut err: Option<String> = None;
    if banner.is_none() {
        err = Some(match banner_err {
            None => "[exception] did not receive banner.".to_owned(),
            Some(e) => format!("[exception] did not receive banner: {e}"),
        });
    }

    let mut kex_payload: Option<Vec<u8>> = None;
    if err.is_none() {
        if let Err(e) = session.send_default_kexinit(out, cancel).await {
            if matches!(e, AuditError::Cancelled) {
                session.close().await;
                out.fail("[exception] operation cancelled", true, false, false);
                return exitcodes::CONNECTION_ERROR;
            }
            // Match upstream: continue to read_packet to capture server error message if peer sent one before closing.
            out.d(&format!("send_kexinit returned error: {e}"), false);
        }

        match session.read_packet(cancel).await {
            PacketRead::Packet(ty, payload) => {
                if ty == msg::MSG_KEXINIT {
                    kex_payload = Some(payload);
                } else {
                    err = Some(format!(
                        "[exception] did not receive MSG_KEXINIT ({}), instead received unknown message ({ty})",
                        msg::MSG_KEXINIT
                    ));
                }
            }
            PacketRead::StreamError(payload_txt) => {
                err = Some(format!("[exception] error reading packet ({payload_txt})"));
            }
            PacketRead::ProtocolViolation(pe) => {
                session.close().await;
                out.fail(&format!("[exception] {pe}"), true, false, false);
                return exitcodes::CONNECTION_ERROR;
            }
            PacketRead::Cancelled => {
                session.close().await;
                out.fail("[exception] operation cancelled", true, false, false);
                return exitcodes::CONNECTION_ERROR;
            }
        }
    }

    session.close().await;

    if let Some(err_str) = err {
        let _ = render_audit_output(
            out,
            config,
            &mut db,
            banner.as_ref(),
            &header,
            None,
            None,
            false,
        );
        out.fail(&err_str, true, false, false);
        return exitcodes::CONNECTION_ERROR;
    }

    let Some(raw_kex) = kex_payload else {
        out.fail("[exception] missing KEXINIT payload", true, false, false);
        return exitcodes::CONNECTION_ERROR;
    };

    let mut kex = match Ssh2Kex::parse(&raw_kex) {
        Ok(k) => {
            out.d(&k.to_string(), false);
            k
        }
        Err(e) => {
            out.fail(
                &format!("Failed to parse server's kex: {e}"),
                true,
                false,
                false,
            );
            return exitcodes::CONNECTION_ERROR;
        }
    };

    if allow_active_probes && !config.client_audit {
        let opts = config.connect_options();
        if let Err(AuditError::Cancelled) =
            run_hostkey_test(out, &opts, &mut kex, &mut db, cancel).await
        {
            out.fail("[exception] operation cancelled", true, false, false);
            return exitcodes::CONNECTION_ERROR;
        }

        if let Some(ref gex_spec) = config.gex_test {
            return match run_granular_gex_test(
                out,
                &opts,
                &kex,
                gex_spec,
                config.json,
                config.json_print_indent,
                cancel,
            )
            .await
            {
                Ok(code) => code,
                Err(AuditError::Cancelled) => {
                    out.fail("[exception] operation cancelled", true, false, false);
                    exitcodes::CONNECTION_ERROR
                }
                Err(e) => {
                    out.fail(&format!("[exception] {e}"), true, false, false);
                    exitcodes::FAILURE
                }
            };
        }

        if let Err(AuditError::Cancelled) =
            run_gex_test(out, &opts, banner.as_ref(), &mut kex, &mut db, cancel).await
        {
            out.fail("[exception] operation cancelled", true, false, false);
            return exitcodes::CONNECTION_ERROR;
        }

        out.d(
            "Active connection rate testing is disabled by design in ssh-audit-rs.",
            false,
        );
    }

    if config.make_policy {
        let source = if config.client_audit {
            client_host.as_deref()
        } else {
            Some(config.host.as_str())
        };
        let policy_data = Policy::create(source, banner.as_ref(), Some(&kex), config.client_audit);
        if let Some(ref path_str) = config.policy_file {
            match Policy::write_new_file(Path::new(path_str), &policy_data) {
                Ok(()) => {
                    out.info(
                        &format!(
                            "Wrote policy to {path_str}.  Customize as necessary, then run a policy scan with -P option."
                        ),
                        true,
                        true,
                    );
                }
                Err(PolicyError::AlreadyExists(p)) => {
                    out.info(&format!("Error: file already exists: {p}"), true, true);
                }
                Err(PolicyError::PermissionDenied(e)) => {
                    out.info(&format!("Error: insufficient permissions: {e}"), true, true);
                }
                Err(e) => {
                    out.info(&format!("Error: {e}"), true, true);
                }
            }
        }
        return exitcodes::GOOD;
    }

    if let Some(ref policy) = config.policy {
        let passed = render_policy_evaluation(
            out,
            config,
            policy,
            banner.as_ref(),
            client_host.as_deref(),
            Some(&kex),
        );
        return if passed {
            exitcodes::GOOD
        } else {
            exitcodes::FAILURE
        };
    }

    render_audit_output(
        out,
        config,
        &mut db,
        banner.as_ref(),
        &header,
        client_host.as_deref(),
        Some(&kex),
        print_target,
    )
}
