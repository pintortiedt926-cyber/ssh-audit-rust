// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Standard text and batch audit report rendering matching upstream `ssh_audit.py`.

use std::collections::BTreeMap;

use crate::algorithms::db::{AlgCategory, AlgorithmDb};
use crate::algorithms::recommend::compute_recommendations;
use crate::algorithms::timeframe::Timeframe;
use crate::algorithms::version::get_since_text;
use crate::audit::config::AuditConfig;
use crate::audit::hostkey::is_rsa_family;
use crate::audit::post_process::post_process_findings;
use crate::error::exitcodes;
use crate::protocol::banner::Banner;
use crate::protocol::fingerprint::Fingerprint;
use crate::protocol::kex::{HostKeyInfo, Ssh2Kex};
use crate::protocol::software::{Software, product};
use crate::report::json::{AuditJsonInput, build_audit_json, format_json_value};
use crate::report::output_buffer::OutputBuffer;
use crate::transport::target::format_host_display;

/// Renders a section of algorithms and updates `program_retval` according to worst severity found.
#[allow(clippy::too_many_arguments)]
pub fn output_algorithms(
    out: &mut OutputBuffer,
    title: &str,
    db: &AlgorithmDb,
    cat: AlgCategory,
    algorithms: &[String],
    unknown_algs: &mut Vec<String>,
    is_json_output: bool,
    mut program_retval: i32,
    maxlen: usize,
    host_keys: Option<&BTreeMap<String, HostKeyInfo>>,
    dh_modulus_sizes: Option<&BTreeMap<String, u32>>,
) -> i32 {
    out.begin_section();
    for alg in algorithms {
        program_retval = output_algorithm(
            out,
            db,
            cat,
            alg,
            unknown_algs,
            program_retval,
            maxlen,
            host_keys,
            dh_modulus_sizes,
        );
    }
    out.end_section();

    if !out.is_section_empty() && !is_json_output {
        out.head(&format!("# {title}"), true);
        out.flush_section(false);
        out.sep();
    } else {
        out.discard_section();
    }
    program_retval
}

#[allow(clippy::too_many_arguments)]
fn output_algorithm(
    out: &mut OutputBuffer,
    db: &AlgorithmDb,
    cat: AlgCategory,
    alg_name: &str,
    unknown_algs: &mut Vec<String>,
    mut program_retval: i32,
    alg_max_len: usize,
    host_keys: Option<&BTreeMap<String, HostKeyInfo>>,
    dh_modulus_sizes: Option<&BTreeMap<String, u32>>,
) -> i32 {
    if alg_name.trim().is_empty() {
        return program_retval;
    }

    let prefix = format!("({}) ", cat.as_str());
    let effective_max = if alg_max_len == 0 {
        alg_name.len()
    } else {
        alg_max_len
    };
    let mut pad_len = if out.batch {
        0
    } else {
        effective_max.saturating_sub(alg_name.len())
    };

    let mut alg_name_with_size: Option<String> = None;
    if let Some(&mod_bits) = dh_modulus_sizes.and_then(|m| m.get(alg_name)) {
        alg_name_with_size = Some(format!("{alg_name} ({mod_bits}-bit)"));
        pad_len = pad_len.saturating_sub(11);
    } else if let Some(info) = host_keys.and_then(|m| m.get(alg_name)) {
        let ca_type_display = if is_rsa_family(&info.ca_key_type) {
            "RSA"
        } else {
            info.ca_key_type.as_str()
        };
        if !ca_type_display.is_empty() && info.ca_key_size > 0 {
            alg_name_with_size = Some(format!(
                "{alg_name} ({}-bit cert/{}-bit {ca_type_display} CA)",
                info.hostkey_size, info.ca_key_size
            ));
            pad_len = pad_len.saturating_sub(15);
        } else if is_rsa_family(alg_name) {
            alg_name_with_size = Some(format!("{alg_name} ({}-bit)", info.hostkey_size));
            pad_len = pad_len.saturating_sub(11);
        }
    }

    let padding = " ".repeat(pad_len);
    let mut texts: Vec<(&'static str, String)> = Vec::new();
    if let Some(rec) = db.get_with_gss_wildcard(cat, alg_name) {
        for t in &rec.fail {
            texts.push(("fail", t.clone()));
        }
        for t in &rec.warn {
            texts.push(("warn", t.clone()));
        }
        if let Some(since_text) = get_since_text(&rec.versions) {
            if !since_text.is_empty() {
                texts.push(("info", since_text));
            }
        }
        for t in &rec.info {
            texts.push(("info", t.clone()));
        }
        if texts.is_empty() {
            texts.push(("info", String::new()));
        }
    } else {
        texts.push(("warn", "unknown algorithm".to_owned()));
        unknown_algs.push(alg_name.to_owned());
    }

    let display_name = alg_name_with_size.as_deref().unwrap_or(alg_name);
    let mut first = true;
    let mut use_good_for_all = false;

    for (level, text) in texts {
        if level == "fail" {
            program_retval = exitcodes::FAILURE;
        } else if level == "warn" && program_retval != exitcodes::FAILURE {
            program_retval = exitcodes::WARNING;
        }

        if first && level == "info" {
            use_good_for_all = true;
        }

        let comment = if text.is_empty() {
            String::new()
        } else {
            format!("{padding} -- [{level}] {text}")
        };

        let line = if first {
            first = false;
            Some(format!("{prefix}{display_name}{comment}"))
        } else if out.verbose {
            Some(format!("{prefix}{display_name}{comment}"))
        } else if !text.is_empty() {
            let indent = " ".repeat(prefix.len() + display_name.len());
            Some(format!("{indent}{padding} `- [{level}] {text}"))
        } else {
            None
        };

        if let Some(rendered) = line {
            if use_good_for_all {
                out.good(&rendered, true, false);
            } else {
                match level {
                    "fail" => out.fail(&rendered, true, false, false),
                    "warn" => out.warn(&rendered, true, false),
                    _ => out.info(&rendered, true, false),
                }
            }
        }
    }

    program_retval
}

fn kex_maxlen(kex: Option<&Ssh2Kex>) -> usize {
    let Some(k) = kex else {
        return 0;
    };
    k.kex_algorithms
        .iter()
        .chain(k.key_algorithms.iter())
        .chain(k.server.encryption.iter())
        .chain(k.server.mac.iter())
        .map(String::len)
        .max()
        .unwrap_or(0)
}

fn output_security(
    out: &mut OutputBuffer,
    banner: Option<&Banner>,
    padlen: usize,
    is_json_output: bool,
) {
    out.begin_section();
    if let Some(b) = banner {
        if b.protocol.0 == 1 {
            let p = if out.batch {
                String::new()
            } else {
                " ".repeat(padlen.saturating_sub(14))
            };
            out.fail(
                &format!(
                    "(sec) SSH v1 enabled{p} -- SSH v1 can be exploited to recover plaintext passwords"
                ),
                true,
                false,
                false,
            );
        }
    }
    out.end_section();
    if !out.is_section_empty() && !is_json_output {
        out.head("# security", true);
        out.flush_section(false);
        out.sep();
    } else {
        out.discard_section();
    }
}

fn output_fingerprints(out: &mut OutputBuffer, kex: Option<&Ssh2Kex>, is_json_output: bool) {
    out.begin_section();
    if let Some(k) = kex {
        let mut fps: BTreeMap<String, Fingerprint> = BTreeMap::new();
        for (hk_type, info) in k.host_keys() {
            let normalized = if is_rsa_family(hk_type) {
                "ssh-rsa"
            } else {
                hk_type.as_str()
            };
            if !normalized.contains("-cert-") {
                fps.insert(
                    normalized.to_owned(),
                    Fingerprint::from_hostkey_blob(&info.raw_hostkey_bytes),
                );
            }
        }
        for (fp_type, fp) in fps {
            if fp_type.starts_with("ecdsa-") || fp_type == "ssh-dss" {
                if out.verbose {
                    out.warn(
                        &format!(
                            "(fin) {fp_type}: {} -- [info] this fingerprint type is insecure and should not be relied upon",
                            fp.sha256()
                        ),
                        true,
                        false,
                    );
                } else {
                    continue;
                }
            } else {
                out.good(&format!("(fin) {fp_type}: {}", fp.sha256()), true, false);
            }

            if out.verbose {
                out.warn(
                    &format!(
                        "(fin) {fp_type}: {} -- [info] do not rely on MD5 fingerprints for server identification; it is insecure for this use case",
                        fp.md5()
                    ),
                    true,
                    false,
                );
            }
        }
    }
    out.end_section();

    if !out.is_section_empty() && !is_json_output {
        out.head("# fingerprints", true);
        out.flush_section(false);
        out.sep();
    } else {
        out.discard_section();
    }
}

fn output_recommendations(
    out: &mut OutputBuffer,
    db: &AlgorithmDb,
    kex: Option<&Ssh2Kex>,
    suppress_list: &[String],
    software: Option<&Software>,
    is_json_output: bool,
    padlen: usize,
) -> bool {
    let mut perfect = true;
    out.begin_section();
    let recommendations = compute_recommendations(db, kex, suppress_list, software, true);

    for (level, actions) in &recommendations {
        for (action, by_type) in actions {
            for (alg_type, entries) in by_type {
                for entry in entries {
                    let p = if out.batch {
                        String::new()
                    } else {
                        " ".repeat(padlen.saturating_sub(entry.name.len()))
                    };
                    let (an, sg) = match action.as_str() {
                        "del" => {
                            perfect = false;
                            ("remove", "-")
                        }
                        "add" => ("append", "+"),
                        "chg" => {
                            perfect = false;
                            ("change", "!")
                        }
                        _ => ("?", "?"),
                    };
                    let notes = if entry.notes.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", entry.notes)
                    };
                    // Preserves upstream trailing space in recommendation lines.
                    let line = format!(
                        "(rec) {sg}{}{p}-- {alg_type} algorithm to {an}{notes} ",
                        entry.name
                    );
                    match level.as_str() {
                        "critical" => out.fail(&line, true, false, false),
                        "warning" => out.warn(&line, true, false),
                        _ => out.good(&line, true, false),
                    }
                }
            }
        }
    }
    out.end_section();

    if !out.is_section_empty() && !is_json_output {
        let title = match software {
            Some(sw) => format!("(for {})", sw.display(false)),
            None => String::new(),
        };
        out.head(&format!("# algorithm recommendations {title}"), true);
        out.flush_section(true);
        out.sep();
    } else {
        out.discard_section();
    }
    perfect
}

fn output_info(
    out: &mut OutputBuffer,
    software: Option<&Software>,
    client_audit: bool,
    any_problems: bool,
    is_json_output: bool,
    additional_notes: &[String],
) {
    out.begin_section();
    if client_audit && software.is_some_and(|sw| sw.product == product::PUTTY) {
        out.warn(
            "(nfo) PuTTY does not have the option of restricting any algorithms during the SSH handshake.",
            true,
            false,
        );
    }
    if any_problems {
        out.warn(
            "(nfo) For hardening guides on common OSes, a built-in list can be viewed with --list-hardening-guides, or an online list can be found at: <https://www.ssh-audit.com/hardening_guides.html>",
            true,
            false,
        );
    }
    for note in additional_notes {
        if !note.is_empty() {
            out.warn(&format!("(nfo) {note}"), true, false);
        }
    }
    out.end_section();

    if !out.is_section_empty() && !is_json_output {
        out.head("# additional info", true);
        out.flush_section(false);
        out.sep();
    } else {
        out.discard_section();
    }
}

/// Evaluates post-processing rules and writes either the text/batch or JSON audit report into `out`.
///
/// Returns the audit exit code (`GOOD`, `WARNING`, or `FAILURE`).
#[allow(clippy::too_many_arguments)]
pub fn render_audit_output(
    out: &mut OutputBuffer,
    config: &AuditConfig,
    db: &mut AlgorithmDb,
    banner: Option<&Banner>,
    header: &[String],
    client_host: Option<&str>,
    kex: Option<&Ssh2Kex>,
    print_target: bool,
) -> i32 {
    let mut program_retval = exitcodes::GOOD;
    let client_audit = client_host.is_some();

    let post = post_process_findings(db, banner, kex, client_audit);
    let mut additional_notes = post.additional_notes;

    // Report asymmetric client-to-server vs server-to-client proposals only when they actually differ,
    // preserving byte-for-byte upstream parity on symmetric KEXINIT exchanges.
    if let Some(k) = kex {
        let mut diffs = Vec::new();
        if k.client.encryption != k.server.encryption {
            diffs.push(format!(
                "client-to-server ciphers ({}) differ from server-to-client ciphers ({})",
                k.client.encryption.join(", "),
                k.server.encryption.join(", ")
            ));
        }
        if k.client.mac != k.server.mac {
            diffs.push(format!(
                "client-to-server MACs ({}) differ from server-to-client MACs ({})",
                k.client.mac.join(", "),
                k.server.mac.join(", ")
            ));
        }
        if !diffs.is_empty() {
            additional_notes.push(format!(
                "Asymmetric directional algorithms advertised: {}.",
                diffs.join("; ")
            ));
        }
    }

    let software = banner.and_then(Software::parse);

    out.begin_section();
    if print_target {
        let display_host = format_host_display(&config.host, config.port);
        out.good(&format!("(gen) target: {display_host}"), true, true);
    }
    if let Some(ip) = client_host {
        out.good(&format!("(gen) client IP: {ip}"), true, true);
    }
    if !header.is_empty() {
        out.info(&format!("(gen) header: {}", header.join("\n")), true, false);
    }
    if let Some(b) = banner {
        let banner_line = format!("(gen) banner: {b}");
        if b.protocol.0 == 1 {
            out.fail(&banner_line, true, false, false);
            out.fail("(gen) protocol SSH1 enabled", true, false, false);
        } else {
            out.good(&banner_line, true, false);
        }
        if !b.valid_ascii {
            out.warn("(gen) banner contains non-printable ASCII", true, false);
        }
        if let Some(ref sw) = software {
            out.good(&format!("(gen) software: {sw}"), true, false);
        }
    }
    if !client_audit {
        if let Some(k) = kex {
            let tf = Timeframe::from_kex(db, k, Some(true));
            if let Some(comp) = tf.format_compatibility(true) {
                out.good(&format!("(gen) compatibility: {comp}"), true, false);
            }
        }
    }
    if let Some(k) = kex {
        let comps: Vec<&str> = k
            .server
            .compression
            .iter()
            .map(String::as_str)
            .filter(|&x| x != "none")
            .collect();
        let cmptxt = if comps.is_empty() {
            "disabled".to_owned()
        } else {
            format!("enabled ({})", comps.join(", "))
        };
        out.good(&format!("(gen) compression: {cmptxt}"), true, false);
    }
    out.end_section();

    if !out.is_section_empty() && !config.json {
        out.head("# general", true);
        out.flush_section(false);
        out.sep();
    } else {
        out.discard_section();
    }

    let maxlen = kex_maxlen(kex) + 1;
    output_security(out, banner, maxlen, config.json);

    let mut unknown_algorithms: Vec<String> = Vec::new();
    if let Some(k) = kex {
        program_retval = output_algorithms(
            out,
            AlgCategory::Kex.title(),
            db,
            AlgCategory::Kex,
            &k.kex_algorithms,
            &mut unknown_algorithms,
            config.json,
            program_retval,
            maxlen,
            None,
            Some(k.dh_modulus_sizes()),
        );
        program_retval = output_algorithms(
            out,
            AlgCategory::Key.title(),
            db,
            AlgCategory::Key,
            &k.key_algorithms,
            &mut unknown_algorithms,
            config.json,
            program_retval,
            maxlen,
            Some(k.host_keys()),
            None,
        );
        program_retval = output_algorithms(
            out,
            AlgCategory::Enc.title(),
            db,
            AlgCategory::Enc,
            &k.server.encryption,
            &mut unknown_algorithms,
            config.json,
            program_retval,
            maxlen,
            None,
            None,
        );
        program_retval = output_algorithms(
            out,
            AlgCategory::Mac.title(),
            db,
            AlgCategory::Mac,
            &k.server.mac,
            &mut unknown_algorithms,
            config.json,
            program_retval,
            maxlen,
            None,
            None,
        );

        // Also inspect client-to-server ciphers/MACs if asymmetric so weak c2s-only algorithms affect severity.
        for alg in &k.client.encryption {
            if !k.server.encryption.contains(alg) && !alg.trim().is_empty() {
                if let Some(rec) = db.get(AlgCategory::Enc, alg) {
                    if !rec.fail.is_empty() {
                        program_retval = exitcodes::FAILURE;
                    } else if !rec.warn.is_empty() && program_retval != exitcodes::FAILURE {
                        program_retval = exitcodes::WARNING;
                    }
                } else if program_retval != exitcodes::FAILURE {
                    program_retval = exitcodes::WARNING;
                }
            }
        }
        for alg in &k.client.mac {
            if !k.server.mac.contains(alg) && !alg.trim().is_empty() {
                if let Some(rec) = db.get(AlgCategory::Mac, alg) {
                    if !rec.fail.is_empty() {
                        program_retval = exitcodes::FAILURE;
                    } else if !rec.warn.is_empty() && program_retval != exitcodes::FAILURE {
                        program_retval = exitcodes::WARNING;
                    }
                } else if program_retval != exitcodes::FAILURE {
                    program_retval = exitcodes::WARNING;
                }
            }
        }
    }

    output_fingerprints(out, kex, config.json);
    let perfect_config = output_recommendations(
        out,
        db,
        kex,
        &post.suppress_list,
        software.as_ref(),
        config.json,
        maxlen,
    );
    output_info(
        out,
        software.as_ref(),
        client_audit,
        !perfect_config,
        config.json,
        &additional_notes,
    );

    if config.json {
        out.reset();
        let target_label = format!("{}:{}", config.host, config.port);
        let report = build_audit_json(&AuditJsonInput {
            target_host_and_port: &target_label,
            db,
            banner,
            kex,
            client_host,
            software: software.as_ref(),
            suppress_list: &post.suppress_list,
            additional_notes: &additional_notes,
        });
        if let Ok(serialized) = format_json_value(&report, config.json_print_indent) {
            out.info(&serialized, true, true);
        }
    } else if !unknown_algorithms.is_empty() {
        out.warn(
            &format!(
                "\n\n!!! WARNING: unknown algorithm(s) found!: {}.  If this is the latest version of ssh-audit (see <https://github.com/jtesta/ssh-audit/releases>), please create a new Github issue at <https://github.com/jtesta/ssh-audit/issues> with the full output above.\n",
                unknown_algorithms.join(",")
            ),
            true,
            false,
        );
    }

    program_retval
}
