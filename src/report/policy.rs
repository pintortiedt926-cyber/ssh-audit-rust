// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2020-2026 Joe Testa (jtesta@positronsecurity.com)

//! Policy audit evaluation and built-in policy listing renderers.

use serde::Serialize;

use crate::audit::config::AuditConfig;
use crate::policy::{Policy, PolicyMismatch, builtin};
use crate::protocol::banner::Banner;
use crate::protocol::kex::Ssh2Kex;
use crate::report::json::format_json_value;
use crate::report::output_buffer::OutputBuffer;
use crate::transport::target::format_host_display;

#[derive(Debug, Serialize)]
struct PolicyReportJson<'a> {
    errors: &'a [PolicyMismatch],
    host: &'a str,
    passed: bool,
    policy: &'a str,
    port: u16,
    warnings: Vec<String>,
}

/// Evaluates `policy` and renders either text or JSON results into `out`.
///
/// Returns `true` if the target passed policy validation.
pub fn render_policy_evaluation(
    out: &mut OutputBuffer,
    config: &AuditConfig,
    policy: &Policy,
    banner: Option<&Banner>,
    client_host: Option<&str>,
    kex: Option<&Ssh2Kex>,
) -> bool {
    let eval = policy.evaluate(banner, kex);
    if config.json {
        let mut warnings = Vec::new();
        if policy.is_outdated_builtin_policy() {
            warnings.push("A newer version of this built-in policy is available.".to_owned());
        }
        let payload = PolicyReportJson {
            errors: &eval.errors,
            host: &config.host,
            passed: eval.passed,
            policy: policy.name_and_version(),
            port: config.port,
            warnings,
        };
        if let Ok(json_str) = format_json_value(&payload, config.json_print_indent) {
            out.info(&json_str, true, true);
        }
    } else {
        let spacing = if config.client_audit {
            out.info(
                &format!("Client IP: {}", client_host.unwrap_or("")),
                true,
                false,
            );
            "   "
        } else {
            let host_disp = format_host_display(&config.host, config.port);
            out.info(&format!("Host:   {host_disp}"), true, false);
            ""
        };
        out.info(
            &format!("Policy: {spacing}{}", policy.name_and_version()),
            true,
            false,
        );
        out.info(&format!("Result: {spacing}"), false, false);

        #[cfg(windows)]
        let (icon_good, icon_fail) = ("", "");
        #[cfg(not(windows))]
        let (icon_good, icon_fail) = ("\u{2714} ", "\u{274c} ");

        if eval.passed {
            out.good(&format!("{icon_good}Passed"), true, false);
        } else {
            out.fail(&format!("{icon_fail}Failed!"), true, false, false);
            out.warn(&format!("\nErrors:\n{}", eval.error_text), true, false);
        }

        if policy.is_outdated_builtin_policy() {
            out.warn(
                "Note: A newer version of this built-in policy is available.  Use the -L option to view all available versions.",
                true,
                false,
            );
        }
    }

    eval.passed
}

/// Renders the list of all built-in server and client policies (`-L`/`--list-policies`).
pub fn render_policy_list(out: &mut OutputBuffer, verbose: bool) -> bool {
    let Ok((server_names, client_names)) = builtin::list_builtin_policies(verbose) else {
        out.fail("Error: no built-in policies found!", true, false, false);
        return false;
    };

    if !server_names.is_empty() {
        out.head("\nServer policies:\n", true);
        out.info(&format!("  * {}", server_names.join("\n  * ")), true, false);
    }

    if !client_names.is_empty() {
        out.head("\nClient policies:\n", true);
        out.info(&format!("  * {}", client_names.join("\n  * ")), true, false);
    }

    out.sep();
    if server_names.is_empty() && client_names.is_empty() {
        out.fail("Error: no built-in policies found!", true, false, false);
        false
    } else {
        out.info(
            "\nHint: Use -P and provide the full name of a policy to run a policy scan with.\n",
            true,
            false,
        );
        out.info(
            "Hint: Use -L -v to see the change log for each policy, as well as previous versions.\n",
            true,
            false,
        );
        out.info(
            "Note: the general OpenSSH policies apply to the official releases only. OS distributions may back-port changes that cause failures (for example, Debian 11 back-ported the strict KEX mode into their package of OpenSSH v8.4, whereas it was only officially added to OpenSSH v9.6 and later).  In these cases, consider creating a custom policy (-M option).\n",
            true,
            false,
        );
        out.info(
            "Note: instructions for hardening targets, which correspond to the above policies, can be found at: <https://ssh-audit.com/hardening_guides.html>\n",
            true,
            false,
        );
        true
    }
}
