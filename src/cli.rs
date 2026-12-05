// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Upstream-compatible CLI argument parser built on `clap`.

use std::path::PathBuf;
use std::time::Duration;

use clap::parser::ValueSource;
use clap::{Arg, ArgAction, Command};

use crate::audit::config::{
    AuditConfig, DEFAULT_CLIENT_AUDIT_PORT, DEFAULT_SERVER_PORT, DEFAULT_THREADS,
    DEFAULT_TIMEOUT_SECS, MAX_THREADS,
};
use crate::audit::gex::GexTestSpec;
use crate::error::{AuditError, PolicyError, exitcodes};
use crate::policy::Policy;
use crate::protocol::limits::MAX_TARGETS_FILE_BYTES;
use crate::report::output_buffer::OutputLevel;
use crate::transport::target::{
    IpVersionPreference, parse_host_and_port, parse_socks5_proxy, parse_valid_port,
};

/// Pinned upstream compatibility version string.
pub const UPSTREAM_VERSION: &str = "v3.9.0";
/// Crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Outcome of parsing raw command-line arguments (excluding `argv[0]`).
#[derive(Debug)]
pub enum CliAction {
    /// Proceed with an offline query or network audit using the validated config.
    Run(Box<AuditConfig>),
    /// Print text to stdout (`is_stderr = false`) or stderr (`is_stderr = true`) and exit with `code`.
    Exit {
        code: i32,
        message: String,
        is_stderr: bool,
    },
}

/// Builds the `clap::Command` definition mirroring upstream `ssh-audit` v3.9.0 CLI options.
#[must_use]
pub fn build_command() -> Command {
    Command::new("ssh-audit")
        .about(format!(
            "# ssh-audit-rs {CRATE_VERSION} (upstream baseline {UPSTREAM_VERSION}), independent native Rust port of https://github.com/jtesta/ssh-audit"
        ))
        .disable_version_flag(true)
        .arg(
            Arg::new("version")
                .long("version")
                .action(ArgAction::SetTrue)
                .help("print version information"),
        )
        .arg(
            Arg::new("ipv4")
                .short('4')
                .long("ipv4")
                .action(ArgAction::SetTrue)
                .help("enable IPv4 (order of precedence; combine as -46 or -64)"),
        )
        .arg(
            Arg::new("ipv6")
                .short('6')
                .long("ipv6")
                .action(ArgAction::SetTrue)
                .help("enable IPv6 (order of precedence; combine as -46 or -64)"),
        )
        .arg(
            Arg::new("batch")
                .short('b')
                .long("batch")
                .action(ArgAction::SetTrue)
                .help("batch output"),
        )
        .arg(
            Arg::new("client_audit")
                .short('c')
                .long("client-audit")
                .action(ArgAction::SetTrue)
                .help("starts a server on port 2222 to audit client software config (use -p to change port; use -t to change timeout)"),
        )
        .arg(
            Arg::new("debug")
                .short('d')
                .long("debug")
                .action(ArgAction::SetTrue)
                .help("enable debugging output"),
        )
        .arg(
            Arg::new("gex_test")
                .short('g')
                .long("gex-test")
                .value_name("<min1:pref1:max1[,...]> / <x-y[:step]>")
                .help("conducts a bounded Diffie-Hellman GEX modulus size test (max 256 probes)"),
        )
        .arg(
            Arg::new("json")
                .short('j')
                .long("json")
                .action(ArgAction::Count)
                .help("enable JSON output (use -jj to enable 4-space indentation)"),
        )
        .arg(
            Arg::new("level")
                .short('l')
                .long("level")
                .value_parser(["info", "warn", "fail"])
                .default_value("info")
                .help("minimum output level"),
        )
        .arg(
            Arg::new("list_policies")
                .short('L')
                .long("list-policies")
                .action(ArgAction::SetTrue)
                .help("list all official built-in policies (combine with -v for change logs)"),
        )
        .arg(
            Arg::new("make_policy")
                .short('M')
                .long("make-policy")
                .value_name("custom_policy.txt")
                .help("creates a policy based on the target and stores it in the file path specified"),
        )
        .arg(
            Arg::new("manual")
                .short('m')
                .long("manual")
                .action(ArgAction::SetTrue)
                .help("print the built-in man page"),
        )
        .arg(
            Arg::new("no_colors")
                .short('n')
                .long("no-colors")
                .action(ArgAction::SetTrue)
                .help("disable colors (automatic when NO_COLOR environment variable is set)"),
        )
        .arg(
            Arg::new("policy")
                .short('P')
                .long("policy")
                .value_name("\"Built-In Policy Name\" / custom_policy.txt")
                .help("run a policy test using a built-in policy name or custom policy path"),
        )
        .arg(
            Arg::new("port")
                .short('p')
                .long("port")
                .value_name("N")
                .allow_hyphen_values(true)
                .help("the TCP port to connect to (or listen on when -c is used; default port for -T)"),
        )
        .arg(
            Arg::new("targets")
                .short('T')
                .long("targets")
                .value_name("targets.txt")
                .help("a file containing a list of target hosts (one per line, HOST[:PORT])"),
        )
        .arg(
            Arg::new("timeout")
                .short('t')
                .long("timeout")
                .value_name("N")
                .allow_hyphen_values(true)
                .default_value("5")
                .help("timeout (in seconds) for connection and reading"),
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .action(ArgAction::SetTrue)
                .help("enable verbose output"),
        )
        .arg(
            Arg::new("conn_rate_test")
                .long("conn-rate-test")
                .value_name("N[:max_rate]")
                .allow_hyphen_values(true)
                .help("[UNSUPPORTED] active connection rate test is intentionally disabled"),
        )
        .arg(
            Arg::new("dheat")
                .long("dheat")
                .value_name("N[:kex[:e_len]]")
                .allow_hyphen_values(true)
                .help("[UNSUPPORTED] DHEat DoS/load-generation mode is intentionally disabled"),
        )
        .arg(
            Arg::new("get_hardening_guide")
                .long("get-hardening-guide")
                .value_name("platform")
                .help("retrieves the built-in hardening guide for the specified platform name"),
        )
        .arg(
            Arg::new("list_hardening_guides")
                .long("list-hardening-guides")
                .action(ArgAction::SetTrue)
                .help("list all official built-in hardening guides (combine with -v for change logs)"),
        )
        .arg(
            Arg::new("lookup")
                .long("lookup")
                .value_name("alg1[,alg2,...]")
                .help("looks up algorithm(s) in the embedded database without connecting to a server"),
        )
        .arg(
            Arg::new("skip_rate_test")
                .long("skip-rate-test")
                .action(ArgAction::SetTrue)
                .help("accepted for CLI compatibility (active connection rate tests are never run)"),
        )
        .arg(
            Arg::new("socks5")
                .long("socks5")
                .value_name("host:port")
                .help("connect via a SOCKS5 proxy (no-auth RFC 1928)"),
        )
        .arg(
            Arg::new("threads")
                .long("threads")
                .value_name("N")
                .allow_hyphen_values(true)
                .default_value("32")
                .help("maximum concurrent scans when using -T/--targets"),
        )
        .arg(
            Arg::new("host")
                .value_name("host")
                .required(false)
                .help("target hostname, IPv4/IPv6 address, or unix:///path/to/socket"),
        )
}

/// Scans raw arguments (excluding `argv[0]`) to preserve the exact order of `-4`/`--ipv4` vs `-6`/`--ipv6`.
///
/// Correctly handles bundled short options like `-46` (`[4, 6]`), `-64` (`[6, 4]`), and `-bn64`.
#[must_use]
pub fn extract_ip_version_order(raw_args: &[String]) -> Vec<u8> {
    const SHORT_WITH_VALUE: [char; 7] = ['g', 'l', 'M', 'P', 'p', 'T', 't'];
    const LONG_WITH_VALUE: [&str; 13] = [
        "--gex-test",
        "--level",
        "--make-policy",
        "--policy",
        "--port",
        "--targets",
        "--timeout",
        "--conn-rate-test",
        "--dheat",
        "--get-hardening-guide",
        "--lookup",
        "--socks5",
        "--threads",
    ];

    let mut order: Vec<u8> = Vec::with_capacity(2);
    let mut skip_next = false;

    for arg in raw_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "--" {
            break;
        }
        if arg == "--ipv4" {
            if !order.contains(&4) {
                order.push(4);
            }
            continue;
        }
        if arg == "--ipv6" {
            if !order.contains(&6) {
                order.push(6);
            }
            continue;
        }
        if arg.starts_with("--") {
            if !arg.contains('=') && LONG_WITH_VALUE.contains(&arg.as_str()) {
                skip_next = true;
            }
            continue;
        }
        if let Some(cluster) = arg.strip_prefix('-') {
            if cluster.is_empty() {
                continue;
            }
            let mut chars = cluster.chars();
            while let Some(ch) = chars.next() {
                if SHORT_WITH_VALUE.contains(&ch) {
                    // Remaining characters in cluster belong to the option's value; if empty, next token does.
                    if chars.as_str().is_empty() {
                        skip_next = true;
                    }
                    break;
                }
                if ch == '4' && !order.contains(&4) {
                    order.push(4);
                } else if ch == '6' && !order.contains(&6) {
                    order.push(6);
                }
            }
        }
    }

    order
}

/// Parses CLI arguments (`argv[1..]`) with an explicit `no_color_env` indicator for testability.
pub fn parse_args(raw_args: &[String], no_color_env: bool) -> CliAction {
    if raw_args.is_empty() {
        let mut cmd = build_command();
        let help = cmd.render_help().to_string();
        return CliAction::Exit {
            code: exitcodes::UNKNOWN_ERROR,
            message: help,
            is_stderr: false,
        };
    }

    let mut argv = Vec::with_capacity(raw_args.len() + 1);
    argv.push("ssh-audit".to_owned());
    argv.extend(raw_args.iter().cloned());

    let matches = match build_command().try_get_matches_from(argv) {
        Ok(m) => m,
        Err(e) => {
            use clap::error::ErrorKind;
            let is_help = matches!(e.kind(), ErrorKind::DisplayHelp);
            return CliAction::Exit {
                code: if is_help {
                    exitcodes::GOOD
                } else {
                    exitcodes::UNKNOWN_ERROR
                },
                message: e.to_string(),
                is_stderr: !is_help,
            };
        }
    };

    if matches.get_flag("version") {
        return CliAction::Exit {
            code: exitcodes::GOOD,
            message: format!("ssh-audit-rs {CRATE_VERSION} (upstream baseline {UPSTREAM_VERSION})"),
            is_stderr: false,
        };
    }

    // Explicitly refuse intentionally excluded DoS and active load-generation flags.
    if matches.contains_id("dheat") {
        return CliAction::Exit {
            code: exitcodes::UNKNOWN_ERROR,
            message: "Error: --dheat is intentionally unsupported in ssh-audit-rs. Denial-of-service and load-generation modes are not included.".to_owned(),
            is_stderr: true,
        };
    }
    if matches.contains_id("conn_rate_test") {
        return CliAction::Exit {
            code: exitcodes::UNKNOWN_ERROR,
            message: "Error: --conn-rate-test is intentionally unsupported in ssh-audit-rs. Active connection rate and stress tests are not included.".to_owned(),
            is_stderr: true,
        };
    }

    match build_config_from_matches(&matches, raw_args, no_color_env) {
        Ok(cfg) => CliAction::Run(Box::new(cfg)),
        Err(msg) => CliAction::Exit {
            code: exitcodes::UNKNOWN_ERROR,
            message: msg,
            is_stderr: true,
        },
    }
}

fn build_config_from_matches(
    matches: &clap::ArgMatches,
    raw_args: &[String],
    no_color_env: bool,
) -> Result<AuditConfig, String> {
    let json_count = matches.get_count("json");
    let json = json_count > 0;
    let mut cfg = AuditConfig {
        colors: !matches.get_flag("no_colors") && !no_color_env && !json,
        batch: matches.get_flag("batch"),
        client_audit: matches.get_flag("client_audit"),
        debug: matches.get_flag("debug"),
        verbose: matches.get_flag("verbose"),
        list_policies: matches.get_flag("list_policies"),
        list_hardening_guides: matches.get_flag("list_hardening_guides"),
        get_hardening_guide: matches.get_one::<String>("get_hardening_guide").cloned(),
        manual: matches.get_flag("manual"),
        lookup: matches.get_one::<String>("lookup").cloned(),
        skip_rate_test: true, // Active rate tests are never executed in ssh-audit-rs.
        json,
        json_print_indent: json_count > 1,
        ..AuditConfig::default()
    };

    if let Some(level_str) = matches.get_one::<String>("level") {
        cfg.level = OutputLevel::parse(level_str)
            .ok_or_else(|| format!("Error: invalid level: {level_str}"))?;
    }

    let ip_order = extract_ip_version_order(raw_args);
    cfg.ip_preference = IpVersionPreference::from_order(&ip_order);

    if let Some(socks_raw) = matches.get_one::<String>("socks5") {
        let _ = parse_socks5_proxy(socks_raw).map_err(|e| format!("Error: {e}"))?;
        cfg.socks5_proxy = Some(socks_raw.clone());
    }

    if let Some(gex_raw) = matches.get_one::<String>("gex_test") {
        let spec = GexTestSpec::parse(gex_raw).map_err(|e| match e {
            AuditError::InvalidConfig(s) => s,
            other => other.to_string(),
        })?;
        cfg.gex_test = Some(spec);
    }

    if let Some(threads_raw) = matches.get_one::<String>("threads") {
        let parsed = threads_raw
            .parse::<i64>()
            .map_err(|_| format!("Error: invalid number of threads: {threads_raw}"))?;
        if parsed < 1 {
            return Err(format!("Error: invalid number of threads: {threads_raw}"));
        }
        let threads_usize = usize::try_from(parsed).unwrap_or(MAX_THREADS);
        if threads_usize > MAX_THREADS {
            return Err(format!(
                "Error: number of threads ({threads_usize}) exceeds maximum allowed ({MAX_THREADS})"
            ));
        }
        cfg.threads = threads_usize;
    } else {
        cfg.threads = DEFAULT_THREADS;
    }

    let timeout_explicit = matches.value_source("timeout") == Some(ValueSource::CommandLine);
    if let Some(timeout_raw) = matches.get_one::<String>("timeout") {
        let val = timeout_raw
            .parse::<f64>()
            .map_err(|_| format!("Error: invalid timeout: {timeout_raw}"))?;
        if !val.is_finite() || val <= 0.0 || val > 86_400.0 {
            return Err(format!("Error: invalid timeout: {timeout_raw}"));
        }
        cfg.timeout = Duration::from_secs_f64(val);
        cfg.timeout_set = timeout_explicit;
    } else {
        cfg.timeout = Duration::from_secs_f64(DEFAULT_TIMEOUT_SECS);
        cfg.timeout_set = false;
    }

    let explicit_port: Option<u16> = match matches.get_one::<String>("port") {
        Some(p_str) => {
            let p = parse_valid_port(p_str)
                .map_err(|_| format!("port must be greater than 0 and less than 65536: {p_str}"))?;
            Some(p)
        }
        None => None,
    };

    if let Some(make_path) = matches.get_one::<String>("make_policy") {
        cfg.make_policy = true;
        cfg.policy_file = Some(make_path.clone());
    }
    if let Some(policy_spec) = matches.get_one::<String>("policy") {
        if cfg.make_policy {
            return Err(
                "Error: -M/--make-policy and -P/--policy cannot be used together.".to_owned(),
            );
        }
        cfg.policy_file = Some(policy_spec.clone());
    }

    let raw_host = matches.get_one::<String>("host").map_or("", String::as_str);
    let targets_opt = matches.get_one::<String>("targets").cloned();

    let is_offline_mode = cfg.manual
        || cfg.lookup.is_some()
        || cfg.list_policies
        || cfg.list_hardening_guides
        || cfg.get_hardening_guide.is_some();

    if raw_host.is_empty() && !cfg.client_audit && targets_opt.is_none() && !is_offline_mode {
        return Err(
            "target host must be specified, unless -c, -m, -L, -T, --lookup or --list-hardening-guides are used"
                .to_owned(),
        );
    }

    if is_offline_mode {
        return Ok(cfg);
    }

    let mut host = String::new();
    let mut port = if cfg.client_audit {
        DEFAULT_CLIENT_AUDIT_PORT
    } else {
        DEFAULT_SERVER_PORT
    };

    if !cfg.client_audit && targets_opt.is_none() {
        if explicit_port.is_none() {
            let (parsed_host, parsed_port) = parse_host_and_port(raw_host, DEFAULT_SERVER_PORT)
                .map_err(|e| format!("Error: {e}"))?;
            host = parsed_host;
            port = parsed_port;
        } else {
            host = raw_host.to_owned();
        }
        if host.is_empty() {
            return Err("target host is not specified".to_owned());
        }
    }

    if let Some(p) = explicit_port {
        port = p;
    }

    cfg.host = host;
    cfg.port = port;

    if let Some(ref targets_path_str) = targets_opt {
        let path = PathBuf::from(targets_path_str);
        let meta = std::fs::metadata(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                format!("Error: targets file not found: {targets_path_str}")
            }
            std::io::ErrorKind::PermissionDenied => format!("Error: insufficient permissions: {e}"),
            _ => format!("Error reading targets file: {e}"),
        })?;
        if meta.len() > MAX_TARGETS_FILE_BYTES {
            return Err(format!(
                "Error: targets file exceeds maximum allowed size ({MAX_TARGETS_FILE_BYTES} bytes)"
            ));
        }
        let content = std::fs::read_to_string(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => format!("Error: insufficient permissions: {e}"),
            _ => format!("Error reading targets file: {e}"),
        })?;
        cfg.target_list = content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        cfg.target_file = Some(path);
    }

    if let (Some(spec), false) = (cfg.policy_file.as_deref(), cfg.make_policy) {
        let policy = Policy::load_by_name_or_path(spec).map_err(|e| match e {
            PolicyError::NotFound(p) => format!("Error: policy file not found: {p}"),
            PolicyError::PermissionDenied(s) => format!("Error: insufficient permissions: {s}"),
            other => format!("Error while loading policy file: {other}"),
        })?;

        for warning in policy.load_warnings() {
            if cfg.json {
                eprintln!("{warning}");
            } else {
                println!("{warning}");
            }
        }

        if cfg.client_audit && policy.is_server_policy() {
            return Err("Error: client audit selected, but server policy provided.".to_owned());
        }
        if !cfg.client_audit && !policy.is_server_policy() {
            return Err("Error: server audit selected, but client policy provided.".to_owned());
        }
        cfg.policy = Some(policy);
    }

    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        if s.is_empty() {
            Vec::new()
        } else {
            s.split_whitespace().map(str::to_owned).collect()
        }
    }

    #[test]
    fn parses_ip_precedence_and_combined_flags() {
        let CliAction::Run(c46) = parse_args(&args("-46bnv localhost"), false) else {
            panic!("expected Run");
        };
        assert_eq!(c46.ip_preference, IpVersionPreference::Ipv4Preferred);
        assert!(c46.batch);
        assert!(!c46.colors);
        assert!(c46.verbose);

        let CliAction::Run(c64) = parse_args(&args("-64 -jj localhost:2222"), false) else {
            panic!("expected Run");
        };
        assert_eq!(c64.ip_preference, IpVersionPreference::Ipv6Preferred);
        assert!(c64.json);
        assert!(c64.json_print_indent);
        assert_eq!(c64.port, 2222);

        let CliAction::Run(no_col) = parse_args(&args("localhost"), true) else {
            panic!("expected Run");
        };
        assert!(!no_col.colors);
    }

    #[test]
    fn rejects_unsupported_dheat_and_conn_rate_test() {
        match parse_args(&args("--dheat=10 localhost"), false) {
            CliAction::Exit {
                code,
                message,
                is_stderr,
            } => {
                assert_eq!(code, exitcodes::UNKNOWN_ERROR);
                assert!(is_stderr);
                assert!(message.contains("--dheat"));
            }
            CliAction::Run(_) => panic!("--dheat must be rejected"),
        }

        match parse_args(&args("--conn-rate-test=4:100 localhost"), false) {
            CliAction::Exit {
                code,
                message,
                is_stderr,
            } => {
                assert_eq!(code, exitcodes::UNKNOWN_ERROR);
                assert!(is_stderr);
                assert!(message.contains("--conn-rate-test"));
            }
            CliAction::Run(_) => panic!("--conn-rate-test must be rejected"),
        }
    }

    #[test]
    fn accepts_skip_rate_test_and_client_default_port() {
        let CliAction::Run(c) = parse_args(&args("--skip-rate-test -c"), false) else {
            panic!("expected Run");
        };
        assert!(c.client_audit);
        assert_eq!(c.port, 2222);
        assert!(!c.timeout_set);
    }

    #[test]
    fn rejects_invalid_ports_and_empty_host() {
        for bad in [
            "",
            "-x",
            ":",
            ":22",
            "localhost:abc",
            "localhost:-22",
            "localhost:99999",
            "-p 0 localhost",
        ] {
            assert!(
                matches!(parse_args(&args(bad), false), CliAction::Exit { code, .. } if code != 0),
                "input: {bad}"
            );
        }
    }
}
