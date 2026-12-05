// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Validated audit configuration model mirroring upstream `AuditConf`.

use std::path::PathBuf;
use std::time::Duration;

use crate::audit::gex::GexTestSpec;
use crate::policy::Policy;
use crate::report::output_buffer::OutputLevel;
use crate::transport::ConnectOptions;
use crate::transport::target::IpVersionPreference;

/// Default maximum concurrent target workers for `-T`/`--targets`.
pub const DEFAULT_THREADS: usize = 32;
/// Maximum allowed `--threads` value to prevent unbounded task/socket spawning.
pub const MAX_THREADS: usize = 1024;
/// Default socket timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: f64 = 5.0;
/// Default SSH server port.
pub const DEFAULT_SERVER_PORT: u16 = 22;
/// Default client-audit listening port.
pub const DEFAULT_CLIENT_AUDIT_PORT: u16 = 2222;

/// Complete runtime configuration for an audit or offline query.
#[derive(Debug, Clone)]
pub struct AuditConfig {
    pub host: String,
    pub port: u16,
    pub batch: bool,
    pub client_audit: bool,
    pub colors: bool,
    pub json: bool,
    pub json_print_indent: bool,
    pub verbose: bool,
    pub debug: bool,
    pub level: OutputLevel,
    pub ip_preference: IpVersionPreference,
    pub make_policy: bool,
    pub policy_file: Option<String>,
    pub policy: Option<Policy>,
    pub timeout: Duration,
    pub timeout_set: bool,
    pub target_file: Option<PathBuf>,
    pub target_list: Vec<String>,
    pub threads: usize,
    pub list_policies: bool,
    pub list_hardening_guides: bool,
    pub get_hardening_guide: Option<String>,
    pub lookup: Option<String>,
    pub manual: bool,
    pub gex_test: Option<GexTestSpec>,
    pub skip_rate_test: bool,
    pub socks5_proxy: Option<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: DEFAULT_SERVER_PORT,
            batch: false,
            client_audit: false,
            colors: true,
            json: false,
            json_print_indent: false,
            verbose: false,
            debug: false,
            level: OutputLevel::Info,
            ip_preference: IpVersionPreference::Auto,
            make_policy: false,
            policy_file: None,
            policy: None,
            timeout: Duration::from_secs_f64(DEFAULT_TIMEOUT_SECS),
            timeout_set: false,
            target_file: None,
            target_list: Vec::new(),
            threads: DEFAULT_THREADS,
            list_policies: false,
            list_hardening_guides: false,
            get_hardening_guide: None,
            lookup: None,
            manual: false,
            gex_test: None,
            skip_rate_test: true,
            socks5_proxy: None,
        }
    }
}

impl AuditConfig {
    /// Builds [`ConnectOptions`] for connecting to the configured target.
    #[must_use]
    pub fn connect_options(&self) -> ConnectOptions {
        ConnectOptions {
            host: self.host.clone(),
            port: self.port,
            ip_preference: self.ip_preference,
            timeout: self.timeout,
            socks5_proxy: self.socks5_proxy.clone(),
        }
    }

    /// Returns a cloned config targeted at `(host, port)` for multi-target worker execution.
    #[must_use]
    pub fn for_target(&self, host: String, port: u16) -> Self {
        let mut cloned = self.clone();
        cloned.host = host;
        cloned.port = port;
        cloned
    }
}
