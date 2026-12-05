// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Target host/port parsing and IP address-family preference helpers.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::error::AuditError;

/// IP version filter / precedence order controlled by `-4` and `-6` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IpVersionPreference {
    /// No explicit preference (`[]`).
    #[default]
    Auto,
    /// Use IPv4 exclusively (`[4]`).
    Ipv4Only,
    /// Use IPv6 exclusively (`[6]`).
    Ipv6Only,
    /// Try both IPv4 and IPv6, prioritizing IPv4 (`-46` -> `[4, 6]`).
    Ipv4Preferred,
    /// Try both IPv4 and IPv6, prioritizing IPv6 (`-64` -> `[6, 4]`).
    Ipv6Preferred,
}

impl IpVersionPreference {
    /// Builds preference from the ordered appearance of `-4`/`--ipv4` and `-6`/`--ipv6`.
    #[must_use]
    pub fn from_order(order: &[u8]) -> Self {
        match order {
            [4] => Self::Ipv4Only,
            [6] => Self::Ipv6Only,
            [4, 6] => Self::Ipv4Preferred,
            [6, 4] => Self::Ipv6Preferred,
            _ => Self::Auto,
        }
    }

    /// Returns the list representation matching upstream `AuditConf.ip_version_preference`.
    #[must_use]
    pub fn as_slice(self) -> &'static [u8] {
        match self {
            Self::Auto => &[],
            Self::Ipv4Only => &[4],
            Self::Ipv6Only => &[6],
            Self::Ipv4Preferred => &[4, 6],
            Self::Ipv6Preferred => &[6, 4],
        }
    }
}

/// Returns `true` if `address` is a valid IPv4 literal.
#[must_use]
pub fn is_ipv4_address(address: &str) -> bool {
    Ipv4Addr::from_str(address).is_ok()
}

/// Returns `true` if `address` is a valid IPv6 literal.
#[must_use]
pub fn is_ipv6_address(address: &str) -> bool {
    Ipv6Addr::from_str(address).is_ok()
}

/// Formats `host` and `port` for display, omitting `:22` and bracketing IPv6 when needed.
#[must_use]
pub fn format_host_display(host: &str, port: u16) -> String {
    if host.starts_with("unix://") || port == 22 {
        return host.to_owned();
    }
    if is_ipv6_address(host) {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Parses `HOST`, `HOST:PORT`, `IPv6`, `[IPv6]`, `[IPv6]:PORT`, or `unix:///path/to/socket`.
///
/// If no port is embedded in `raw`, `default_port` is returned.
/// When `validate_nonzero` is `true`, rejects ports outside `1..=65535`.
pub fn parse_host_and_port(raw: &str, default_port: u16) -> Result<(String, u16), AuditError> {
    if raw.starts_with("unix://") {
        return Ok((raw.to_owned(), 1));
    }

    if let Some(rest) = raw.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(AuditError::InvalidConfig(format!("invalid host: {raw}")));
        };
        let host = &rest[..close_idx];
        let tail = &rest[close_idx + 1..];
        if tail.is_empty() {
            return Ok((host.to_owned(), default_port));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(AuditError::InvalidConfig(format!("invalid host: {raw}")));
        };
        let port = parse_valid_port(port_str)?;
        return Ok((host.to_owned(), port));
    }

    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() == 2 {
        let host = parts[0].to_owned();
        let port = if parts[1].is_empty() {
            default_port
        } else {
            parse_valid_port(parts[1])?
        };
        return Ok((host, port));
    }

    // Bare hostname or unbracketed IPv6 address (contains 0 or >= 2 colons).
    Ok((raw.to_owned(), default_port))
}

/// Parses a decimal TCP port strictly within `1..=65535`.
pub fn parse_valid_port(port_str: &str) -> Result<u16, AuditError> {
    let val = port_str
        .parse::<i64>()
        .map_err(|_| AuditError::InvalidConfig(format!("invalid port: {port_str}")))?;
    if !(1..=65535).contains(&val) {
        return Err(AuditError::InvalidConfig(format!(
            "invalid port: {port_str}"
        )));
    }
    Ok(val as u16)
}

/// Validates a `--socks5` `host:port` argument and returns `(host, port)`.
pub fn parse_socks5_proxy(raw: &str) -> Result<(String, u16), AuditError> {
    let (host, port) = parse_host_and_port(raw, 0).map_err(|_| {
        AuditError::InvalidConfig("SOCKS5 host must be in host:port format.".to_owned())
    })?;
    if host.is_empty() || host.starts_with("unix://") || port == 0 {
        return Err(AuditError::InvalidConfig(
            "SOCKS5 host must be in host:port format.".to_owned(),
        ));
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets_accurately() {
        assert_eq!(
            parse_host_and_port("localhost", 22).unwrap(),
            ("localhost".to_owned(), 22)
        );
        assert_eq!(
            parse_host_and_port("localhost:2222", 22).unwrap(),
            ("localhost".to_owned(), 2222)
        );
        assert_eq!(
            parse_host_and_port("::1", 22).unwrap(),
            ("::1".to_owned(), 22)
        );
        assert_eq!(
            parse_host_and_port("[2001:db8::1]:2222", 22).unwrap(),
            ("2001:db8::1".to_owned(), 2222)
        );
        assert_eq!(
            parse_host_and_port("[2001:db8::1]", 22).unwrap(),
            ("2001:db8::1".to_owned(), 22)
        );
        assert_eq!(
            parse_host_and_port("unix:///run/ssh/sock", 22).unwrap(),
            ("unix:///run/ssh/sock".to_owned(), 1)
        );
        assert_eq!(parse_host_and_port(":", 22).unwrap(), (String::new(), 22));
        assert_eq!(parse_host_and_port(":22", 22).unwrap(), (String::new(), 22));
        assert!(parse_host_and_port("localhost:abc", 22).is_err());
        assert!(parse_host_and_port("localhost:-22", 22).is_err());
        assert!(parse_host_and_port("localhost:0", 22).is_err());
        assert!(parse_host_and_port("localhost:99999", 22).is_err());
    }

    #[test]
    fn validates_socks5_spec() {
        assert_eq!(
            parse_socks5_proxy("127.0.0.1:1080").unwrap(),
            ("127.0.0.1".to_owned(), 1080)
        );
        assert_eq!(
            parse_socks5_proxy("[fe80::1]:1080").unwrap(),
            ("fe80::1".to_owned(), 1080)
        );
        assert_eq!(
            parse_socks5_proxy("proxy.example:65535").unwrap(),
            ("proxy.example".to_owned(), 65535)
        );
        assert!(parse_socks5_proxy("localhost").is_err());
        assert!(parse_socks5_proxy("localhost:0").is_err());
        assert!(parse_socks5_proxy("localhost:65536").is_err());
    }

    #[test]
    fn ip_preference_ordering() {
        assert_eq!(IpVersionPreference::from_order(&[4, 6]).as_slice(), &[4, 6]);
        assert_eq!(IpVersionPreference::from_order(&[6, 4]).as_slice(), &[6, 4]);
        assert_eq!(IpVersionPreference::from_order(&[4]).as_slice(), &[4]);
        assert_eq!(IpVersionPreference::from_order(&[6]).as_slice(), &[6]);
        assert_eq!(
            IpVersionPreference::from_order(&[]).as_slice(),
            &[] as &[u8]
        );
    }
}
