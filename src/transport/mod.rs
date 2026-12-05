// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Async network transport layer supporting IPv4, IPv6, DNS, Unix sockets, SOCKS5, and client listeners.

pub mod listener;
pub mod socks5;
pub mod stream;
pub mod target;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::error::AuditError;
use crate::report::output_buffer::OutputBuffer;
use crate::transport::stream::SshSession;
use crate::transport::target::{IpVersionPreference, is_ipv6_address};

/// Connection options shared across initial audit, host-key probing, and DH GEX probing.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub host: String,
    pub port: u16,
    pub ip_preference: IpVersionPreference,
    pub timeout: Duration,
    pub socks5_proxy: Option<String>,
}

/// Resolves `(host, port)` honoring IPv4/IPv6 filtering and preference ordering.
pub async fn resolve_host(
    host: &str,
    port: u16,
    pref: IpVersionPreference,
    timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>, AuditError> {
    let lookup_fut = tokio::net::lookup_host((host, port));
    let raw = run_with_timeout_and_cancel(lookup_fut, timeout, cancel).await?;
    let iter = raw.map_err(|e| {
        AuditError::Connection(format!("cannot connect to {host} port {port}: {e}"))
    })?;

    let mut addrs: Vec<SocketAddr> = iter
        .filter(|addr| match pref {
            IpVersionPreference::Ipv4Only => addr.is_ipv4(),
            IpVersionPreference::Ipv6Only => addr.is_ipv6(),
            IpVersionPreference::Auto
            | IpVersionPreference::Ipv4Preferred
            | IpVersionPreference::Ipv6Preferred => true,
        })
        .collect();

    match pref {
        IpVersionPreference::Ipv4Preferred => {
            addrs.sort_by_key(|a| u8::from(a.is_ipv6()));
        }
        IpVersionPreference::Ipv6Preferred => {
            addrs.sort_by_key(|a| u8::from(a.is_ipv4()));
        }
        IpVersionPreference::Auto
        | IpVersionPreference::Ipv4Only
        | IpVersionPreference::Ipv6Only => {}
    }

    Ok(addrs)
}

/// Establishes a new [`SshSession`] using TCP, SOCKS5, or Unix domain sockets.
pub async fn connect_session(
    opts: &ConnectOptions,
    out: &mut OutputBuffer,
    cancel: &mut watch::Receiver<bool>,
) -> Result<SshSession, AuditError> {
    if *cancel.borrow() {
        return Err(AuditError::Cancelled);
    }

    if let Some(unix_path) = opts.host.strip_prefix("unix://") {
        return connect_unix(unix_path, opts.timeout, cancel).await;
    }

    if let Some(ref proxy) = opts.socks5_proxy {
        let tcp =
            socks5::connect_via_socks5(proxy, &opts.host, opts.port, opts.timeout, out, cancel)
                .await
                .map_err(|e| match e {
                    AuditError::Cancelled => AuditError::Cancelled,
                    other => AuditError::Connection(format!(
                        "cannot connect to {} port {}: {other}",
                        opts.host, opts.port
                    )),
                })?;
        return Ok(SshSession::from_stream(Box::new(tcp), opts.timeout));
    }

    let addrs = resolve_host(
        &opts.host,
        opts.port,
        opts.ip_preference,
        opts.timeout,
        cancel,
    )
    .await
    .map_err(|e| match e {
        AuditError::Timeout => AuditError::Connection(format!(
            "cannot connect to {} port {}: timed out",
            opts.host, opts.port
        )),
        other => other,
    })?;

    if addrs.is_empty() {
        return Err(AuditError::NoDnsRecords(opts.host.clone()));
    }

    let mut last_err: Option<String> = None;
    for addr in addrs {
        if *cancel.borrow() {
            return Err(AuditError::Cancelled);
        }
        let ip_str = addr.ip().to_string();
        let display_ip = if is_ipv6_address(&ip_str) {
            format!("[{ip_str}]")
        } else {
            ip_str
        };
        out.d(
            &format!("Connecting to {display_ip}:{}...", addr.port()),
            true,
        );

        match run_with_timeout_and_cancel(TcpStream::connect(addr), opts.timeout, cancel).await {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                return Ok(SshSession::from_stream(Box::new(tcp), opts.timeout));
            }
            Ok(Err(e)) => {
                last_err = Some(e.to_string());
                // Match upstream SSH_Socket.connect: returns after the first failed address if socket error.
                // However, trying remaining resolved records makes dual-stack -46/-64 resilient when one family fails.
            }
            Err(AuditError::Timeout) => {
                last_err = Some("timed out".to_owned());
            }
            Err(AuditError::Cancelled) => return Err(AuditError::Cancelled),
            Err(other) => {
                last_err = Some(other.to_string());
            }
        }
    }

    let msg = last_err.unwrap_or_else(|| "connection failed".to_owned());
    Err(AuditError::Connection(format!(
        "cannot connect to {} port {}: {msg}",
        opts.host, opts.port
    )))
}

#[cfg(unix)]
async fn connect_unix(
    path: &str,
    timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<SshSession, AuditError> {
    let stream =
        run_with_timeout_and_cancel(tokio::net::UnixStream::connect(path), timeout, cancel)
            .await
            .map_err(|e| match e {
                AuditError::Timeout => AuditError::Connection(format!(
                    "cannot connect to unix://{path} port 1: timed out"
                )),
                other => other,
            })?
            .map_err(|e| {
                AuditError::Connection(format!("cannot connect to unix://{path} port 1: {e}"))
            })?;
    Ok(SshSession::from_stream(Box::new(stream), timeout))
}

#[cfg(not(unix))]
async fn connect_unix(
    path: &str,
    _timeout: Duration,
    _cancel: &mut watch::Receiver<bool>,
) -> Result<SshSession, AuditError> {
    Err(AuditError::Connection(format!(
        "cannot connect to unix://{path} port 1: Unix domain sockets are not supported on this operating system"
    )))
}

/// Runs a future bounded by `timeout` and a `watch` cancellation signal.
pub async fn run_with_timeout_and_cancel<F, T>(
    fut: F,
    timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<T, AuditError>
where
    F: std::future::Future<Output = T>,
{
    if *cancel.borrow() {
        return Err(AuditError::Cancelled);
    }
    tokio::select! {
        res = tokio::time::timeout(timeout, fut) => {
            res.map_err(|_| AuditError::Timeout)
        }
        changed = cancel.changed() => {
            match changed {
                Ok(()) if *cancel.borrow() => Err(AuditError::Cancelled),
                Ok(()) => Err(AuditError::Cancelled),
                Err(_) => Err(AuditError::Cancelled),
            }
        }
    }
}

/// Formats a connection-layer [`AuditError`] into upstream `[exception] ...` phrasing.
#[must_use]
pub fn format_connect_exception(err: &AuditError) -> String {
    match err {
        AuditError::NoDnsRecords(host) => format!("[exception] host {host} has no DNS records"),
        AuditError::Connection(msg) => format!("[exception] {msg}"),
        AuditError::Cancelled => "[exception] operation cancelled".to_owned(),
        AuditError::Timeout => "[exception] timed out".to_owned(),
        other => format!("[exception] {other}"),
    }
}
