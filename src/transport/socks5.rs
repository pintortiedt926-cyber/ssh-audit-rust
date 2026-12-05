// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)

//! Minimal RFC 1928 SOCKS5 client handshake (no-authentication CONNECT).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::error::AuditError;
use crate::report::output_buffer::OutputBuffer;
use crate::transport::run_with_timeout_and_cancel;
use crate::transport::target::parse_socks5_proxy;

/// Connects to `(target_host, target_port)` through a SOCKS5 `proxy_spec` (`host:port`).
pub async fn connect_via_socks5(
    proxy_spec: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    out: &mut OutputBuffer,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, AuditError> {
    let (proxy_host, proxy_port) = parse_socks5_proxy(proxy_spec)?;
    out.d(
        &format!("Connecting to SOCKS5 proxy {proxy_host}:{proxy_port}..."),
        true,
    );

    let mut stream = run_with_timeout_and_cancel(
        TcpStream::connect((proxy_host.as_str(), proxy_port)),
        timeout,
        cancel,
    )
    .await?
    .map_err(|e| AuditError::Socks5(e.to_string()))?;
    let _ = stream.set_nodelay(true);

    // Greeting: version=5, nmethods=1, method=0 (no auth).
    write_all_bounded(&mut stream, &[5, 1, 0], timeout, cancel).await?;
    let resp = read_exact_bounded(&mut stream, 2, timeout, cancel)
        .await?
        .ok_or_else(|| {
            AuditError::Socks5("no response from SOCKS5 proxy during handshake".to_owned())
        })?;

    if resp[0] != 5 {
        return Err(AuditError::Socks5(format!(
            "SOCKS5 proxy returned unexpected version: {}",
            resp[0]
        )));
    }
    if resp[1] == 0xff {
        return Err(AuditError::Socks5(
            "SOCKS5 proxy rejected all authentication methods".to_owned(),
        ));
    }
    if resp[1] != 0 {
        return Err(AuditError::Socks5(format!(
            "SOCKS5 proxy requires authentication (method {}), but only no-auth is supported",
            resp[1]
        )));
    }

    // Build CONNECT request: VER=5, CMD=1, RSV=0, ATYP, DST.ADDR, DST.PORT.
    let mut req = Vec::with_capacity(4 + target_host.len() + 3);
    req.extend_from_slice(&[5, 1, 0]);
    if let Ok(v4) = Ipv4Addr::from_str(target_host) {
        req.push(1);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = Ipv6Addr::from_str(target_host) {
        req.push(4);
        req.extend_from_slice(&v6.octets());
    } else {
        let ascii_host = idna::domain_to_ascii(target_host).map_err(|e| {
            AuditError::Socks5(format!("invalid hostname for SOCKS5 IDNA encoding: {e}"))
        })?;
        let host_bytes = ascii_host.as_bytes();
        let len_u8 = u8::try_from(host_bytes.len()).map_err(|_| {
            AuditError::Socks5("hostname exceeds SOCKS5 maximum length of 255 bytes".to_owned())
        })?;
        if len_u8 == 0 {
            return Err(AuditError::Socks5("empty target hostname".to_owned()));
        }
        req.push(3);
        req.push(len_u8);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    out.d(
        &format!("Requesting SOCKS5 proxy to connect to {target_host}:{target_port}..."),
        true,
    );
    write_all_bounded(&mut stream, &req, timeout, cancel).await?;

    let hdr = read_exact_bounded(&mut stream, 4, timeout, cancel)
        .await?
        .ok_or_else(|| {
            AuditError::Socks5("no response from SOCKS5 proxy during connect".to_owned())
        })?;

    let server_version = hdr[0];
    let reply = hdr[1];
    let atyp = hdr[3];

    if server_version != 5 {
        return Err(AuditError::Socks5(format!(
            "SOCKS5 proxy returned unexpected version in connect response: {server_version}"
        )));
    }
    if reply != 0 {
        let desc = match reply {
            1 => "general SOCKS server failure",
            2 => "connection not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "",
        };
        let msg = if desc.is_empty() {
            format!("SOCKS5 proxy connect failed: unknown error: {reply}")
        } else {
            format!("SOCKS5 proxy connect failed: {desc}")
        };
        return Err(AuditError::Socks5(msg));
    }

    // Consume BND.ADDR and BND.PORT.
    let discard_len = match atyp {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let len_buf = read_exact_bounded(&mut stream, 1, timeout, cancel)
                .await?
                .ok_or_else(|| AuditError::Socks5("truncated SOCKS5 response".to_owned()))?;
            usize::from(len_buf[0]) + 2
        }
        other => {
            return Err(AuditError::Socks5(format!(
                "SOCKS5 proxy returned unknown address type: {other}"
            )));
        }
    };
    let bound = read_exact_bounded(&mut stream, discard_len, timeout, cancel).await?;
    if bound.is_none() {
        return Err(AuditError::Socks5("truncated SOCKS5 response".to_owned()));
    }

    out.d("Successfully established SOCKS5 connection.", true);
    Ok(stream)
}

async fn write_all_bounded(
    stream: &mut TcpStream,
    data: &[u8],
    timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), AuditError> {
    run_with_timeout_and_cancel(stream.write_all(data), timeout, cancel)
        .await?
        .map_err(|e| AuditError::Socks5(e.to_string()))
}

async fn read_exact_bounded(
    stream: &mut TcpStream,
    len: usize,
    timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Option<Vec<u8>>, AuditError> {
    let mut buf = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        let n = run_with_timeout_and_cancel(stream.read(&mut buf[filled..]), timeout, cancel)
            .await?
            .map_err(|e| AuditError::Socks5(e.to_string()))?;
        if n == 0 {
            return Ok(None);
        }
        filled += n;
    }
    Ok(Some(buf))
}
