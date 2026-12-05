// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)

//! Dual-stack IPv4/IPv6 TCP listener for client configuration auditing (`-c`/`--client-audit`).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::error::AuditError;
use crate::report::output_buffer::OutputBuffer;
use crate::transport::stream::SshSession;

/// Accepted client connection ready for SSHv2 identification and `KEXINIT` audit.
pub struct AcceptedClient {
    pub session: SshSession,
    pub client_ip: String,
    pub client_port: u16,
}

fn bind_v4(port: u16) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
    sock.bind(&addr.into())?;
    sock.listen(16)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

fn bind_v6(port: u16) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_only_v6(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    sock.bind(&addr.into())?;
    sock.listen(16)?;
    let std_listener: std::net::TcpListener = sock.into();
    TcpListener::from_std(std_listener)
}

/// Binds on `0.0.0.0:port` and `[::]:port` (when available) and accepts a single SSH client.
pub async fn listen_and_accept(
    port: u16,
    io_timeout: Duration,
    listen_timeout: Option<Duration>,
    out: &mut OutputBuffer,
    cancel: &mut watch::Receiver<bool>,
) -> Result<AcceptedClient, AuditError> {
    out.d(&format!("Listening on 0.0.0.0:{port}..."), true);
    let v4 = match bind_v4(port) {
        Ok(l) => Some(l),
        Err(e) => {
            eprintln!("Warning: failed to listen on any IPv4 interfaces: {e}");
            None
        }
    };

    out.d(&format!("Listening on [::]:{port}..."), true);
    let v6 = match bind_v6(port) {
        Ok(l) => Some(l),
        Err(e) => {
            eprintln!("Warning: failed to listen on any IPv6 interfaces: {e}");
            None
        }
    };

    if v4.is_none() && v6.is_none() {
        return Err(AuditError::Connection(
            "Error: failed to listen on any IPv4 and IPv6 interfaces!".to_owned(),
        ));
    }

    accept_one(v4, v6, io_timeout, listen_timeout, cancel).await
}

/// Accepts a single client from already-bound IPv4/IPv6 listeners (useful for tests on port 0).
pub async fn accept_one(
    v4: Option<TcpListener>,
    v6: Option<TcpListener>,
    io_timeout: Duration,
    listen_timeout: Option<Duration>,
    cancel: &mut watch::Receiver<bool>,
) -> Result<AcceptedClient, AuditError> {
    if *cancel.borrow() {
        return Err(AuditError::Cancelled);
    }

    let accept_fut = async {
        match (v4, v6) {
            (Some(l4), Some(l6)) => tokio::select! {
                res = l4.accept() => res,
                res = l6.accept() => res,
            },
            (Some(l4), None) => l4.accept().await,
            (None, Some(l6)) => l6.accept().await,
            (None, None) => Err(std::io::Error::other("no active listener sockets")),
        }
    };

    let accepted = match listen_timeout {
        Some(limit) => tokio::select! {
            res = tokio::time::timeout(limit, accept_fut) => {
                match res {
                    Ok(inner) => inner.map_err(AuditError::Io)?,
                    Err(_) => return Err(AuditError::Timeout),
                }
            }
            _ = cancel.changed() => return Err(AuditError::Cancelled),
        },
        None => tokio::select! {
            res = accept_fut => res.map_err(AuditError::Io)?,
            _ = cancel.changed() => return Err(AuditError::Cancelled),
        },
    };

    let (stream, peer) = accepted;
    let _ = stream.set_nodelay(true);
    Ok(AcceptedClient {
        session: SshSession::from_stream(Box::new(stream), io_timeout),
        client_ip: peer.ip().to_string(),
        client_port: peer.port(),
    })
}
