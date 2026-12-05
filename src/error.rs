// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Exit codes and structured error types for `ssh-audit-rs`.

use thiserror::Error;

/// Process exit codes matching upstream `ssh-audit` v3.9.0.
pub mod exitcodes {
    /// Audit completed with no warnings or failures (or policy passed).
    pub const GOOD: i32 = 0;
    /// Connection, socket, DNS, timeout, or framing failure.
    pub const CONNECTION_ERROR: i32 = 1;
    /// At least one algorithm warning was found (and no failures).
    pub const WARNING: i32 = 2;
    /// At least one algorithm failure was found (or policy failed / lookup miss).
    pub const FAILURE: i32 = 3;
    /// CLI usage error, invalid configuration, policy load error, or unsupported option.
    pub const UNKNOWN_ERROR: i32 = -1;

    /// Returns the precedence rank of an exit code for multi-target aggregation.
    ///
    /// Precedence matches upstream: `GOOD < WARNING < FAILURE < CONNECTION_ERROR < UNKNOWN_ERROR`.
    #[must_use]
    pub fn rank(code: i32) -> u8 {
        match code {
            GOOD => 0,
            WARNING => 1,
            FAILURE => 2,
            CONNECTION_ERROR => 3,
            _ => 4,
        }
    }

    /// Returns whichever exit code has higher precedence in multi-target scans.
    #[must_use]
    pub fn max_ranked(a: i32, b: i32) -> i32 {
        if rank(b) > rank(a) { b } else { a }
    }
}

/// Top-level error type for library operations.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("{0}")]
    InvalidConfig(String),

    #[error("unsupported option: {0}")]
    UnsupportedFeature(String),

    #[error("connection error: {0}")]
    Connection(String),

    #[error("DNS resolution returned no records for host {0}")]
    NoDnsRecords(String),

    #[error("timed out")]
    Timeout,

    #[error("operation cancelled")]
    Cancelled,

    #[error("SOCKS5 error: {0}")]
    Socks5(String),

    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Errors produced when parsing untrusted SSH wire data.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("unexpected end of buffer (needed {needed} bytes, {available} available)")]
    UnexpectedEof { needed: usize, available: usize },

    #[error("string length {len} exceeds maximum allowed {max}")]
    StringTooLarge { len: usize, max: usize },

    #[error("name-list contains more than {max} algorithms")]
    NameListTooManyItems { max: usize },

    #[error("invalid ssh packet (block size)")]
    InvalidBlockSize,

    #[error("invalid ssh packet length ({len})")]
    InvalidPacketLength { len: u32 },

    #[error("ssh packet length {len} exceeds maximum allowed {max}")]
    PacketTooLarge { len: u32, max: u32 },

    #[error("banner line exceeds maximum length ({max} bytes)")]
    BannerLineTooLong { max: usize },

    #[error("too many pre-banner header lines (exceeded {max})")]
    TooManyHeaderLines { max: usize },

    #[error("too many consecutive SSH_MSG_DEBUG packets (exceeded {max})")]
    TooManyDebugPackets { max: usize },

    #[error("invalid UTF-8/ASCII in SSH field: {0}")]
    InvalidEncoding(String),

    #[error("{0}")]
    KexExchange(String),
}

/// Errors produced when loading, parsing, or writing policy files.
#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy file not found: {0}")]
    NotFound(String),

    #[error("file already exists: {0}")]
    AlreadyExists(String),

    #[error("insufficient permissions: {0}")]
    PermissionDenied(String),

    #[error("{0}")]
    Parse(String),

    #[error("I/O error reading/writing policy: {0}")]
    Io(#[from] std::io::Error),
}
