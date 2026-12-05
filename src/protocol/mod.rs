// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Safe, bounds-checked SSHv2 wire protocol parsing and serialization.

pub mod banner;
pub mod buffer;
pub mod dh;
pub mod fingerprint;
pub mod hostkey;
pub mod kex;
pub mod packet;
pub mod software;

/// Upstream SSH protocol message numbers (RFC 4253, RFC 4419).
pub mod msg {
    pub const MSG_DEBUG: u8 = 4;
    pub const MSG_KEXINIT: u8 = 20;
    pub const MSG_NEWKEYS: u8 = 21;
    pub const MSG_KEXDH_INIT: u8 = 30;
    pub const MSG_KEXDH_REPLY: u8 = 31;
    pub const MSG_KEXDH_GEX_GROUP: u8 = 31;
    pub const MSG_KEXDH_GEX_INIT: u8 = 32;
    pub const MSG_KEXDH_GEX_REPLY: u8 = 33;
    pub const MSG_KEXDH_GEX_REQUEST: u8 = 34;
}

/// Hard safety limits applied to all untrusted network inputs.
pub mod limits {
    /// Maximum length of a single pre-banner or banner line (bytes).
    pub const MAX_BANNER_LINE_LEN: usize = 8192;
    /// Maximum number of pre-banner header lines accepted before failing.
    pub const MAX_HEADER_LINES: usize = 1024;
    /// Maximum SSH binary packet length (256 KiB; matches OpenSSH max packet size).
    pub const MAX_PACKET_LEN: u32 = 262_144;
    /// Maximum SSH wire string length inside a packet.
    pub const MAX_STRING_LEN: usize = 262_144;
    /// Maximum number of algorithm entries per RFC 4251 name-list.
    pub const MAX_NAME_LIST_ITEMS: usize = 4096;
    /// Maximum consecutive `SSH_MSG_DEBUG` packets skipped while waiting for KEX replies.
    pub const MAX_DEBUG_PACKETS: usize = 64;
    /// Maximum DH prime/generator byte length (16,384 bits).
    pub const MAX_DH_PARAM_BYTES: usize = 2048;
    /// Maximum probes permitted by a single `--gex-test` invocation.
    pub const MAX_GEX_TEST_PROBES: usize = 256;
    /// Maximum bytes read from a `-T/--targets` file (16 MiB).
    pub const MAX_TARGETS_FILE_BYTES: u64 = 16 * 1024 * 1024;
    /// Maximum bytes read from a custom policy file (4 MiB).
    pub const MAX_POLICY_FILE_BYTES: u64 = 4 * 1024 * 1024;
    /// Plaintext fallback buffer when a peer responds with non-SSH text after the banner.
    pub const MAX_PLAINTEXT_ERROR_BYTES: usize = 4096;
    /// SSH identification string advertised by this tool (matches upstream v3.9.0).
    pub const CLIENT_BANNER: &str = "SSH-2.0-OpenSSH_10.3";
}
