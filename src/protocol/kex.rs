// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! SSHv2 `SSH_MSG_KEXINIT` structures and host key / DH modulus attachments.

use std::collections::BTreeMap;
use std::fmt;

use crate::error::ProtocolError;
use crate::protocol::buffer::{ReadBuf, WriteBuf};

/// Directional algorithm lists inside `SSH_MSG_KEXINIT` (either client-to-server or server-to-client).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ssh2KexParty {
    pub encryption: Vec<String>,
    pub mac: Vec<String>,
    pub compression: Vec<String>,
    pub languages: Vec<String>,
}

impl fmt::Display for Ssh2KexParty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ciphers: {}\nMACs: {}\nCompressions: {}\nLanguages: {}",
            self.encryption.join(", "),
            self.mac.join(", "),
            self.compression.join(", "),
            self.languages.join(", "),
        )
    }
}

/// Extracted server host key metadata for a single host key algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyInfo {
    pub raw_hostkey_bytes: Vec<u8>,
    pub hostkey_size: u32,
    pub ca_key_type: String,
    pub ca_key_size: u32,
}

/// Parsed `SSH_MSG_KEXINIT` payload plus probed host keys and DH GEX modulus sizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssh2Kex {
    pub cookie: [u8; 16],
    pub kex_algorithms: Vec<String>,
    pub key_algorithms: Vec<String>,
    /// Client-to-server algorithms (`encryption_algorithms_client_to_server`, etc.).
    pub client: Ssh2KexParty,
    /// Server-to-client algorithms (`encryption_algorithms_server_to_client`, etc.).
    pub server: Ssh2KexParty,
    pub first_kex_packet_follows: bool,
    pub unused: u32,
    dh_modulus_sizes: BTreeMap<String, u32>,
    host_keys: BTreeMap<String, HostKeyInfo>,
}

impl Ssh2Kex {
    /// Creates a new `Ssh2Kex` value with empty probed key/DH maps.
    #[must_use]
    pub fn new(
        cookie: [u8; 16],
        kex_algorithms: Vec<String>,
        key_algorithms: Vec<String>,
        client: Ssh2KexParty,
        server: Ssh2KexParty,
        first_kex_packet_follows: bool,
        unused: u32,
    ) -> Self {
        Self {
            cookie,
            kex_algorithms,
            key_algorithms,
            client,
            server,
            first_kex_packet_follows,
            unused,
            dh_modulus_sizes: BTreeMap::new(),
            host_keys: BTreeMap::new(),
        }
    }

    /// Parses an `SSH_MSG_KEXINIT` payload (after the leading message type byte `20`).
    pub fn parse(payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut buf = ReadBuf::new(payload);
        let cookie_slice = buf.read_bytes(16)?;
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(cookie_slice);

        let kex_algorithms = buf.read_name_list()?;
        let key_algorithms = buf.read_name_list()?;
        let cli_enc = buf.read_name_list()?;
        let srv_enc = buf.read_name_list()?;
        let cli_mac = buf.read_name_list()?;
        let srv_mac = buf.read_name_list()?;
        let cli_comp = buf.read_name_list()?;
        let srv_comp = buf.read_name_list()?;
        let cli_lang = buf.read_name_list()?;
        let srv_lang = buf.read_name_list()?;
        let first_kex_packet_follows = buf.read_bool()?;
        let unused = buf.read_u32()?;

        Ok(Self::new(
            cookie,
            kex_algorithms,
            key_algorithms,
            Ssh2KexParty {
                encryption: cli_enc,
                mac: cli_mac,
                compression: cli_comp,
                languages: cli_lang,
            },
            Ssh2KexParty {
                encryption: srv_enc,
                mac: srv_mac,
                compression: srv_comp,
                languages: srv_lang,
            },
            first_kex_packet_follows,
            unused,
        ))
    }

    /// Serializes this `KEXINIT` payload (without the leading `MSG_KEXINIT` byte).
    pub fn write(&self, wbuf: &mut WriteBuf) -> Result<(), ProtocolError> {
        wbuf.write_bytes(&self.cookie);
        wbuf.write_name_list(&self.kex_algorithms)?;
        wbuf.write_name_list(&self.key_algorithms)?;
        wbuf.write_name_list(&self.client.encryption)?;
        wbuf.write_name_list(&self.server.encryption)?;
        wbuf.write_name_list(&self.client.mac)?;
        wbuf.write_name_list(&self.server.mac)?;
        wbuf.write_name_list(&self.client.compression)?;
        wbuf.write_name_list(&self.server.compression)?;
        wbuf.write_name_list(&self.client.languages)?;
        wbuf.write_name_list(&self.server.languages)?;
        wbuf.write_bool(self.first_kex_packet_follows);
        wbuf.write_u32(self.unused);
        Ok(())
    }

    /// Encodes the payload into a newly allocated byte vector.
    pub fn to_payload(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut wbuf = WriteBuf::new();
        self.write(&mut wbuf)?;
        Ok(wbuf.into_bytes())
    }

    /// Records the observed DH modulus size (in bits) for a GEX algorithm.
    pub fn set_dh_modulus_size(&mut self, gex_alg: impl Into<String>, modulus_size: u32) {
        self.dh_modulus_sizes.insert(gex_alg.into(), modulus_size);
    }

    /// Returns observed DH modulus sizes keyed by algorithm name.
    #[must_use]
    pub fn dh_modulus_sizes(&self) -> &BTreeMap<String, u32> {
        &self.dh_modulus_sizes
    }

    /// Records a host key entry if not already present (matches upstream first-wins rule).
    ///
    /// Returns `false` if an entry for `key_type` already existed and was preserved.
    pub fn set_host_key(&mut self, key_type: impl Into<String>, info: HostKeyInfo) -> bool {
        let key = key_type.into();
        if self.host_keys.contains_key(&key) {
            return false;
        }
        self.host_keys.insert(key, info);
        true
    }

    /// Returns extracted host keys keyed by algorithm name.
    #[must_use]
    pub fn host_keys(&self) -> &BTreeMap<String, HostKeyInfo> {
        &self.host_keys
    }

    /// Returns `true` if client-to-server and server-to-client encryption or MAC lists differ.
    #[must_use]
    pub fn has_asymmetric_directions(&self) -> bool {
        self.client.encryption != self.server.encryption
            || self.client.mac != self.server.mac
            || self.client.compression != self.server.compression
    }

    /// Builds a default outgoing `KEXINIT` mimicking OpenSSH (matching upstream `SSH_Socket.send_kexinit`).
    pub fn default_client_offer(cookie: [u8; 16]) -> Self {
        let party = Ssh2KexParty {
            encryption: vec![
                "chacha20-poly1305@openssh.com".to_owned(),
                "aes128-ctr".to_owned(),
                "aes192-ctr".to_owned(),
                "aes256-ctr".to_owned(),
                "aes128-gcm@openssh.com".to_owned(),
                "aes256-gcm@openssh.com".to_owned(),
            ],
            mac: vec![
                "umac-64-etm@openssh.com".to_owned(),
                "umac-128-etm@openssh.com".to_owned(),
                "hmac-sha2-256-etm@openssh.com".to_owned(),
                "hmac-sha2-512-etm@openssh.com".to_owned(),
                "hmac-sha1-etm@openssh.com".to_owned(),
                "umac-64@openssh.com".to_owned(),
                "umac-128@openssh.com".to_owned(),
                "hmac-sha2-256".to_owned(),
                "hmac-sha2-512".to_owned(),
                "hmac-sha1".to_owned(),
            ],
            compression: vec!["none".to_owned(), "zlib@openssh.com".to_owned()],
            languages: vec![String::new()],
        };
        Self::new(
            cookie,
            vec![
                "curve25519-sha256".to_owned(),
                "curve25519-sha256@libssh.org".to_owned(),
                "ecdh-sha2-nistp256".to_owned(),
                "ecdh-sha2-nistp384".to_owned(),
                "ecdh-sha2-nistp521".to_owned(),
                "diffie-hellman-group-exchange-sha256".to_owned(),
                "diffie-hellman-group16-sha512".to_owned(),
                "diffie-hellman-group18-sha512".to_owned(),
                "diffie-hellman-group14-sha256".to_owned(),
            ],
            vec![
                "rsa-sha2-512".to_owned(),
                "rsa-sha2-256".to_owned(),
                "ssh-rsa".to_owned(),
                "ecdsa-sha2-nistp256".to_owned(),
                "ssh-ed25519".to_owned(),
            ],
            party.clone(),
            party,
            false,
            0,
        )
    }
}

impl fmt::Display for Ssh2Kex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "----\nSSH2_Kex object:\nHost keys: {}\nKey exchanges: {}\nClient SSH2_KexParty:\n{}\nServer SSH2_KexParty:\n{}\n----",
            self.key_algorithms.join(", "),
            self.kex_algorithms.join(", "),
            self.client,
            self.server,
        )
    }
}
