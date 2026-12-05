// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2025 Joe Testa (jtesta@positronsecurity.com)

//! Safe parser for SSHv2 public host key and OpenSSH host certificate blobs.

use crate::error::ProtocolError;
use crate::protocol::buffer::ReadBuf;

/// Parsed host key reply summary matching upstream `KexDH.recv_reply()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHostKey {
    pub raw_blob: Vec<u8>,
    pub key_type: String,
    pub hostkey_size_bits: u32,
    pub ca_key_type: String,
    pub ca_key_size_bits: u32,
}

/// Converts a modulus length in bytes to bits matching upstream `KexDH.__adjust_key_size`.
///
/// Upstream subtracts 8 bits whenever the byte length is odd (accounting for the RFC 4251
/// leading `0x00` sign byte on `mpint` moduli whose MSB is set, e.g. 129 bytes -> 1024 bits,
/// and 57 bytes for Ed448 -> 448 bits).
#[must_use]
pub fn adjust_key_size(len_bytes: usize) -> u32 {
    let bits = len_bytes.saturating_mul(8);
    let adjusted = if (bits >> 3) % 2 != 0 {
        bits.saturating_sub(8)
    } else {
        bits
    };
    u32::try_from(adjusted).unwrap_or(u32::MAX)
}

/// Parses an `SSH_MSG_KEXDH_REPLY` (31) or `SSH_MSG_KEXDH_GEX_REPLY` (33) payload.
///
/// When `parse_key_size` is `false`, only the raw host key blob is extracted.
pub fn parse_kex_reply(
    payload: &[u8],
    parse_key_size: bool,
) -> Result<ParsedHostKey, ProtocolError> {
    let mut r = ReadBuf::new(payload);
    let hostkey_blob = r.read_string()?;

    if !parse_key_size {
        return Ok(ParsedHostKey {
            raw_blob: hostkey_blob.to_vec(),
            key_type: String::new(),
            hostkey_size_bits: 0,
            ca_key_type: String::new(),
            ca_key_size_bits: 0,
        });
    }

    // Consume server ephemeral value (f / Q_S) and exchange hash signature.
    let _f = r.read_string()?;
    let _sig = r.read_string()?;

    parse_hostkey_blob(hostkey_blob)
}

/// Parses an SSHv2 public host key or OpenSSH certificate blob.
pub fn parse_hostkey_blob(blob: &[u8]) -> Result<ParsedHostKey, ProtocolError> {
    let mut r = ReadBuf::new(blob);
    let key_type_bytes = r.read_string()?;
    if !key_type_bytes.is_ascii() {
        return Err(ProtocolError::InvalidEncoding(
            "host key algorithm type is not ASCII".to_owned(),
        ));
    }
    let key_type = String::from_utf8_lossy(key_type_bytes).into_owned();

    // OpenSSH RSA certificates include a nonce before e and n.
    if key_type.starts_with("ssh-rsa-cert-v0") {
        let _nonce = r.read_string()?;
    }

    // For RSA: exponent e. For Ed25519: 32-byte pubkey. For Ed25519 cert: nonce.
    // For ECDSA: curve identifier. For DSS: p.
    let _first_field = r.read_string()?;

    let hostkey_n_len = if key_type == "ssh-ed25519" {
        32
    } else if key_type == "ssh-ed448" {
        57
    } else {
        // For RSA: modulus n. For Ed25519 cert: 32-byte pk. For ECDSA: Q. For DSS: q.
        r.read_string()?.len()
    };

    let (ca_key_type, ca_n_len) =
        if key_type.starts_with("ssh-rsa-cert-v0") || key_type.starts_with("ssh-ed25519-cert-v0") {
            parse_ca_key(&mut r)?
        } else {
            (String::new(), 0)
        };

    Ok(ParsedHostKey {
        raw_blob: blob.to_vec(),
        key_type,
        hostkey_size_bits: adjust_key_size(hostkey_n_len),
        ca_key_type,
        ca_key_size_bits: adjust_key_size(ca_n_len),
    })
}

fn parse_ca_key(r: &mut ReadBuf<'_>) -> Result<(String, usize), ProtocolError> {
    // serial (uint64) + cert_type (uint32)
    let _serial = r.read_u64()?;
    let cert_type = r.read_u32()?;

    // SSH2_CERT_TYPE_HOST == 2
    if cert_type != 2 {
        return Ok((String::new(), 0));
    }

    let _key_id = r.read_string()?;
    let _principals = r.read_string()?;
    let _valid_after = r.read_u64()?;
    let _valid_before = r.read_u64()?;
    let _critical_options = r.read_string()?;
    let _extensions = r.read_string()?;
    let _reserved = r.read_string()?;
    let ca_key_blob = r.read_string()?;

    let mut cr = ReadBuf::new(ca_key_blob);
    let ca_type_bytes = cr.read_string()?;
    if !ca_type_bytes.is_ascii() {
        return Err(ProtocolError::InvalidEncoding(
            "CA key algorithm type is not ASCII".to_owned(),
        ));
    }
    let ca_key_type = String::from_utf8_lossy(ca_type_bytes).into_owned();

    let ca_n_len = if ca_key_type == "ssh-ed25519" {
        32
    } else {
        let _ca_e = cr.read_string()?;
        let ca_n = cr.read_string()?;
        let mut n_len = ca_n.len();
        if ca_key_type.starts_with("ecdsa-sha2-nistp") && n_len > 0 && ca_n[0] == 4 {
            n_len = (n_len - 1) / 2;
        }
        n_len
    };

    Ok((ca_key_type, ca_n_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::buffer::WriteBuf;

    #[test]
    fn parses_rsa_and_ed25519_blobs() {
        // 3072-bit RSA key with leading 0x00 sign byte (385 bytes)
        let mut rsa = WriteBuf::new();
        rsa.write_str("ssh-rsa").unwrap();
        rsa.write_string(&[0x01, 0x00, 0x01]).unwrap();
        let mut modulus = vec![0x00];
        modulus.resize(385, 0xab);
        rsa.write_string(&modulus).unwrap();

        let parsed = parse_hostkey_blob(rsa.as_slice()).unwrap();
        assert_eq!(parsed.key_type, "ssh-rsa");
        assert_eq!(parsed.hostkey_size_bits, 3072);
        assert_eq!(parsed.ca_key_size_bits, 0);

        let mut ed = WriteBuf::new();
        ed.write_str("ssh-ed25519").unwrap();
        ed.write_string(&[7u8; 32]).unwrap();
        let parsed_ed = parse_hostkey_blob(ed.as_slice()).unwrap();
        assert_eq!(parsed_ed.hostkey_size_bits, 256);

        let mut ed448 = WriteBuf::new();
        ed448.write_str("ssh-ed448").unwrap();
        ed448.write_string(&[7u8; 57]).unwrap();
        let parsed_ed448 = parse_hostkey_blob(ed448.as_slice()).unwrap();
        assert_eq!(parsed_ed448.hostkey_size_bits, 448);
    }

    #[test]
    fn parses_rsa_cert_with_ed25519_and_ecdsa_ca() {
        let mut ca = WriteBuf::new();
        ca.write_str("ecdsa-sha2-nistp256").unwrap();
        ca.write_str("nistp256").unwrap();
        let mut q = vec![0x04];
        q.resize(65, 0x11);
        ca.write_string(&q).unwrap();

        let mut cert = WriteBuf::new();
        cert.write_str("ssh-rsa-cert-v01@openssh.com").unwrap();
        cert.write_string(&[0u8; 32]).unwrap(); // nonce
        cert.write_string(&[0x01, 0x00, 0x01]).unwrap(); // e
        let mut n = vec![0x00];
        n.resize(513, 0xff); // 4096-bit
        cert.write_string(&n).unwrap();
        cert.write_bytes(&1u64.to_be_bytes()); // serial
        cert.write_u32(2); // host cert
        cert.write_str("host1").unwrap();
        cert.write_str("").unwrap();
        cert.write_bytes(&0u64.to_be_bytes());
        cert.write_bytes(&u64::MAX.to_be_bytes());
        cert.write_string(&[]).unwrap();
        cert.write_string(&[]).unwrap();
        cert.write_string(&[]).unwrap();
        cert.write_string(ca.as_slice()).unwrap();
        cert.write_string(&[0u8; 16]).unwrap(); // signature

        let parsed = parse_hostkey_blob(cert.as_slice()).unwrap();
        assert_eq!(parsed.hostkey_size_bits, 4096);
        assert_eq!(parsed.ca_key_type, "ecdsa-sha2-nistp256");
        assert_eq!(parsed.ca_key_size_bits, 256);
    }

    #[test]
    fn truncated_cert_returns_err_without_panic() {
        let mut cert = WriteBuf::new();
        cert.write_str("ssh-rsa-cert-v01@openssh.com").unwrap();
        cert.write_string(&[0u8; 4]).unwrap();
        assert!(parse_hostkey_blob(cert.as_slice()).is_err());
    }
}
