// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! RFC 4253 Section 6 unencrypted binary packet framing.

use crate::error::ProtocolError;
use crate::protocol::limits::MAX_PACKET_LEN;

/// Block size for unencrypted SSHv2 binary packets (RFC 4253 Section 6).
pub const BLOCK_SIZE: usize = 8;

/// Encodes a single unencrypted SSHv2 binary packet from `payload` (starting with message type).
pub fn encode_packet(payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let base = payload
        .len()
        .checked_add(5)
        .ok_or(ProtocolError::PacketTooLarge {
            len: u32::MAX,
            max: MAX_PACKET_LEN,
        })?;
    let mut padding = (BLOCK_SIZE - (base % BLOCK_SIZE)) % BLOCK_SIZE;
    if padding < 4 {
        padding += BLOCK_SIZE;
    }
    let packet_len_usize = payload
        .len()
        .checked_add(padding)
        .and_then(|v| v.checked_add(1))
        .ok_or(ProtocolError::PacketTooLarge {
            len: u32::MAX,
            max: MAX_PACKET_LEN,
        })?;
    let packet_len =
        u32::try_from(packet_len_usize).map_err(|_| ProtocolError::PacketTooLarge {
            len: u32::MAX,
            max: MAX_PACKET_LEN,
        })?;
    if packet_len > MAX_PACKET_LEN {
        return Err(ProtocolError::PacketTooLarge {
            len: packet_len,
            max: MAX_PACKET_LEN,
        });
    }
    let padding_u8 = u8::try_from(padding)
        .map_err(|_| ProtocolError::InvalidPacketLength { len: packet_len })?;

    let mut out = Vec::with_capacity(4 + packet_len_usize);
    out.extend_from_slice(&packet_len.to_be_bytes());
    out.push(padding_u8);
    out.extend_from_slice(payload);
    out.resize(out.len() + padding, 0u8);
    Ok(out)
}

/// Validates the 5-byte SSH binary packet header and returns `(payload_len, padding_len)`.
pub fn validate_packet_header(
    packet_len: u32,
    padding_len: u8,
) -> Result<(usize, usize), ProtocolError> {
    if packet_len > MAX_PACKET_LEN {
        return Err(ProtocolError::PacketTooLarge {
            len: packet_len,
            max: MAX_PACKET_LEN,
        });
    }
    let check_size = packet_len
        .checked_add(4)
        .ok_or(ProtocolError::InvalidPacketLength { len: packet_len })?;
    if (check_size as usize) % BLOCK_SIZE != 0 {
        return Err(ProtocolError::InvalidBlockSize);
    }
    let pad = u32::from(padding_len);
    // Need at least 1 byte for packet_type inside payload.
    let overhead = pad.saturating_add(1);
    if packet_len <= overhead {
        return Err(ProtocolError::InvalidPacketLength { len: packet_len });
    }
    let payload_len = (packet_len - overhead) as usize;
    Ok((payload_len, usize::from(padding_len)))
}

/// Decodes a complete binary packet from a byte slice, returning `(msg_type, body, consumed)`.
pub fn decode_packet_slice(data: &[u8]) -> Result<(u8, &[u8], usize), ProtocolError> {
    if data.len() < 5 {
        return Err(ProtocolError::UnexpectedEof {
            needed: 5,
            available: data.len(),
        });
    }
    let packet_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let padding_len = data[4];
    let (payload_len, pad_len) = validate_packet_header(packet_len, padding_len)?;
    let total = 5usize
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(pad_len))
        .ok_or(ProtocolError::InvalidPacketLength { len: packet_len })?;
    if data.len() < total {
        return Err(ProtocolError::UnexpectedEof {
            needed: total,
            available: data.len(),
        });
    }
    let msg_type = data[5];
    let body = &data[6..5 + payload_len];
    Ok((msg_type, body, total))
}

/// Formats unexpected trailing raw bytes on premature EOF matching upstream `ssh_audit.py`.
#[must_use]
pub fn format_unexpected_bytes(raw: &[u8]) -> String {
    let trimmed = trim_ascii_whitespace(raw);
    if trimmed.is_empty() {
        return "empty".to_owned();
    }
    if let Ok(s) = std::str::from_utf8(trimmed) {
        return s.to_owned();
    }
    let mut escaped = String::with_capacity(trimmed.len() * 4 + 2);
    escaped.push('"');
    for &b in trimmed {
        match b {
            b'\\' => escaped.push_str("\\\\"),
            b'\t' => escaped.push_str("\\t"),
            b'\n' => escaped.push_str("\\n"),
            b'\r' => escaped.push_str("\\r"),
            0x20..=0x7e => escaped.push(char::from(b)),
            _ => escaped.push_str(&format!("\\x{b:02x}")),
        }
    }
    escaped.push('"');
    escaped
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let pkt = encode_packet(&[20, 1, 2, 3, 4]).unwrap();
        assert_eq!(pkt.len() % BLOCK_SIZE, 0);
        let (ty, body, consumed) = decode_packet_slice(&pkt).unwrap();
        assert_eq!(ty, 20);
        assert_eq!(body, &[1, 2, 3, 4]);
        assert_eq!(consumed, pkt.len());
    }

    #[test]
    fn rejects_invalid_block_size_and_empty_payload() {
        assert_eq!(
            validate_packet_header(13, 4),
            Err(ProtocolError::InvalidBlockSize)
        );
        assert_eq!(
            validate_packet_header(4, 4),
            Err(ProtocolError::InvalidPacketLength { len: 4 })
        );
    }

    #[test]
    fn formats_non_utf8_bytes_like_upstream() {
        assert_eq!(format_unexpected_bytes(b""), "empty");
        assert_eq!(format_unexpected_bytes(b"xxx\n"), "xxx");
        assert_eq!(format_unexpected_bytes(b"\x81\xff\n"), "\"\\x81\\xff\"");
    }
}
