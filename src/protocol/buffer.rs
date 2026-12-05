// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Bounds-checked RFC 4251 binary reader and writer buffers.

use num_bigint::BigUint;

use crate::error::ProtocolError;
use crate::protocol::limits::{MAX_NAME_LIST_ITEMS, MAX_STRING_LEN};

/// Zero-copy, bounds-checked reader over an untrusted byte slice.
#[derive(Debug, Clone)]
pub struct ReadBuf<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ReadBuf<'a> {
    /// Creates a new reader starting at offset 0.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Number of unread bytes remaining.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Current cursor offset.
    #[must_use]
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Advances the cursor by `len` bytes after checking bounds.
    pub fn skip(&mut self, len: usize) -> Result<(), ProtocolError> {
        let _ = self.read_bytes(len)?;
        Ok(())
    }

    /// Reads an exact slice of `len` bytes.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        let available = self.remaining();
        if len > available {
            return Err(ProtocolError::UnexpectedEof {
                needed: len,
                available,
            });
        }
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ProtocolError::UnexpectedEof {
                needed: len,
                available,
            })?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Reads a single unsigned byte.
    pub fn read_u8(&mut self) -> Result<u8, ProtocolError> {
        let bytes = self.read_bytes(1)?;
        Ok(bytes[0])
    }

    /// Reads an RFC 4251 boolean (`0` = false, non-zero = true).
    pub fn read_bool(&mut self) -> Result<bool, ProtocolError> {
        Ok(self.read_u8()? != 0)
    }

    /// Reads a big-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, ProtocolError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Reads a big-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, ProtocolError> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Reads an RFC 4251 length-prefixed byte string up to `max_len`.
    pub fn read_string_bounded(&mut self, max_len: usize) -> Result<&'a [u8], ProtocolError> {
        let raw_len = self.read_u32()?;
        let len = usize::try_from(raw_len).map_err(|_| ProtocolError::StringTooLarge {
            len: usize::MAX,
            max: max_len,
        })?;
        if len > max_len {
            return Err(ProtocolError::StringTooLarge { len, max: max_len });
        }
        self.read_bytes(len)
    }

    /// Reads an RFC 4251 length-prefixed byte string bounded by `MAX_STRING_LEN`.
    pub fn read_string(&mut self) -> Result<&'a [u8], ProtocolError> {
        self.read_string_bounded(MAX_STRING_LEN)
    }

    /// Reads an RFC 4251 comma-separated `name-list`.
    ///
    /// Matches upstream `ReadBuf.read_list()` semantics: an empty string decodes to `vec![""]`.
    pub fn read_name_list(&mut self) -> Result<Vec<String>, ProtocolError> {
        let raw = self.read_string()?;
        let decoded = String::from_utf8_lossy(raw);
        let mut items = Vec::new();
        for part in decoded.split(',') {
            if items.len() >= MAX_NAME_LIST_ITEMS {
                return Err(ProtocolError::NameListTooManyItems {
                    max: MAX_NAME_LIST_ITEMS,
                });
            }
            items.push(part.to_owned());
        }
        Ok(items)
    }

    /// Reads an unsigned/non-negative RFC 4251 `mpint` bounded to `max_bytes`.
    pub fn read_mpint_unsigned(&mut self, max_bytes: usize) -> Result<BigUint, ProtocolError> {
        let raw = self.read_string_bounded(max_bytes)?;
        if raw.is_empty() {
            return Ok(BigUint::ZERO);
        }
        if raw[0] & 0x80 != 0 {
            return Err(ProtocolError::KexExchange(
                "negative mpint received where positive integer was required".to_owned(),
            ));
        }
        Ok(BigUint::from_bytes_be(raw))
    }
}

/// RFC 4251 binary writer buffer.
#[derive(Debug, Default, Clone)]
pub struct WriteBuf {
    buf: Vec<u8>,
}

impl WriteBuf {
    /// Creates an empty write buffer.
    #[must_use]
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates an empty write buffer with pre-allocated capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Appends raw bytes.
    pub fn write_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(data);
        self
    }

    /// Appends a single byte.
    pub fn write_u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    /// Appends an RFC 4251 boolean.
    pub fn write_bool(&mut self, v: bool) -> &mut Self {
        self.write_u8(u8::from(v))
    }

    /// Appends a big-endian `u32`.
    pub fn write_u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends an RFC 4251 length-prefixed byte string.
    pub fn write_string(&mut self, data: &[u8]) -> Result<&mut Self, ProtocolError> {
        let len = u32::try_from(data.len()).map_err(|_| ProtocolError::StringTooLarge {
            len: data.len(),
            max: u32::MAX as usize,
        })?;
        self.write_u32(len);
        self.write_bytes(data);
        Ok(self)
    }

    /// Appends an RFC 4251 UTF-8 string.
    pub fn write_str(&mut self, s: &str) -> Result<&mut Self, ProtocolError> {
        self.write_string(s.as_bytes())
    }

    /// Appends an RFC 4251 comma-separated `name-list`.
    pub fn write_name_list<S: AsRef<str>>(
        &mut self,
        items: &[S],
    ) -> Result<&mut Self, ProtocolError> {
        let joined = items
            .iter()
            .map(AsRef::as_ref)
            .collect::<Vec<_>>()
            .join(",");
        self.write_str(&joined)
    }

    /// Appends an unsigned RFC 4251 `mpint` (RFC 4251 Section 5).
    pub fn write_mpint_unsigned(&mut self, n: &BigUint) -> Result<&mut Self, ProtocolError> {
        if *n == BigUint::ZERO {
            return self.write_string(&[]);
        }
        let raw = n.to_bytes_be();
        if raw[0] & 0x80 != 0 {
            let mut prefixed = Vec::with_capacity(raw.len() + 1);
            prefixed.push(0x00);
            prefixed.extend_from_slice(&raw);
            self.write_string(&prefixed)
        } else {
            self.write_string(&raw)
        }
    }

    /// Consumes the writer and returns the encoded bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Borrows the encoded bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_primitives() {
        let mut w = WriteBuf::new();
        w.write_u8(0x14);
        w.write_bool(true);
        w.write_bool(false);
        w.write_u32(0x1234_5678);
        w.write_str("ssh-ed25519").unwrap();
        w.write_name_list(&["a", "b", "c"]).unwrap();
        w.write_name_list(&[""]).unwrap();

        let bytes = w.into_bytes();
        let mut r = ReadBuf::new(&bytes);
        assert_eq!(r.read_u8().unwrap(), 0x14);
        assert!(r.read_bool().unwrap());
        assert!(!r.read_bool().unwrap());
        assert_eq!(r.read_u32().unwrap(), 0x1234_5678);
        assert_eq!(r.read_string().unwrap(), b"ssh-ed25519");
        assert_eq!(r.read_name_list().unwrap(), vec!["a", "b", "c"]);
        assert_eq!(r.read_name_list().unwrap(), vec![""]);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn mpint_rfc4251_vectors() {
        // RFC 4251 Section 5 examples for positive values
        let cases: &[(&[u8], &[u8])] = &[
            (&[], &[0, 0, 0, 0]),
            (
                &[0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7],
                &[0, 0, 0, 8, 0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7],
            ),
            (&[0x80], &[0, 0, 0, 2, 0x00, 0x80]),
        ];
        for (val_bytes, expected) in cases {
            let n = BigUint::from_bytes_be(val_bytes);
            let mut w = WriteBuf::new();
            w.write_mpint_unsigned(&n).unwrap();
            assert_eq!(w.as_slice(), *expected);
            let mut r = ReadBuf::new(expected);
            assert_eq!(r.read_mpint_unsigned(64).unwrap(), n);
        }
    }

    #[test]
    fn rejects_negative_mpint_and_oversized_string() {
        let neg = [0, 0, 0, 1, 0x80];
        let mut r = ReadBuf::new(&neg);
        assert!(matches!(
            r.read_mpint_unsigned(64),
            Err(ProtocolError::KexExchange(_))
        ));

        let huge = [0xff, 0xff, 0xff, 0xff];
        let mut r2 = ReadBuf::new(&huge);
        assert!(matches!(
            r2.read_string(),
            Err(ProtocolError::StringTooLarge { .. })
        ));
    }
}
