// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2025 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! Diffie-Hellman, ECDH, and X25519 key-exchange initiation helpers for safe host-key/GEX probing.

use num_bigint::BigUint;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::error::ProtocolError;
use crate::protocol::buffer::{ReadBuf, WriteBuf};
use crate::protocol::limits::MAX_DH_PARAM_BYTES;
use crate::protocol::msg;

// RFC 2409: Second Oakley Group (1024-bit MODP)
const GROUP1_P_HEX: &str = "\
ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74\
020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437\
4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed\
ee386bfb5a899fa5ae9f24117c4b1fe649286651ece65381ffffffffffffffff";

// RFC 3526: 2048-bit MODP Group 14
const GROUP14_P_HEX: &str = "\
ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74\
020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437\
4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed\
ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05\
98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb\
9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b\
e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718\
3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff";

// RFC 3526: 4096-bit MODP Group 16
const GROUP16_P_HEX: &str = "\
ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74\
020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437\
4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed\
ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05\
98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb\
9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b\
e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718\
3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33\
a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7\
abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864\
d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2\
08e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d7\
88719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8\
dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2\
233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa9\
93b4ea988d8fddc186ffb7dc90a6c08f4df435c934063199ffffffffffffffff";

// RFC 3526: 8192-bit MODP Group 18
const GROUP18_P_HEX: &str = "\
ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74\
020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437\
4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed\
ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05\
98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb\
9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b\
e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718\
3995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33\
a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7\
abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864\
d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e2\
08e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d7\
88719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8\
dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2\
233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa9\
93b4ea988d8fddc186ffb7dc90a6c08f4df435c93402849236c3fab4d27c7026\
c1d4dcb2602646dec9751e763dba37bdf8ff9406ad9e530ee5db382f413001ae\
b06a53ed9027d831179727b0865a8918da3edbebcf9b14ed44ce6cbaced4bb1b\
db7f1447e6cc254b332051512bd7af426fb8f401378cd2bf5983ca01c64b92ec\
f032ea15d1721d03f482d7ce6e74fef6d55e702f46980c82b5a84031900b1c9e\
59e7c97fbec7e8f323a97a7e36cc88be0f1d45b7ff585ac54bd407b22b4154aa\
cc8f6d7ebf48e1d814cc5ed20f8037e0a79715eef29be32806a1d58bb7c5da76\
f550aa3d8a1fbff0eb19ccb1a313d55cda56c9ec2ef29632387fe8d76e3c0468\
043e8f663f4860ee12bf2d5b0b7474d6e694f91e6dbe115974a3926f12fee5e4\
38777cb6a932df8cd8bec4d073b931ba3bc832b68d9dd300741fa7bf8afc47ed\
2576f6936ba424663aab639c5ae4f5683423b4742bf1c978238f16cbe39d652d\
e3fdb8befc848ad922222e04a4037c0713eb57a81a23f0c73473fc646cea306b\
4bcbc8862f8385ddfa9d4b7fa2c087e879683303ed5bdd3a062b3cf5b3a278a6\
6d2a13f83f44f82ddf310ee074ab6a364597e899a0255dc164f31cc50846851d\
f9ab48195ded7ea1b1d510bd7ee74d73faf36bc31ecfa268359046f4eb879f92\
4009438b481c6cd7889a002ed5ee382bc9190da6fc026e479558e4475677e9aa\
9e3050e2765694dfc81f56e880b96e7160c980dd98edd3dfffffffffffffffff";

// Valid static uncompressed curve points matching upstream kexdh.py (used solely to read server host key).
const NIST_P256_POINT: &[u8] = &[
    0x04, 0x0b, 0x60, 0x44, 0x9f, 0x8a, 0x11, 0x9e, 0xc7, 0x81, 0x0c, 0xa9, 0x98, 0xfc, 0xb7, 0x90,
    0xaa, 0x6b, 0x26, 0x8c, 0x12, 0x4a, 0xc0, 0x09, 0xbb, 0xdf, 0xc4, 0x2c, 0x4c, 0x2c, 0x99, 0xb6,
    0xe1, 0x71, 0xa0, 0xd4, 0xb3, 0x62, 0x47, 0x74, 0xb3, 0x39, 0x0c, 0xf2, 0x88, 0x4a, 0x84, 0x6b,
    0x3b, 0x15, 0x77, 0xa5, 0x77, 0xd2, 0xa9, 0xc9, 0x94, 0xf9, 0xd5, 0x66, 0x19, 0xcd, 0x02, 0x34,
    0xd1,
];

const NIST_P384_POINT: &[u8] = &[
    0x04, 0xe2, 0x9b, 0x84, 0xce, 0xa1, 0x39, 0x50, 0xfe, 0x1e, 0xa3, 0x18, 0x70, 0x1c, 0xe2, 0x7a,
    0xe4, 0xb5, 0x6f, 0xdf, 0x93, 0x9f, 0xd4, 0xf4, 0x08, 0xcc, 0x9b, 0x02, 0x10, 0xa4, 0xca, 0x77,
    0x9c, 0x2e, 0x51, 0x44, 0x1d, 0x50, 0x7a, 0x65, 0x4e, 0x7e, 0x2f, 0x10, 0x2d, 0x2d, 0x4a, 0x32,
    0xc9, 0x8e, 0x18, 0x75, 0x90, 0x6c, 0x19, 0x10, 0xda, 0xcc, 0xa8, 0xe9, 0xf4, 0xc4, 0x3a, 0x53,
    0x80, 0x35, 0xf4, 0x97, 0x9c, 0x04, 0x16, 0xf9, 0x5a, 0xdc, 0xcc, 0x05, 0x94, 0x29, 0xfa, 0xc4,
    0xd6, 0x87, 0x4e, 0x13, 0x21, 0xdb, 0x3d, 0x12, 0xac, 0xbd, 0x20, 0x3b, 0x60, 0xff, 0xe6, 0x58,
    0x42,
];

const NIST_P521_POINT: &[u8] = &[
    0x04, 0x01, 0x02, 0x90, 0x29, 0xe9, 0x8f, 0xa8, 0x04, 0xaf, 0x1c, 0x00, 0xf9, 0xc6, 0x29, 0xc0,
    0x39, 0x74, 0x8e, 0xea, 0x47, 0x7e, 0x7c, 0xf7, 0x15, 0x6e, 0x43, 0x3b, 0x59, 0x13, 0x53, 0x43,
    0xb0, 0xae, 0x0b, 0xe7, 0xe6, 0x7c, 0x55, 0x73, 0x52, 0xa5, 0x2a, 0xc1, 0x42, 0xde, 0xfc, 0xf4,
    0x1f, 0x8b, 0x5a, 0x8d, 0xfa, 0xcd, 0x0a, 0x65, 0x77, 0xa8, 0xce, 0x68, 0xd2, 0xc6, 0x26, 0xb5,
    0x3f, 0xee, 0x4b, 0x01, 0x7b, 0xd2, 0x96, 0x23, 0x69, 0x53, 0xc7, 0x01, 0xe1, 0x0d, 0x39, 0xe9,
    0x87, 0x49, 0x3b, 0xc8, 0xec, 0xda, 0x0c, 0xf9, 0xca, 0xad, 0x89, 0x42, 0x36, 0x6f, 0x93, 0x78,
    0x78, 0x31, 0x55, 0x51, 0x09, 0x51, 0xc0, 0x96, 0xd7, 0xea, 0x61, 0xbf, 0xc2, 0x44, 0x08, 0x80,
    0x43, 0xed, 0xc6, 0xbb, 0xfb, 0x94, 0xbd, 0xf8, 0xdf, 0x2b, 0xd8, 0x0b, 0x2e, 0x29, 0x1b, 0x8c,
    0xc4, 0x8a, 0x04, 0x2d, 0x3a,
];

/// Supported key exchange probe methods matching upstream `HostKeyTest.KEX_TO_DHGROUP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KexMethod {
    Group1Sha1,
    Group14Sha1,
    Group14Sha256,
    Group16Sha512,
    Group18Sha512,
    Curve25519,
    NistP256,
    NistP384,
    NistP521,
    GroupExchangeSha1,
    GroupExchangeSha256,
}

impl KexMethod {
    /// Maps an SSHv2 KEX algorithm name to its probe method.
    #[must_use]
    pub fn from_algorithm_name(name: &str) -> Option<Self> {
        match name {
            "diffie-hellman-group1-sha1" => Some(Self::Group1Sha1),
            "diffie-hellman-group14-sha1" => Some(Self::Group14Sha1),
            "diffie-hellman-group14-sha256" => Some(Self::Group14Sha256),
            "diffie-hellman-group16-sha512" => Some(Self::Group16Sha512),
            "diffie-hellman-group18-sha512" => Some(Self::Group18Sha512),
            "curve25519-sha256" | "curve25519-sha256@libssh.org" => Some(Self::Curve25519),
            "ecdh-sha2-nistp256" => Some(Self::NistP256),
            "ecdh-sha2-nistp384" => Some(Self::NistP384),
            "ecdh-sha2-nistp521" => Some(Self::NistP521),
            "diffie-hellman-group-exchange-sha1" => Some(Self::GroupExchangeSha1),
            "diffie-hellman-group-exchange-sha256" => Some(Self::GroupExchangeSha256),
            _ => None,
        }
    }

    /// Returns `true` for Diffie-Hellman group exchange (`RFC 4419`).
    #[must_use]
    pub fn is_group_exchange(self) -> bool {
        matches!(self, Self::GroupExchangeSha1 | Self::GroupExchangeSha256)
    }

    /// Builds the `SSH_MSG_KEXDH_INIT` payload for non-GEX methods.
    pub fn build_direct_init_payload(self) -> Result<Vec<u8>, ProtocolError> {
        let mut w = WriteBuf::new();
        w.write_u8(msg::MSG_KEXDH_INIT);
        match self {
            Self::Group1Sha1 => {
                let p = parse_hex_biguint(GROUP1_P_HEX)?;
                let e = compute_dh_public(&BigUint::from(2u8), &p)?;
                w.write_mpint_unsigned(&e)?;
            }
            Self::Group14Sha1 | Self::Group14Sha256 => {
                let p = parse_hex_biguint(GROUP14_P_HEX)?;
                let e = compute_dh_public(&BigUint::from(2u8), &p)?;
                w.write_mpint_unsigned(&e)?;
            }
            Self::Group16Sha512 => {
                let p = parse_hex_biguint(GROUP16_P_HEX)?;
                let e = compute_dh_public(&BigUint::from(2u8), &p)?;
                w.write_mpint_unsigned(&e)?;
            }
            Self::Group18Sha512 => {
                let p = parse_hex_biguint(GROUP18_P_HEX)?;
                let e = compute_dh_public(&BigUint::from(2u8), &p)?;
                w.write_mpint_unsigned(&e)?;
            }
            Self::Curve25519 => {
                let mut secret_bytes = [0u8; 32];
                fill_random(&mut secret_bytes)?;
                let secret = X25519StaticSecret::from(secret_bytes);
                let public = X25519PublicKey::from(&secret);
                w.write_string(public.as_bytes())?;
            }
            Self::NistP256 => {
                w.write_string(NIST_P256_POINT)?;
            }
            Self::NistP384 => {
                w.write_string(NIST_P384_POINT)?;
            }
            Self::NistP521 => {
                w.write_string(NIST_P521_POINT)?;
            }
            Self::GroupExchangeSha1 | Self::GroupExchangeSha256 => {
                return Err(ProtocolError::KexExchange(
                    "GEX requires SSH_MSG_KEXDH_GEX_REQUEST before init".to_owned(),
                ));
            }
        }
        Ok(w.into_bytes())
    }
}

/// Builds an `SSH_MSG_KEXDH_GEX_REQUEST` (type 34) payload.
#[must_use]
pub fn build_gex_request_payload(min_bits: u32, pref_bits: u32, max_bits: u32) -> Vec<u8> {
    let mut w = WriteBuf::with_capacity(13);
    w.write_u8(msg::MSG_KEXDH_GEX_REQUEST);
    w.write_u32(min_bits);
    w.write_u32(pref_bits);
    w.write_u32(max_bits);
    w.into_bytes()
}

/// Parsed `SSH_MSG_KEXDH_GEX_GROUP` parameters `(p, g)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GexGroup {
    pub p: BigUint,
    pub g: BigUint,
}

impl GexGroup {
    /// Parses `p` and `g` from `SSH_MSG_KEXDH_GEX_GROUP` payload with strict size bounds.
    pub fn parse(payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut r = ReadBuf::new(payload);
        let p = r.read_mpint_unsigned(MAX_DH_PARAM_BYTES)?;
        let g = r.read_mpint_unsigned(MAX_DH_PARAM_BYTES)?;
        if p < BigUint::from(7u8) {
            return Err(ProtocolError::KexExchange(
                "DH group prime modulus p is too small".to_owned(),
            ));
        }
        if g < BigUint::from(2u8) || g >= p {
            return Err(ProtocolError::KexExchange(
                "DH group generator g is out of valid range".to_owned(),
            ));
        }
        Ok(Self { p, g })
    }

    /// Returns the bit length of modulus `p`.
    #[must_use]
    pub fn modulus_bits(&self) -> u32 {
        u32::try_from(self.p.bits()).unwrap_or(u32::MAX)
    }

    /// Builds `SSH_MSG_KEXDH_GEX_INIT` (type 32) payload using `(p, g)`.
    pub fn build_init_payload(&self) -> Result<Vec<u8>, ProtocolError> {
        let e = compute_dh_public(&self.g, &self.p)?;
        let mut w = WriteBuf::new();
        w.write_u8(msg::MSG_KEXDH_GEX_INIT);
        w.write_mpint_unsigned(&e)?;
        Ok(w.into_bytes())
    }
}

/// Fills a slice with cryptographically secure OS random bytes.
pub fn fill_random(dest: &mut [u8]) -> Result<(), ProtocolError> {
    getrandom::fill(dest).map_err(|e| ProtocolError::KexExchange(format!("CSPRNG failure: {e}")))
}

fn parse_hex_biguint(hex: &str) -> Result<BigUint, ProtocolError> {
    BigUint::parse_bytes(hex.as_bytes(), 16).ok_or_else(|| {
        ProtocolError::KexExchange("invalid built-in DH modulus constant".to_owned())
    })
}

fn compute_dh_public(g: &BigUint, p: &BigUint) -> Result<BigUint, ProtocolError> {
    let one = BigUint::from(1u8);
    let two = BigUint::from(2u8);
    if *p < BigUint::from(7u8) {
        return Err(ProtocolError::KexExchange(
            "DH prime modulus p must be >= 7".to_owned(),
        ));
    }
    let q: BigUint = (p - &one) >> 1u32;
    let span = &q - &two;
    if span == BigUint::ZERO {
        return Err(ProtocolError::KexExchange(
            "degenerate DH subgroup order".to_owned(),
        ));
    }
    // Use at least 256-bit exponent randomness capped at modulus byte length for fast, safe probes.
    let byte_len = usize::try_from(q.bits().div_ceil(8))
        .unwrap_or(32)
        .clamp(32, MAX_DH_PARAM_BYTES);
    let mut rnd = vec![0u8; byte_len];
    fill_random(&mut rnd)?;
    let x = &two + (BigUint::from_bytes_be(&rnd) % span);
    Ok(g.modpow(&x, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_modp_bit_lengths() {
        assert_eq!(parse_hex_biguint(GROUP1_P_HEX).unwrap().bits(), 1024);
        assert_eq!(parse_hex_biguint(GROUP14_P_HEX).unwrap().bits(), 2048);
        assert_eq!(parse_hex_biguint(GROUP16_P_HEX).unwrap().bits(), 4096);
        assert_eq!(parse_hex_biguint(GROUP18_P_HEX).unwrap().bits(), 8192);
    }

    #[test]
    fn builds_direct_kex_inits() {
        for alg in [
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group14-sha256",
        ] {
            let m = KexMethod::from_algorithm_name(alg).unwrap();
            let p = m.build_direct_init_payload().unwrap();
            assert_eq!(p[0], msg::MSG_KEXDH_INIT);
            assert!(p.len() > 5);
        }
    }

    #[test]
    fn gex_group_rejects_degenerate_values() {
        let mut w = WriteBuf::new();
        w.write_mpint_unsigned(&BigUint::from(3u8)).unwrap();
        w.write_mpint_unsigned(&BigUint::from(2u8)).unwrap();
        assert!(GexGroup::parse(w.as_slice()).is_err());
    }
}
