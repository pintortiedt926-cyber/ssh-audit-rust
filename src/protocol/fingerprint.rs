// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
// Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

//! SSH host key fingerprint calculation (SHA-256 and legacy display-only MD5).

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use md5::Md5;
use sha2::{Digest, Sha256};

/// Computed SHA-256 and MD5 fingerprints for a raw SSH public host key blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    sha256_hash: String,
    md5_hash: String,
}

impl Fingerprint {
    /// Computes both SHA-256 and legacy MD5 display fingerprints for `blob`.
    ///
    /// Note: MD5 is computed strictly for display parity with upstream verbose/JSON
    /// host key output and is never used for security decisions.
    #[must_use]
    pub fn from_hostkey_blob(blob: &[u8]) -> Self {
        let sha_digest = Sha256::digest(blob);
        let sha256_hash = STANDARD_NO_PAD.encode(sha_digest);

        let md5_digest = Md5::digest(blob);
        let mut md5_hash = String::with_capacity(md5_digest.len() * 3 - 1);
        for (i, byte) in md5_digest.iter().enumerate() {
            if i > 0 {
                md5_hash.push(':');
            }
            md5_hash.push_str(&format!("{byte:02x}"));
        }

        Self {
            sha256_hash,
            md5_hash,
        }
    }

    /// Raw unpadded base64 SHA-256 digest (without `"SHA256:"` prefix).
    #[must_use]
    pub fn sha256_raw(&self) -> &str {
        &self.sha256_hash
    }

    /// Formatted `"SHA256:..."` fingerprint.
    #[must_use]
    pub fn sha256(&self) -> String {
        format!("SHA256:{}", self.sha256_hash)
    }

    /// Raw colon-separated lowercase MD5 hex digest (without `"MD5:"` prefix).
    #[must_use]
    pub fn md5_raw(&self) -> &str {
        &self.md5_hash
    }

    /// Formatted `"MD5:..."` fingerprint.
    #[must_use]
    pub fn md5(&self) -> String {
        format!("MD5:{}", self.md5_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_blob_matches_known_digests() {
        let fp = Fingerprint::from_hostkey_blob(b"");
        assert_eq!(
            fp.sha256(),
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        );
        assert_eq!(
            fp.md5(),
            "MD5:d4:1d:8c:d9:8f:00:b2:04:e9:80:09:98:ec:f8:42:7e"
        );
    }
}
