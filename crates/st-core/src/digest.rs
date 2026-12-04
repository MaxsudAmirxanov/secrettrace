//! Client-side digest of a canonical secret value.
//!
//! `digest = SHA-256(SALTED_DIGEST_DOMAIN || salt || canonical_utf8)`, where `salt` is
//! the installation's 16-byte [`DigestSalt`]. Installations created before the salt
//! existed keep the legacy form `SHA-256(DIGEST_DOMAIN || canonical_utf8)`.
//!
//! The salt is public: clients fetch it from the server. It does not make a weak password
//! harder to guess, but it means a dictionary of digests has to be computed for each
//! installation separately instead of once for every SecretTrace in the world.
//!
//! The digest is what leaves the client (over mTLS). It is *not* stored: the server
//! turns it into a fingerprint with a keyed HMAC whose pepper never leaves the server.
//! A digest of a weak password is brute-forceable, so digests must be treated as
//! sensitive: never logged, never put in URLs.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

/// Domain separation tag of the legacy, unsalted digest. Changing it invalidates every
/// fingerprint registered by a legacy installation.
pub const DIGEST_DOMAIN: &[u8] = b"secrettrace/v1\0";

/// Domain separation tag of the salted digest.
pub const SALTED_DIGEST_DOMAIN: &[u8] = b"secrettrace/v2\0";

/// Length of an installation salt in bytes.
pub const SALT_LEN: usize = 16;

/// Per-installation digest salt, or [`DigestSalt::LEGACY`] (no salt) for installations
/// that registered secrets before salts existed.
///
/// Text form: 32 lowercase hex characters, or the empty string for legacy.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DigestSalt(Option<[u8; SALT_LEN]>);

impl DigestSalt {
    /// No salt: the `secrettrace/v1` digest.
    pub const LEGACY: Self = Self(None);

    #[must_use]
    pub const fn new(bytes: [u8; SALT_LEN]) -> Self {
        Self(Some(bytes))
    }

    /// `None` for legacy; any other length is rejected.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            0 => Some(Self::LEGACY),
            SALT_LEN => bytes.try_into().ok().map(Self::new),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_legacy(&self) -> bool {
        self.0.is_none()
    }

    /// Raw bytes; empty for legacy.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], |b| b.as_slice())
    }

    /// 32 hex characters; empty for legacy.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.as_slice())
    }
}

/// The salt is public, so it is shown in full.
impl fmt::Debug for DigestSalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_legacy() { f.write_str("DigestSalt(legacy)") } else { write!(f, "DigestSalt({})", self.to_hex()) }
    }
}

impl fmt::Display for DigestSalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("digest salt must be 32 lowercase hex characters (or empty for a legacy installation)")]
pub struct SaltParseError;

impl FromStr for DigestSalt {
    type Err = SaltParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Ok(Self::LEGACY);
        }
        if s.len() != SALT_LEN * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(SaltParseError);
        }
        let mut out = [0u8; SALT_LEN];
        hex::decode_to_slice(s, &mut out).map_err(|_| SaltParseError)?;
        Ok(Self::new(out))
    }
}

impl Serialize for DigestSalt {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for DigestSalt {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// 32-byte SHA-256 digest of a canonical secret value.
#[derive(Clone, Copy, Eq)]
pub struct Digest([u8; 32]);

impl Digest {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl PartialEq for Digest {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl std::hash::Hash for Digest {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

/// Debug output is deliberately truncated so digests do not end up in logs verbatim.
impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({}…)", hex::encode(&self.0[..2]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("digest must be 64 lowercase hex characters")]
pub struct DigestParseError;

impl FromStr for Digest {
    type Err = DigestParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(DigestParseError);
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).map_err(|_| DigestParseError)?;
        Ok(Self(out))
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Digest an already-normalized value. Use [`crate::prepare`] for raw input.
#[must_use]
pub fn digest_normalized(salt: &DigestSalt, canonical: &str) -> Digest {
    let mut h = Sha256::new();
    match &salt.0 {
        None => h.update(DIGEST_DOMAIN),
        Some(bytes) => {
            h.update(SALTED_DIGEST_DOMAIN);
            h.update(bytes);
        }
    }
    h.update(canonical.as_bytes());
    Digest(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: DigestSalt = DigestSalt::LEGACY;

    #[test]
    fn salt_changes_the_digest_and_legacy_stays_v1() {
        let a = DigestSalt::new([1; SALT_LEN]);
        let b = DigestSalt::new([2; SALT_LEN]);
        let v = "AKIAIOSFODNN7EXAMPLE";
        assert_ne!(digest_normalized(&a, v), digest_normalized(&b, v));
        assert_ne!(digest_normalized(&a, v), digest_normalized(&L, v));
        let mut v1 = Sha256::new();
        v1.update(DIGEST_DOMAIN);
        v1.update(v.as_bytes());
        assert_eq!(digest_normalized(&L, v).as_bytes(), &<[u8; 32]>::from(v1.finalize()));
    }

    #[test]
    fn salt_text_form() {
        let s = DigestSalt::new([0xab; SALT_LEN]);
        assert_eq!(s.to_hex().parse::<DigestSalt>(), Ok(s));
        assert_eq!("".parse::<DigestSalt>(), Ok(DigestSalt::LEGACY));
        assert!("AB".repeat(SALT_LEN).parse::<DigestSalt>().is_err());
        assert!("ab".repeat(SALT_LEN + 1).parse::<DigestSalt>().is_err());
        assert_eq!(DigestSalt::from_slice(&[]), Some(DigestSalt::LEGACY));
        assert_eq!(DigestSalt::from_slice(&[0xab; SALT_LEN]), Some(s));
        assert_eq!(DigestSalt::from_slice(&[1, 2, 3]), None);
        assert_eq!(serde_json::to_string(&s).unwrap_or_default(), format!("\"{}\"", s.to_hex()));
    }

    #[test]
    fn hex_roundtrip_and_strict_parsing() {
        let d = digest_normalized(&L, "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(d.to_hex().parse::<Digest>(), Ok(d));
        assert!(d.to_hex().to_uppercase().parse::<Digest>().is_err());
        assert!("abc".parse::<Digest>().is_err());
        assert!("zz".repeat(32).parse::<Digest>().is_err());
    }

    #[test]
    fn domain_separated_from_plain_sha256() {
        let plain: [u8; 32] = Sha256::digest(b"AKIAIOSFODNN7EXAMPLE").into();
        assert_ne!(digest_normalized(&L, "AKIAIOSFODNN7EXAMPLE").as_bytes(), &plain);
    }

    #[test]
    fn debug_is_truncated() {
        let d = digest_normalized(&L, "secret-value");
        let dbg = format!("{d:?}");
        assert!(dbg.len() < 20, "{dbg}");
        assert!(!dbg.contains(&d.to_hex()));
    }

    #[test]
    fn serde_as_hex_string() {
        let d = digest_normalized(&L, "secret-value");
        let json = serde_json::to_string(&d).unwrap_or_default();
        assert_eq!(json, format!("\"{}\"", d.to_hex()));
        let back: Digest = serde_json::from_str(&json).unwrap_or(Digest::from_bytes([0; 32]));
        assert_eq!(back, d);
    }
}
