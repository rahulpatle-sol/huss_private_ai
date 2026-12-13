//! M1: key custody and derivation.
//! Passphrase -> Argon2id -> master key -> HKDF-SHA256 -> purpose-bound keys.
//! All key material lives in `Zeroizing` memory and never prints.

use crate::error::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;

#[derive(Clone)]
pub struct Key(Zeroizing<[u8; KEY_LEN]>);

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(**redacted**)")
    }
}

impl Key {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Argon2id with the OWASP-recommended minimum profile (19 MiB, t=2, p=1).
    pub fn from_passphrase(passphrase: &[u8], salt: &[u8; SALT_LEN]) -> Result<Self> {
        let params = Params::new(19 * 1024, 2, 1, Some(KEY_LEN))
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase, salt, out.as_mut())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(Self(out))
    }

    /// Derive an independent 32-byte key bound to `label`.
    pub fn derive(&self, label: &[u8]) -> Result<Key> {
        let hk = Hkdf::<Sha256>::new(None, self.0.as_ref());
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(label, out.as_mut())
            .map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(Self(out))
    }
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(buf)
}
