//! The persona's root secret, per-site keys, public keys and key identifiers.
//!
//! ```text
//! site_seed = HKDF-SHA-512(ikm = root, salt = "knonos/v1/site-seed",
//!                          info = u16(len(rp_id)) || rp_id || u32(epoch), L = 32)
//! (x, X)    = Ed25519 key pair from site_seed
//! key_id    = SHA-256("knonos/v1/key-id" || X)[0..16]
//! ```

use alloc::string::String;
use core::fmt;

use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

use crate::Error;

/// HKDF salt for site-seed derivation.
pub const SITE_SEED_SALT: &[u8] = b"knonos/v1/site-seed";
/// Prefix hashed before the public key to form a [`KeyId`].
pub const KEY_ID_TAG: &[u8] = b"knonos/v1/key-id";
/// Maximum length of a relying-party identifier, the DNS name limit.
pub const MAX_RP_ID_LEN: usize = 253;

/// The persona: 32 random bytes generated once and never transmitted.
///
/// The bytes are erased from memory when the value is dropped.
pub struct RootSecret([u8; 32]);

impl RootSecret {
    /// Wraps existing root bytes, for example restored from a backup.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates a new root from the operating system's random number
    /// generator.
    ///
    /// # Errors
    ///
    /// [`Error::Randomness`] if the generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; 32];
        crate::os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// The raw root bytes, for backup export only.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the 32-byte site seed for `rp_id` at key generation `epoch`.
    ///
    /// This is HKDF-SHA-512 (RFC 5869) with a 32-byte output, written out
    /// on HMAC so that the pseudorandom key and the expanded block are
    /// erased; one HMAC block covers the output. The seed is erased when the
    /// returned value is dropped.
    #[must_use]
    pub fn derive_site_seed(&self, rp_id: &RpId, epoch: u32) -> Zeroizing<[u8; 32]> {
        let id = rp_id.as_str().as_bytes();
        // RpId guarantees the length fits in u16.
        let id_len = u16::try_from(id.len()).unwrap_or(u16::MAX).to_be_bytes();

        // HKDF-Extract: PRK = HMAC(salt, ikm).
        let mut prk: [u8; 64] = hmac_sha512(SITE_SEED_SALT)
            .chain_update(self.0)
            .finalize()
            .into_bytes()
            .into();
        // HKDF-Expand, first block: T(1) = HMAC(PRK, info || 0x01).
        let mut t1: [u8; 64] = hmac_sha512(&prk)
            .chain_update(id_len)
            .chain_update(id)
            .chain_update(epoch.to_be_bytes())
            .chain_update([1u8])
            .finalize()
            .into_bytes()
            .into();
        prk.zeroize();
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&t1[..32]);
        t1.zeroize();
        seed
    }

    /// Derives the signing key used with `rp_id` at key generation `epoch`.
    #[must_use]
    pub fn derive_site_key(&self, rp_id: &RpId, epoch: u32) -> SiteKey {
        SiteKey::from_seed(&self.derive_site_seed(rp_id, epoch))
    }
}

fn hmac_sha512(key: &[u8]) -> HmacSha512 {
    <HmacSha512 as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"))
}

impl Drop for RootSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for RootSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootSecret(<redacted>)")
    }
}

/// A relying-party identifier: the lowercase ASCII host name of the site.
///
/// Internationalised names must already be in punycode. The client must take
/// this from the origin it is actually connected to, never from the server.
///
/// Accepted: 1 to 253 bytes of dot-separated labels, each 1 to 63 bytes of
/// `a-z`, `0-9` and `-`, not starting or ending with `-`. Ports, schemes,
/// upper case and trailing dots are rejected.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RpId(String);

impl RpId {
    /// Validates and wraps a host name.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRpId`] if `host` is not in the accepted form.
    pub fn new(host: &str) -> Result<Self, Error> {
        if host.is_empty() || host.len() > MAX_RP_ID_LEN {
            return Err(Error::InvalidRpId);
        }
        for label in host.split('.') {
            let b = label.as_bytes();
            let valid = !b.is_empty()
                && b.len() <= 63
                && b.first() != Some(&b'-')
                && b.last() != Some(&b'-')
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
            if !valid {
                return Err(Error::InvalidRpId);
            }
        }
        Ok(Self(String::from(host)))
    }

    /// The identifier as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RpId({:?})", self.0)
    }
}

impl fmt::Display for RpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The signing key for one site. Its secret is erased when dropped.
pub struct SiteKey {
    pub(crate) signing: SigningKey,
    public: PublicKey,
}

impl SiteKey {
    /// Builds the key pair from a 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let verifying = signing.verifying_key();
        let public = PublicKey {
            bytes: verifying.to_bytes(),
            verifying,
        };
        Self { signing, public }
    }

    /// The seed, for exporting this one site key to another device.
    #[must_use]
    pub fn expose_seed(&self) -> &[u8; 32] {
        self.signing.as_bytes()
    }

    /// The public half, which the site stores.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The identifier the site indexes its record by.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.public.key_id()
    }
}

impl fmt::Debug for SiteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// A site public key `X`, validated to be a canonical, non-weak encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: [u8; 32],
    verifying: VerifyingKey,
}

impl PublicKey {
    /// Parses a stored or received public key.
    ///
    /// Checks that the encoding is canonical and the point does not have
    /// small order. Use [`PublicKey::check_prime_order`] in addition when
    /// accepting a new key at registration.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPublicKey`] for a non-canonical or undecodable
    /// encoding, [`Error::WeakPublicKey`] for a small-order point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        let verifying = VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidPublicKey)?;
        // ed25519-dalek accepts non-canonical y coordinates; we do not.
        if verifying.to_edwards().compress().to_bytes() != *bytes {
            return Err(Error::InvalidPublicKey);
        }
        if verifying.is_weak() {
            return Err(Error::WeakPublicKey);
        }
        Ok(Self {
            bytes: *bytes,
            verifying,
        })
    }

    /// Checks that the point lies in the prime-order subgroup.
    ///
    /// Honestly generated keys always do. This costs one scalar
    /// multiplication, so it is done once at registration rather than on
    /// every authentication.
    ///
    /// # Errors
    ///
    /// [`Error::WeakPublicKey`] if the point has a torsion component.
    pub fn check_prime_order(&self) -> Result<(), Error> {
        if self.verifying.to_edwards().is_torsion_free() {
            Ok(())
        } else {
            Err(Error::WeakPublicKey)
        }
    }

    /// The 32-byte encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// The key identifier derived from this key.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        let mut h = Sha256::new();
        h.update(KEY_ID_TAG);
        h.update(self.bytes);
        let digest: [u8; 32] = h.finalize().into();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        KeyId(id)
    }

    pub(crate) fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(")?;
        crate::write_hex(f, &self.bytes)?;
        f.write_str(")")
    }
}

/// A 16-byte key identifier: the lookup index for a site's record.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub [u8; 16]);

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyId(")?;
        crate::write_hex(f, &self.0)?;
        f.write_str(")")
    }
}
