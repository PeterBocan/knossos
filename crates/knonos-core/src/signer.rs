//! The signing interface and the built-in software signer.
//!
//! Proofs are produced by a [`Signer`], so a key can live in a platform
//! keystore (`WebCrypto`, Keychain, Android Keystore) and never enter
//! application memory. [`SiteKey`] is the built-in implementation for keys
//! held in memory.

use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::{
    Error,
    identity::{PublicKey, SiteKey},
};

/// Domain-separation prefix for nonce hedging.
pub const HEDGE_TAG: &[u8] = b"knonos/v1/hedge";

/// Something that can produce an Ed25519 signature for one public key.
pub trait Signer {
    /// The public key signatures verify under.
    fn public_key(&self) -> &PublicKey;

    /// Signs `message` (a transcript) and returns `R || s`.
    ///
    /// # Errors
    ///
    /// [`Error::Signer`] if the key is unavailable, or [`Error::Randomness`]
    /// if fresh randomness was needed and could not be obtained.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], Error>;
}

impl SiteKey {
    /// Signs with standard, deterministic Ed25519 (RFC 8032).
    ///
    /// Used for test vectors. [`Signer::sign`] hedges instead when the
    /// `getrandom` feature is enabled.
    #[must_use]
    pub fn sign_deterministic(&self, message: &[u8]) -> [u8; 64] {
        self.sign_with_prefix(message, None)
    }

    /// Signs with the nonce hedged by `entropy`.
    ///
    /// The nonce prefix becomes `SHA-512(HEDGE_TAG || 0x00 || prefix || entropy)`
    /// truncated to 32 bytes, where `prefix` is the secret half of the
    /// expanded key. The result is an ordinary Ed25519 signature. If
    /// `entropy` is predictable or repeated, the nonce is still secret and
    /// unique per message, as in deterministic Ed25519; if it is fresh, a
    /// fault during signing cannot be replayed to extract the key.
    #[must_use]
    pub fn sign_hedged(&self, message: &[u8], entropy: &[u8; 32]) -> [u8; 64] {
        self.sign_with_prefix(message, Some(entropy))
    }

    fn sign_with_prefix(&self, message: &[u8], entropy: Option<&[u8; 32]>) -> [u8; 64] {
        let mut expanded: [u8; 64] = Sha512::digest(self.signing.as_bytes()).into();
        let mut esk = ExpandedSecretKey::from_bytes(&expanded);
        expanded.zeroize();
        if let Some(entropy) = entropy {
            let mut h = Sha512::new();
            h.update(HEDGE_TAG);
            h.update([0u8]);
            h.update(esk.hash_prefix);
            h.update(entropy);
            let mut digest: [u8; 64] = h.finalize().into();
            esk.hash_prefix.copy_from_slice(&digest[..32]);
            digest.zeroize();
        }
        raw_sign::<Sha512>(&esk, message, &self.signing.verifying_key()).to_bytes()
    }
}

impl Signer for SiteKey {
    fn public_key(&self) -> &PublicKey {
        SiteKey::public_key(self)
    }

    #[cfg(feature = "getrandom")]
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        let mut entropy = [0u8; 32];
        crate::os_random(&mut entropy)?;
        let sig = self.sign_hedged(message, &entropy);
        entropy.zeroize();
        Ok(sig)
    }

    #[cfg(not(feature = "getrandom"))]
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        Ok(self.sign_deterministic(message))
    }
}

impl<S: Signer + ?Sized> Signer for &S {
    fn public_key(&self) -> &PublicKey {
        (**self).public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        (**self).sign(message)
    }
}
