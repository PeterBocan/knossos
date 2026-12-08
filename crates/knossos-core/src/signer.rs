//! The signing interface and the built-in software signer.
//!
//! Proofs are produced by a [`Signer`], so a key can live in a platform
//! keystore (`WebCrypto`, Keychain, Android Keystore) and never enter
//! application memory. [`SiteKey`] is the built-in implementation for keys
//! held in memory.

use alloc::vec::Vec;

use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
use ml_dsa::{B32, ExpandedSigningKey, MlDsa44};
use p384::{NistP384, ecdsa as p384_ecdsa};
use sha2::{Digest, Sha384, Sha512};
use zeroize::Zeroize;

use crate::{
    Error,
    identity::{PublicKey, Secret, SiteKey},
};

/// Domain-separation prefix for nonce hedging.
pub const HEDGE_TAG: &[u8] = b"knossos/v1/hedge";

/// Something that can produce a proof for one public key.
pub trait Signer {
    /// The public key proofs verify under. Its suite decides the algorithm.
    fn public_key(&self) -> &PublicKey;

    /// Signs `message` (a transcript) and returns the proof:
    ///
    /// - Ed25519: `R || s` (RFC 8032, no prehash, no context).
    /// - ECDSA P-384: `r || s`, 48 bytes each, over SHA-384 of `message`,
    ///   with `s <= n/2`.
    /// - P-384 + ML-DSA-44: the ECDSA proof, then the ML-DSA-44 signature
    ///   of `message` with an empty context string (FIPS 204, algorithm 2).
    /// - RSA (experimental): RSASSA-PSS of `message` with the suite's hash
    ///   and salt length; the RSA hybrid then adds the ML-DSA-44 signature.
    ///
    /// # Errors
    ///
    /// [`Error::Signer`] if the key is unavailable, or [`Error::Randomness`]
    /// if fresh randomness was needed and could not be obtained.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}

impl SiteKey {
    /// Signs with no randomness: deterministic Ed25519 (RFC 8032),
    /// deterministic ECDSA (RFC 6979) and deterministic ML-DSA.
    ///
    /// Used for test vectors. [`Signer::sign`] hedges instead when the
    /// `getrandom` feature is enabled.
    #[must_use]
    pub fn sign_deterministic(&self, message: &[u8]) -> Vec<u8> {
        self.sign_with(message, None)
    }

    /// Signs with the nonce hedged by `entropy`.
    ///
    /// - Ed25519: the nonce prefix becomes
    ///   `SHA-512(HEDGE_TAG || 0x00 || prefix || entropy)` truncated to 32
    ///   bytes, where `prefix` is the secret half of the expanded key.
    /// - ECDSA: `entropy` is the additional input of RFC 6979 section 3.6.
    /// - ML-DSA: `entropy` is `rnd` in FIPS 204 algorithm 7.
    /// - RSA-PSS: `entropy` keys the stream the salt and blinding come from.
    ///
    /// The results are ordinary signatures. If `entropy` is predictable or
    /// repeated, every nonce is still secret and unique per message, as in
    /// deterministic signing; if it is fresh, a fault during signing cannot
    /// be replayed to extract the key.
    #[must_use]
    pub fn sign_hedged(&self, message: &[u8], entropy: &[u8; 32]) -> Vec<u8> {
        self.sign_with(message, Some(entropy))
    }

    fn sign_with(&self, message: &[u8], entropy: Option<&[u8; 32]>) -> Vec<u8> {
        match &self.secret {
            Secret::Ed25519(_) => ed25519_sign(self, message, entropy).to_vec(),
            Secret::EcdsaP384(key) => p384_sign(key, message, entropy).to_vec(),
            Secret::P384MlDsa44(ec, pq) => {
                // Independent randomness for each half, derived from one
                // fresh draw under distinct labels.
                let ec_entropy = entropy.map(|e| split_entropy(e, 1));
                let pq_entropy = entropy.map(|e| split_entropy(e, 2));
                let mut out = Vec::with_capacity(self.suite().proof_len());
                out.extend_from_slice(&p384_sign(ec, message, ec_entropy.as_deref()));
                out.extend_from_slice(&ml_dsa_sign(pq, message, pq_entropy.as_deref()));
                out
            }
            #[cfg(feature = "rsa-keygen")]
            Secret::Rsa(key) => crate::rsa_suite::sign(key, self.expose_seed(), message, entropy),
            #[cfg(feature = "rsa-keygen")]
            Secret::RsaMlDsa44(rsa, pq) => {
                let rsa_entropy = entropy.map(|e| split_entropy(e, 1));
                let pq_entropy = entropy.map(|e| split_entropy(e, 2));
                let mut out = Vec::with_capacity(self.suite().proof_len());
                out.extend_from_slice(&crate::rsa_suite::sign(
                    rsa,
                    self.expose_seed(),
                    message,
                    rsa_entropy.as_deref(),
                ));
                out.extend_from_slice(&ml_dsa_sign(pq, message, pq_entropy.as_deref()));
                out
            }
        }
    }
}

/// `SHA-256(HEDGE_TAG || 0x00 || label || entropy)`: one hedging input per
/// signature of the hybrid suite.
fn split_entropy(entropy: &[u8; 32], label: u8) -> zeroize::Zeroizing<[u8; 32]> {
    let mut h = sha2::Sha256::new();
    h.update(HEDGE_TAG);
    h.update([0u8, label]);
    h.update(entropy);
    zeroize::Zeroizing::new(h.finalize().into())
}

fn ed25519_sign(key: &SiteKey, message: &[u8], entropy: Option<&[u8; 32]>) -> [u8; 64] {
    let Secret::Ed25519(signing) = &key.secret else {
        unreachable!("called for an Ed25519 key")
    };
    let mut expanded: [u8; 64] = Sha512::digest(signing.as_bytes()).into();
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
    raw_sign::<Sha512>(&esk, message, &signing.verifying_key()).to_bytes()
}

fn p384_sign(key: &p384_ecdsa::SigningKey, message: &[u8], entropy: Option<&[u8; 32]>) -> [u8; 96] {
    let digest = Sha384::digest(message);
    let ad: &[u8] = entropy.map_or(&[], |e| &e[..]);
    let (sig, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<NistP384, Sha384>(
        key.as_nonzero_scalar(),
        &digest,
        ad,
    );
    let mut out = [0u8; 96];
    out.copy_from_slice(&sig.normalize_s().to_bytes());
    out
}

fn ml_dsa_sign(
    key: &ExpandedSigningKey<MlDsa44>,
    message: &[u8],
    entropy: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut rnd = B32::default();
    if let Some(e) = entropy {
        rnd.copy_from_slice(e);
    }
    // ML-DSA.Sign with an empty context: M' = 0x00 || u8(len(ctx)) || ctx || M.
    let sig = key.sign_internal(&[&[0u8, 0u8], message], &rnd);
    rnd.zeroize();
    sig.encode().to_vec()
}

impl SiteKey {
    /// RSA-PSS with a salt of `salt_len` bytes instead of the suite's, for
    /// testing that verifiers refuse it. `None` for other suites.
    #[cfg(feature = "rsa-keygen")]
    #[doc(hidden)]
    #[must_use]
    pub fn rsa_sign_with_salt_len_for_tests(
        &self,
        message: &[u8],
        salt_len: usize,
    ) -> Option<Vec<u8>> {
        match &self.secret {
            Secret::Rsa(key) => Some(crate::rsa_suite::sign_with_salt_len(key, message, salt_len)),
            _ => None,
        }
    }
}

impl Signer for SiteKey {
    fn public_key(&self) -> &PublicKey {
        SiteKey::public_key(self)
    }

    #[cfg(feature = "getrandom")]
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut entropy = [0u8; 32];
        crate::os_random(&mut entropy)?;
        let sig = self.sign_hedged(message, &entropy);
        entropy.zeroize();
        Ok(sig)
    }

    #[cfg(not(feature = "getrandom"))]
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.sign_deterministic(message))
    }
}

impl<S: Signer + ?Sized> Signer for &S {
    fn public_key(&self) -> &PublicKey {
        (**self).public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        (**self).sign(message)
    }
}
