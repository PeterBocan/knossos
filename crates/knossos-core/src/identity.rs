//! The persona's root secret, per-site keys, public keys and key identifiers.
//!
//! ```text
//! info      = u16(len(rp_id)) || rp_id || u32(epoch)          (Ed25519)
//!           = u16(len(rp_id)) || rp_id || u32(epoch) || suite (other suites)
//!           = u16(len(rp_id)) || rp_id || u32(epoch) || suite
//!             || u8(len(account)) || account              (a labelled account)
//! site_seed = HKDF-SHA-512(ikm = root, salt = "knossos/v1/site-seed", info, L = 32)
//! (x, X)    = the suite's key pair from site_seed (see SiteKey::from_seed)
//! key_id    = SHA-256("knossos/v1/key-id" || X)[0..16]
//! ```

use alloc::{boxed::Box, string::String, vec::Vec};
use core::fmt;

use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa44};
use p384::ecdsa as p384_ecdsa;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

pub(crate) type HmacSha512 = Hmac<Sha512>;

use crate::{
    Error,
    envelope::{P384_PUBLIC_KEY_LEN, Suite},
};

/// Label for deriving a P-384 secret scalar from a site seed.
pub const P384_KEY_TAG: &[u8] = b"knossos/v1/p384-key";
/// Label for deriving an ML-DSA-44 key-generation seed from a site seed.
pub const ML_DSA_44_KEY_TAG: &[u8] = b"knossos/v1/ml-dsa-44-key";
/// HKDF salt for the per-site persona tag.
pub const SITE_PERSONA_SALT: &[u8] = b"knossos/v1/site-persona";
/// Longest account label, in bytes.
pub const MAX_ACCOUNT_LABEL_LEN: usize = 64;

/// A label that selects one of several accounts a persona holds at one
/// site, such as `work` or `personal`: 1 to 64 bytes of UTF-8. It stays on
/// the client; the site sees only the independent key it selects.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountLabel(String);

impl AccountLabel {
    /// Validates a label.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidAccountLabel`] if it is empty or longer than 64 bytes.
    pub fn new(label: &str) -> Result<Self, Error> {
        if label.is_empty() || label.len() > MAX_ACCOUNT_LABEL_LEN {
            return Err(Error::InvalidAccountLabel);
        }
        Ok(Self(String::from(label)))
    }

    /// The label as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccountLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountLabel({:?})", self.0)
    }
}

/// HKDF salt for site-seed derivation.
pub const SITE_SEED_SALT: &[u8] = b"knossos/v1/site-seed";
/// Prefix hashed before the public key to form a [`KeyId`].
pub const KEY_ID_TAG: &[u8] = b"knossos/v1/key-id";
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

    /// Derives the 32-byte site seed for `suite`, `rp_id` and key generation
    /// `epoch`.
    ///
    /// This is HKDF-SHA-512 (RFC 5869) with a 32-byte output, written out
    /// on HMAC so that the pseudorandom key and the expanded block are
    /// erased; one HMAC block covers the output. The suite byte ends the
    /// `info` for every suite except Ed25519, which predates it, so each
    /// suite gets an independent key. The seed is erased when the returned
    /// value is dropped.
    #[must_use]
    pub fn derive_site_seed(&self, suite: Suite, rp_id: &RpId, epoch: u32) -> Zeroizing<[u8; 32]> {
        self.derive_seed(suite, rp_id, None, epoch)
    }

    /// Like [`RootSecret::derive_site_seed`], for the account `account` at
    /// the site: the suite byte (for every suite, Ed25519 included), the
    /// label's length and the label end the `info`, so every label gets an
    /// independent key and the default account's key is unchanged.
    #[must_use]
    pub fn derive_account_seed(
        &self,
        suite: Suite,
        rp_id: &RpId,
        account: &AccountLabel,
        epoch: u32,
    ) -> Zeroizing<[u8; 32]> {
        self.derive_seed(suite, rp_id, Some(account), epoch)
    }

    fn derive_seed(
        &self,
        suite: Suite,
        rp_id: &RpId,
        account: Option<&AccountLabel>,
        epoch: u32,
    ) -> Zeroizing<[u8; 32]> {
        let id = rp_id.as_str().as_bytes();
        // RpId guarantees the length fits in u16.
        let id_len = u16::try_from(id.len()).unwrap_or(u16::MAX).to_be_bytes();

        // HKDF-Extract: PRK = HMAC(salt, ikm).
        let mut prk: [u8; 64] = hmac_sha512(SITE_SEED_SALT)
            .chain_update(self.0)
            .finalize()
            .into_bytes()
            .into();
        // Ed25519 predates suite separation and keeps its original info for
        // the default account. A labelled account always carries the suite
        // byte, then u8(len(label)) || label.
        let suite_byte = [suite.to_byte()];
        let suite_info: &[u8] = match (suite, account) {
            (Suite::Ed25519, None) => &[],
            _ => &suite_byte,
        };
        let label = account.map_or(&[][..], |a| a.as_str().as_bytes());
        // AccountLabel guarantees 1 to 64 bytes.
        let label_len: &[u8] = if account.is_some() {
            &[u8::try_from(label.len()).unwrap_or(u8::MAX)]
        } else {
            &[]
        };
        // HKDF-Expand, first block: T(1) = HMAC(PRK, info || 0x01).
        let mut t1: [u8; 64] = hmac_sha512(&prk)
            .chain_update(id_len)
            .chain_update(id)
            .chain_update(epoch.to_be_bytes())
            .chain_update(suite_info)
            .chain_update(label_len)
            .chain_update(label)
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

    /// Derives the `suite` signing key used with `rp_id` at key generation
    /// `epoch`.
    #[must_use]
    pub fn derive_site_key(&self, suite: Suite, rp_id: &RpId, epoch: u32) -> SiteKey {
        SiteKey::from_seed(suite, &self.derive_site_seed(suite, rp_id, epoch))
    }

    /// Derives the `suite` signing key of the account `account` at `rp_id`.
    #[must_use]
    pub fn derive_account_key(
        &self,
        suite: Suite,
        rp_id: &RpId,
        account: &AccountLabel,
        epoch: u32,
    ) -> SiteKey {
        SiteKey::from_seed(
            suite,
            &self.derive_account_seed(suite, rp_id, account, epoch),
        )
    }

    /// The persona tag for `rp_id`: 16 bytes that are the same for every
    /// account, suite and generation of this persona at the site, and
    /// unrelated between sites.
    ///
    /// ```text
    /// HKDF-SHA-512(ikm = root, salt = "knossos/v1/site-persona",
    ///              info = u16(len(rp_id)) || rp_id, L = 16)
    /// ```
    ///
    /// A client sends it at registration only when the site asks, so the
    /// site can allow one account per person. It links this persona's
    /// accounts at that one site, and nothing across sites. It binds honest
    /// clients only: anyone can create a second root.
    #[must_use]
    pub fn site_persona(&self, rp_id: &RpId) -> [u8; 16] {
        let id = rp_id.as_str().as_bytes();
        let id_len = u16::try_from(id.len()).unwrap_or(u16::MAX).to_be_bytes();
        let mut prk: [u8; 64] = hmac_sha512(SITE_PERSONA_SALT)
            .chain_update(self.0)
            .finalize()
            .into_bytes()
            .into();
        let mut t1: [u8; 64] = hmac_sha512(&prk)
            .chain_update(id_len)
            .chain_update(id)
            .chain_update([1u8])
            .finalize()
            .into_bytes()
            .into();
        prk.zeroize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&t1[..16]);
        t1.zeroize();
        out
    }
}

pub(crate) fn hmac_sha512(key: &[u8]) -> HmacSha512 {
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
    seed: Zeroizing<[u8; 32]>,
    pub(crate) secret: Secret,
    public: PublicKey,
}

/// The suite-specific secret key material. Each type erases itself on drop.
pub(crate) enum Secret {
    Ed25519(SigningKey),
    EcdsaP384(p384_ecdsa::SigningKey),
    P384MlDsa44(p384_ecdsa::SigningKey, Box<ExpandedSigningKey<MlDsa44>>),
    #[cfg(feature = "rsa-keygen")]
    Rsa(crate::rsa_suite::Private),
    #[cfg(feature = "rsa-keygen")]
    RsaMlDsa44(crate::rsa_suite::Private, Box<ExpandedSigningKey<MlDsa44>>),
}

impl SiteKey {
    /// Builds the `suite` key pair from a 32-byte site seed.
    ///
    /// - Ed25519: the seed is the RFC 8032 secret key.
    /// - ECDSA P-384: the secret scalar is the first candidate
    ///   `HMAC-SHA-512(seed, P384_KEY_TAG || 0x00 || u8(i))[0..48]`,
    ///   `i = 0, 1, ...`, that read as a big-endian integer lies in
    ///   `[1, n)`. One candidate in about 2^190 is rejected.
    /// - P-384 + ML-DSA-44: the P-384 scalar as above, and the ML-DSA-44
    ///   key from `KeyGen_internal` (FIPS 204, algorithm 6) with
    ///   `ξ = HMAC-SHA-512(seed, ML_DSA_44_KEY_TAG || 0x00)[0..32]`.
    /// - RSA (experimental): a prime search on a stream keyed by the seed
    ///   (see the `rsa_suite` module), tens to hundreds of milliseconds; the
    ///   RSA hybrid adds the ML-DSA-44 key as above.
    ///
    /// # Panics
    ///
    /// For the experimental RSA suites without the `rsa-keygen` feature,
    /// which provides the prime search; check [`Suite::is_experimental`]
    /// first in such builds.
    #[must_use]
    pub fn from_seed(suite: Suite, seed: &[u8; 32]) -> Self {
        let (secret, public) = match suite {
            Suite::Ed25519 => {
                let signing = SigningKey::from_bytes(seed);
                let public = PublicKey::from_inner(Inner::Ed25519(signing.verifying_key()));
                (Secret::Ed25519(signing), public)
            }
            Suite::EcdsaP384 => {
                let signing = p384_from_seed(seed);
                let public = PublicKey::from_inner(Inner::EcdsaP384(*signing.verifying_key()));
                (Secret::EcdsaP384(signing), public)
            }
            Suite::P384MlDsa44 => {
                let ec = p384_from_seed(seed);
                let pq = ml_dsa_from_seed(seed);
                let public = PublicKey::from_inner(Inner::P384MlDsa44(
                    *ec.verifying_key(),
                    Box::new(pq.verifying_key()),
                ));
                (Secret::P384MlDsa44(ec, pq), public)
            }
            #[cfg(feature = "rsa-keygen")]
            Suite::Rsa2048 | Suite::Rsa3072 => {
                let size = rsa_size(suite);
                let (private, public) = crate::rsa_suite::from_seed(size, seed);
                (
                    Secret::Rsa(private),
                    PublicKey::from_inner(Inner::Rsa(size, public)),
                )
            }
            #[cfg(feature = "rsa-keygen")]
            Suite::Rsa3072MlDsa44 => {
                let size = crate::rsa_suite::Size::Rsa3072;
                let (private, public) = crate::rsa_suite::from_seed(size, seed);
                let pq = ml_dsa_from_seed(seed);
                let public =
                    PublicKey::from_inner(Inner::RsaMlDsa44(public, Box::new(pq.verifying_key())));
                (Secret::RsaMlDsa44(private, pq), public)
            }
            #[cfg(not(feature = "rsa-keygen"))]
            Suite::Rsa2048 | Suite::Rsa3072 | Suite::Rsa3072MlDsa44 => {
                panic!("deriving an RSA key needs the rsa-keygen feature")
            }
        };
        Self {
            seed: Zeroizing::new(*seed),
            secret,
            public,
        }
    }

    /// The suite.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.public.suite
    }

    /// The site seed, for exporting this one site key to another device.
    #[must_use]
    pub fn expose_seed(&self) -> &[u8; 32] {
        &self.seed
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

/// The ML-DSA-44 key of a hybrid suite from its site seed.
fn ml_dsa_from_seed(seed: &[u8; 32]) -> Box<ExpandedSigningKey<MlDsa44>> {
    let mut xi = hmac_sha512(seed)
        .chain_update(ML_DSA_44_KEY_TAG)
        .chain_update([0u8])
        .finalize()
        .into_bytes();
    let mut xi32 = ml_dsa::Seed::default();
    xi32.copy_from_slice(&xi[..32]);
    xi.zeroize();
    let pq = Box::new(ExpandedSigningKey::<MlDsa44>::from_seed(&xi32));
    xi32.zeroize();
    pq
}

/// The RSA size of an RSA-only suite.
pub(crate) fn rsa_size(suite: Suite) -> crate::rsa_suite::Size {
    match suite {
        Suite::Rsa2048 => crate::rsa_suite::Size::Rsa2048,
        _ => crate::rsa_suite::Size::Rsa3072,
    }
}

/// The P-384 secret scalar for a site seed, by rejection sampling.
fn p384_from_seed(seed: &[u8; 32]) -> p384_ecdsa::SigningKey {
    p384_scalar(seed, P384_KEY_TAG)
}

/// The first `HMAC-SHA-512(seed, tag || 0x00 || u8(i))[0..48]`,
/// `i = 0, 1, ...`, that is a valid P-384 secret scalar.
pub(crate) fn p384_scalar(seed: &[u8; 32], tag: &[u8]) -> p384_ecdsa::SigningKey {
    for i in 0..=u8::MAX {
        let mut candidate = hmac_sha512(seed)
            .chain_update(tag)
            .chain_update([0u8, i])
            .finalize()
            .into_bytes();
        let key = p384_ecdsa::SigningKey::from_slice(&candidate[..48]);
        candidate.zeroize();
        if let Ok(key) = key {
            return key;
        }
    }
    // 256 consecutive candidates out of range: probability about 2^-48640.
    unreachable!("P-384 rejection sampling exhausted")
}

impl fmt::Debug for SiteKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// A validated site public key `X`.
///
/// Every suite has one canonical encoding of each key; [`PublicKey::as_bytes`]
/// returns it, and the key identifier and transcript use it.
#[derive(Clone)]
pub struct PublicKey {
    suite: Suite,
    bytes: Vec<u8>,
    inner: Inner,
}

#[derive(Clone)]
pub(crate) enum Inner {
    Ed25519(VerifyingKey),
    EcdsaP384(p384_ecdsa::VerifyingKey),
    P384MlDsa44(p384_ecdsa::VerifyingKey, Box<ml_dsa::VerifyingKey<MlDsa44>>),
    Rsa(crate::rsa_suite::Size, crate::rsa_suite::Public),
    RsaMlDsa44(crate::rsa_suite::Public, Box<ml_dsa::VerifyingKey<MlDsa44>>),
}

fn p384_bytes(key: &p384_ecdsa::VerifyingKey) -> [u8; P384_PUBLIC_KEY_LEN] {
    let point = key.to_sec1_point(true);
    let mut out = [0u8; P384_PUBLIC_KEY_LEN];
    out.copy_from_slice(point.as_bytes());
    out
}

fn p384_from_bytes(bytes: &[u8]) -> Result<p384_ecdsa::VerifyingKey, Error> {
    // Compressed form only: one encoding per key.
    if bytes.len() != P384_PUBLIC_KEY_LEN || !matches!(bytes[0], 0x02 | 0x03) {
        return Err(Error::InvalidPublicKey);
    }
    let key =
        p384_ecdsa::VerifyingKey::from_sec1_bytes(bytes).map_err(|_| Error::InvalidPublicKey)?;
    // Rejects an x coordinate encoded at or above the field modulus.
    if p384_bytes(&key)[..] != *bytes {
        return Err(Error::InvalidPublicKey);
    }
    Ok(key)
}

impl PublicKey {
    pub(crate) fn from_inner(inner: Inner) -> Self {
        let (suite, bytes) = match &inner {
            Inner::Ed25519(k) => (Suite::Ed25519, k.to_bytes().to_vec()),
            Inner::EcdsaP384(k) => (Suite::EcdsaP384, p384_bytes(k).to_vec()),
            Inner::P384MlDsa44(ec, pq) => {
                let mut b = p384_bytes(ec).to_vec();
                b.extend_from_slice(&pq.encode());
                (Suite::P384MlDsa44, b)
            }
            Inner::Rsa(size, k) => (
                match size {
                    crate::rsa_suite::Size::Rsa2048 => Suite::Rsa2048,
                    crate::rsa_suite::Size::Rsa3072 => Suite::Rsa3072,
                },
                crate::rsa_suite::encode(k),
            ),
            Inner::RsaMlDsa44(rsa, pq) => {
                let mut b = crate::rsa_suite::encode(rsa);
                b.extend_from_slice(&pq.encode());
                (Suite::Rsa3072MlDsa44, b)
            }
        };
        Self {
            suite,
            bytes,
            inner,
        }
    }

    /// Parses a stored or received `suite` public key.
    ///
    /// - Ed25519: the encoding must be canonical and the point must not
    ///   have small order. Use [`PublicKey::check_prime_order`] in addition
    ///   when accepting a new key at registration.
    /// - P-384: a compressed SEC1 point on the curve, `x` below the field
    ///   modulus. The group has prime order, so no further check is needed.
    /// - P-384 + ML-DSA-44: the P-384 key as above, then a 1312-byte
    ///   ML-DSA-44 key (every such string is a valid key).
    /// - RSA (experimental): the modulus, exactly 256 or 384 bytes with the
    ///   top bit set, odd; `e = 65537`. The RSA hybrid: that, then the
    ///   ML-DSA-44 key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPublicKey`] for a wrong length or an invalid or
    /// non-canonical encoding, [`Error::WeakPublicKey`] for a small-order
    /// Ed25519 point.
    pub fn from_bytes(suite: Suite, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != suite.public_key_len() {
            return Err(Error::InvalidPublicKey);
        }
        let inner = match suite {
            Suite::Ed25519 => {
                let mut b = [0u8; 32];
                b.copy_from_slice(bytes);
                let verifying =
                    VerifyingKey::from_bytes(&b).map_err(|_| Error::InvalidPublicKey)?;
                // ed25519-dalek accepts non-canonical y coordinates; we do not.
                if verifying.to_edwards().compress().to_bytes() != b {
                    return Err(Error::InvalidPublicKey);
                }
                if verifying.is_weak() {
                    return Err(Error::WeakPublicKey);
                }
                Inner::Ed25519(verifying)
            }
            Suite::EcdsaP384 => Inner::EcdsaP384(p384_from_bytes(bytes)?),
            Suite::P384MlDsa44 => {
                let (ec, pq) = bytes.split_at(P384_PUBLIC_KEY_LEN);
                let ec = p384_from_bytes(ec)?;
                let pq = EncodedVerifyingKey::<MlDsa44>::try_from(pq)
                    .map_err(|_| Error::InvalidPublicKey)?;
                Inner::P384MlDsa44(ec, Box::new(ml_dsa::VerifyingKey::decode(&pq)))
            }
            Suite::Rsa2048 | Suite::Rsa3072 => {
                let size = rsa_size(suite);
                Inner::Rsa(size, crate::rsa_suite::decode(size, bytes)?)
            }
            Suite::Rsa3072MlDsa44 => {
                let (rsa, pq) = bytes.split_at(crate::envelope::RSA_3072_LEN);
                let rsa = crate::rsa_suite::decode(crate::rsa_suite::Size::Rsa3072, rsa)?;
                let pq = EncodedVerifyingKey::<MlDsa44>::try_from(pq)
                    .map_err(|_| Error::InvalidPublicKey)?;
                Inner::RsaMlDsa44(rsa, Box::new(ml_dsa::VerifyingKey::decode(&pq)))
            }
        };
        Ok(Self {
            suite,
            bytes: bytes.into(),
            inner,
        })
    }

    /// Parses the self-describing form written by [`PublicKey::to_record`].
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] for empty input, [`Error::UnsupportedSuite`],
    /// or any [`PublicKey::from_bytes`] error.
    pub fn from_record(record: &[u8]) -> Result<Self, Error> {
        let (&suite, key) = record.split_first().ok_or(Error::Truncated)?;
        Self::from_bytes(Suite::from_byte(suite)?, key)
    }

    /// `suite || X`: a self-describing form for storing the key.
    #[must_use]
    pub fn to_record(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.bytes.len());
        out.push(self.suite.to_byte());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Checks that an Ed25519 point lies in the prime-order subgroup.
    ///
    /// Honestly generated keys always do. This costs one scalar
    /// multiplication, so it is done once at registration rather than on
    /// every authentication. P-384 has prime order and ML-DSA has no
    /// equivalent check, so this always succeeds for the other suites.
    ///
    /// # Errors
    ///
    /// [`Error::WeakPublicKey`] if the point has a torsion component.
    pub fn check_prime_order(&self) -> Result<(), Error> {
        match &self.inner {
            Inner::Ed25519(k) if !k.to_edwards().is_torsion_free() => Err(Error::WeakPublicKey),
            _ => Ok(()),
        }
    }

    /// The suite this key belongs to.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The canonical encoding, [`Suite::public_key_len`] bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key identifier derived from this key.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        let mut h = Sha256::new();
        h.update(KEY_ID_TAG);
        h.update(&self.bytes);
        let digest: [u8; 32] = h.finalize().into();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        KeyId(id)
    }

    pub(crate) fn inner(&self) -> &Inner {
        &self.inner
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.suite == other.suite && self.bytes == other.bytes
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({}, ", self.suite.name())?;
        if self.bytes.len() <= 64 {
            crate::write_hex(f, &self.bytes)?;
        } else {
            crate::write_hex(f, &self.bytes[..32])?;
            write!(f, "... {} bytes", self.bytes.len())?;
        }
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
