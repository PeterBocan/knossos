//! Account recovery: a recovery key held offline (spec section 3.3).
//!
//! An account may enrol a *recovery key* at registration. The site stores
//! its public half in a [`RecoveryBlock`]. The recovery key can move the
//! account to a new key at any time, with immediate effect, and replace
//! itself; the account's own key can never change or remove it. The idea is
//! SQRL's identity lock: whoever steals the everyday key cannot lock the
//! owner out for good.
//!
//! The secret behind recovery keys is a code the user writes down, in
//! Crockford base32 with a check value. It is held in one of two ways:
//!
//! - **One code per account** (the browser prototype): a [`RescueCode`] of
//!   16 bytes, 28 characters. The client derives the account's recovery key
//!   straight from the code with [`RescueCode::recovery_key`], enrols it,
//!   shows the code and forgets it. The block's data is empty. The account
//!   label does not enter the derivation: the code is already per account,
//!   and a client recovering on a new device need not know the label.
//! - **One code per person** (a root-secret client; feature
//!   `identity-lock`): an `IdentityCode` of 32 bytes, 56 characters, since
//!   every key of the person rests on it. The code derives the root secret
//!   and an `IdentityLock`, whose public half the everyday client keeps
//!   instead of the code. To enrol at a site the client encapsulates to the
//!   lock (hybrid P-384 ECDH and ML-KEM-768) and derives the recovery key
//!   from the shared secret; the block's data is the ciphertext. Only the
//!   code can decapsulate it again, so the everyday client never holds a
//!   recovery key after enrolment. This generalises SQRL's Diffie-Hellman
//!   construction to a post-quantum KEM.
//!
//! ```text
//! recovery seed = HKDF-SHA-512(ikm, salt = "knossos/v1/recovery-key",
//!                     info = u16(len(rp_id)) || rp_id || suite
//!                            [|| u8(len(account)) || account], L = 32)
//! handle        = HKDF-SHA-512(ikm_h, salt = "knossos/v1/recovery-handle",
//!                     info = u16(len(rp_id)) || rp_id
//!                            [|| u8(len(account)) || account], L = 16)
//! ```
//!
//! For a rescue code `ikm = ikm_h =` the code and there is no account part;
//! for an identity lock `ikm` is the encapsulated secret, `ikm_h` the lock's
//! handle key, and the account part is present for a labelled account.

use alloc::string::String;

use hmac::Mac as _;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Error,
    envelope::{RECOVERY_HANDLE_LEN, Suite},
    identity::{AccountLabel, RpId, SiteKey, hmac_sha512},
};
#[cfg(feature = "identity-lock")]
use crate::{
    envelope::{P384_PUBLIC_KEY_LEN, RecoveryBlock},
    identity::RootSecret,
};

/// Salt for deriving a recovery key's seed.
pub const RECOVERY_KEY_SALT: &[u8] = b"knossos/v1/recovery-key";
/// Salt for deriving a recovery handle.
pub const RECOVERY_HANDLE_SALT: &[u8] = b"knossos/v1/recovery-handle";
/// Tag of a code's check value.
pub const RESCUE_CODE_TAG: &[u8] = b"knossos/v1/rescue-code";
/// Length of a per-account rescue code's secret.
pub const RESCUE_CODE_LEN: usize = 16;
/// Characters in a formatted rescue code, without separators: 16 bytes and
/// a one-byte check value.
pub const RESCUE_CODE_CHARS: usize = 28;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// HKDF-SHA-512 with one output block: `L <= 64`.
fn hkdf<const L: usize>(salt: &[u8], ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; L]> {
    const { assert!(L <= 64) };
    let mut prk: [u8; 64] = hmac_sha512(salt)
        .chain_update(ikm)
        .finalize()
        .into_bytes()
        .into();
    let mut mac = hmac_sha512(&prk);
    prk.zeroize();
    for part in info {
        mac.update(part);
    }
    let mut t1: [u8; 64] = mac.chain_update([1u8]).finalize().into_bytes().into();
    let mut out = Zeroizing::new([0u8; L]);
    out.copy_from_slice(&t1[..L]);
    t1.zeroize();
    out
}

/// `u16(len(rp_id))`, and `u8(len(account))` when there is an account.
fn site_info(rp_id: &RpId, account: Option<&AccountLabel>) -> ([u8; 2], [u8; 1]) {
    let id = rp_id.as_str().as_bytes();
    // RpId and AccountLabel guarantee the lengths fit.
    let id_len = u16::try_from(id.len()).unwrap_or(u16::MAX).to_be_bytes();
    let label_len = [account.map_or(0, |a| u8::try_from(a.as_str().len()).unwrap_or(u8::MAX))];
    (id_len, label_len)
}

/// The recovery key for `rp_id` (and `account`) from the input keying
/// material `ikm`: a rescue code, or an identity-lock shared secret.
#[must_use]
pub fn recovery_key_from(
    ikm: &[u8],
    suite: Suite,
    rp_id: &RpId,
    account: Option<&AccountLabel>,
) -> SiteKey {
    let (id_len, label_len) = site_info(rp_id, account);
    let label = account.map_or(&[][..], |a| a.as_str().as_bytes());
    let label_len: &[u8] = if account.is_some() { &label_len } else { &[] };
    let seed = hkdf::<32>(
        RECOVERY_KEY_SALT,
        ikm,
        &[
            &id_len,
            rp_id.as_str().as_bytes(),
            &[suite.to_byte()],
            label_len,
            label,
        ],
    );
    SiteKey::from_seed(suite, &seed)
}

/// The recovery handle for `rp_id` (and `account`) from `ikm`: a rescue
/// code, or an identity lock's handle key.
#[must_use]
pub fn recovery_handle_from(
    ikm: &[u8],
    rp_id: &RpId,
    account: Option<&AccountLabel>,
) -> [u8; RECOVERY_HANDLE_LEN] {
    let (id_len, label_len) = site_info(rp_id, account);
    let label = account.map_or(&[][..], |a| a.as_str().as_bytes());
    let label_len: &[u8] = if account.is_some() { &label_len } else { &[] };
    *hkdf::<RECOVERY_HANDLE_LEN>(
        RECOVERY_HANDLE_SALT,
        ikm,
        &[&id_len, rp_id.as_str().as_bytes(), label_len, label],
    )
}

/// The check value of a code: `SHA-256(RESCUE_CODE_TAG || 0x00 || secret)`,
/// truncated.
fn check_value(secret: &[u8], out: &mut [u8]) {
    let mut h = Sha256::new();
    h.update(RESCUE_CODE_TAG);
    h.update([0u8]);
    h.update(secret);
    let digest = h.finalize();
    out.copy_from_slice(&digest[..out.len()]);
}

/// Writes `raw` in Crockford base32, most significant bit first, in groups
/// of four joined by `-`, zero-padding the last character.
fn encode_base32(raw: &[u8]) -> Zeroizing<String> {
    let chars = (raw.len() * 8).div_ceil(5);
    let mut out = Zeroizing::new(String::with_capacity(chars + chars / 4));
    for i in 0..chars {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        let bit = 5 * i;
        let byte = bit / 8;
        let hi = u16::from(raw[byte]) << 8;
        let lo = u16::from(raw.get(byte + 1).copied().unwrap_or(0));
        let v = ((hi | lo) >> (11 - (bit % 8))) & 0x1f;
        out.push(char::from(ALPHABET[usize::from(v)]));
    }
    out
}

/// Reads a code written by hand into `raw`, which must be filled exactly:
/// case is ignored, `-` and white space are skipped, and `O`, `I` and `L`
/// read as `0`, `1` and `1`. Padding bits must be zero.
fn parse_base32(code: &str, raw: &mut [u8]) -> Result<(), Error> {
    let chars = (raw.len() * 8).div_ceil(5);
    let mut n = 0usize;
    for c in code.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        let v = ALPHABET
            .iter()
            .position(|&a| char::from(a) == c)
            .ok_or(Error::InvalidRecovery)?;
        if n >= chars {
            return Err(Error::InvalidRecovery);
        }
        let bit = 5 * n;
        // v < 32, so it fits in 5 bits.
        let v = u16::try_from(v).unwrap_or(0) << (11 - (bit % 8));
        let [hi, lo] = v.to_be_bytes();
        raw[bit / 8] |= hi;
        if lo != 0 {
            match raw.get_mut(bit / 8 + 1) {
                Some(b) => *b |= lo,
                None => return Err(Error::InvalidRecovery),
            }
        }
        n += 1;
    }
    if n == chars {
        Ok(())
    } else {
        Err(Error::InvalidRecovery)
    }
}

/// `secret || check` with a `C`-byte check value, as written down.
fn encode_code<const N: usize, const C: usize>(secret: &[u8; N]) -> Zeroizing<String> {
    let mut raw = Zeroizing::new([[0u8; N].as_slice(), [0u8; C].as_slice()].concat());
    raw[..N].copy_from_slice(secret);
    let (body, check) = raw.split_at_mut(N);
    check_value(body, check);
    encode_base32(&raw)
}

fn parse_code<const N: usize, const C: usize>(code: &str) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut raw = Zeroizing::new([[0u8; N].as_slice(), [0u8; C].as_slice()].concat());
    parse_base32(code, &mut raw)?;
    let mut want = [0u8; C];
    check_value(&raw[..N], &mut want);
    if want != raw[N..] {
        return Err(Error::InvalidRecovery);
    }
    let mut secret = Zeroizing::new([0u8; N]);
    secret.copy_from_slice(&raw[..N]);
    Ok(secret)
}

/// One account's rescue code: 16 bytes the user writes down, as 28
/// characters with a one-byte check value. Erased when dropped.
pub struct RescueCode([u8; RESCUE_CODE_LEN]);

impl RescueCode {
    /// Wraps existing bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; RESCUE_CODE_LEN]) -> Self {
        Self(bytes)
    }

    /// A new code from the operating system's random number generator.
    ///
    /// # Errors
    ///
    /// [`Error::Randomness`] if the generator fails.
    #[cfg(feature = "getrandom")]
    #[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; RESCUE_CODE_LEN];
        crate::os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// The raw bytes.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; RESCUE_CODE_LEN] {
        &self.0
    }

    /// The code as the user writes it: the 16 bytes and one check byte in
    /// Crockford base32, 28 characters in seven groups of four. The last
    /// character carries four zero bits.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        encode_code::<RESCUE_CODE_LEN, 1>(&self.0)
    }

    /// Parses a code written by hand: case is ignored, `-` and white space
    /// are skipped, and `O`, `I` and `L` read as `0`, `1` and `1`. The check
    /// byte catches all but one in 256 typing errors.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRecovery`] for a wrong length, an unknown character,
    /// non-zero padding bits or a wrong check value.
    pub fn parse(code: &str) -> Result<Self, Error> {
        let secret = parse_code::<RESCUE_CODE_LEN, 1>(code)?;
        Ok(Self(*secret))
    }

    /// The account's recovery key, derived from the code itself.
    #[must_use]
    pub fn recovery_key(&self, suite: Suite, rp_id: &RpId) -> SiteKey {
        recovery_key_from(&self.0, suite, rp_id, None)
    }

    /// The account's recovery handle.
    #[must_use]
    pub fn recovery_handle(&self, rp_id: &RpId) -> [u8; RECOVERY_HANDLE_LEN] {
        recovery_handle_from(&self.0, rp_id, None)
    }
}

impl core::fmt::Debug for RescueCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RescueCode(..)")
    }
}

impl Drop for RescueCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Length of a person's identity code.
#[cfg(feature = "identity-lock")]
pub const IDENTITY_CODE_LEN: usize = 32;
/// Characters in a formatted identity code, without separators: 32 bytes
/// and a three-byte check value.
#[cfg(feature = "identity-lock")]
pub const IDENTITY_CODE_CHARS: usize = 56;

/// A person's code for a root-secret client: 32 bytes the user writes down,
/// as 56 characters with a three-byte check value. It derives the root
/// secret and the identity lock, so every key of the person rests on it,
/// which is why it is twice the length of a [`RescueCode`]. Erased when
/// dropped.
#[cfg(feature = "identity-lock")]
#[cfg_attr(docsrs, doc(cfg(feature = "identity-lock")))]
pub struct IdentityCode([u8; IDENTITY_CODE_LEN]);

#[cfg(feature = "identity-lock")]
impl IdentityCode {
    /// Wraps existing bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; IDENTITY_CODE_LEN]) -> Self {
        Self(bytes)
    }

    /// A new code from the operating system's random number generator.
    ///
    /// # Errors
    ///
    /// [`Error::Randomness`] if the generator fails.
    #[cfg(feature = "getrandom")]
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; IDENTITY_CODE_LEN];
        crate::os_random(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// The code as the user writes it: 56 characters in fourteen groups of
    /// four.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<String> {
        encode_code::<IDENTITY_CODE_LEN, 3>(&self.0)
    }

    /// Parses a code written by hand, as [`RescueCode::parse`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRecovery`] if it is mistyped.
    pub fn parse(code: &str) -> Result<Self, Error> {
        let secret = parse_code::<IDENTITY_CODE_LEN, 3>(code)?;
        Ok(Self(*secret))
    }

    /// The root secret, so the code also restores every account on a new
    /// device.
    ///
    /// ```text
    /// root = HKDF-SHA-512(ikm = code, salt = "knossos/v1/root", info = "", L = 32)
    /// ```
    #[must_use]
    pub fn root(&self) -> RootSecret {
        let seed = hkdf::<32>(ROOT_SALT, &self.0, &[]);
        RootSecret::from_bytes(*seed)
    }

    /// The identity lock the everyday client keeps.
    #[must_use]
    pub fn identity_lock(&self) -> IdentityLock {
        let (lock, _) = self.lock_keys();
        lock
    }

    /// The recovery key enrolled at `rp_id` (and `account`), from the
    /// recovery data the site returned with the handle.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRecovery`] if `data` is not an identity-lock
    /// ciphertext.
    pub fn unlock(
        &self,
        suite: Suite,
        rp_id: &RpId,
        account: Option<&AccountLabel>,
        data: &[u8],
    ) -> Result<SiteKey, Error> {
        let (lock, secret) = self.lock_keys();
        let shared = lock::decapsulate(&lock, &secret, data)?;
        Ok(recovery_key_from(&*shared, suite, rp_id, account))
    }

    fn lock_keys(&self) -> (IdentityLock, lock::LockSecret) {
        let seed = hkdf::<32>(IDENTITY_LOCK_SALT, &self.0, &[]);
        let handle_key = hkdf::<32>(RECOVERY_HANDLE_KEY_SALT, &self.0, &[]);
        lock::keys(&seed, handle_key)
    }
}

#[cfg(feature = "identity-lock")]
impl core::fmt::Debug for IdentityCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IdentityCode(..)")
    }
}

#[cfg(feature = "identity-lock")]
impl Drop for IdentityCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Salt for deriving the root secret from a rescue code.
#[cfg(feature = "identity-lock")]
pub const ROOT_SALT: &[u8] = b"knossos/v1/root";
/// Salt for deriving the identity lock's key seed from a rescue code.
#[cfg(feature = "identity-lock")]
pub const IDENTITY_LOCK_SALT: &[u8] = b"knossos/v1/identity-lock";
/// Salt for deriving the identity lock's handle key from a rescue code.
#[cfg(feature = "identity-lock")]
pub const RECOVERY_HANDLE_KEY_SALT: &[u8] = b"knossos/v1/recovery-handle-key";
/// Length of an encoded identity lock.
#[cfg(feature = "identity-lock")]
pub const IDENTITY_LOCK_LEN: usize = P384_PUBLIC_KEY_LEN + lock::ML_KEM_768_EK_LEN + 32;
/// Length of an identity-lock ciphertext, the recovery data.
#[cfg(feature = "identity-lock")]
pub const IDENTITY_LOCK_CIPHERTEXT_LEN: usize = P384_PUBLIC_KEY_LEN + lock::ML_KEM_768_CT_LEN;

#[cfg(feature = "identity-lock")]
pub use lock::IdentityLock;

#[cfg(feature = "identity-lock")]
mod lock {
    //! The identity lock: a hybrid KEM of P-384 ECDH and ML-KEM-768.
    //!
    //! ```text
    //! seed      = HKDF-SHA-512(ikm = code, salt = "knossos/v1/identity-lock", L = 32)
    //! d         = P-384 scalar from seed with tag "knossos/v1/identity-lock-p384"
    //! (dk, ek)  = ML-KEM-768.KeyGen_internal(d || z), where
    //!             d || z = HMAC-SHA-512(seed, "knossos/v1/identity-lock-ml-kem-768" || 0x00)
    //! lock      = [d]G (compressed) || ek || handle key
    //!
    //! Encapsulation, from 32 bytes of fresh entropy r:
    //! e         = P-384 scalar from r with tag "knossos/v1/identity-lock-p384"
    //! m         = HMAC-SHA-512(r, "knossos/v1/identity-lock-ml-kem-768" || 0x01)[0..32]
    //! (c, k)    = ML-KEM-768.Encaps_internal(ek, m)
    //! E         = [e]G (compressed);  z = x([e]D), D = [d]G
    //! ct        = E || c
    //! shared    = SHA-512("knossos/v1/identity-lock" || 0x00 || k || z
    //!                     || E || D || c || ek)[0..32]
    //!
    //! The combiner hashes both shared secrets with both ciphertexts and both
    //! public keys, so the result is as strong as the stronger KEM without
    //! relying on properties particular to either.
    //! ```

    use alloc::{boxed::Box, vec::Vec};

    use hmac::Mac as _;
    use ml_kem::{
        Decapsulate as _, KeyExport as _, MlKem768,
        array::Array,
        kem::{Ciphertext, Key},
    };
    use p384::{
        ProjectivePoint,
        ecdsa::{SigningKey, VerifyingKey},
        elliptic_curve::point::AffineCoordinates as _,
    };
    use sha2::{Digest, Sha512};
    use zeroize::{Zeroize, Zeroizing};

    use super::{
        IDENTITY_LOCK_LEN, IDENTITY_LOCK_SALT, P384_PUBLIC_KEY_LEN, RECOVERY_HANDLE_LEN,
        RecoveryBlock, recovery_handle_from, recovery_key_from,
    };
    use crate::{
        Error,
        envelope::Suite,
        identity::{AccountLabel, RpId, hmac_sha512, p384_scalar},
    };

    pub(super) const ML_KEM_768_EK_LEN: usize = 1184;
    pub(super) const ML_KEM_768_CT_LEN: usize = 1088;
    const P384_TAG: &[u8] = b"knossos/v1/identity-lock-p384";
    const ML_KEM_TAG: &[u8] = b"knossos/v1/identity-lock-ml-kem-768";

    type DecapsulationKey = ml_kem::DecapsulationKey<MlKem768>;
    type EncapsulationKey = ml_kem::EncapsulationKey<MlKem768>;

    /// The public half of a person's identity code, which the everyday
    /// root-secret client keeps: it enrols recovery keys at sites, and
    /// computes recovery handles, but cannot recover anything.
    #[derive(Clone)]
    pub struct IdentityLock {
        p384: VerifyingKey,
        ml_kem: Box<EncapsulationKey>,
        handle_key: Zeroizing<[u8; 32]>,
    }

    pub(super) struct LockSecret {
        p384: SigningKey,
        ml_kem: Box<DecapsulationKey>,
    }

    pub(super) fn keys(
        seed: &[u8; 32],
        handle_key: Zeroizing<[u8; 32]>,
    ) -> (IdentityLock, LockSecret) {
        let p384 = p384_scalar(seed, P384_TAG);
        let mut d_z: [u8; 64] = hmac_sha512(seed)
            .chain_update(ML_KEM_TAG)
            .chain_update([0u8])
            .finalize()
            .into_bytes()
            .into();
        let ml_kem = Box::new(DecapsulationKey::from_seed(Array::from(d_z)));
        d_z.zeroize();
        let lock = IdentityLock {
            p384: *p384.verifying_key(),
            ml_kem: Box::new(ml_kem.encapsulation_key().clone()),
            handle_key,
        };
        (lock, LockSecret { p384, ml_kem })
    }

    fn compressed(key: &VerifyingKey) -> [u8; P384_PUBLIC_KEY_LEN] {
        let mut out = [0u8; P384_PUBLIC_KEY_LEN];
        out.copy_from_slice(key.to_sec1_point(true).as_bytes());
        out
    }

    fn x_of(scalar: &SigningKey, point: &VerifyingKey) -> Zeroizing<[u8; 48]> {
        let shared = (ProjectivePoint::from(*point.as_affine())
            * scalar.as_nonzero_scalar().as_ref())
        .to_affine();
        let mut x = Zeroizing::new([0u8; 48]);
        x.copy_from_slice(&shared.x());
        x
    }

    fn combine(
        k: &mut [u8],
        z: &[u8],
        e: &[u8],
        lock: &IdentityLock,
        c: &[u8],
    ) -> Zeroizing<[u8; 32]> {
        let mut h = Sha512::new();
        h.update(IDENTITY_LOCK_SALT);
        h.update([0u8]);
        h.update(&*k);
        k.zeroize();
        h.update(z);
        h.update(e);
        h.update(compressed(&lock.p384));
        h.update(c);
        h.update(lock.ml_kem.to_bytes());
        let mut digest: [u8; 64] = h.finalize().into();
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&digest[..32]);
        digest.zeroize();
        out
    }

    pub(super) fn decapsulate(
        lock: &IdentityLock,
        secret: &LockSecret,
        data: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        if data.len() != super::IDENTITY_LOCK_CIPHERTEXT_LEN {
            return Err(Error::InvalidRecovery);
        }
        let (e, c) = data.split_at(P384_PUBLIC_KEY_LEN);
        let point = VerifyingKey::from_sec1_bytes(e).map_err(|_| Error::InvalidRecovery)?;
        if compressed(&point) != e {
            return Err(Error::InvalidRecovery);
        }
        let z = x_of(&secret.p384, &point);
        let ct = Ciphertext::<MlKem768>::try_from(c).map_err(|_| Error::InvalidRecovery)?;
        let mut k = secret.ml_kem.decapsulate(&ct);
        Ok(combine(k.as_mut_slice(), &*z, e, lock, c))
    }

    impl IdentityLock {
        /// Parses a stored lock.
        ///
        /// # Errors
        ///
        /// [`Error::InvalidRecovery`] if it is malformed.
        pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
            if bytes.len() != IDENTITY_LOCK_LEN {
                return Err(Error::InvalidRecovery);
            }
            let (p, rest) = bytes.split_at(P384_PUBLIC_KEY_LEN);
            let (ek, hk) = rest.split_at(ML_KEM_768_EK_LEN);
            let p384 = VerifyingKey::from_sec1_bytes(p).map_err(|_| Error::InvalidRecovery)?;
            if compressed(&p384) != p {
                return Err(Error::InvalidRecovery);
            }
            let ek = Key::<EncapsulationKey>::try_from(ek).map_err(|_| Error::InvalidRecovery)?;
            let ml_kem = EncapsulationKey::new(&ek).map_err(|_| Error::InvalidRecovery)?;
            let mut handle_key = Zeroizing::new([0u8; 32]);
            handle_key.copy_from_slice(hk);
            Ok(Self {
                p384,
                ml_kem: Box::new(ml_kem),
                handle_key,
            })
        }

        /// The encoding to store: `D || ek || handle key`. The handle key is
        /// not secret in the way the code is (it cannot recover anything),
        /// but it links the person's recovery handles across sites, so keep
        /// it with the root secret.
        #[must_use]
        pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
            let mut out = Zeroizing::new(Vec::with_capacity(IDENTITY_LOCK_LEN));
            out.extend_from_slice(&compressed(&self.p384));
            out.extend_from_slice(&self.ml_kem.to_bytes());
            out.extend_from_slice(&*self.handle_key);
            out
        }

        /// The recovery handle for `rp_id` (and `account`).
        #[must_use]
        pub fn handle(
            &self,
            rp_id: &RpId,
            account: Option<&AccountLabel>,
        ) -> [u8; RECOVERY_HANDLE_LEN] {
            recovery_handle_from(&*self.handle_key, rp_id, account)
        }

        /// Enrols a fresh recovery key of `suite` for `rp_id` (and
        /// `account`), from 32 bytes of fresh `entropy`: returns the block
        /// to register. The recovery key's secret is erased before this
        /// returns; only the rescue code can derive it again.
        #[must_use]
        pub fn enrol(
            &self,
            suite: Suite,
            rp_id: &RpId,
            account: Option<&AccountLabel>,
            entropy: &[u8; 32],
        ) -> RecoveryBlock {
            let e = p384_scalar(entropy, P384_TAG);
            let mut m: [u8; 64] = hmac_sha512(entropy)
                .chain_update(ML_KEM_TAG)
                .chain_update([1u8])
                .finalize()
                .into_bytes()
                .into();
            let mut m32 = ml_kem::B32::default();
            m32.copy_from_slice(&m[..32]);
            m.zeroize();
            let (c, mut k) = self.ml_kem.encapsulate_deterministic(&m32);
            m32.zeroize();
            let big_e = compressed(e.verifying_key());
            let z = x_of(&e, &self.p384);
            let shared = combine(k.as_mut_slice(), &*z, &big_e, self, &c);
            let key = recovery_key_from(&*shared, suite, rp_id, account);
            let mut data = Vec::with_capacity(super::IDENTITY_LOCK_CIPHERTEXT_LEN);
            data.extend_from_slice(&big_e);
            data.extend_from_slice(&c);
            RecoveryBlock {
                key: key.public_key().clone(),
                handle: self.handle(rp_id, account),
                data,
            }
        }

        /// Like [`IdentityLock::enrol`], with entropy from the operating
        /// system.
        ///
        /// # Errors
        ///
        /// [`Error::Randomness`] if the generator fails.
        #[cfg(feature = "getrandom")]
        pub fn enrol_now(
            &self,
            suite: Suite,
            rp_id: &RpId,
            account: Option<&AccountLabel>,
        ) -> Result<RecoveryBlock, Error> {
            let mut entropy = Zeroizing::new([0u8; 32]);
            crate::os_random(&mut *entropy)?;
            Ok(self.enrol(suite, rp_id, account, &entropy))
        }
    }

    impl core::fmt::Debug for IdentityLock {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("IdentityLock").finish_non_exhaustive()
        }
    }
}
