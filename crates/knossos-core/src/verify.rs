//! Checking proofs.
//!
//! [`verify`] performs the cryptographic and freshness checks. The caller
//! must still, in this order: look up the record by
//! [`Envelope::key_id`](crate::envelope::Envelope::key_id) before calling,
//! then after success atomically insert `(key_id, nonce)` into its replay
//! cache and reject the request if the pair was already present. Inserting
//! only after verification stops forged proofs from filling the cache.

use curve25519_dalek::{Scalar, constants::ED25519_BASEPOINT_COMPRESSED};
use ed25519_dalek::{Signature, VerifyingKey};
use ml_dsa::MlDsa44;
use p384::ecdsa as p384_ecdsa;
use p384::elliptic_curve::scalar::IsHigh as _;
use signature::Verifier as _;

use crate::{
    DEFAULT_MAX_SKEW_MS, Error,
    envelope::{
        Envelope, P384_SIGNATURE_LEN, ProofType, RecoveryBlock, RecoveryRequest, Registration,
        RotationRequest, Suite,
    },
    identity::{Inner, KeyId, PublicKey, RpId},
    transcript::{self, TranscriptFields},
};

/// The verifier's side of the transcript and its policy.
#[derive(Debug, Clone, Copy)]
pub struct VerifyInput<'a> {
    /// The verifier's own relying-party identifier.
    pub rp_id: &'a RpId,
    /// The proof type this endpoint accepts.
    pub kind: ProofType,
    /// The verifier's clock, in milliseconds since the Unix epoch.
    pub now_ms: u64,
    /// Largest accepted difference between the proof's timestamp and
    /// `now_ms`.
    pub max_skew_ms: u64,
    /// The context the verifier computed itself; empty for register and
    /// authenticate.
    pub context: &'a [u8],
}

impl<'a> VerifyInput<'a> {
    /// Input with the default freshness window and an empty context.
    #[must_use]
    pub fn new(rp_id: &'a RpId, kind: ProofType, now_ms: u64) -> Self {
        Self {
            rp_id,
            kind,
            now_ms,
            max_skew_ms: DEFAULT_MAX_SKEW_MS,
            context: &[],
        }
    }

    /// Sets the context.
    #[must_use]
    pub fn with_context(self, context: &'a [u8]) -> Self {
        Self { context, ..self }
    }
}

/// A proof that passed [`verify`]. The caller must still insert
/// [`Verified::replay_key`] into its replay cache, atomically, and reject the
/// request if the key was already present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "insert replay_key() into the replay cache before accepting the request"]
pub struct Verified {
    /// The verified key's identifier.
    pub key_id: KeyId,
    /// The proof's nonce.
    pub nonce: [u8; 16],
    /// The proof's timestamp in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// What the proof was for.
    pub kind: ProofType,
}

impl Verified {
    /// `key_id || nonce`: the replay-cache key. Keep entries for at least
    /// twice the freshness window.
    #[must_use]
    pub fn replay_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[..16].copy_from_slice(&self.key_id.0);
        k[16..].copy_from_slice(&self.nonce);
        k
    }
}

/// Strict verification of `proof` over `message` under `public_key`'s
/// suite. For the hybrid suite both signatures must verify.
pub(crate) fn check_signature(
    public_key: &PublicKey,
    message: &[u8],
    proof: &[u8],
) -> Result<(), Error> {
    if proof.len() != public_key.suite().proof_len() {
        return Err(Error::InvalidProof);
    }
    match public_key.inner() {
        Inner::Ed25519(key) => check_ed25519(key, message, proof),
        Inner::EcdsaP384(key) => check_p384(key, message, proof),
        Inner::P384MlDsa44(ec, pq) => {
            let (ec_proof, pq_proof) = proof.split_at(P384_SIGNATURE_LEN);
            // Check both, so a failure costs the same whichever half failed.
            let ec_ok = check_p384(ec, message, ec_proof);
            let pq_ok = check_ml_dsa_44(pq, message, pq_proof);
            ec_ok.and(pq_ok)
        }
        Inner::Rsa(_, key) => crate::rsa_suite::verify(key, message, proof),
        Inner::RsaMlDsa44(rsa, pq) => {
            let (rsa_proof, pq_proof) = proof.split_at(crate::envelope::RSA_3072_LEN);
            let rsa_ok = crate::rsa_suite::verify(rsa, message, rsa_proof);
            let pq_ok = check_ml_dsa_44(pq, message, pq_proof);
            rsa_ok.and(pq_ok)
        }
    }
}

/// Strict Ed25519: canonical `s`, canonical `R`, no small-order `R` or key.
fn check_ed25519(key: &VerifyingKey, message: &[u8], proof: &[u8]) -> Result<(), Error> {
    let mut sig = [0u8; 64];
    sig.copy_from_slice(proof);
    // ed25519-dalek also rejects s >= l, but only while no crate in the
    // build enables its `legacy_compatibility` feature. Check it here so the
    // guarantee does not depend on feature unification.
    let mut s = [0u8; 32];
    s.copy_from_slice(&sig[32..]);
    if bool::from(Scalar::from_canonical_bytes(s).is_none()) {
        return Err(Error::InvalidProof);
    }
    key.verify_strict(message, &Signature::from_bytes(&sig))
        .map_err(|_| Error::InvalidProof)
}

/// Strict ECDSA P-384 over SHA-384: `r` and `s` in `[1, n)`, `s <= n/2`.
fn check_p384(key: &p384_ecdsa::VerifyingKey, message: &[u8], proof: &[u8]) -> Result<(), Error> {
    let sig = p384_ecdsa::Signature::from_slice(proof).map_err(|_| Error::InvalidProof)?;
    // One signature per message: reject the high-s twin.
    if bool::from(sig.s().is_high()) {
        return Err(Error::InvalidProof);
    }
    p384_verify(key, message, &sig)
}

#[cfg(not(feature = "aws-lc"))]
fn p384_verify(
    key: &p384_ecdsa::VerifyingKey,
    message: &[u8],
    sig: &p384_ecdsa::Signature,
) -> Result<(), Error> {
    key.verify(message, sig).map_err(|_| Error::InvalidProof)
}

/// The same check in AWS-LC. The key was validated when parsed, and `sig`
/// already passed the range and low-s checks.
#[cfg(feature = "aws-lc")]
fn p384_verify(
    key: &p384_ecdsa::VerifyingKey,
    message: &[u8],
    sig: &p384_ecdsa::Signature,
) -> Result<(), Error> {
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED, UnparsedPublicKey};
    let point = key.to_sec1_point(false);
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point.as_bytes())
        .verify(message, &sig.to_bytes())
        .map_err(|_| Error::InvalidProof)
}

/// Pure-Rust P-384 verification, for comparing against the AWS-LC path.
#[cfg(feature = "aws-lc")]
#[doc(hidden)]
#[must_use]
pub fn p384_verify_reference(public_key: &PublicKey, message: &[u8], proof: &[u8]) -> bool {
    let Inner::EcdsaP384(key) = public_key.inner() else {
        return false;
    };
    p384_ecdsa::Signature::from_slice(proof)
        .is_ok_and(|sig| !bool::from(sig.s().is_high()) && key.verify(message, &sig).is_ok())
}

/// [`check_signature`] for comparing against [`p384_verify_reference`].
#[cfg(feature = "aws-lc")]
#[doc(hidden)]
#[must_use]
pub fn check_signature_for_tests(public_key: &PublicKey, message: &[u8], proof: &[u8]) -> bool {
    check_signature(public_key, message, proof).is_ok()
}

/// ML-DSA-44 (FIPS 204, algorithm 3) with an empty context string. Decoding
/// rejects malformed hints, so each signature has one encoding.
fn check_ml_dsa_44(
    key: &ml_dsa::VerifyingKey<MlDsa44>,
    message: &[u8],
    proof: &[u8],
) -> Result<(), Error> {
    let sig = ml_dsa::Signature::<MlDsa44>::try_from(proof).map_err(|_| Error::InvalidProof)?;
    if key.verify_with_context(message, &[], &sig) {
        Ok(())
    } else {
        Err(Error::InvalidProof)
    }
}

/// Replaces a high `s` in the leading P-384 signature of `proof` with
/// `n - s`. Both verify; only the low one is accepted.
pub(crate) fn normalize_p384_s(proof: &mut [u8]) -> Result<(), Error> {
    let part = proof
        .get_mut(..P384_SIGNATURE_LEN)
        .ok_or(Error::InvalidProof)?;
    let sig = p384_ecdsa::Signature::from_slice(part).map_err(|_| Error::InvalidProof)?;
    part.copy_from_slice(&sig.normalize_s().to_bytes());
    Ok(())
}

/// Verifies `envelope` against the stored `public_key`.
///
/// Checks, in order: the proof type, that the verifier's context suits the
/// type, the freshness window, that the envelope's suite is the key's, that
/// the key identifier belongs to the key, and the proof under the suite's
/// strict rules:
///
/// - Ed25519: canonical `s`, canonical `R`, no small-order `R` or key.
/// - ECDSA P-384: `r` and `s` in `[1, n)` and `s <= n/2`.
/// - P-384 + ML-DSA-44: both of the ECDSA and ML-DSA-44 signatures.
/// - RSA-PSS (experimental): exactly the modulus length, below `n`, the
///   suite's hash and salt length; the RSA hybrid also needs ML-DSA-44.
///
/// # Errors
///
/// [`Error::UnexpectedType`], [`Error::InvalidContext`],
/// [`Error::ClockSkew`], [`Error::SuiteMismatch`], [`Error::KeyIdMismatch`]
/// or [`Error::InvalidProof`].
/// Report only [`Error::ClockSkew`] to the client; collapse the rest into
/// one response.
pub fn verify(
    envelope: &Envelope,
    public_key: &PublicKey,
    input: &VerifyInput<'_>,
) -> Result<Verified, Error> {
    if envelope.kind != input.kind {
        return Err(Error::UnexpectedType);
    }
    transcript::check_context(input.kind, input.context)?;
    if envelope.timestamp_ms.abs_diff(input.now_ms) > input.max_skew_ms {
        return Err(Error::ClockSkew);
    }
    if envelope.suite != public_key.suite() {
        // A registered key_id named with the wrong suite must cost as much
        // as an unregistered one, or timing reveals that the key exists.
        let _ = verify_unknown_key(envelope, input);
        return Err(Error::SuiteMismatch);
    }
    if envelope.key_id != public_key.key_id() {
        return Err(Error::KeyIdMismatch);
    }
    let m = transcript::build(&TranscriptFields {
        suite: envelope.suite,
        kind: envelope.kind,
        rp_id: input.rp_id,
        public_key,
        timestamp_ms: envelope.timestamp_ms,
        nonce: &envelope.nonce,
        metadata: &envelope.metadata_bytes,
        context: input.context,
    })?;
    check_signature(public_key, &m, &envelope.proof)?;
    Ok(Verified {
        key_id: envelope.key_id,
        nonce: envelope.nonce,
        timestamp_ms: envelope.timestamp_ms,
        kind: envelope.kind,
    })
}

/// Verifies a registration request.
///
/// In addition to [`verify`], checks that the new key lies in the
/// prime-order subgroup. That costs a scalar multiplication, so it runs
/// after the cheaper checks. `input.kind` must be [`ProofType::Register`];
/// `input.context` is ignored, and computed from the recovery block when
/// the request carries one.
///
/// # Errors
///
/// As for [`verify`], plus [`Error::WeakPublicKey`], and
/// [`Error::InvalidRecovery`] if the recovery key is the account's key.
pub fn verify_registration(
    registration: &Registration,
    input: &VerifyInput<'_>,
) -> Result<Verified, Error> {
    let context = registration
        .recovery
        .as_ref()
        .map(transcript::enrol_context)
        .unwrap_or_default();
    let verified = verify(
        &registration.envelope,
        &registration.public_key,
        &VerifyInput {
            context: &context,
            ..*input
        },
    )?;
    registration.public_key.check_prime_order()?;
    if let Some(block) = &registration.recovery {
        check_recovery_block(block, &registration.public_key)?;
    }
    Ok(verified)
}

/// A recovery key must be a sound key and not the account's own key.
fn check_recovery_block(block: &RecoveryBlock, account_key: &PublicKey) -> Result<(), Error> {
    if block.key == *account_key {
        return Err(Error::InvalidRecovery);
    }
    block.key.check_prime_order()
}

/// Both halves of a verified rotation. The caller must insert both replay
/// keys, atomically, before replacing the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "insert both replay keys into the replay cache before replacing the record"]
pub struct VerifiedRotation {
    /// The current key's proof.
    pub current: Verified,
    /// The next key's proof.
    pub next: Verified,
}

/// Verifies a rotation request against the stored `current_key`, for the
/// record's next generation `next_epoch` (the stored epoch plus one).
///
/// Checks the current key's proof over
/// `rotate_context(X_next, next_epoch)`, the next key's proof over
/// `rotate_accept_context(current key_id, current nonce)`, that the next
/// key differs from the current one and from the record's recovery key,
/// and that an Ed25519 next key has prime order. `input.kind` must be [`ProofType::Rotate`] and
/// `input.context` is ignored. The verifier must also apply its suite
/// policy to the next key's suite.
///
/// # Errors
///
/// As for [`verify`], for either proof, plus [`Error::WeakPublicKey`], and
/// [`Error::InvalidContext`] if the next key is the current key, and
/// [`Error::InvalidRecovery`] if it is the record's recovery key.
pub fn verify_rotation(
    request: &RotationRequest,
    current_key: &PublicKey,
    recovery_key: Option<&PublicKey>,
    next_epoch: u32,
    input: &VerifyInput<'_>,
) -> Result<VerifiedRotation, Error> {
    if input.kind != ProofType::Rotate {
        return Err(Error::UnexpectedType);
    }
    let authorise = transcript::rotate_context(&request.next_public_key, next_epoch);
    let current = verify(
        &request.current,
        current_key,
        &VerifyInput {
            context: &authorise,
            ..*input
        },
    )?;
    if request.next_public_key == *current_key {
        return Err(Error::InvalidContext);
    }
    if recovery_key.is_some_and(|r| request.next_public_key == *r) {
        return Err(Error::InvalidRecovery);
    }
    let accept = transcript::rotate_accept_context(request.current.key_id, &request.current.nonce);
    let next = verify(
        &request.next,
        &request.next_public_key,
        &VerifyInput {
            context: &accept,
            ..*input
        },
    )?;
    request.next_public_key.check_prime_order()?;
    Ok(VerifiedRotation { current, next })
}

/// Both halves of a verified recovery. The caller must insert both replay
/// keys, atomically, before replacing the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "insert both replay keys into the replay cache before replacing the record"]
pub struct VerifiedRecovery {
    /// The recovery key's proof.
    pub recovery: Verified,
    /// The next key's proof.
    pub next: Verified,
}

/// Verifies a recovery request against the account's stored
/// `recovery_key`, for the record's next generation `next_epoch` (the stored
/// epoch plus one).
///
/// Checks the recovery key's proof over `recover_context(X_next,
/// next_epoch, next recovery block)`, the next key's proof over
/// `recover_accept_context(recovery key_id, recovery nonce)`, that neither
/// the next key nor the next recovery key is the used recovery key or each
/// other, and that Ed25519 keys have prime order. `input.kind` must be
/// [`ProofType::Recover`] and `input.context` is ignored. The verifier must
/// also apply its suite policy to both new keys.
///
/// # Errors
///
/// As for [`verify`], for either proof, plus [`Error::WeakPublicKey`] and
/// [`Error::InvalidRecovery`].
pub fn verify_recovery(
    request: &RecoveryRequest,
    recovery_key: &PublicKey,
    next_epoch: u32,
    input: &VerifyInput<'_>,
) -> Result<VerifiedRecovery, Error> {
    if input.kind != ProofType::Recover {
        return Err(Error::UnexpectedType);
    }
    let authorise =
        transcript::recover_context(&request.next_public_key, next_epoch, &request.next_recovery);
    let recovery = verify(
        &request.recovery,
        recovery_key,
        &VerifyInput {
            context: &authorise,
            ..*input
        },
    )?;
    if request.next_public_key == *recovery_key || request.next_recovery.key == *recovery_key {
        return Err(Error::InvalidRecovery);
    }
    let accept =
        transcript::recover_accept_context(request.recovery.key_id, &request.recovery.nonce);
    let next = verify(
        &request.next,
        &request.next_public_key,
        &VerifyInput {
            context: &accept,
            ..*input
        },
    )?;
    request.next_public_key.check_prime_order()?;
    check_recovery_block(&request.next_recovery, &request.next_public_key)?;
    Ok(VerifiedRecovery { recovery, next })
}

/// Does the work of [`verify`] for an envelope whose `key_id` has no record,
/// then fails. Call it on a lookup miss so the response time does not reveal
/// whether a key is registered.
///
/// The work matches a [`verify`] against an already parsed [`PublicKey`];
/// with the `std` feature the dummy keys are built once and cached.
///
/// Always returns [`Error::InvalidProof`].
pub fn verify_unknown_key(envelope: &Envelope, input: &VerifyInput<'_>) -> Error {
    with_dummy_key(envelope.suite, |dummy| {
        if let Ok(m) = transcript::build(&TranscriptFields {
            suite: envelope.suite,
            kind: envelope.kind,
            rp_id: input.rp_id,
            public_key: dummy,
            timestamp_ms: envelope.timestamp_ms,
            nonce: &envelope.nonce,
            metadata: &envelope.metadata_bytes,
            context: input.context,
        }) {
            let _ = core::hint::black_box(check_signature(dummy, &m, &envelope.proof));
        }
    });
    Error::InvalidProof
}

/// A valid key of `suite` that nobody signs with: the base point for the
/// curves, and for ML-DSA-44 the key from the all-zero seed.
fn dummy_key(suite: Suite) -> PublicKey {
    let ed25519 = || {
        PublicKey::from_bytes(Suite::Ed25519, &ED25519_BASEPOINT_COMPRESSED.to_bytes())
            .expect("the base point is a valid public key")
    };
    let p384 = || {
        p384_ecdsa::VerifyingKey::from_affine(p384::AffinePoint::GENERATOR)
            .expect("the generator is a valid public key")
    };
    match suite {
        Suite::Ed25519 => ed25519(),
        Suite::EcdsaP384 => PublicKey::from_inner(Inner::EcdsaP384(p384())),
        Suite::P384MlDsa44 => {
            let pq = ml_dsa::ExpandedSigningKey::<MlDsa44>::from_seed(&ml_dsa::Seed::default())
                .verifying_key();
            PublicKey::from_inner(Inner::P384MlDsa44(p384(), alloc::boxed::Box::new(pq)))
        }
        Suite::Rsa2048 | Suite::Rsa3072 => {
            let size = crate::identity::rsa_size(suite);
            PublicKey::from_inner(Inner::Rsa(size, crate::rsa_suite::dummy(size)))
        }
        Suite::Rsa3072MlDsa44 => {
            let pq = ml_dsa::ExpandedSigningKey::<MlDsa44>::from_seed(&ml_dsa::Seed::default())
                .verifying_key();
            PublicKey::from_inner(Inner::RsaMlDsa44(
                crate::rsa_suite::dummy(crate::rsa_suite::Size::Rsa3072),
                alloc::boxed::Box::new(pq),
            ))
        }
    }
}

#[cfg(feature = "std")]
fn with_dummy_key<R>(suite: Suite, f: impl FnOnce(&PublicKey) -> R) -> R {
    use std::sync::OnceLock;
    static KEYS: [OnceLock<PublicKey>; 6] = [const { OnceLock::new() }; 6];
    let slot = match suite {
        Suite::Ed25519 => &KEYS[0],
        Suite::EcdsaP384 => &KEYS[1],
        Suite::P384MlDsa44 => &KEYS[2],
        Suite::Rsa2048 => &KEYS[3],
        Suite::Rsa3072 => &KEYS[4],
        Suite::Rsa3072MlDsa44 => &KEYS[5],
    };
    f(slot.get_or_init(|| dummy_key(suite)))
}

#[cfg(not(feature = "std"))]
fn with_dummy_key<R>(suite: Suite, f: impl FnOnce(&PublicKey) -> R) -> R {
    f(&dummy_key(suite))
}
