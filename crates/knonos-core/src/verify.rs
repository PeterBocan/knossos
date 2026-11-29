//! Checking proofs.
//!
//! [`verify`] performs the cryptographic and freshness checks. The caller
//! must still, in this order: look up the record by
//! [`Envelope::key_id`](crate::envelope::Envelope::key_id) before calling,
//! then after success atomically insert `(key_id, nonce)` into its replay
//! cache and reject the request if the pair was already present. Inserting
//! only after verification stops forged proofs from filling the cache.

use curve25519_dalek::{Scalar, constants::ED25519_BASEPOINT_COMPRESSED};
use ed25519_dalek::Signature;

use crate::{
    DEFAULT_MAX_SKEW_MS, Error,
    envelope::{Envelope, ProofType, Registration},
    identity::{KeyId, PublicKey, RpId},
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

/// Strict Ed25519 verification of `proof` over `message`.
pub(crate) fn check_signature(
    public_key: &PublicKey,
    message: &[u8],
    proof: &[u8; 64],
) -> Result<(), Error> {
    // ed25519-dalek also rejects s >= l, but only while no crate in the
    // build enables its `legacy_compatibility` feature. Check it here so the
    // guarantee does not depend on feature unification.
    let mut s = [0u8; 32];
    s.copy_from_slice(&proof[32..]);
    if bool::from(Scalar::from_canonical_bytes(s).is_none()) {
        return Err(Error::InvalidProof);
    }
    public_key
        .verifying_key()
        .verify_strict(message, &Signature::from_bytes(proof))
        .map_err(|_| Error::InvalidProof)
}

/// Verifies `envelope` against the stored `public_key`.
///
/// Checks, in order: the proof type, that the verifier's context suits the
/// type, the freshness window, that the key identifier belongs to the key,
/// and the proof under strict Ed25519 rules (canonical `s`, canonical `R`,
/// no small-order `R` or key).
///
/// # Errors
///
/// [`Error::UnexpectedType`], [`Error::InvalidContext`],
/// [`Error::ClockSkew`], [`Error::KeyIdMismatch`] or [`Error::InvalidProof`].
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
/// after the cheaper checks. `input.kind` must be [`ProofType::Register`].
///
/// # Errors
///
/// As for [`verify`], plus [`Error::WeakPublicKey`].
pub fn verify_registration(
    registration: &Registration,
    input: &VerifyInput<'_>,
) -> Result<Verified, Error> {
    let verified = verify(&registration.envelope, &registration.public_key, input)?;
    registration.public_key.check_prime_order()?;
    Ok(verified)
}

/// Does the work of [`verify`] for an envelope whose `key_id` has no record,
/// then fails. Call it on a lookup miss so the response time does not reveal
/// whether a key is registered.
///
/// Always returns [`Error::InvalidProof`].
pub fn verify_unknown_key(envelope: &Envelope, input: &VerifyInput<'_>) -> Error {
    // The base point: a valid, canonical, prime-order key nobody signs with.
    let dummy = PublicKey::from_bytes(&ED25519_BASEPOINT_COMPRESSED.to_bytes())
        .expect("the base point is a valid public key");
    if let Ok(m) = transcript::build(&TranscriptFields {
        suite: envelope.suite,
        kind: envelope.kind,
        rp_id: input.rp_id,
        public_key: &dummy,
        timestamp_ms: envelope.timestamp_ms,
        nonce: &envelope.nonce,
        metadata: &envelope.metadata_bytes,
        context: input.context,
    }) {
        let _ = core::hint::black_box(check_signature(&dummy, &m, &envelope.proof));
    }
    Error::InvalidProof
}
