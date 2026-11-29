//! Producing proofs.

use crate::{
    Error, Signer,
    envelope::{Envelope, ProofType, Registration, Suite},
    identity::RpId,
    metadata::Metadata,
    transcript::{self, TranscriptFields},
};

/// Everything a proof commits to besides the key.
#[derive(Debug, Clone, Copy)]
pub struct ProofInput<'a> {
    /// The relying party, taken from the origin the client is connected to.
    pub rp_id: &'a RpId,
    /// What the proof is for.
    pub kind: ProofType,
    /// Milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// 16 fresh random bytes. Never reuse a nonce with the same key.
    pub nonce: [u8; 16],
    /// Metadata to bind into the proof.
    pub metadata: &'a Metadata,
    /// Type-specific context: empty for register and authenticate,
    /// [`transcript::request_context`] for request proofs and
    /// [`transcript::rotate_context`] for rotation.
    pub context: &'a [u8],
}

/// Produces an envelope proving knowledge of `signer`'s key.
///
/// # Errors
///
/// [`Error::InvalidContext`] if the context does not suit the proof type,
/// [`Error::MetadataTooLong`] for oversized metadata, or the signer's error.
pub fn prove<S: Signer + ?Sized>(signer: &S, input: &ProofInput<'_>) -> Result<Envelope, Error> {
    prove_with(signer.public_key(), input, |m| signer.sign(m))
}

/// Like [`prove`], with signing supplied as a function.
pub(crate) fn prove_with(
    public_key: &crate::identity::PublicKey,
    input: &ProofInput<'_>,
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], Error>,
) -> Result<Envelope, Error> {
    transcript::check_context(input.kind, input.context)?;
    let metadata_bytes = input.metadata.encode()?;
    let suite = Suite::Ed25519;
    let m = transcript::build(&TranscriptFields {
        suite,
        kind: input.kind,
        rp_id: input.rp_id,
        public_key,
        timestamp_ms: input.timestamp_ms,
        nonce: &input.nonce,
        metadata: &metadata_bytes,
        context: input.context,
    })?;
    let proof = sign(&m)?;
    Ok(Envelope {
        suite,
        kind: input.kind,
        key_id: public_key.key_id(),
        timestamp_ms: input.timestamp_ms,
        nonce: input.nonce,
        metadata_bytes,
        metadata: input.metadata.clone(),
        proof,
    })
}

/// Produces a registration request for `signer`'s key.
///
/// `input.kind` is ignored and set to [`ProofType::Register`].
///
/// # Errors
///
/// As for [`prove`].
pub fn register<S: Signer + ?Sized>(
    signer: &S,
    input: &ProofInput<'_>,
) -> Result<Registration, Error> {
    let input = ProofInput {
        kind: ProofType::Register,
        ..*input
    };
    let envelope = prove(signer, &input)?;
    Ok(Registration {
        public_key: signer.public_key().clone(),
        envelope,
    })
}

/// Produces a proof stamped with the system clock and a fresh random nonce.
///
/// # Errors
///
/// As for [`prove`], plus [`Error::Randomness`].
#[cfg(all(feature = "std", feature = "getrandom"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "std", feature = "getrandom"))))]
pub fn prove_now<S: Signer + ?Sized>(
    signer: &S,
    rp_id: &RpId,
    kind: ProofType,
    metadata: &Metadata,
    context: &[u8],
) -> Result<Envelope, Error> {
    let mut nonce = [0u8; 16];
    crate::os_random(&mut nonce)?;
    prove(
        signer,
        &ProofInput {
            rp_id,
            kind,
            timestamp_ms: crate::now_ms(),
            nonce,
            metadata,
            context,
        },
    )
}
