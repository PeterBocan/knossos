//! Producing proofs.

use alloc::vec::Vec;

use crate::{
    Error, Signer,
    envelope::{Envelope, ProofType, Registration, Suite},
    identity::{PublicKey, RpId},
    metadata::Metadata,
    transcript::{self, TranscriptFields},
    verify,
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
    public_key: &PublicKey,
    input: &ProofInput<'_>,
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], Error>,
) -> Result<Envelope, Error> {
    let prepared = prepare(public_key, input)?;
    let proof = sign(&prepared.transcript)?;
    Ok(prepared.into_envelope(proof))
}

/// Builds the transcript for a proof without signing it.
///
/// For signers that cannot be called synchronously, such as `WebCrypto` or a
/// remote keystore: sign [`Prepared::transcript`] with plain Ed25519, then
/// pass the signature to [`Prepared::finish`].
///
/// # Errors
///
/// [`Error::InvalidContext`] if the context does not suit the proof type, or
/// [`Error::MetadataTooLong`] for oversized metadata.
pub fn prepare(public_key: &PublicKey, input: &ProofInput<'_>) -> Result<Prepared, Error> {
    transcript::check_context(input.kind, input.context)?;
    let metadata_bytes = input.metadata.encode()?;
    let suite = Suite::Ed25519;
    let transcript = transcript::build(&TranscriptFields {
        suite,
        kind: input.kind,
        rp_id: input.rp_id,
        public_key,
        timestamp_ms: input.timestamp_ms,
        nonce: &input.nonce,
        metadata: &metadata_bytes,
        context: input.context,
    })?;
    Ok(Prepared {
        public_key: public_key.clone(),
        suite,
        kind: input.kind,
        timestamp_ms: input.timestamp_ms,
        nonce: input.nonce,
        metadata_bytes,
        metadata: input.metadata.clone(),
        transcript,
    })
}

/// A proof whose transcript is built but not yet signed. See [`prepare`].
#[derive(Debug, Clone)]
pub struct Prepared {
    public_key: PublicKey,
    suite: Suite,
    kind: ProofType,
    timestamp_ms: u64,
    nonce: [u8; 16],
    metadata_bytes: Vec<u8>,
    metadata: Metadata,
    transcript: Vec<u8>,
}

impl Prepared {
    /// The bytes to sign with Ed25519 (RFC 8032, no prehash, no context).
    #[must_use]
    pub fn transcript(&self) -> &[u8] {
        &self.transcript
    }

    /// What the proof is for.
    #[must_use]
    pub fn kind(&self) -> ProofType {
        self.kind
    }

    /// Attaches an externally produced signature.
    ///
    /// The signature is checked under the same strict rules a verifier
    /// applies, so a faulty signer cannot produce an envelope that servers
    /// would reject, or one that leaks information about the key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidProof`] if the signature does not verify.
    pub fn finish(self, proof: [u8; 64]) -> Result<Envelope, Error> {
        verify::check_signature(&self.public_key, &self.transcript, &proof)?;
        Ok(self.into_envelope(proof))
    }

    /// Like [`Prepared::finish`], for registration: attaches the public key.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedType`] unless the proof type is
    /// [`ProofType::Register`], or [`Error::InvalidProof`].
    pub fn finish_registration(self, proof: [u8; 64]) -> Result<Registration, Error> {
        if self.kind != ProofType::Register {
            return Err(Error::UnexpectedType);
        }
        let public_key = self.public_key.clone();
        Ok(Registration {
            public_key,
            envelope: self.finish(proof)?,
        })
    }

    fn into_envelope(self, proof: [u8; 64]) -> Envelope {
        Envelope {
            suite: self.suite,
            kind: self.kind,
            key_id: self.public_key.key_id(),
            timestamp_ms: self.timestamp_ms,
            nonce: self.nonce,
            metadata_bytes: self.metadata_bytes,
            metadata: self.metadata,
            proof,
        }
    }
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
