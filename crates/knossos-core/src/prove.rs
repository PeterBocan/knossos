//! Producing proofs.

use alloc::vec::Vec;

use crate::{
    Error, Signer,
    envelope::{
        Envelope, ProofType, RecoveryBlock, RecoveryRequest, Registration, RotationRequest, Suite,
    },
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
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, Error>,
) -> Result<Envelope, Error> {
    let prepared = prepare(public_key, input)?;
    let mut proof = sign(&prepared.transcript)?;
    if proof.len() != public_key.suite().proof_len() {
        return Err(Error::Signer);
    }
    // External ECDSA signers (keystores, WebCrypto) return high s half the
    // time; verifiers accept only the low twin.
    if matches!(public_key.suite(), Suite::EcdsaP384 | Suite::P384MlDsa44) {
        verify::normalize_p384_s(&mut proof).map_err(|_| Error::Signer)?;
    }
    Ok(prepared.into_envelope(proof))
}

/// Builds the transcript for a proof without signing it.
///
/// For signers that cannot be called synchronously, such as `WebCrypto` or a
/// remote keystore: sign [`Prepared::transcript`] as [`Signer::sign`]
/// describes for the key's suite, then pass the result to
/// [`Prepared::finish`].
///
/// # Errors
///
/// [`Error::InvalidContext`] if the context does not suit the proof type, or
/// [`Error::MetadataTooLong`] for oversized metadata.
pub fn prepare(public_key: &PublicKey, input: &ProofInput<'_>) -> Result<Prepared, Error> {
    transcript::check_context(input.kind, input.context)?;
    let metadata_bytes = input.metadata.encode()?;
    let suite = public_key.suite();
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
    /// The bytes to sign; see [`Signer::sign`] for each suite's algorithm.
    #[must_use]
    pub fn transcript(&self) -> &[u8] {
        &self.transcript
    }

    /// The suite, from the public key.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// What the proof is for.
    #[must_use]
    pub fn kind(&self) -> ProofType {
        self.kind
    }

    /// Attaches an externally produced proof.
    ///
    /// An ECDSA signature with a high `s` (which `WebCrypto` produces half
    /// the time) is replaced by its low-`s` twin, which is equally valid.
    /// The proof is then checked under the same strict rules a verifier
    /// applies, so a faulty signer cannot produce an envelope that servers
    /// would reject, or one that leaks information about the key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidProof`] if the proof has the wrong length for the
    /// suite or does not verify.
    pub fn finish(self, proof: &[u8]) -> Result<Envelope, Error> {
        if proof.len() != self.suite.proof_len() {
            return Err(Error::InvalidProof);
        }
        let mut proof = proof.to_vec();
        if matches!(self.suite, Suite::EcdsaP384 | Suite::P384MlDsa44) {
            verify::normalize_p384_s(&mut proof)?;
        }
        verify::check_signature(&self.public_key, &self.transcript, &proof)?;
        Ok(self.into_envelope(proof))
    }

    /// Like [`Prepared::finish`], for registration: attaches the public key.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedType`] unless the proof type is
    /// [`ProofType::Register`], or [`Error::InvalidProof`].
    pub fn finish_registration(self, proof: &[u8]) -> Result<Registration, Error> {
        if self.kind != ProofType::Register {
            return Err(Error::UnexpectedType);
        }
        let public_key = self.public_key.clone();
        Ok(Registration {
            public_key,
            envelope: self.finish(proof)?,
            recovery: None,
        })
    }

    /// Like [`Prepared::finish_registration`], attaching the recovery block
    /// the proof was prepared over: its context must be
    /// [`transcript::enrol_context`]`(recovery)`, or the proof will not
    /// verify at the site.
    ///
    /// # Errors
    ///
    /// As for [`Prepared::finish_registration`].
    pub fn finish_registration_with_recovery(
        self,
        proof: &[u8],
        recovery: RecoveryBlock,
    ) -> Result<Registration, Error> {
        let mut registration = self.finish_registration(proof)?;
        registration.recovery = Some(recovery);
        Ok(registration)
    }

    fn into_envelope(self, proof: Vec<u8>) -> Envelope {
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
        recovery: None,
    })
}

/// Like [`register`], enrolling `recovery`: the register proof covers the
/// block, and the site stores it with the account.
///
/// `input.kind` and `input.context` are ignored.
///
/// # Errors
///
/// As for [`prove`].
pub fn register_with_recovery<S: Signer + ?Sized>(
    signer: &S,
    recovery: RecoveryBlock,
    input: &ProofInput<'_>,
) -> Result<Registration, Error> {
    let context = transcript::enrol_context(&recovery);
    let envelope = prove(
        signer,
        &ProofInput {
            kind: ProofType::Register,
            context: &context,
            ..*input
        },
    )?;
    Ok(Registration {
        public_key: signer.public_key().clone(),
        envelope,
        recovery: Some(recovery),
    })
}

/// Produces a recovery request: `recovery_key` (the account's recovery key,
/// from a rescue code) moves the account to `next`'s key at `next_epoch`
/// and replaces itself with `next_recovery`.
///
/// `input.kind` and `input.context` are ignored. Both proofs use `input`'s
/// timestamp, nonce and metadata; the nonce is used once with each key.
///
/// # Errors
///
/// As for [`prove`].
pub fn recover<R: Signer + ?Sized, N: Signer + ?Sized>(
    recovery_key: &R,
    next: &N,
    next_epoch: u32,
    next_recovery: RecoveryBlock,
    input: &ProofInput<'_>,
) -> Result<RecoveryRequest, Error> {
    let authorise = transcript::recover_context(next.public_key(), next_epoch, &next_recovery);
    let recovery_env = prove(
        recovery_key,
        &ProofInput {
            kind: ProofType::Recover,
            context: &authorise,
            ..*input
        },
    )?;
    let accept = transcript::recover_accept_context(recovery_env.key_id, &recovery_env.nonce);
    let next_env = prove(
        next,
        &ProofInput {
            kind: ProofType::Recover,
            context: &accept,
            ..*input
        },
    )?;
    Ok(RecoveryRequest {
        recovery: recovery_env,
        next: next_env,
        next_public_key: next.public_key().clone(),
        next_recovery,
    })
}

/// Produces a rotation request moving `current`'s record to `next`'s key
/// at generation `next_epoch`. The next key may be of another suite.
///
/// `input.kind` and `input.context` are ignored. Both proofs use
/// `input`'s timestamp, nonce and metadata; the nonce is used once with
/// each key.
///
/// # Errors
///
/// As for [`prove`].
pub fn rotate<S: Signer + ?Sized, N: Signer + ?Sized>(
    current: &S,
    next: &N,
    next_epoch: u32,
    input: &ProofInput<'_>,
) -> Result<RotationRequest, Error> {
    let authorise = transcript::rotate_context(next.public_key(), next_epoch);
    let current_env = prove(
        current,
        &ProofInput {
            kind: ProofType::Rotate,
            context: &authorise,
            ..*input
        },
    )?;
    let accept = transcript::rotate_accept_context(current_env.key_id, &current_env.nonce);
    let next_env = prove(
        next,
        &ProofInput {
            kind: ProofType::Rotate,
            context: &accept,
            ..*input
        },
    )?;
    Ok(RotationRequest {
        current: current_env,
        next: next_env,
        next_public_key: next.public_key().clone(),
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
