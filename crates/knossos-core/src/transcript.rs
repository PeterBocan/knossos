//! The byte string a proof is computed over.
//!
//! ```text
//! M = "knossos/v1/proof" || 0x00
//!     || suite || type
//!     || u16(len(rp_id)) || rp_id
//!     || X                      (length fixed by the suite)
//!     || timestamp || nonce
//!     || u16(len(metadata)) || metadata
//!     || u16(len(context)) || context
//! ```
//!
//! Every variable-length field is length-prefixed, so distinct inputs never
//! produce the same transcript. The verifier always supplies its own `rp_id`
//! and recomputes `context`; neither is taken from the envelope.

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::{
    Error,
    envelope::{ProofType, RecoveryBlock, Suite},
    identity::{KeyId, PublicKey, RpId},
};

/// Domain-separation prefix of every transcript, followed by a zero byte.
pub const PROOF_TAG: &[u8] = b"knossos/v1/proof";
/// Domain-separation prefix of the request digest.
pub const REQUEST_TAG: &[u8] = b"knossos/v1/request";
/// Domain-separation prefix of the rotation context.
pub const ROTATE_TAG: &[u8] = b"knossos/v1/rotate";
/// Domain-separation prefix of the recovery contexts.
pub const RECOVERY_TAG: &[u8] = b"knossos/v1/recovery";

/// The fields of a transcript.
#[derive(Debug, Clone, Copy)]
pub struct TranscriptFields<'a> {
    /// Proof system.
    pub suite: Suite,
    /// Proof type.
    pub kind: ProofType,
    /// Relying-party identifier.
    pub rp_id: &'a RpId,
    /// Public key the proof is for.
    pub public_key: &'a PublicKey,
    /// Milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// Per-proof nonce.
    pub nonce: &'a [u8; 16],
    /// Encoded metadata.
    pub metadata: &'a [u8],
    /// Type-specific context; empty for register and authenticate.
    pub context: &'a [u8],
}

fn push_u16_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(bytes.len()).map_err(|_| Error::ContextTooLong)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Builds the transcript.
///
/// # Errors
///
/// [`Error::ContextTooLong`] if `context` exceeds 65535 bytes, and
/// [`Error::MetadataTooLong`] if `metadata` does.
pub fn build(f: &TranscriptFields<'_>) -> Result<Vec<u8>, Error> {
    let rp = f.rp_id.as_str().as_bytes();
    let mut m = Vec::with_capacity(
        PROOF_TAG.len()
            + 1
            + 2
            + 2
            + rp.len()
            + f.public_key.as_bytes().len()
            + 8
            + 16
            + 2
            + f.metadata.len()
            + 2
            + f.context.len(),
    );
    m.extend_from_slice(PROOF_TAG);
    m.push(0);
    m.push(f.suite.to_byte());
    m.push(f.kind.to_byte());
    push_u16_prefixed(&mut m, rp).map_err(|_| Error::InvalidRpId)?;
    m.extend_from_slice(f.public_key.as_bytes());
    m.extend_from_slice(&f.timestamp_ms.to_be_bytes());
    m.extend_from_slice(f.nonce);
    push_u16_prefixed(&mut m, f.metadata).map_err(|_| Error::MetadataTooLong)?;
    push_u16_prefixed(&mut m, f.context)?;
    Ok(m)
}

fn push_u32_prefixed(h: &mut Sha256, bytes: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::ContextTooLong)?;
    h.update(len.to_be_bytes());
    h.update(bytes);
    Ok(())
}

/// Length of a request-proof context.
pub const REQUEST_CONTEXT_LEN: usize = 32;
/// Length of a rotate-proof context whose next key is of `suite`.
#[must_use]
pub const fn rotate_context_len(suite: Suite) -> usize {
    ROTATE_TAG.len() + 1 + 1 + suite.public_key_len() + 4
}

/// The context of a request proof: a digest of the HTTP request.
///
/// ```text
/// SHA-256("knossos/v1/request" || 0x00
///         || u32(len(method)) || method
///         || u32(len(target)) || target
///         || SHA-256(body))
/// ```
///
/// `method` is upper case. `target` is the request target exactly as sent on
/// the request line, path and query together (`/a`, `/a?` and `/a?b` all
/// differ). `body_sha256` is the digest of the body as sent, or of zero
/// bytes when there is none. Both sides must use identical bytes; a proxy
/// that rewrites them breaks verification.
///
/// # Errors
///
/// [`Error::ContextTooLong`] if `method` or `target` exceeds 4 GiB.
pub fn request_context(
    method: &str,
    target: &[u8],
    body_sha256: &[u8; 32],
) -> Result<[u8; 32], Error> {
    let mut h = Sha256::new();
    h.update(REQUEST_TAG);
    h.update([0u8]);
    push_u32_prefixed(&mut h, method.as_bytes())?;
    push_u32_prefixed(&mut h, target)?;
    h.update(body_sha256);
    Ok(h.finalize().into())
}

/// Length of the context the next key signs in a rotation request.
pub const ROTATE_ACCEPT_CONTEXT_LEN: usize = ROTATE_TAG.len() + 1 + 16 + 16;

/// Checks that `context` has the form `kind` requires: empty for
/// authenticate; empty or an enrolment context for register; 32 bytes for
/// request; for rotate either a rotate context (with a known suite and a key
/// of that suite's length) or a rotate-accept context; and for recover
/// either a recover context or a recover-accept context.
///
/// # Errors
///
/// [`Error::InvalidContext`] otherwise.
pub fn check_context(kind: ProofType, context: &[u8]) -> Result<(), Error> {
    let at = RECOVERY_TAG.len();
    let recovery =
        |sub: u8| context.len() > at && context.starts_with(RECOVERY_TAG) && context[at] == sub;
    let ok = match kind {
        ProofType::Authenticate => context.is_empty(),
        ProofType::Register => {
            context.is_empty() || (recovery(0) && RecoveryBlock::decode(&context[at + 1..]).is_ok())
        }
        ProofType::Recover => {
            (recovery(1) && parse_recover_context(&context[at + 1..]).is_some())
                || (recovery(2) && context.len() == RECOVER_ACCEPT_CONTEXT_LEN)
        }
        ProofType::Request => context.len() == REQUEST_CONTEXT_LEN,
        ProofType::Rotate => {
            let at = ROTATE_TAG.len();
            context.len() > at + 1
                && context.starts_with(ROTATE_TAG)
                && match context[at] {
                    0 => Suite::from_byte(context[at + 1])
                        .is_ok_and(|next| context.len() == rotate_context_len(next)),
                    1 => context.len() == ROTATE_ACCEPT_CONTEXT_LEN,
                    _ => false,
                }
        }
    };
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidContext)
    }
}

/// Splits the body of a recover context into the next key and epoch, and
/// the next recovery block.
fn parse_recover_context(body: &[u8]) -> Option<(PublicKey, u32, RecoveryBlock)> {
    let suite = Suite::from_byte(*body.first()?).ok()?;
    let key_end = 1 + suite.public_key_len();
    let key = PublicKey::from_bytes(suite, body.get(1..key_end)?).ok()?;
    let epoch = u32::from_be_bytes(body.get(key_end..key_end + 4)?.try_into().ok()?);
    let block = RecoveryBlock::decode(&body[key_end + 4..]).ok()?;
    Some((key, epoch, block))
}

/// SHA-256 of a request body, for [`request_context`].
#[must_use]
pub fn body_digest(body: &[u8]) -> [u8; 32] {
    Sha256::digest(body).into()
}

/// The context of a rotate proof: binds the next key, its suite and epoch.
/// The next key may use a different suite, which is how a record moves to
/// a stronger suite.
///
/// ```text
/// ROTATE_TAG || 0x00 || next_suite || next_public_key || u32(next_epoch)
/// ```
#[must_use]
pub fn rotate_context(next_public_key: &PublicKey, next_epoch: u32) -> Vec<u8> {
    let mut c = Vec::with_capacity(rotate_context_len(next_public_key.suite()));
    c.extend_from_slice(ROTATE_TAG);
    c.push(0);
    c.push(next_public_key.suite().to_byte());
    c.extend_from_slice(next_public_key.as_bytes());
    c.extend_from_slice(&next_epoch.to_be_bytes());
    c
}

/// The context the next key signs in a rotation request: binds the
/// current key's identifier and the nonce of its rotate proof, so the
/// next key's proof cannot be attached to anyone else's rotation.
///
/// ```text
/// ROTATE_TAG || 0x01 || current_key_id || current_nonce
/// ```
#[must_use]
pub fn rotate_accept_context(current_key_id: KeyId, current_nonce: &[u8; 16]) -> Vec<u8> {
    let mut c = Vec::with_capacity(ROTATE_ACCEPT_CONTEXT_LEN);
    c.extend_from_slice(ROTATE_TAG);
    c.push(1);
    c.extend_from_slice(&current_key_id.0);
    c.extend_from_slice(current_nonce);
    c
}

/// The context of a register proof that enrols a recovery key: binds the
/// recovery block, so it cannot be removed or swapped in transit.
///
/// ```text
/// RECOVERY_TAG || 0x00 || recovery block
/// ```
#[must_use]
pub fn enrol_context(block: &RecoveryBlock) -> Vec<u8> {
    let mut c = Vec::with_capacity(RECOVERY_TAG.len() + 1 + block.encoded_len());
    c.extend_from_slice(RECOVERY_TAG);
    c.push(0);
    block.encode_into(&mut c);
    c
}

/// The context the recovery key signs in a recovery request: binds the
/// next key, its suite and epoch, and the recovery block that replaces the
/// one being used.
///
/// ```text
/// RECOVERY_TAG || 0x01 || next_suite || next_public_key || u32(next_epoch)
///              || next recovery block
/// ```
#[must_use]
pub fn recover_context(
    next_public_key: &PublicKey,
    next_epoch: u32,
    next_recovery: &RecoveryBlock,
) -> Vec<u8> {
    let key = next_public_key.as_bytes();
    let mut c =
        Vec::with_capacity(RECOVERY_TAG.len() + 2 + key.len() + 4 + next_recovery.encoded_len());
    c.extend_from_slice(RECOVERY_TAG);
    c.push(1);
    c.push(next_public_key.suite().to_byte());
    c.extend_from_slice(key);
    c.extend_from_slice(&next_epoch.to_be_bytes());
    next_recovery.encode_into(&mut c);
    c
}

/// Length of the context the next key signs in a recovery request.
pub const RECOVER_ACCEPT_CONTEXT_LEN: usize = RECOVERY_TAG.len() + 1 + 16 + 16;

/// The context the next key signs in a recovery request: binds the recovery
/// key's identifier and the nonce of its proof.
///
/// ```text
/// RECOVERY_TAG || 0x02 || recovery_key_id || recovery_nonce
/// ```
#[must_use]
pub fn recover_accept_context(recovery_key_id: KeyId, recovery_nonce: &[u8; 16]) -> Vec<u8> {
    let mut c = Vec::with_capacity(RECOVER_ACCEPT_CONTEXT_LEN);
    c.extend_from_slice(RECOVERY_TAG);
    c.push(2);
    c.extend_from_slice(&recovery_key_id.0);
    c.extend_from_slice(recovery_nonce);
    c
}
