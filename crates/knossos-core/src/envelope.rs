//! The proof envelope and the registration request.
//!
//! ```text
//! offset  size  field
//!      0     1  suite          see [`Suite`]
//!      1     1  type           0x01 register, 0x02 authenticate,
//!                              0x03 request proof, 0x04 rotate,
//!                              0x05 recover
//!      2    16  key_id
//!     18     8  timestamp      milliseconds since the Unix epoch, big-endian
//!     26    16  nonce
//!     42     2  metadata_len   0 to 1024, big-endian
//!     44     n  metadata       deterministic CBOR
//!   44+n     p  proof          p = Suite::proof_len()
//! ```
//!
//! A registration request is an envelope of type register followed by the
//! public key being registered, whose length the envelope's suite fixes,
//! and optionally by a [`RecoveryBlock`].
//!
//! A rotation request is two envelopes of type rotate followed by the next
//! public key: the current key's proof, the next key's proof, then `X_next`,
//! whose length the second envelope's suite fixes.
//!
//! A recovery request is two envelopes of type recover, the next public key
//! and a new recovery block: the recovery key's proof, the next key's proof,
//! `X_next`, then the block that replaces the used one.

use alloc::vec::Vec;

use crate::{
    Error,
    identity::{KeyId, PublicKey},
    metadata::{MAX_METADATA_LEN, Metadata},
};

/// Length of the fixed fields before the metadata.
pub const HEADER_LEN: usize = 44;
/// Length of the longest proof of any suite.
pub const MAX_PROOF_LEN: usize = Suite::Rsa3072MlDsa44.proof_len();
/// Length of the longest public key of any suite.
pub const MAX_PUBLIC_KEY_LEN: usize = Suite::Rsa3072MlDsa44.public_key_len();
/// Length of the shortest possible envelope: Ed25519, no metadata.
pub const MIN_ENVELOPE_LEN: usize = HEADER_LEN + Suite::Ed25519.proof_len();
/// Length of the longest possible envelope of any suite.
pub const MAX_ENVELOPE_LEN: usize = HEADER_LEN + MAX_METADATA_LEN + MAX_PROOF_LEN;
/// Length of a recovery handle.
pub const RECOVERY_HANDLE_LEN: usize = 16;
/// Longest recovery data a site stores for a client (an identity-lock
/// ciphertext is 1137 bytes).
pub const MAX_RECOVERY_DATA_LEN: usize = 2048;
/// Length of the longest possible recovery block.
pub const MAX_RECOVERY_BLOCK_LEN: usize =
    1 + MAX_PUBLIC_KEY_LEN + RECOVERY_HANDLE_LEN + 2 + MAX_RECOVERY_DATA_LEN;
/// Length of the longest possible registration request of any suite.
pub const MAX_REGISTRATION_LEN: usize =
    MAX_ENVELOPE_LEN + MAX_PUBLIC_KEY_LEN + MAX_RECOVERY_BLOCK_LEN;
/// Length of the longest possible rotation request of any suites.
pub const MAX_ROTATION_LEN: usize = 2 * MAX_ENVELOPE_LEN + MAX_PUBLIC_KEY_LEN;
/// Length of the longest possible recovery request of any suites.
pub const MAX_RECOVERY_LEN: usize =
    2 * MAX_ENVELOPE_LEN + MAX_PUBLIC_KEY_LEN + MAX_RECOVERY_BLOCK_LEN;

/// Length of a P-384 public key: a compressed SEC1 point.
pub const P384_PUBLIC_KEY_LEN: usize = 49;
/// Length of a P-384 ECDSA signature: `r || s`, 48 bytes each.
pub const P384_SIGNATURE_LEN: usize = 96;
/// Length of an ML-DSA-44 public key.
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
/// Length of an ML-DSA-44 signature.
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
/// Length of an RSA-2048 modulus, public key and signature.
pub const RSA_2048_LEN: usize = 256;
/// Length of an RSA-3072 modulus, public key and signature.
pub const RSA_3072_LEN: usize = 384;

/// The proof system an envelope uses. The suite is part of the transcript,
/// so a proof made under one suite cannot be presented as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Suite {
    /// Schnorr proof over Curve25519 in the Ed25519 encoding (RFC 8032).
    /// Public key 32 bytes, proof 64 bytes.
    Ed25519 = 0x01,
    /// ECDSA over NIST P-384 with SHA-384 (FIPS 186-5), low-`s` only.
    /// Public key 49 bytes (compressed SEC1), proof 96 bytes (`r || s`).
    EcdsaP384 = 0x02,
    /// ECDSA P-384 and ML-DSA-44 (FIPS 204) over the same transcript; both
    /// must verify. Public key `P-384 key || ML-DSA-44 key`, 1361 bytes;
    /// proof `ECDSA signature || ML-DSA-44 signature`, 2516 bytes.
    P384MlDsa44 = 0x03,
    /// Experimental. RSA-PSS (RFC 8017) with a 2048-bit modulus, SHA-256,
    /// MGF1-SHA-256, a 32-byte salt and `e = 65537`. Public key: the
    /// modulus, 256 bytes; proof 256 bytes.
    Rsa2048 = 0x04,
    /// Experimental. RSA-PSS with a 3072-bit modulus, SHA-384,
    /// MGF1-SHA-384, a 48-byte salt and `e = 65537`. Public key 384 bytes,
    /// proof 384 bytes.
    Rsa3072 = 0x05,
    /// Experimental. RSA-3072 and ML-DSA-44 over the same transcript, both
    /// required: a hybrid with no elliptic curve. Public key 384 + 1312 =
    /// 1696 bytes; proof 384 + 2420 = 2804 bytes.
    Rsa3072MlDsa44 = 0x06,
}

impl Suite {
    /// The suites of the design, which a verifier accepts by default:
    /// Ed25519, ECDSA P-384 and the P-384 + ML-DSA-44 hybrid.
    pub const STABLE: [Self; 3] = [Self::Ed25519, Self::EcdsaP384, Self::P384MlDsa44];

    /// Whether this is one of the experimental RSA suites.
    #[must_use]
    pub const fn is_experimental(self) -> bool {
        matches!(self, Self::Rsa2048 | Self::Rsa3072 | Self::Rsa3072MlDsa44)
    }

    /// Every suite this implementation knows, the experimental RSA suites
    /// last.
    pub const ALL: [Self; 6] = [
        Self::Ed25519,
        Self::EcdsaP384,
        Self::P384MlDsa44,
        Self::Rsa2048,
        Self::Rsa3072,
        Self::Rsa3072MlDsa44,
    ];

    /// Parses the suite byte.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedSuite`] for any unknown value.
    pub fn from_byte(b: u8) -> Result<Self, Error> {
        match b {
            0x01 => Ok(Self::Ed25519),
            0x02 => Ok(Self::EcdsaP384),
            0x03 => Ok(Self::P384MlDsa44),
            0x04 => Ok(Self::Rsa2048),
            0x05 => Ok(Self::Rsa3072),
            0x06 => Ok(Self::Rsa3072MlDsa44),
            other => Err(Error::UnsupportedSuite(other)),
        }
    }

    /// The suite byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    /// Length of this suite's public-key encoding.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::EcdsaP384 => P384_PUBLIC_KEY_LEN,
            Self::P384MlDsa44 => P384_PUBLIC_KEY_LEN + ML_DSA_44_PUBLIC_KEY_LEN,
            Self::Rsa2048 => RSA_2048_LEN,
            Self::Rsa3072 => RSA_3072_LEN,
            Self::Rsa3072MlDsa44 => RSA_3072_LEN + ML_DSA_44_PUBLIC_KEY_LEN,
        }
    }

    /// Length of this suite's proof.
    #[must_use]
    pub const fn proof_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::EcdsaP384 => P384_SIGNATURE_LEN,
            Self::P384MlDsa44 => P384_SIGNATURE_LEN + ML_DSA_44_SIGNATURE_LEN,
            Self::Rsa2048 => RSA_2048_LEN,
            Self::Rsa3072 => RSA_3072_LEN,
            Self::Rsa3072MlDsa44 => RSA_3072_LEN + ML_DSA_44_SIGNATURE_LEN,
        }
    }

    /// A short lowercase name: `ed25519`, `p384`, `p384-mldsa44`, or for
    /// the experimental suites `rsa2048`, `rsa3072`, `rsa3072-mldsa44`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP384 => "p384",
            Self::P384MlDsa44 => "p384-mldsa44",
            Self::Rsa2048 => "rsa2048",
            Self::Rsa3072 => "rsa3072",
            Self::Rsa3072MlDsa44 => "rsa3072-mldsa44",
        }
    }

    /// Parses [`Suite::name`].
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedSuite`] (with value 0) for an unknown name.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|s| s.name() == name)
            .ok_or(Error::UnsupportedSuite(0))
    }
}

/// What a proof is for. The type is part of the transcript, so a proof made
/// for one purpose cannot be used for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofType {
    /// Proves possession of a new key at registration.
    Register = 0x01,
    /// Logs in.
    Authenticate = 0x02,
    /// Authorises one HTTP request; the context is the request digest.
    Request = 0x03,
    /// Authorises replacing this key; the context binds the next key.
    Rotate = 0x04,
    /// Signed by an account's recovery key: replaces the account's key and
    /// recovery key at once; the context binds both.
    Recover = 0x05,
}

impl ProofType {
    /// Parses the type byte.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedType`] for any unknown value.
    pub fn from_byte(b: u8) -> Result<Self, Error> {
        match b {
            0x01 => Ok(Self::Register),
            0x02 => Ok(Self::Authenticate),
            0x03 => Ok(Self::Request),
            0x04 => Ok(Self::Rotate),
            0x05 => Ok(Self::Recover),
            other => Err(Error::UnsupportedType(other)),
        }
    }

    /// The type byte.
    #[must_use]
    pub fn to_byte(self) -> u8 {
        self as u8
    }
}

/// A parsed proof envelope.
///
/// Parsing checks structure and metadata canonicity only; use
/// [`verify`](crate::verify::verify) to check the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub(crate) suite: Suite,
    pub(crate) kind: ProofType,
    pub(crate) key_id: KeyId,
    pub(crate) timestamp_ms: u64,
    pub(crate) nonce: [u8; 16],
    pub(crate) metadata_bytes: Vec<u8>,
    pub(crate) metadata: Metadata,
    pub(crate) proof: Vec<u8>,
}

impl Envelope {
    /// The proof system.
    #[must_use]
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// What the proof is for.
    #[must_use]
    pub fn kind(&self) -> ProofType {
        self.kind
    }

    /// The verifier record this proof claims to belong to.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The client's timestamp in milliseconds since the Unix epoch.
    #[must_use]
    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms
    }

    /// The per-proof random nonce, the replay-cache key together with
    /// [`Envelope::key_id`].
    #[must_use]
    pub fn nonce(&self) -> &[u8; 16] {
        &self.nonce
    }

    /// The decoded metadata.
    #[must_use]
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// The metadata exactly as transmitted.
    #[must_use]
    pub fn metadata_bytes(&self) -> &[u8] {
        &self.metadata_bytes
    }

    /// The proof, [`Suite::proof_len`] bytes.
    #[must_use]
    pub fn proof(&self) -> &[u8] {
        &self.proof
    }

    /// The encoded length in bytes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN + self.metadata_bytes.len() + self.proof.len()
    }

    /// Serialises the envelope.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.suite.to_byte());
        out.push(self.kind.to_byte());
        out.extend_from_slice(&self.key_id.0);
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        // Metadata length is bounded by MAX_METADATA_LEN, which fits in u16.
        let len = u16::try_from(self.metadata_bytes.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.metadata_bytes);
        out.extend_from_slice(&self.proof);
    }

    /// Parses an envelope. The input must contain exactly one envelope.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::TrailingBytes`],
    /// [`Error::UnsupportedSuite`], [`Error::UnsupportedType`],
    /// [`Error::MetadataTooLong`] or [`Error::InvalidMetadata`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (envelope, used) = Self::decode_prefix(bytes)?;
        if used == bytes.len() {
            Ok(envelope)
        } else {
            Err(Error::TrailingBytes)
        }
    }

    /// Parses the envelope at the start of `bytes` and returns it with its
    /// length. The suite and the metadata length fix where it ends.
    fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), Error> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let suite = Suite::from_byte(bytes[0])?;
        let kind = ProofType::from_byte(bytes[1])?;
        let key_id = KeyId(array(&bytes[2..18]));
        let timestamp_ms = u64::from_be_bytes(array(&bytes[18..26]));
        let nonce = array(&bytes[26..42]);
        let metadata_len = usize::from(u16::from_be_bytes(array(&bytes[42..44])));
        if metadata_len > MAX_METADATA_LEN {
            return Err(Error::MetadataTooLong);
        }
        let proof_at = HEADER_LEN + metadata_len;
        let total = proof_at + suite.proof_len();
        if bytes.len() < total {
            return Err(Error::Truncated);
        }
        let metadata_bytes = &bytes[HEADER_LEN..proof_at];
        let metadata = Metadata::decode(metadata_bytes)?;
        let envelope = Self {
            suite,
            kind,
            key_id,
            timestamp_ms,
            nonce,
            metadata_bytes: metadata_bytes.into(),
            metadata,
            proof: bytes[proof_at..total].into(),
        };
        Ok((envelope, total))
    }
}

/// What a site stores so that an account can be recovered: the recovery
/// public key, a handle the client can find it by, and opaque data the
/// site returns on request.
///
/// ```text
/// suite || R || handle (16) || u16(len(data)) || data
/// ```
///
/// The recovery key is held offline (a rescue code) and can replace the
/// account's key at any time; the account's own key can never change it.
/// `data` is empty for a key derived straight from a rescue code, and an
/// identity-lock ciphertext for a root-secret client (see
/// [`recovery`](crate::recovery)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryBlock {
    pub(crate) key: PublicKey,
    pub(crate) handle: [u8; RECOVERY_HANDLE_LEN],
    pub(crate) data: Vec<u8>,
}

impl RecoveryBlock {
    /// A block for the recovery public key `key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRecovery`] if `data` exceeds
    /// [`MAX_RECOVERY_DATA_LEN`].
    pub fn new(
        key: PublicKey,
        handle: [u8; RECOVERY_HANDLE_LEN],
        data: Vec<u8>,
    ) -> Result<Self, Error> {
        if data.len() > MAX_RECOVERY_DATA_LEN {
            return Err(Error::InvalidRecovery);
        }
        Ok(Self { key, handle, data })
    }

    /// The recovery public key.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The handle the client looks the account up by when recovering.
    #[must_use]
    pub fn handle(&self) -> &[u8; RECOVERY_HANDLE_LEN] {
        &self.handle
    }

    /// The opaque data the site returns with the handle.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The encoded length in bytes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        1 + self.key.as_bytes().len() + RECOVERY_HANDLE_LEN + 2 + self.data.len()
    }

    /// Serialises the block.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.key.suite().to_byte());
        out.extend_from_slice(self.key.as_bytes());
        out.extend_from_slice(&self.handle);
        // Bounded by MAX_RECOVERY_DATA_LEN.
        let len = u16::try_from(self.data.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.data);
    }

    /// Parses a block. The input must contain exactly one block.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::TrailingBytes`],
    /// [`Error::UnsupportedSuite`], [`Error::InvalidRecovery`] for oversized
    /// data, and [`Error::InvalidPublicKey`] or [`Error::WeakPublicKey`] for
    /// a bad key.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let suite = Suite::from_byte(*bytes.first().ok_or(Error::Truncated)?)?;
        let key_end = 1 + suite.public_key_len();
        let handle_end = key_end + RECOVERY_HANDLE_LEN;
        if bytes.len() < handle_end + 2 {
            return Err(Error::Truncated);
        }
        let key = PublicKey::from_bytes(suite, &bytes[1..key_end])?;
        let handle = array(&bytes[key_end..handle_end]);
        let len = usize::from(u16::from_be_bytes(array(
            &bytes[handle_end..handle_end + 2],
        )));
        if len > MAX_RECOVERY_DATA_LEN {
            return Err(Error::InvalidRecovery);
        }
        let data = &bytes[handle_end + 2..];
        if data.len() < len {
            return Err(Error::Truncated);
        }
        if data.len() > len {
            return Err(Error::TrailingBytes);
        }
        Ok(Self {
            key,
            handle,
            data: data.into(),
        })
    }
}

/// A registration request: the new public key and a register proof under
/// it, and optionally the account's recovery block, which the register proof
/// then covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub(crate) public_key: PublicKey,
    pub(crate) envelope: Envelope,
    pub(crate) recovery: Option<RecoveryBlock>,
}

impl Registration {
    /// The public key being registered.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// The register proof.
    #[must_use]
    pub fn envelope(&self) -> &Envelope {
        &self.envelope
    }

    /// The account's recovery block, if the client sent one.
    #[must_use]
    pub fn recovery(&self) -> Option<&RecoveryBlock> {
        self.recovery.as_ref()
    }

    /// Serialises as `envelope || public_key [|| recovery block]`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let key = self.public_key.as_bytes();
        let mut out = Vec::with_capacity(
            self.envelope.encoded_len()
                + key.len()
                + self.recovery.as_ref().map_or(0, RecoveryBlock::encoded_len),
        );
        self.envelope.encode_into(&mut out);
        out.extend_from_slice(key);
        if let Some(block) = &self.recovery {
            block.encode_into(&mut out);
        }
        out
    }

    /// Parses a registration request.
    ///
    /// # Errors
    ///
    /// Any [`Envelope::decode`] error, [`Error::UnexpectedType`] if the
    /// envelope is not of type register, [`Error::Truncated`] if the key is
    /// shorter than the suite's key length, [`Error::InvalidPublicKey`] or
    /// [`Error::WeakPublicKey`] for a bad key, and any
    /// [`RecoveryBlock::decode`] error for the bytes after the key.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (envelope, used) = Envelope::decode_prefix(bytes)?;
        if envelope.kind != ProofType::Register {
            return Err(Error::UnexpectedType);
        }
        let want = envelope.suite.public_key_len();
        let key = bytes.get(used..used + want).ok_or(Error::Truncated)?;
        let public_key = PublicKey::from_bytes(envelope.suite, key)?;
        let rest = &bytes[used + want..];
        let recovery = if rest.is_empty() {
            None
        } else {
            Some(RecoveryBlock::decode(rest)?)
        };
        Ok(Self {
            public_key,
            envelope,
            recovery,
        })
    }
}

/// A rotation request: the current key authorises the next key, and the
/// next key proves possession, bound to the current key's proof.
///
/// The current key's envelope carries the context
/// [`rotate_context`](crate::transcript::rotate_context)`(X_next, epoch_next)`
/// and the next key's envelope carries
/// [`rotate_accept_context`](crate::transcript::rotate_accept_context)`(current
/// key_id, current nonce)`. Neither context is transmitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationRequest {
    pub(crate) current: Envelope,
    pub(crate) next: Envelope,
    pub(crate) next_public_key: PublicKey,
}

impl RotationRequest {
    /// The current key's rotate proof.
    #[must_use]
    pub fn current(&self) -> &Envelope {
        &self.current
    }

    /// The next key's rotate proof.
    #[must_use]
    pub fn next(&self) -> &Envelope {
        &self.next
    }

    /// The key the record moves to; possibly of another suite.
    #[must_use]
    pub fn next_public_key(&self) -> &PublicKey {
        &self.next_public_key
    }

    /// Serialises as `current || next || X_next`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let key = self.next_public_key.as_bytes();
        let mut out =
            Vec::with_capacity(self.current.encoded_len() + self.next.encoded_len() + key.len());
        self.current.encode_into(&mut out);
        self.next.encode_into(&mut out);
        out.extend_from_slice(key);
        out
    }

    /// Parses a rotation request.
    ///
    /// # Errors
    ///
    /// Any [`Envelope::decode`] error, [`Error::UnexpectedType`] unless both
    /// envelopes are of type rotate, [`Error::Truncated`] or
    /// [`Error::TrailingBytes`] if the key is not exactly the next suite's
    /// key length, [`Error::InvalidPublicKey`] or [`Error::WeakPublicKey`]
    /// for a bad key, and [`Error::KeyIdMismatch`] if the next envelope's
    /// key identifier is not the next key's.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (current, a) = Envelope::decode_prefix(bytes)?;
        let (next, b) = Envelope::decode_prefix(&bytes[a..])?;
        if current.kind != ProofType::Rotate || next.kind != ProofType::Rotate {
            return Err(Error::UnexpectedType);
        }
        let key = &bytes[a + b..];
        let want = next.suite.public_key_len();
        if key.len() < want {
            return Err(Error::Truncated);
        }
        if key.len() > want {
            return Err(Error::TrailingBytes);
        }
        let next_public_key = PublicKey::from_bytes(next.suite, key)?;
        if next.key_id != next_public_key.key_id() {
            return Err(Error::KeyIdMismatch);
        }
        Ok(Self {
            current,
            next,
            next_public_key,
        })
    }
}

/// A recovery request: the account's recovery key authorises the next key
/// and a new recovery block, and the next key proves possession, bound to
/// the recovery key's proof.
///
/// The recovery key's envelope carries the context
/// [`recover_context`](crate::transcript::recover_context)`(X_next,
/// epoch_next, next recovery block)` and the next key's envelope carries
/// [`recover_accept_context`](crate::transcript::recover_accept_context)`(recovery
/// key_id, recovery nonce)`. Neither context is transmitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRequest {
    pub(crate) recovery: Envelope,
    pub(crate) next: Envelope,
    pub(crate) next_public_key: PublicKey,
    pub(crate) next_recovery: RecoveryBlock,
}

impl RecoveryRequest {
    /// The recovery key's proof; its key identifier finds the account.
    #[must_use]
    pub fn recovery(&self) -> &Envelope {
        &self.recovery
    }

    /// The next key's proof.
    #[must_use]
    pub fn next(&self) -> &Envelope {
        &self.next
    }

    /// The key the account moves to.
    #[must_use]
    pub fn next_public_key(&self) -> &PublicKey {
        &self.next_public_key
    }

    /// The recovery block that replaces the one just used.
    #[must_use]
    pub fn next_recovery(&self) -> &RecoveryBlock {
        &self.next_recovery
    }

    /// Serialises as `recovery || next || X_next || next recovery block`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let key = self.next_public_key.as_bytes();
        let mut out = Vec::with_capacity(
            self.recovery.encoded_len()
                + self.next.encoded_len()
                + key.len()
                + self.next_recovery.encoded_len(),
        );
        self.recovery.encode_into(&mut out);
        self.next.encode_into(&mut out);
        out.extend_from_slice(key);
        self.next_recovery.encode_into(&mut out);
        out
    }

    /// Parses a recovery request.
    ///
    /// # Errors
    ///
    /// Any [`Envelope::decode`] error, [`Error::UnexpectedType`] unless both
    /// envelopes are of type recover, [`Error::Truncated`] if the key is
    /// short, [`Error::InvalidPublicKey`] or [`Error::WeakPublicKey`] for a
    /// bad key, any [`RecoveryBlock::decode`] error, and
    /// [`Error::KeyIdMismatch`] if the next envelope's key identifier is not
    /// the next key's.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (recovery, a) = Envelope::decode_prefix(bytes)?;
        let (next, b) = Envelope::decode_prefix(&bytes[a..])?;
        if recovery.kind != ProofType::Recover || next.kind != ProofType::Recover {
            return Err(Error::UnexpectedType);
        }
        let at = a + b;
        let want = next.suite.public_key_len();
        let key = bytes.get(at..at + want).ok_or(Error::Truncated)?;
        let next_public_key = PublicKey::from_bytes(next.suite, key)?;
        if next.key_id != next_public_key.key_id() {
            return Err(Error::KeyIdMismatch);
        }
        let next_recovery = RecoveryBlock::decode(&bytes[at + want..])?;
        Ok(Self {
            recovery,
            next,
            next_public_key,
            next_recovery,
        })
    }
}

/// Copies a slice whose length the caller has already checked.
fn array<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    out
}
