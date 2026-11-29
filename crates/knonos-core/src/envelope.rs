//! The proof envelope and the registration request.
//!
//! ```text
//! offset  size  field
//!      0     1  suite          0x01 = Ed25519-compatible Schnorr
//!      1     1  type           0x01 register, 0x02 authenticate,
//!                              0x03 request proof, 0x04 rotate
//!      2    16  key_id
//!     18     8  timestamp      milliseconds since the Unix epoch, big-endian
//!     26    16  nonce
//!     42     2  metadata_len   0 to 1024, big-endian
//!     44     n  metadata       deterministic CBOR
//!   44+n    64  proof          R (32) || s (32)
//! ```
//!
//! A registration request is the 32-byte public key followed by an envelope
//! of type register.

use alloc::vec::Vec;

use crate::{
    Error,
    identity::{KeyId, PublicKey},
    metadata::{MAX_METADATA_LEN, Metadata},
};

/// Length of the fixed fields before the metadata.
pub const HEADER_LEN: usize = 44;
/// Length of the proof.
pub const PROOF_LEN: usize = 64;
/// Length of an envelope with no metadata.
pub const MIN_ENVELOPE_LEN: usize = HEADER_LEN + PROOF_LEN;
/// Length of an envelope with the largest permitted metadata.
pub const MAX_ENVELOPE_LEN: usize = MIN_ENVELOPE_LEN + MAX_METADATA_LEN;

/// The proof system an envelope uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Suite {
    /// Schnorr proof over Curve25519 in the Ed25519 encoding.
    Ed25519 = 0x01,
}

impl Suite {
    /// Parses the suite byte.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedSuite`] for any unknown value.
    pub fn from_byte(b: u8) -> Result<Self, Error> {
        match b {
            0x01 => Ok(Self::Ed25519),
            other => Err(Error::UnsupportedSuite(other)),
        }
    }

    /// The suite byte.
    #[must_use]
    pub fn to_byte(self) -> u8 {
        self as u8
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
    pub(crate) proof: [u8; PROOF_LEN],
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

    /// The 64-byte proof `R || s`.
    #[must_use]
    pub fn proof(&self) -> &[u8; PROOF_LEN] {
        &self.proof
    }

    /// The encoded length in bytes.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        MIN_ENVELOPE_LEN + self.metadata_bytes.len()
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
        if bytes.len() < MIN_ENVELOPE_LEN {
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
        let total = MIN_ENVELOPE_LEN + metadata_len;
        if bytes.len() < total {
            return Err(Error::Truncated);
        }
        if bytes.len() > total {
            return Err(Error::TrailingBytes);
        }
        let metadata_bytes = &bytes[HEADER_LEN..HEADER_LEN + metadata_len];
        let metadata = Metadata::decode(metadata_bytes)?;
        Ok(Self {
            suite,
            kind,
            key_id,
            timestamp_ms,
            nonce,
            metadata_bytes: metadata_bytes.into(),
            metadata,
            proof: array(&bytes[HEADER_LEN + metadata_len..]),
        })
    }
}

/// A registration request: the new public key and a register proof under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub(crate) public_key: PublicKey,
    pub(crate) envelope: Envelope,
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

    /// Serialises as `public_key || envelope`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.envelope.encoded_len());
        out.extend_from_slice(self.public_key.as_bytes());
        self.envelope.encode_into(&mut out);
        out
    }

    /// Parses a registration request.
    ///
    /// # Errors
    ///
    /// Any [`Envelope::decode`] error, [`Error::InvalidPublicKey`] or
    /// [`Error::WeakPublicKey`] for a bad key, and [`Error::UnexpectedType`]
    /// if the envelope is not of type register.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 32 + MIN_ENVELOPE_LEN {
            return Err(Error::Truncated);
        }
        let public_key = PublicKey::from_bytes(&array(&bytes[..32]))?;
        let envelope = Envelope::decode(&bytes[32..])?;
        if envelope.kind != ProofType::Register {
            return Err(Error::UnexpectedType);
        }
        Ok(Self {
            public_key,
            envelope,
        })
    }
}

/// Copies a slice whose length the caller has already checked.
fn array<const N: usize>(slice: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    out
}
