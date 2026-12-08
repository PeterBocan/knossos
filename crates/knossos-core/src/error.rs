use core::fmt;

/// Every way an operation in this crate can fail.
///
/// Verifiers must not reveal which variant occurred to the client: map every
/// variant except [`Error::ClockSkew`] to a single `invalid_proof` response.
/// The variants exist for logging and testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended before a complete structure was read.
    Truncated,
    /// Bytes remained after a complete structure was read.
    TrailingBytes,
    /// The suite byte names a proof system this implementation does not know.
    UnsupportedSuite(u8),
    /// The type byte is not a known proof type.
    UnsupportedType(u8),
    /// The proof type is not the one the verifier expected.
    UnexpectedType,
    /// Encoded metadata exceeds [`metadata::MAX_METADATA_LEN`](crate::metadata::MAX_METADATA_LEN).
    MetadataTooLong,
    /// Metadata is not a canonical encoding of a valid metadata map.
    InvalidMetadata(&'static str),
    /// The transcript context is longer than 65535 bytes.
    ContextTooLong,
    /// The context does not have the form the proof type requires.
    InvalidContext,
    /// The relying-party identifier is not a valid lowercase host name.
    InvalidRpId,
    /// An account label is empty or longer than 64 bytes.
    InvalidAccountLabel,
    /// A recovery block, rescue code or identity-lock value is malformed.
    InvalidRecovery,
    /// The public key is not a canonical encoding of a curve point.
    InvalidPublicKey,
    /// The public key has small order or a torsion component.
    WeakPublicKey,
    /// The envelope's key identifier does not belong to the public key.
    KeyIdMismatch,
    /// The envelope's suite is not the stored key's suite.
    SuiteMismatch,
    /// The proof timestamp is outside the verifier's freshness window.
    ClockSkew,
    /// The proof does not verify.
    InvalidProof,
    /// The signer failed to produce a proof.
    Signer,
    /// The random number generator failed.
    Randomness,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input is truncated"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes"),
            Self::UnsupportedSuite(s) => write!(f, "unsupported suite 0x{s:02x}"),
            Self::UnsupportedType(t) => write!(f, "unsupported proof type 0x{t:02x}"),
            Self::UnexpectedType => f.write_str("unexpected proof type"),
            Self::MetadataTooLong => f.write_str("metadata too long"),
            Self::InvalidMetadata(why) => write!(f, "invalid metadata: {why}"),
            Self::ContextTooLong => f.write_str("context too long"),
            Self::InvalidContext => f.write_str("context does not match proof type"),
            Self::InvalidRpId => f.write_str("invalid relying-party identifier"),
            Self::InvalidAccountLabel => f.write_str("invalid account label"),
            Self::InvalidRecovery => f.write_str("invalid recovery data"),
            Self::InvalidPublicKey => f.write_str("invalid public key encoding"),
            Self::WeakPublicKey => f.write_str("weak public key"),
            Self::KeyIdMismatch => f.write_str("key identifier does not match public key"),
            Self::SuiteMismatch => f.write_str("suite does not match public key"),
            Self::ClockSkew => f.write_str("timestamp outside freshness window"),
            Self::InvalidProof => f.write_str("invalid proof"),
            Self::Signer => f.write_str("signer failed"),
            Self::Randomness => f.write_str("random number generator failed"),
        }
    }
}

impl core::error::Error for Error {}
