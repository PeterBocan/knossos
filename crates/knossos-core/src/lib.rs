//! Knossos protocol core.
//!
//! This crate implements the cryptographic and encoding layer of the Knossos
//! authentication protocol (see `spec/knossos-v1.md` and the whitepaper in
//! `paper/` at the repository root):
//!
//! - [`identity`]: the root secret, per-site key derivation, public keys and
//!   key identifiers.
//! - [`envelope::Suite`]: the proof systems: Ed25519, ECDSA P-384, and
//!   ECDSA P-384 together with ML-DSA-44 (post-quantum); and, as an
//!   experiment, RSA-PSS with 2048- and 3072-bit moduli and RSA-3072 with
//!   ML-DSA-44.
//! - [`metadata`]: the request metadata map and its deterministic CBOR codec.
//! - [`envelope`]: the fixed-layout proof envelope and the registration
//!   request.
//! - [`transcript`]: the byte string every proof is computed over.
//! - [`signer`]: the [`Signer`] interface and the built-in software signer.
//! - [`prove`] and [`verify`]: producing and checking proofs.
//! - [`recovery`]: rescue codes, recovery keys and the identity lock.
//!
//! The crate is `no_std` (it needs `alloc`), performs no I/O and keeps no
//! state. Clocks, randomness, replay caches and record storage belong to the
//! caller; the `std` and `getrandom` features add convenience functions that
//! use the system clock and random number generator.
//!
//! # Example
//!
//! ```
//! use knossos_core::{
//!     identity::{RootSecret, RpId},
//!     metadata::Metadata,
//!     prove::{ProofInput, register},
//!     verify::{VerifyInput, verify_registration},
//!     envelope::{ProofType, Suite},
//! };
//!
//! let root = RootSecret::from_bytes([7u8; 32]);
//! let rp_id = RpId::new("example.com")?;
//! // P-384 + ML-DSA-44: both signatures must verify.
//! let site_key = root.derive_site_key(Suite::P384MlDsa44, &rp_id, 0);
//!
//! let metadata = Metadata::default();
//! let registration = register(
//!     &site_key,
//!     &ProofInput {
//!         rp_id: &rp_id,
//!         kind: ProofType::Register,
//!         timestamp_ms: 1_700_000_000_000,
//!         nonce: [1u8; 16],
//!         metadata: &metadata,
//!         context: &[],
//!     },
//! )?;
//!
//! // The server side.
//! let wire = registration.encode();
//! let received = knossos_core::envelope::Registration::decode(&wire)?;
//! let verified = verify_registration(
//!     &received,
//!     &VerifyInput::new(&rp_id, ProofType::Register, 1_700_000_000_000),
//! )?;
//! // Next: atomically insert verified.replay_key() into the replay cache.
//! let _ = verified.replay_key();
//! # Ok::<(), knossos_core::Error>(())
//! ```

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod cbor;
pub mod envelope;
mod error;
pub mod identity;
pub mod metadata;
pub mod prove;
pub mod recovery;
mod rsa_suite;
pub mod signer;
pub mod transcript;
pub mod verify;

pub use error::Error;
pub use signer::Signer;

/// Protocol version tag used as the prefix of every domain-separation string.
pub const PROTOCOL_TAG: &str = "knossos/v1";

/// Default freshness window: a proof's timestamp may differ from the
/// verifier's clock by at most this many milliseconds.
pub const DEFAULT_MAX_SKEW_MS: u64 = 30_000;

/// Milliseconds since the Unix epoch according to the system clock.
///
/// Returns 0 if the clock is set before 1970.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Fills `buf` from the operating system's random number generator.
#[cfg(feature = "getrandom")]
pub(crate) fn os_random(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::Randomness)
}

/// Writes `bytes` as lowercase hexadecimal.
pub(crate) fn write_hex(f: &mut core::fmt::Formatter<'_>, bytes: &[u8]) -> core::fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}
