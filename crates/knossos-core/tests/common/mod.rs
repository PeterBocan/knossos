//! Helpers shared by the integration tests.
#![allow(dead_code)]

use knossos_core::envelope::Suite;
use knossos_core::{
    Error, Signer,
    envelope::{Envelope, ProofType},
    identity::{PublicKey, RootSecret, RpId, SiteKey},
    metadata::Metadata,
    prove::{ProofInput, prove},
};

pub const NOW: u64 = 1_764_400_000_000;

/// A signer that uses deterministic Ed25519, so tests are reproducible.
pub struct Deterministic(pub SiteKey);

impl Signer for Deterministic {
    fn public_key(&self) -> &PublicKey {
        self.0.public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign_deterministic(message))
    }
}

pub fn rp() -> RpId {
    RpId::new("example.com").unwrap()
}

pub fn key() -> Deterministic {
    Deterministic(RootSecret::from_bytes([0x42; 32]).derive_site_key(Suite::Ed25519, &rp(), 0))
}

pub fn input<'a>(
    rp_id: &'a RpId,
    kind: ProofType,
    metadata: &'a Metadata,
    context: &'a [u8],
) -> ProofInput<'a> {
    ProofInput {
        rp_id,
        kind,
        timestamp_ms: NOW,
        nonce: [0x11; 16],
        metadata,
        context,
    }
}

pub fn authenticate(signer: &impl Signer, metadata: &Metadata) -> Envelope {
    let rp_id = rp();
    prove(
        signer,
        &input(&rp_id, ProofType::Authenticate, metadata, &[]),
    )
    .unwrap()
}

/// The suites whose keys this build can derive: RSA needs `rsa-keygen`.
pub fn suites() -> Vec<Suite> {
    Suite::ALL
        .into_iter()
        .filter(|s| cfg!(feature = "rsa-keygen") || !s.name().starts_with("rsa"))
        .collect()
}
