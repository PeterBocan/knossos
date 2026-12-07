//! Stateless server challenges (spec section 6.4, challenge mode).
//!
//! A challenge is `expiry_ms (8 bytes, big-endian) || tag (16 bytes)` where
//! `tag = HMAC-SHA-256(key, "knossos/v1/challenge" || 0x00 ||
//! u16(len(rp_id)) || rp_id || expiry_ms)[..16]`. Issuing stores nothing;
//! the client puts the challenge in the proof's metadata, which the proof
//! signs, so a proof cannot be computed before the challenge was issued.

use hmac::{Hmac, KeyInit, Mac};
use knossos_core::identity::RpId;
use sha2::Sha256;
use zeroize::Zeroize;

/// Length of an encoded challenge.
pub const CHALLENGE_LEN: usize = 24;

/// Domain-separation tag for the challenge MAC.
pub const CHALLENGE_TAG: &[u8] = b"knossos/v1/challenge";

/// Default lifetime of a challenge.
pub const DEFAULT_CHALLENGE_TTL_MS: u64 = 60_000;

/// The server's secret for issuing challenges. Share it between servers
/// behind one load balancer.
pub struct ChallengeKey([u8; 32]);

impl core::fmt::Debug for ChallengeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ChallengeKey(<redacted>)")
    }
}

impl Drop for ChallengeKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ChallengeKey {
    /// A key from 32 secret bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// A fresh random key.
    ///
    /// # Errors
    ///
    /// If the operating system has no randomness available.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k)?;
        Ok(Self(k))
    }

    fn mac(&self, rp_id: &RpId, expiry_ms: u64) -> Hmac<Sha256> {
        let rp = rp_id.as_str().as_bytes();
        let rp_len = u16::try_from(rp.len()).expect("RpId is at most 253 bytes");
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0)
            .expect("HMAC accepts any key length");
        mac.update(CHALLENGE_TAG);
        mac.update(&[0]);
        mac.update(&rp_len.to_be_bytes());
        mac.update(rp);
        mac.update(&expiry_ms.to_be_bytes());
        mac
    }

    /// Issues a challenge valid until `now_ms + ttl_ms`.
    #[must_use]
    pub fn issue(&self, rp_id: &RpId, now_ms: u64, ttl_ms: u64) -> [u8; CHALLENGE_LEN] {
        let expiry = now_ms.saturating_add(ttl_ms);
        let tag = self.mac(rp_id, expiry).finalize().into_bytes();
        let mut out = [0u8; CHALLENGE_LEN];
        out[..8].copy_from_slice(&expiry.to_be_bytes());
        out[8..].copy_from_slice(&tag[..16]);
        out
    }

    /// Checks a challenge and returns its expiry time.
    ///
    /// Rejects challenges that are malformed, forged, for another relying
    /// party, expired, or that expire further ahead than `max_ttl_ms`.
    #[must_use]
    pub fn check(
        &self,
        rp_id: &RpId,
        challenge: &[u8],
        now_ms: u64,
        max_ttl_ms: u64,
    ) -> Option<u64> {
        let challenge: &[u8; CHALLENGE_LEN] = challenge.try_into().ok()?;
        let mut expiry = [0u8; 8];
        expiry.copy_from_slice(&challenge[..8]);
        let expiry = u64::from_be_bytes(expiry);
        if expiry <= now_ms || expiry - now_ms > max_ttl_ms {
            return None;
        }
        self.mac(rp_id, expiry)
            .verify_truncated_left(&challenge[8..])
            .ok()?;
        Some(expiry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp(s: &str) -> RpId {
        RpId::new(s).unwrap()
    }

    #[test]
    fn issued_challenges_check() {
        let k = ChallengeKey::from_bytes([1; 32]);
        let c = k.issue(&rp("example.com"), 1_000, 60_000);
        assert_eq!(k.check(&rp("example.com"), &c, 1_000, 60_000), Some(61_000));
        assert_eq!(
            k.check(&rp("example.com"), &c, 60_999, 60_000),
            Some(61_000)
        );
    }

    #[test]
    fn rejects_bad_challenges() {
        let k = ChallengeKey::from_bytes([1; 32]);
        let r = rp("example.com");
        let c = k.issue(&r, 1_000, 60_000);
        assert_eq!(k.check(&r, &c, 61_000, 60_000), None, "expired");
        assert_eq!(k.check(&rp("other.com"), &c, 1_000, 60_000), None);
        assert_eq!(k.check(&r, &c[..23], 1_000, 60_000), None);
        let other = ChallengeKey::from_bytes([2; 32]);
        assert_eq!(other.check(&r, &c, 1_000, 60_000), None, "other key");
        for i in 0..CHALLENGE_LEN {
            let mut bad = c;
            bad[i] ^= 1;
            assert_eq!(k.check(&r, &bad, 1_000, 60_000), None, "byte {i}");
        }
        let long = k.issue(&r, 1_000, 120_000);
        assert_eq!(k.check(&r, &long, 1_000, 60_000), None, "ttl too long");
    }
}
