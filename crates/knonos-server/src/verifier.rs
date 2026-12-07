//! The verifier pipeline, in the order of DESIGN.md section 6.

use core::{fmt, future::Future};

use knonos_core::{
    Error,
    envelope::{Envelope, ProofType, Registration, Suite},
    identity::{KeyId, PublicKey, RpId},
    verify::{Verified, VerifyInput, verify, verify_registration, verify_unknown_key},
};

use crate::{
    challenge::{ChallengeKey, DEFAULT_CHALLENGE_TTL_MS},
    replay::{Insert, ReplayCache},
};

/// How a proof shows it is fresh. This is server policy, fixed per
/// endpoint: never let the client choose it, or a challenge-mode endpoint
/// can be downgraded to timestamp mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// The timestamp must be within the freshness window. A challenge, if
    /// the proof carries one, must also be valid. One round trip.
    Timestamp,
    /// The proof must carry a valid, unexpired challenge; the timestamp is
    /// not checked. Two round trips; for high-value actions and clients
    /// without a reliable clock.
    Challenge,
}

/// Why a proof was rejected. Only [`Rejection::ClockSkew`] may be shown to
/// the client; every other case must produce the same response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// The proof was rejected; the reason is for server logs only.
    InvalidProof(Reason),
    /// The timestamp is outside the window. The client retries once with
    /// its clock offset corrected.
    ClockSkew {
        /// The server's clock, in milliseconds since the Unix epoch.
        server_time_ms: u64,
    },
}

/// The detailed reason behind [`Rejection::InvalidProof`], for logging.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// No envelope, or more than one, was found in the request.
    Carrier(&'static str),
    /// The envelope did not parse.
    Malformed(Error),
    /// The proof type is not the one this endpoint accepts.
    WrongType,
    /// The proof's suite is not one this verifier accepts.
    Suite(Suite),
    /// No record exists for the key identifier.
    UnknownKey,
    /// The proof did not verify.
    Proof(Error),
    /// The challenge was missing, forged or expired.
    Challenge,
    /// The proof was seen before.
    Replay,
    /// The key has too many live replay-cache entries.
    OverQuota,
    /// The replay cache could not answer.
    CacheUnavailable,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProof(r) => write!(f, "invalid proof: {r:?}"),
            Self::ClockSkew { server_time_ms } => {
                write!(f, "clock skew; server time {server_time_ms}")
            }
        }
    }
}

impl std::error::Error for Rejection {}

fn reject(reason: Reason) -> Rejection {
    Rejection::InvalidProof(reason)
}

/// A proof that passed every check, including the replay cache.
#[derive(Debug, Clone)]
pub struct Accepted {
    /// The parsed envelope, including its metadata.
    pub envelope: Envelope,
    /// The key that produced the proof.
    pub public_key: PublicKey,
    /// The verification result.
    pub verified: Verified,
    /// Whether freshness came from a server challenge.
    pub challenged: bool,
}

/// The verifier for one relying party.
#[derive(Debug)]
pub struct Verifier<C> {
    rp_id: RpId,
    cache: C,
    challenge_key: ChallengeKey,
    /// Largest accepted clock difference, in milliseconds.
    pub max_skew_ms: u64,
    /// Lifetime of issued challenges, in milliseconds.
    pub challenge_ttl_ms: u64,
    suites: Vec<Suite>,
}

impl<C: ReplayCache> Verifier<C> {
    /// A verifier with the default 30-second window and 60-second
    /// challenges, accepting every suite.
    pub fn new(rp_id: RpId, cache: C, challenge_key: ChallengeKey) -> Self {
        Self {
            rp_id,
            cache,
            challenge_key,
            max_skew_ms: knonos_core::DEFAULT_MAX_SKEW_MS,
            challenge_ttl_ms: DEFAULT_CHALLENGE_TTL_MS,
            suites: Suite::ALL.to_vec(),
        }
    }

    /// Accepts only `suites`, for registration and for every proof.
    ///
    /// Use this to stop accepting a suite once it is no longer trusted, for
    /// example `&[Suite::P384MlDsa44]` to require post-quantum proofs.
    /// Records of a dropped suite can then no longer authenticate, or
    /// authorise their own rotation, so move them to a kept suite first.
    #[must_use]
    pub fn with_suites(mut self, suites: &[Suite]) -> Self {
        self.suites = suites.to_vec();
        self
    }

    /// The suites this verifier accepts.
    pub fn suites(&self) -> &[Suite] {
        &self.suites
    }

    fn check_suite(&self, suite: Suite) -> Result<(), Rejection> {
        if self.suites.contains(&suite) {
            Ok(())
        } else {
            Err(reject(Reason::Suite(suite)))
        }
    }

    /// The relying party this verifier serves.
    pub fn rp_id(&self) -> &RpId {
        &self.rp_id
    }

    /// The replay cache.
    pub fn cache(&self) -> &C {
        &self.cache
    }

    /// Issues a challenge for challenge mode.
    #[must_use]
    pub fn issue_challenge(&self, now_ms: u64) -> [u8; crate::challenge::CHALLENGE_LEN] {
        self.challenge_key
            .issue(&self.rp_id, now_ms, self.challenge_ttl_ms)
    }

    /// Checks a registration request (`envelope || X`). The caller stores
    /// the record if it accepts the account.
    ///
    /// # Errors
    ///
    /// A [`Rejection`]; see its documentation for what to show the client.
    pub async fn register(
        &self,
        wire: &[u8],
        now_ms: u64,
        freshness: Freshness,
    ) -> Result<Accepted, Rejection> {
        let reg = Registration::decode(wire).map_err(|e| reject(Reason::Malformed(e)))?;
        let env = reg.envelope();
        self.check_suite(env.suite())?;
        let (max_skew_ms, challenged, expiry) = self.freshness(env, now_ms, freshness)?;
        let input = VerifyInput {
            max_skew_ms,
            ..VerifyInput::new(&self.rp_id, ProofType::Register, now_ms)
        };
        let verified = verify_registration(&reg, &input).map_err(|e| reject(Reason::Proof(e)))?;
        self.remember(&verified, expiry, now_ms).await?;
        Ok(Accepted {
            envelope: env.clone(),
            public_key: reg.public_key().clone(),
            verified,
            challenged,
        })
    }

    /// Checks an authentication, request or rotation proof.
    ///
    /// `context` is what the server computed itself: empty for
    /// authentication, the request context for request proofs. `lookup`
    /// returns the stored public key for a key identifier.
    ///
    /// # Errors
    ///
    /// A [`Rejection`]; see its documentation for what to show the client.
    pub async fn verify<F, Fut>(
        &self,
        wire: &[u8],
        kind: ProofType,
        context: &[u8],
        now_ms: u64,
        freshness: Freshness,
        lookup: F,
    ) -> Result<Accepted, Rejection>
    where
        F: FnOnce(KeyId) -> Fut,
        Fut: Future<Output = Option<PublicKey>>,
    {
        // 1. Parse.
        let env = Envelope::decode(wire).map_err(|e| reject(Reason::Malformed(e)))?;
        if env.kind() != kind {
            return Err(reject(Reason::WrongType));
        }
        self.check_suite(env.suite())?;
        // 2. Freshness, before the lookup, so clock_skew replies reveal
        // nothing about which keys exist.
        let (max_skew_ms, challenged, expiry) = self.freshness(&env, now_ms, freshness)?;
        // 3. Look up the record.
        let input = VerifyInput {
            max_skew_ms,
            context,
            ..VerifyInput::new(&self.rp_id, kind, now_ms)
        };
        let Some(public_key) = lookup(env.key_id()).await else {
            // Spend the same time as a real check, so timing does not reveal
            // which keys are registered.
            let _ = verify_unknown_key(&env, &input);
            return Err(reject(Reason::UnknownKey));
        };
        // 4. Verify strictly.
        let verified = verify(&env, &public_key, &input).map_err(|e| reject(Reason::Proof(e)))?;
        // 5. Accept each proof once.
        self.remember(&verified, expiry, now_ms).await?;
        Ok(Accepted {
            envelope: env,
            public_key,
            verified,
            challenged,
        })
    }

    /// Returns the skew to allow, whether a challenge was used, and when the
    /// replay entry may be forgotten.
    fn freshness(
        &self,
        env: &Envelope,
        now_ms: u64,
        freshness: Freshness,
    ) -> Result<(u64, bool, u64), Rejection> {
        let challenge_expiry = match &env.metadata().challenge {
            Some(c) => Some(
                self.challenge_key
                    .check(&self.rp_id, c, now_ms, self.challenge_ttl_ms)
                    .ok_or(reject(Reason::Challenge))?,
            ),
            None => None,
        };
        // How long the replay entry must last. A proof carrying a challenge
        // is re-checked against that challenge in both modes, so it cannot
        // be accepted after the challenge expires: the entry lasts until
        // then, whatever the client-chosen timestamp says. Without a
        // challenge, the proof stops passing the window at timestamp + skew.
        // Either way an entry lives at most max(2 * skew, challenge TTL).
        let timestamp_expiry = env
            .timestamp_ms()
            .saturating_add(self.max_skew_ms)
            .saturating_add(1);
        match (freshness, challenge_expiry) {
            (Freshness::Challenge, None) => Err(reject(Reason::Challenge)),
            (Freshness::Challenge, Some(expiry)) => Ok((u64::MAX, true, expiry)),
            (Freshness::Timestamp, challenge) => {
                if env.timestamp_ms().abs_diff(now_ms) > self.max_skew_ms {
                    return Err(Rejection::ClockSkew {
                        server_time_ms: now_ms,
                    });
                }
                let expiry = challenge.unwrap_or(timestamp_expiry);
                Ok((self.max_skew_ms, challenge.is_some(), expiry))
            }
        }
    }

    async fn remember(
        &self,
        verified: &Verified,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), Rejection> {
        match self
            .cache
            .insert_if_absent(verified.replay_key(), expires_at_ms, now_ms)
            .await
        {
            Ok(Insert::New) => Ok(()),
            Ok(Insert::Seen) => Err(reject(Reason::Replay)),
            Ok(Insert::OverQuota) => Err(reject(Reason::OverQuota)),
            Err(_) => Err(reject(Reason::CacheUnavailable)),
        }
    }
}
