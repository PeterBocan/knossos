//! The verifier pipeline, in the order of spec section 6.3.

use core::{fmt, future::Future};

use knossos_core::{
    Error,
    envelope::{
        Envelope, ProofType, RecoveryBlock, RecoveryRequest, Registration, RotationRequest, Suite,
    },
    identity::{KeyId, PublicKey, RpId},
    verify::{
        Verified, VerifyInput, verify, verify_recovery, verify_registration, verify_rotation,
        verify_unknown_key,
    },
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
    /// The metadata `origin` is missing or not one this verifier accepts.
    Origin,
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
    /// For a registration, the recovery block the client enrolled, which the
    /// register proof covered. Store it with the record; see
    /// [`Verifier::recover`]. Enrolment proves nothing about the recovery
    /// key's private half, so the caller MUST refuse a block whose recovery
    /// key, or handle, another account already has.
    pub recovery: Option<RecoveryBlock>,
}

/// A rotation that passed every check, including the replay cache. The
/// caller replaces the record for `current.public_key` with
/// `next.public_key` at `next_epoch`, after checking that no other record
/// already has the next key.
#[derive(Debug, Clone)]
pub struct Rotated {
    /// The current key's proof.
    pub current: Accepted,
    /// The next key's proof; `next.public_key` is the key to store.
    pub next: Accepted,
    /// The record's new generation: the stored epoch plus one.
    pub next_epoch: u32,
}

impl Rotated {
    /// The value for the `Knossos-Key-Id` response header: lowercase hex of
    /// the next key's identifier.
    #[must_use]
    pub fn key_id_header(&self) -> String {
        hex(&self.next.verified.key_id.0)
    }
}

/// A recovery that passed every check, including the replay cache. The
/// caller replaces the record found by the used recovery key's identifier,
/// at once: its key with `next.public_key`, its epoch with `next_epoch`, and
/// its recovery block with `next_recovery`; it also cancels any pending
/// rotation and ends the record's sessions. It must first check that no
/// other record already has the next key, recovery key or handle.
#[derive(Debug, Clone)]
pub struct Recovered {
    /// The recovery key's proof; `recovery.public_key` is the used key.
    pub recovery: Accepted,
    /// The next key's proof; `next.public_key` is the key to store.
    pub next: Accepted,
    /// The record's new generation: the stored epoch plus one.
    pub next_epoch: u32,
    /// The recovery block that replaces the used one.
    pub next_recovery: RecoveryBlock,
}

impl Recovered {
    /// The value for the `Knossos-Key-Id` response header.
    #[must_use]
    pub fn key_id_header(&self) -> String {
        hex(&self.next.verified.key_id.0)
    }
}

fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(32), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// What [`Verifier::rotate`] needs from the record: its key, its epoch, and
/// its recovery key, which the next key must not be.
#[derive(Debug, Clone)]
pub struct RotationRecord {
    /// The record's current key.
    pub key: PublicKey,
    /// The record's epoch.
    pub epoch: u32,
    /// The record's recovery key, if it has one.
    pub recovery_key: Option<PublicKey>,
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
    origins: Vec<String>,
}

impl<C: ReplayCache> Verifier<C> {
    /// A verifier with the default 30-second window and 60-second
    /// challenges, accepting the suites of [`Suite::STABLE`] (the
    /// experimental RSA suites only through [`Verifier::with_suites`]), and
    /// accepting proofs only from the origin `https://<rp_id>`.
    pub fn new(rp_id: RpId, cache: C, challenge_key: ChallengeKey) -> Self {
        let origin = format!("https://{rp_id}");
        Self {
            rp_id,
            cache,
            challenge_key,
            max_skew_ms: knossos_core::DEFAULT_MAX_SKEW_MS,
            challenge_ttl_ms: DEFAULT_CHALLENGE_TTL_MS,
            suites: Suite::STABLE.to_vec(),
            origins: vec![origin],
        }
    }

    /// Accepts proofs only from `origins`, each written as a browser writes
    /// `location.origin`: scheme, host and a port only when it is not the
    /// scheme's default, e.g. `https://example.com` or
    /// `http://localhost:8080`.
    ///
    /// `rp_id` binds only the host name. Checking the signed `origin`
    /// metadata as well binds scheme and port, so a proof made for
    /// `http://example.com`, or for another port of the same host, is not
    /// accepted at `https://example.com` (spec section 6.3, step 2).
    #[must_use]
    pub fn with_origins(mut self, origins: &[&str]) -> Self {
        self.origins = origins.iter().map(|o| (*o).to_owned()).collect();
        self
    }

    /// The origins this verifier accepts.
    pub fn origins(&self) -> &[String] {
        &self.origins
    }

    fn check_origin(&self, env: &Envelope) -> Result<(), Rejection> {
        match &env.metadata().origin {
            Some(o) if self.origins.iter().any(|a| a == o) => Ok(()),
            _ => Err(reject(Reason::Origin)),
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

    /// Checks a registration request (`envelope || X [|| recovery
    /// block]`). The caller stores the record, with the recovery block if
    /// there is one, if it accepts the account; the recovery key's suite
    /// must be one this verifier accepts.
    ///
    /// The caller must still refuse a key that any record holds or awaits
    /// (as its key, a pending rotation's next key, or its recovery key), and
    /// a recovery key or handle that another record already has: the
    /// register proof shows possession of `X` only, not of the recovery key.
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
        if let Some(block) = reg.recovery() {
            self.check_suite(block.key().suite())?;
        }
        self.check_origin(env)?;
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
            recovery: reg.recovery().cloned(),
        })
    }

    /// Checks an authentication or request proof.
    ///
    /// `context` is what the server computed itself: empty for
    /// authentication, the request context for request proofs. `lookup`
    /// returns the stored public key for a key identifier. Rotation proofs
    /// are refused here; use [`Verifier::rotate`], which also checks the
    /// next key's proof of possession.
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
        if env.kind() != kind || matches!(kind, ProofType::Rotate | ProofType::Recover) {
            return Err(reject(Reason::WrongType));
        }
        self.check_suite(env.suite())?;
        self.check_origin(&env)?;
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
            recovery: None,
        })
    }

    /// Checks a rotation request (`current || next || X_next`).
    ///
    /// Every rotation brings a fresh next `key_id`, so per-key replay quotas
    /// do not bound it: rate-limit rotation per account, as for
    /// registration.
    ///
    /// `lookup` returns the stored key, epoch and recovery key for the
    /// current key's identifier; the next key may be neither the current
    /// key nor the recovery key. The suite policy applies to both the current and the
    /// next key, so a record cannot rotate to a suite this verifier refuses.
    /// Rotation is a sensitive action: prefer [`Freshness::Challenge`].
    ///
    /// # Errors
    ///
    /// A [`Rejection`]; see its documentation for what to show the client.
    pub async fn rotate<F, Fut>(
        &self,
        wire: &[u8],
        now_ms: u64,
        freshness: Freshness,
        lookup: F,
    ) -> Result<Rotated, Rejection>
    where
        F: FnOnce(KeyId) -> Fut,
        Fut: Future<Output = Option<RotationRecord>>,
    {
        let req = RotationRequest::decode(wire).map_err(|e| reject(Reason::Malformed(e)))?;
        let (current, next) = (req.current(), req.next());
        self.check_suite(current.suite())?;
        self.check_suite(next.suite())?;
        self.check_origin(current)?;
        self.check_origin(next)?;
        let (max_skew_ms, current_challenged, current_expiry) =
            self.freshness(current, now_ms, freshness)?;
        let (_, next_challenged, next_expiry) = self.freshness(next, now_ms, freshness)?;
        let input = VerifyInput {
            max_skew_ms,
            ..VerifyInput::new(&self.rp_id, ProofType::Rotate, now_ms)
        };
        let Some(RotationRecord {
            key: public_key,
            epoch,
            recovery_key,
        }) = lookup(current.key_id()).await
        else {
            // Hash a context of the same size as a hit would.
            let context = knossos_core::transcript::rotate_context(req.next_public_key(), 1);
            let _ = verify_unknown_key(
                current,
                &VerifyInput {
                    context: &context,
                    ..input
                },
            );
            return Err(reject(Reason::UnknownKey));
        };
        let next_epoch = epoch
            .checked_add(1)
            .ok_or(reject(Reason::Proof(Error::InvalidContext)))?;
        let verified =
            verify_rotation(&req, &public_key, recovery_key.as_ref(), next_epoch, &input)
                .map_err(|e| reject(Reason::Proof(e)))?;
        self.remember(&verified.current, current_expiry, now_ms)
            .await?;
        self.remember(&verified.next, next_expiry, now_ms).await?;
        Ok(Rotated {
            current: Accepted {
                envelope: current.clone(),
                public_key,
                verified: verified.current,
                challenged: current_challenged,
                recovery: None,
            },
            next: Accepted {
                envelope: next.clone(),
                public_key: req.next_public_key().clone(),
                verified: verified.next,
                challenged: next_challenged,
                recovery: None,
            },
            next_epoch,
        })
    }

    /// Checks a recovery request (`recovery || next || X_next || next
    /// recovery block`), signed by an account's recovery key.
    ///
    /// `lookup` returns the stored recovery key and the record's epoch for
    /// the recovery key's identifier. The suite policy applies to all three
    /// keys. A verified recovery takes effect at once and overrides any
    /// pending rotation: the recovery key is held offline, and the account's
    /// own key may be the one that was stolen. Like rotation, every recovery
    /// brings fresh key identifiers, so rate-limit it per account.
    ///
    /// # Errors
    ///
    /// A [`Rejection`]; see its documentation for what to show the client.
    pub async fn recover<F, Fut>(
        &self,
        wire: &[u8],
        now_ms: u64,
        freshness: Freshness,
        lookup: F,
    ) -> Result<Recovered, Rejection>
    where
        F: FnOnce(KeyId) -> Fut,
        Fut: Future<Output = Option<(PublicKey, u32)>>,
    {
        let req = RecoveryRequest::decode(wire).map_err(|e| reject(Reason::Malformed(e)))?;
        let (recovery, next) = (req.recovery(), req.next());
        self.check_suite(recovery.suite())?;
        self.check_suite(next.suite())?;
        self.check_suite(req.next_recovery().key().suite())?;
        self.check_origin(recovery)?;
        self.check_origin(next)?;
        let (max_skew_ms, recovery_challenged, recovery_expiry) =
            self.freshness(recovery, now_ms, freshness)?;
        let (_, next_challenged, next_expiry) = self.freshness(next, now_ms, freshness)?;
        let input = VerifyInput {
            max_skew_ms,
            ..VerifyInput::new(&self.rp_id, ProofType::Recover, now_ms)
        };
        let Some((recovery_key, epoch)) = lookup(recovery.key_id()).await else {
            let context = knossos_core::transcript::recover_context(
                req.next_public_key(),
                1,
                req.next_recovery(),
            );
            let _ = verify_unknown_key(
                recovery,
                &VerifyInput {
                    context: &context,
                    ..input
                },
            );
            return Err(reject(Reason::UnknownKey));
        };
        let next_epoch = epoch
            .checked_add(1)
            .ok_or(reject(Reason::Proof(Error::InvalidContext)))?;
        let verified = verify_recovery(&req, &recovery_key, next_epoch, &input)
            .map_err(|e| reject(Reason::Proof(e)))?;
        self.remember(&verified.recovery, recovery_expiry, now_ms)
            .await?;
        self.remember(&verified.next, next_expiry, now_ms).await?;
        Ok(Recovered {
            recovery: Accepted {
                envelope: recovery.clone(),
                public_key: recovery_key,
                verified: verified.recovery,
                challenged: recovery_challenged,
                recovery: None,
            },
            next: Accepted {
                envelope: next.clone(),
                public_key: req.next_public_key().clone(),
                verified: verified.next,
                challenged: next_challenged,
                recovery: None,
            },
            next_epoch,
            next_recovery: req.next_recovery().clone(),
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
