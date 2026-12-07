//! The verifier pipeline end to end.

use knonos_core::{
    envelope::{ProofType, Suite},
    identity::{PublicKey, RootSecret, RpId, SiteKey},
    metadata::Metadata,
    prove::{ProofInput, prove, register},
    transcript::{body_digest, request_context},
};
use knonos_server::{
    Freshness, MemoryReplayCache, Reason, Rejection, Verifier, challenge::ChallengeKey,
};

const NOW: u64 = 1_764_400_000_000;

fn rp() -> RpId {
    RpId::new("example.com").unwrap()
}

fn verifier() -> Verifier<MemoryReplayCache> {
    Verifier::new(
        rp(),
        MemoryReplayCache::default(),
        ChallengeKey::from_bytes([9; 32]),
    )
}

fn site_key() -> SiteKey {
    site_key_for(Suite::Ed25519)
}

fn site_key_for(suite: Suite) -> SiteKey {
    RootSecret::from_bytes([0x42; 32]).derive_site_key(suite, &rp(), 0)
}

fn proof(key: &SiteKey, kind: ProofType, ts: u64, nonce: u8, md: &Metadata, ctx: &[u8]) -> Vec<u8> {
    let rp_id = rp();
    let input = ProofInput {
        rp_id: &rp_id,
        kind,
        timestamp_ms: ts,
        nonce: [nonce; 16],
        metadata: md,
        context: ctx,
    };
    if kind == ProofType::Register {
        register(key, &input).unwrap().encode()
    } else {
        prove(key, &input).unwrap().encode()
    }
}

async fn found(pk: PublicKey) -> Option<PublicKey> {
    Some(pk)
}

#[tokio::test]
async fn register_then_authenticate_once() {
    let v = verifier();
    let key = site_key();
    let md = Metadata::default();
    let reg = proof(&key, ProofType::Register, NOW, 1, &md, &[]);
    let accepted = v.register(&reg, NOW, Freshness::Timestamp).await.unwrap();
    assert_eq!(&accepted.public_key, key.public_key());
    assert_eq!(
        v.register(&reg, NOW, Freshness::Timestamp)
            .await
            .unwrap_err(),
        Rejection::InvalidProof(Reason::Replay)
    );

    let auth = proof(&key, ProofType::Authenticate, NOW, 2, &md, &[]);
    let pk = key.public_key().clone();
    let ok = v
        .verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW + 5,
            Freshness::Timestamp,
            |id| {
                assert_eq!(id, pk.key_id());
                found(pk.clone())
            },
        )
        .await
        .unwrap();
    assert!(!ok.challenged);
    let again = v
        .verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW + 6,
            Freshness::Timestamp,
            |_| found(pk.clone()),
        )
        .await;
    assert_eq!(again.unwrap_err(), Rejection::InvalidProof(Reason::Replay));
}

#[tokio::test]
async fn clock_skew_is_reported_before_lookup() {
    let v = verifier();
    let key = site_key();
    let auth = proof(
        &key,
        ProofType::Authenticate,
        NOW,
        1,
        &Metadata::default(),
        &[],
    );
    let r = v
        .verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW + 30_001,
            Freshness::Timestamp,
            |_| async { panic!("looked up a key for a stale proof") },
        )
        .await;
    assert_eq!(
        r.unwrap_err(),
        Rejection::ClockSkew {
            server_time_ms: NOW + 30_001
        }
    );
}

#[tokio::test]
async fn unknown_keys_and_wrong_types_are_invalid_proof() {
    let v = verifier();
    let key = site_key();
    let auth = proof(
        &key,
        ProofType::Authenticate,
        NOW,
        1,
        &Metadata::default(),
        &[],
    );
    let r = v
        .verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW,
            Freshness::Timestamp,
            |_| async { None },
        )
        .await;
    assert_eq!(r.unwrap_err(), Rejection::InvalidProof(Reason::UnknownKey));
    let pk = key.public_key().clone();
    let r = v
        .verify(
            &auth,
            ProofType::Request,
            &[0; 32],
            NOW,
            Freshness::Timestamp,
            |_| found(pk.clone()),
        )
        .await;
    assert_eq!(r.unwrap_err(), Rejection::InvalidProof(Reason::WrongType));
    assert!(v.cache().is_empty(), "rejected proofs leave no cache entry");
}

#[tokio::test]
async fn challenge_mode() {
    let v = verifier();
    let key = site_key();
    let pk = key.public_key().clone();
    let challenge = v.issue_challenge(NOW);
    let md = Metadata {
        challenge: Some(challenge.to_vec()),
        ..Metadata::default()
    };
    // A client clock five minutes off still works in challenge mode.
    let auth = proof(&key, ProofType::Authenticate, NOW - 300_000, 1, &md, &[]);
    let ok = v
        .verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW + 1_000,
            Freshness::Challenge,
            |_| found(pk.clone()),
        )
        .await
        .unwrap();
    assert!(ok.challenged);

    // No challenge, an expired one, or a forged one are all refused.
    let plain = proof(
        &key,
        ProofType::Authenticate,
        NOW,
        2,
        &Metadata::default(),
        &[],
    );
    let expired = proof(&key, ProofType::Authenticate, NOW, 3, &md, &[]);
    let forged_md = Metadata {
        challenge: Some({
            let mut c = challenge;
            c[23] ^= 1;
            c.to_vec()
        }),
        ..Metadata::default()
    };
    let forged = proof(&key, ProofType::Authenticate, NOW, 4, &forged_md, &[]);
    for (wire, now) in [(&plain, NOW), (&expired, NOW + 60_000), (&forged, NOW)] {
        let r = v
            .verify(
                wire,
                ProofType::Authenticate,
                &[],
                now,
                Freshness::Challenge,
                |_| found(pk.clone()),
            )
            .await;
        assert_eq!(r.unwrap_err(), Rejection::InvalidProof(Reason::Challenge));
    }
    // A forged challenge is refused in timestamp mode too.
    let r = v
        .verify(
            &forged,
            ProofType::Authenticate,
            &[],
            NOW,
            Freshness::Timestamp,
            |_| found(pk.clone()),
        )
        .await;
    assert_eq!(r.unwrap_err(), Rejection::InvalidProof(Reason::Challenge));
}

#[tokio::test]
async fn request_proofs_bind_the_request() {
    let v = verifier();
    let key = site_key();
    let pk = key.public_key().clone();
    let ctx = request_context("POST", b"/api/transfer", &body_digest(b"{\"amount\":5}")).unwrap();
    let wire = proof(&key, ProofType::Request, NOW, 1, &Metadata::default(), &ctx);
    let other =
        request_context("POST", b"/api/transfer", &body_digest(b"{\"amount\":500}")).unwrap();
    let r = v
        .verify(
            &wire,
            ProofType::Request,
            &other,
            NOW,
            Freshness::Timestamp,
            |_| found(pk.clone()),
        )
        .await;
    assert!(matches!(r, Err(Rejection::InvalidProof(Reason::Proof(_)))));
    assert!(
        v.verify(
            &wire,
            ProofType::Request,
            &ctx,
            NOW,
            Freshness::Timestamp,
            |_| { found(pk.clone()) }
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn no_replay_across_freshness_modes() {
    // Accepted in timestamp mode at NOW, the proof carries a challenge that
    // stays valid for 60 s. Replaying it in challenge mode after the
    // timestamp window (NOW + 45 s) must still fail.
    let v = verifier();
    let key = site_key();
    let pk = key.public_key().clone();
    let md = Metadata {
        challenge: Some(v.issue_challenge(NOW).to_vec()),
        ..Metadata::default()
    };
    let auth = proof(&key, ProofType::Authenticate, NOW, 1, &md, &[]);
    assert!(
        v.verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW,
            Freshness::Timestamp,
            |_| { found(pk.clone()) }
        )
        .await
        .is_ok()
    );
    let r = v
        .verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW + 45_000,
            Freshness::Challenge,
            |_| found(pk.clone()),
        )
        .await;
    assert_eq!(r.unwrap_err(), Rejection::InvalidProof(Reason::Replay));

    // And the other way round: a challenge proof whose timestamp is ahead of
    // its challenge's expiry.
    let md = Metadata {
        challenge: Some(v.issue_challenge(NOW).to_vec()),
        ..Metadata::default()
    };
    let ahead = proof(&key, ProofType::Authenticate, NOW + 30_000, 2, &md, &[]);
    assert!(
        v.verify(
            &ahead,
            ProofType::Authenticate,
            &[],
            NOW + 1,
            Freshness::Challenge,
            |_| { found(pk.clone()) }
        )
        .await
        .is_ok()
    );
    for now in [NOW + 59_000, NOW + 61_000] {
        let r = v
            .verify(
                &ahead,
                ProofType::Authenticate,
                &[],
                now,
                Freshness::Timestamp,
                |_| found(pk.clone()),
            )
            .await;
        assert!(r.is_err(), "replayed in timestamp mode at {now}");
    }
}

#[tokio::test]
async fn unknown_key_costs_a_verification() {
    use knonos_core::verify::{VerifyInput, verify_unknown_key};
    let key = site_key();
    let wire = proof(
        &key,
        ProofType::Authenticate,
        NOW,
        1,
        &Metadata::default(),
        &[],
    );
    let env = knonos_core::envelope::Envelope::decode(&wire).unwrap();
    let rp_id = rp();
    let input = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
    assert_eq!(
        verify_unknown_key(&env, &input),
        knonos_core::Error::InvalidProof
    );
}

#[tokio::test]
async fn far_future_timestamps_do_not_pin_cache_entries() {
    // Challenge mode ignores the timestamp, so a client-chosen timestamp a
    // year ahead must not keep the replay entry (and the key's quota) alive
    // past the challenge's expiry.
    let v = Verifier::new(
        rp(),
        MemoryReplayCache::with_limits(100, 2),
        ChallengeKey::from_bytes([9; 32]),
    );
    let key = site_key();
    let pk = key.public_key().clone();
    let year = 365 * 24 * 3_600_000;
    for n in 0..2 {
        let md = Metadata {
            challenge: Some(v.issue_challenge(NOW).to_vec()),
            ..Metadata::default()
        };
        let wire = proof(&key, ProofType::Authenticate, NOW + year, n, &md, &[]);
        assert!(
            v.verify(
                &wire,
                ProofType::Authenticate,
                &[],
                NOW,
                Freshness::Challenge,
                |_| { found(pk.clone()) }
            )
            .await
            .is_ok()
        );
    }
    // Once the challenges expire, the key's quota is free again.
    let later = NOW + 61_000;
    let auth = proof(
        &key,
        ProofType::Authenticate,
        later,
        9,
        &Metadata::default(),
        &[],
    );
    assert!(
        v.verify(
            &auth,
            ProofType::Authenticate,
            &[],
            later,
            Freshness::Timestamp,
            |_| { found(pk.clone()) }
        )
        .await
        .is_ok()
    );
    assert_eq!(v.cache().len(), 1);
}

#[tokio::test]
async fn every_suite_through_the_pipeline() {
    let v = verifier();
    let md = Metadata::default();
    for suite in Suite::ALL {
        let key = site_key_for(suite);
        let reg = proof(&key, ProofType::Register, NOW, 1, &md, &[]);
        let accepted = v.register(&reg, NOW, Freshness::Timestamp).await.unwrap();
        assert_eq!(accepted.envelope.suite(), suite);
        let stored = accepted.public_key.to_record();

        let auth = proof(&key, ProofType::Authenticate, NOW, 2, &md, &[]);
        let lookup = |_| {
            let pk = PublicKey::from_record(&stored).ok();
            async move { pk }
        };
        v.verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW,
            Freshness::Timestamp,
            lookup,
        )
        .await
        .unwrap();
        assert_eq!(
            v.verify(
                &auth,
                ProofType::Authenticate,
                &[],
                NOW,
                Freshness::Timestamp,
                lookup
            )
            .await
            .unwrap_err(),
            Rejection::InvalidProof(Reason::Replay),
            "{suite:?}"
        );
    }
}

#[tokio::test]
async fn suite_policy_is_enforced() {
    let v = verifier().with_suites(&[Suite::P384MlDsa44]);
    let md = Metadata::default();
    for suite in [Suite::Ed25519, Suite::EcdsaP384] {
        let key = site_key_for(suite);
        let reg = proof(&key, ProofType::Register, NOW, 1, &md, &[]);
        assert_eq!(
            v.register(&reg, NOW, Freshness::Timestamp)
                .await
                .unwrap_err(),
            Rejection::InvalidProof(Reason::Suite(suite))
        );
        let auth = proof(&key, ProofType::Authenticate, NOW, 2, &md, &[]);
        let pk = key.public_key().clone();
        assert_eq!(
            v.verify(
                &auth,
                ProofType::Authenticate,
                &[],
                NOW,
                Freshness::Timestamp,
                |_| { found(pk.clone()) }
            )
            .await
            .unwrap_err(),
            Rejection::InvalidProof(Reason::Suite(suite))
        );
    }
    let key = site_key_for(Suite::P384MlDsa44);
    let reg = proof(&key, ProofType::Register, NOW, 1, &md, &[]);
    v.register(&reg, NOW, Freshness::Timestamp).await.unwrap();
}

/// A record stored under one suite cannot be used with an envelope that
/// claims another, even if the key identifier is forced to match.
#[tokio::test]
async fn stored_suite_must_match_envelope() {
    let v = verifier();
    let md = Metadata::default();
    let ed = site_key_for(Suite::Ed25519);
    let p384 = site_key_for(Suite::EcdsaP384);
    let auth = proof(&p384, ProofType::Authenticate, NOW, 3, &md, &[]);
    let pk = ed.public_key().clone();
    let err = v
        .verify(
            &auth,
            ProofType::Authenticate,
            &[],
            NOW,
            Freshness::Timestamp,
            |_| found(pk.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(
        err,
        Rejection::InvalidProof(Reason::Proof(knonos_core::Error::SuiteMismatch))
    );
}
