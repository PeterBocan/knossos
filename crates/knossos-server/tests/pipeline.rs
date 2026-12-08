//! The verifier pipeline end to end.

use knossos_core::{
    envelope::{ProofType, Suite},
    identity::{PublicKey, RootSecret, RpId, SiteKey},
    metadata::Metadata,
    prove::{ProofInput, prove, register},
    transcript::{body_digest, request_context},
};
use knossos_server::{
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

/// The metadata a browser at https://example.com adds: the origin.
fn with_origin(md: &Metadata) -> Metadata {
    let mut md = md.clone();
    md.origin
        .get_or_insert_with(|| "https://example.com".into());
    md
}

fn proof(key: &SiteKey, kind: ProofType, ts: u64, nonce: u8, md: &Metadata, ctx: &[u8]) -> Vec<u8> {
    let rp_id = rp();
    let md = with_origin(md);
    let input = ProofInput {
        rp_id: &rp_id,
        kind,
        timestamp_ms: ts,
        nonce: [nonce; 16],
        metadata: &md,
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
    use knossos_core::verify::{VerifyInput, verify_unknown_key};
    let key = site_key();
    let wire = proof(
        &key,
        ProofType::Authenticate,
        NOW,
        1,
        &Metadata::default(),
        &[],
    );
    let env = knossos_core::envelope::Envelope::decode(&wire).unwrap();
    let rp_id = rp();
    let input = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
    assert_eq!(
        verify_unknown_key(&env, &input),
        knossos_core::Error::InvalidProof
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
    let v = verifier().with_suites(&Suite::ALL);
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
        Rejection::InvalidProof(Reason::Proof(knossos_core::Error::SuiteMismatch))
    );
}

fn rec(pk: &PublicKey, epoch: u32) -> knossos_server::RotationRecord {
    knossos_server::RotationRecord {
        key: pk.clone(),
        epoch,
        recovery_key: None,
    }
}

fn rotation(current: &SiteKey, next: &SiteKey, next_epoch: u32, md: &Metadata) -> Vec<u8> {
    let rp_id = rp();
    let md = &with_origin(md);
    knossos_core::prove::rotate(
        current,
        next,
        next_epoch,
        &ProofInput {
            rp_id: &rp_id,
            kind: ProofType::Rotate,
            timestamp_ms: NOW,
            nonce: [5; 16],
            metadata: md,
            context: &[],
        },
    )
    .unwrap()
    .encode()
}

#[tokio::test]
async fn rotation_to_the_hybrid_suite() {
    let v = verifier();
    let current = site_key_for(Suite::Ed25519);
    let next = RootSecret::from_bytes([0x42; 32]).derive_site_key(Suite::P384MlDsa44, &rp(), 1);
    let md = Metadata {
        challenge: Some(v.issue_challenge(NOW).to_vec()),
        ..Metadata::default()
    };
    let wire = rotation(&current, &next, 1, &md);
    let pk = current.public_key().clone();
    let record = |id| {
        let found = (id == pk.key_id()).then(|| rec(&pk, 0));
        async move { found }
    };
    let rotated = v
        .rotate(&wire, NOW, Freshness::Challenge, record)
        .await
        .unwrap();
    assert_eq!(&rotated.next.public_key, next.public_key());
    assert_eq!(rotated.next_epoch, 1);
    assert!(rotated.current.challenged && rotated.next.challenged);
    assert_eq!(
        v.rotate(&wire, NOW, Freshness::Challenge, record)
            .await
            .unwrap_err(),
        Rejection::InvalidProof(Reason::Replay)
    );
}

#[tokio::test]
async fn rotation_checks_epoch_key_and_policy() {
    let current = site_key_for(Suite::Ed25519);
    let next = site_key_for(Suite::EcdsaP384);
    let md = Metadata::default();
    let wire = rotation(&current, &next, 1, &md);
    let pk = current.public_key().clone();

    // The stored epoch is 3, so the next must be 4, not 1.
    let v = verifier();
    let err = v
        .rotate(&wire, NOW, Freshness::Timestamp, |_| {
            let r = Some(rec(&pk, 3));
            async move { r }
        })
        .await
        .unwrap_err();
    assert_eq!(
        err,
        Rejection::InvalidProof(Reason::Proof(knossos_core::Error::InvalidProof))
    );

    // Unknown current key.
    let err = v
        .rotate(&wire, NOW, Freshness::Timestamp, |_| async { None })
        .await
        .unwrap_err();
    assert_eq!(err, Rejection::InvalidProof(Reason::UnknownKey));

    // The suite policy applies to the next key too.
    let strict = verifier().with_suites(&[Suite::Ed25519, Suite::P384MlDsa44]);
    let err = strict
        .rotate(&wire, NOW, Freshness::Timestamp, |_| {
            let r = Some(rec(&pk, 0));
            async move { r }
        })
        .await
        .unwrap_err();
    assert_eq!(
        err,
        Rejection::InvalidProof(Reason::Suite(Suite::EcdsaP384))
    );

    // Challenge mode refuses a rotation without challenges.
    let err = verifier()
        .rotate(&wire, NOW, Freshness::Challenge, |_| {
            let r = Some(rec(&pk, 0));
            async move { r }
        })
        .await
        .unwrap_err();
    assert_eq!(err, Rejection::InvalidProof(Reason::Challenge));
}

/// A rotate proof is never accepted through `verify`: that would skip the
/// next key's proof of possession.
#[tokio::test]
async fn rotate_proofs_only_through_rotate() {
    let v = verifier();
    let key = site_key();
    let next = site_key_for(Suite::P384MlDsa44);
    let ctx = knossos_core::transcript::rotate_context(next.public_key(), 1);
    let wire = proof(&key, ProofType::Rotate, NOW, 9, &Metadata::default(), &ctx);
    let pk = key.public_key().clone();
    let err = v
        .verify(
            &wire,
            ProofType::Rotate,
            &ctx,
            NOW,
            Freshness::Timestamp,
            |_| found(pk.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err, Rejection::InvalidProof(Reason::WrongType));
}

/// The signed origin binds scheme and port; rp_id binds only the host.
#[tokio::test]
async fn origin_is_checked() {
    let key = site_key();
    let pk = key.public_key().clone();
    for (origin, accepted) in [
        (Some("https://example.com"), true),
        (Some("http://example.com"), false),
        (Some("https://example.com:8443"), false),
        (None, false),
    ] {
        let v = verifier();
        let rp_id = rp();
        let md = Metadata {
            origin: origin.map(Into::into),
            ..Metadata::default()
        };
        let wire = prove(
            &key,
            &ProofInput {
                rp_id: &rp_id,
                kind: ProofType::Authenticate,
                timestamp_ms: NOW,
                nonce: [7; 16],
                metadata: &md,
                context: &[],
            },
        )
        .unwrap()
        .encode();
        let result = v
            .verify(
                &wire,
                ProofType::Authenticate,
                &[],
                NOW,
                Freshness::Timestamp,
                |_| found(pk.clone()),
            )
            .await;
        if accepted {
            result.unwrap();
        } else {
            assert_eq!(
                result.unwrap_err(),
                Rejection::InvalidProof(Reason::Origin),
                "{origin:?}"
            );
        }
    }
    // A site on a non-default port lists it explicitly.
    let v = verifier().with_origins(&["http://localhost:8080"]);
    assert_eq!(v.origins(), ["http://localhost:8080"]);
}

fn recovery_block(
    code: &knossos_core::recovery::RescueCode,
    suite: Suite,
) -> knossos_core::envelope::RecoveryBlock {
    knossos_core::envelope::RecoveryBlock::new(
        code.recovery_key(suite, &rp()).public_key().clone(),
        code.recovery_handle(&rp()),
        Vec::new(),
    )
    .unwrap()
}

fn registration_with_recovery(
    key: &SiteKey,
    block: knossos_core::envelope::RecoveryBlock,
) -> Vec<u8> {
    let rp_id = rp();
    let md = with_origin(&Metadata::default());
    knossos_core::prove::register_with_recovery(
        key,
        block,
        &ProofInput {
            rp_id: &rp_id,
            kind: ProofType::Register,
            timestamp_ms: NOW,
            nonce: [6; 16],
            metadata: &md,
            context: &[],
        },
    )
    .unwrap()
    .encode()
}

fn recovery_request(
    recovery_key: &SiteKey,
    next: &SiteKey,
    next_epoch: u32,
    block: knossos_core::envelope::RecoveryBlock,
    md: &Metadata,
) -> Vec<u8> {
    let rp_id = rp();
    let md = with_origin(md);
    knossos_core::prove::recover(
        recovery_key,
        next,
        next_epoch,
        block,
        &ProofInput {
            rp_id: &rp_id,
            kind: ProofType::Recover,
            timestamp_ms: NOW,
            nonce: [7; 16],
            metadata: &md,
            context: &[],
        },
    )
    .unwrap()
    .encode()
}

#[tokio::test]
async fn registration_returns_the_recovery_block() {
    use knossos_core::recovery::RescueCode;
    let v = verifier();
    let code = RescueCode::from_bytes([1; 16]);
    let block = recovery_block(&code, Suite::P384MlDsa44);
    let wire = registration_with_recovery(&site_key(), block.clone());
    let accepted = v.register(&wire, NOW, Freshness::Timestamp).await.unwrap();
    assert_eq!(accepted.recovery, Some(block));

    // The recovery key's suite must be accepted too.
    let v = verifier().with_suites(&[Suite::Ed25519, Suite::EcdsaP384]);
    let wire = registration_with_recovery(&site_key(), recovery_block(&code, Suite::P384MlDsa44));
    assert_eq!(
        v.register(&wire, NOW, Freshness::Timestamp)
            .await
            .unwrap_err(),
        Rejection::InvalidProof(Reason::Suite(Suite::P384MlDsa44))
    );
}

#[tokio::test]
async fn recovery_replaces_key_and_recovery_key_at_once() {
    use knossos_core::recovery::RescueCode;
    let v = verifier();
    let old = RescueCode::from_bytes([1; 16]);
    let new = RescueCode::from_bytes([2; 16]);
    let r = old.recovery_key(Suite::P384MlDsa44, &rp());
    let next = RootSecret::from_bytes([0x77; 32]).derive_site_key(Suite::P384MlDsa44, &rp(), 0);
    let wire = recovery_request(
        &r,
        &next,
        3,
        recovery_block(&new, Suite::P384MlDsa44),
        &Metadata::default(),
    );
    let rpk = r.public_key().clone();
    let record = |id| {
        let found = (id == rpk.key_id()).then(|| (rpk.clone(), 2));
        async move { found }
    };
    let recovered = v
        .recover(&wire, NOW, Freshness::Timestamp, record)
        .await
        .unwrap();
    assert_eq!(&recovered.next.public_key, next.public_key());
    assert_eq!(recovered.next_epoch, 3);
    assert_eq!(
        recovered.next_recovery,
        recovery_block(&new, Suite::P384MlDsa44)
    );
    assert_eq!(recovered.key_id_header().len(), 32);
    // Once only.
    assert_eq!(
        v.recover(&wire, NOW, Freshness::Timestamp, record)
            .await
            .unwrap_err(),
        Rejection::InvalidProof(Reason::Replay)
    );
    // An unknown recovery key costs a verification and is refused.
    let v = verifier();
    assert_eq!(
        v.recover(&wire, NOW, Freshness::Timestamp, |_| async { None })
            .await
            .unwrap_err(),
        Rejection::InvalidProof(Reason::UnknownKey)
    );
    // A wrong stored epoch fails the proof.
    let v = verifier();
    let rpk2 = r.public_key().clone();
    assert!(matches!(
        v.recover(&wire, NOW, Freshness::Timestamp, |_| {
            let found = Some((rpk2.clone(), 5));
            async move { found }
        })
        .await
        .unwrap_err(),
        Rejection::InvalidProof(Reason::Proof(_))
    ));
}

#[tokio::test]
async fn recover_proofs_only_through_recover() {
    use knossos_core::recovery::RescueCode;
    let v = verifier();
    let r = RescueCode::from_bytes([1; 16]).recovery_key(Suite::Ed25519, &rp());
    let ctx = knossos_core::transcript::recover_accept_context(
        knossos_core::identity::KeyId([0; 16]),
        &[0; 16],
    );
    let wire = proof(&r, ProofType::Recover, NOW, 1, &Metadata::default(), &ctx);
    let pk = r.public_key().clone();
    assert_eq!(
        v.verify(
            &wire,
            ProofType::Recover,
            &ctx,
            NOW,
            Freshness::Timestamp,
            |_| found(pk.clone())
        )
        .await
        .unwrap_err(),
        Rejection::InvalidProof(Reason::WrongType)
    );
}

#[tokio::test]
async fn rotation_cannot_move_to_the_recovery_key() {
    use knossos_core::recovery::RescueCode;
    let v = verifier();
    let current = site_key_for(Suite::Ed25519);
    let r = RescueCode::from_bytes([1; 16]).recovery_key(Suite::P384MlDsa44, &rp());
    let wire = rotation(&current, &r, 1, &Metadata::default());
    let pk = current.public_key().clone();
    let rpk = r.public_key().clone();
    let err = v
        .rotate(&wire, NOW, Freshness::Timestamp, |_| {
            let rec = Some(knossos_server::RotationRecord {
                key: pk.clone(),
                epoch: 0,
                recovery_key: Some(rpk.clone()),
            });
            async move { rec }
        })
        .await
        .unwrap_err();
    assert_eq!(
        err,
        Rejection::InvalidProof(Reason::Proof(knossos_core::Error::InvalidRecovery))
    );
}

#[tokio::test]
async fn experimental_suites_are_refused_by_default() {
    let v = verifier();
    let md = Metadata::default();
    for suite in Suite::ALL.into_iter().filter(|s| s.is_experimental()) {
        let reg = proof(&site_key_for(suite), ProofType::Register, NOW, 1, &md, &[]);
        assert_eq!(
            v.register(&reg, NOW, Freshness::Timestamp)
                .await
                .unwrap_err(),
            Rejection::InvalidProof(Reason::Suite(suite))
        );
    }
}
