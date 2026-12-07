//! End-to-end behaviour of registration, authentication, request proofs and
//! rotation.

mod common;

use common::{Deterministic, NOW, authenticate, input, key, rp};
use knossos_core::envelope::Suite;
use knossos_core::{
    Error, Signer,
    envelope::{Envelope, ProofType, Registration},
    identity::{RootSecret, RpId},
    metadata::{Metadata, Platform},
    prove::{prove, register},
    transcript::{body_digest, request_context, rotate_context},
    verify::{VerifyInput, verify, verify_registration},
};

fn sample_metadata() -> Metadata {
    let mut md = Metadata {
        origin: Some("https://app.example.com".into()),
        platform: Some(Platform::Web),
        device_id: Some([0xab; 16]),
        client_version: Some("knossos-core/0.1.0".into()),
        ..Metadata::default()
    };
    md.ext.insert("tenant".into(), "acme".into());
    md
}

#[test]
fn registration_round_trip() {
    let signer = key();
    let rp_id = rp();
    let md = sample_metadata();
    let reg = register(&signer, &input(&rp_id, ProofType::Register, &md, &[])).unwrap();
    let wire = reg.encode();
    let parsed = Registration::decode(&wire).unwrap();
    assert_eq!(parsed, reg);
    let v =
        verify_registration(&parsed, &VerifyInput::new(&rp_id, ProofType::Register, NOW)).unwrap();
    assert_eq!(v.key_id, signer.public_key().key_id());
    assert_eq!(parsed.envelope().metadata(), &md);
}

#[test]
fn authentication_round_trip_and_size() {
    let signer = key();
    let env = authenticate(&signer, &Metadata::default());
    let wire = env.encode();
    assert_eq!(wire.len(), 108, "empty-metadata envelope is 108 bytes");
    let parsed = Envelope::decode(&wire).unwrap();
    let _ = verify(
        &parsed,
        signer.public_key(),
        &VerifyInput::new(&rp(), ProofType::Authenticate, NOW),
    )
    .unwrap();
}

#[test]
#[cfg(feature = "getrandom")]
fn hedged_proofs_verify_and_differ() {
    let site = RootSecret::from_bytes([0x42; 32]).derive_site_key(Suite::Ed25519, &rp(), 0);
    let a = authenticate(&site, &Metadata::default());
    let b = authenticate(&site, &Metadata::default());
    assert_ne!(a.proof(), b.proof(), "hedged nonces must differ");
    for env in [a, b] {
        let _ = verify(
            &env,
            site.public_key(),
            &VerifyInput::new(&rp(), ProofType::Authenticate, NOW),
        )
        .unwrap();
    }
}

#[test]
fn proof_is_bound_to_rp_id() {
    let signer = key();
    let env = authenticate(&signer, &Metadata::default());
    let other = RpId::new("examp1e.com").unwrap();
    assert_eq!(
        verify(
            &env,
            signer.public_key(),
            &VerifyInput::new(&other, ProofType::Authenticate, NOW)
        ),
        Err(Error::InvalidProof)
    );
}

#[test]
fn proof_is_bound_to_type() {
    let signer = key();
    let env = authenticate(&signer, &Metadata::default());
    assert_eq!(
        verify(
            &env,
            signer.public_key(),
            &VerifyInput::new(&rp(), ProofType::Request, NOW)
        ),
        Err(Error::UnexpectedType)
    );
}

#[test]
fn freshness_window_boundaries() {
    let signer = key();
    let env = authenticate(&signer, &Metadata::default());
    let ok = |now| {
        verify(
            &env,
            signer.public_key(),
            &VerifyInput::new(&rp(), ProofType::Authenticate, now),
        )
        .map(|_| ())
    };
    assert_eq!(ok(NOW + 30_000), Ok(()));
    assert_eq!(ok(NOW - 30_000), Ok(()));
    assert_eq!(ok(NOW + 30_001), Err(Error::ClockSkew));
    assert_eq!(ok(NOW - 30_001), Err(Error::ClockSkew));
}

#[test]
fn wrong_public_key_is_rejected() {
    let signer = key();
    let env = authenticate(&signer, &Metadata::default());
    let other = RootSecret::from_bytes([0x43; 32]).derive_site_key(Suite::Ed25519, &rp(), 0);
    assert_eq!(
        verify(
            &env,
            other.public_key(),
            &VerifyInput::new(&rp(), ProofType::Authenticate, NOW)
        ),
        Err(Error::KeyIdMismatch)
    );
}

#[test]
fn every_single_bit_flip_is_rejected() {
    let signer = key();
    let env = authenticate(&signer, &sample_metadata());
    let wire = env.encode();
    let rp_id = rp();
    let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
    for bit in 0..wire.len() * 8 {
        let mut w = wire.clone();
        w[bit / 8] ^= 1 << (bit % 8);
        let outcome = Envelope::decode(&w).and_then(|e| verify(&e, signer.public_key(), &vi));
        assert!(outcome.is_err(), "flipping bit {bit} was accepted");
    }
}

#[test]
fn request_proof_binds_the_request() {
    let signer = key();
    let rp_id = rp();
    let md = Metadata::default();
    let body = br#"{"amount":10}"#;
    let ctx = request_context("POST", b"/v1/payments", &body_digest(body)).unwrap();
    let env = prove(&signer, &input(&rp_id, ProofType::Request, &md, &ctx)).unwrap();
    let check = |c: &[u8]| {
        verify(
            &env,
            signer.public_key(),
            &VerifyInput::new(&rp_id, ProofType::Request, NOW).with_context(c),
        )
        .map(|_| ())
    };
    assert_eq!(check(&ctx), Ok(()));
    let tampered =
        request_context("POST", b"/v1/payments", &body_digest(br#"{"amount":1000}"#)).unwrap();
    assert_eq!(check(&tampered), Err(Error::InvalidProof));
    let other_method = request_context("PUT", b"/v1/payments", &body_digest(body)).unwrap();
    assert_eq!(check(&other_method), Err(Error::InvalidProof));
}

#[test]
fn request_targets_are_distinct() {
    let d = body_digest(b"");
    let a = request_context("GET", b"/a", &d).unwrap();
    let b = request_context("GET", b"/a?", &d).unwrap();
    let c = request_context("GET", b"/a?b", &d).unwrap();
    assert_ne!(a, b);
    assert_ne!(b, c);
    assert_ne!(a, c);
}

#[test]
fn context_must_suit_the_proof_type() {
    let signer = key();
    let rp_id = rp();
    let md = Metadata::default();
    // A request proof over an empty context would authorise any request.
    assert_eq!(
        prove(&signer, &input(&rp_id, ProofType::Request, &md, &[])).map(|_| ()),
        Err(Error::InvalidContext)
    );
    assert_eq!(
        prove(
            &signer,
            &input(&rp_id, ProofType::Authenticate, &md, &[0; 32])
        )
        .map(|_| ()),
        Err(Error::InvalidContext)
    );
    assert_eq!(
        prove(&signer, &input(&rp_id, ProofType::Rotate, &md, &[0; 32])).map(|_| ()),
        Err(Error::InvalidContext)
    );
    // A verifier that forgets to compute the request context is refused too.
    let ctx = request_context("GET", b"/", &body_digest(b"")).unwrap();
    let env = prove(&signer, &input(&rp_id, ProofType::Request, &md, &ctx)).unwrap();
    assert_eq!(
        verify(
            &env,
            signer.public_key(),
            &VerifyInput::new(&rp_id, ProofType::Request, NOW)
        ),
        Err(Error::InvalidContext)
    );
}

#[test]
fn verified_carries_the_replay_key() {
    let signer = key();
    let env = authenticate(&signer, &Metadata::default());
    let v = verify(
        &env,
        signer.public_key(),
        &VerifyInput::new(&rp(), ProofType::Authenticate, NOW),
    )
    .unwrap();
    assert_eq!(&v.replay_key()[..16], &env.key_id().0);
    assert_eq!(&v.replay_key()[16..], env.nonce());
}

#[test]
fn metadata_debug_redacts_tokens() {
    let md = Metadata {
        site_token: Some(b"secret-invite".to_vec()),
        ..Metadata::default()
    };
    let shown = format!("{md:?}");
    assert!(!shown.contains("115"), "token bytes leaked: {shown}");
    assert!(shown.contains("<13 bytes>"), "{shown}");
}

#[test]
fn rotation_binds_the_next_key() {
    let root = RootSecret::from_bytes([0x42; 32]);
    let rp_id = rp();
    let current = Deterministic(root.derive_site_key(Suite::Ed25519, &rp_id, 0));
    let next = root.derive_site_key(Suite::Ed25519, &rp_id, 1);
    let ctx = rotate_context(next.public_key(), 1);
    let md = Metadata::default();
    let env = prove(&current, &input(&rp_id, ProofType::Rotate, &md, &ctx)).unwrap();
    let vi = VerifyInput::new(&rp_id, ProofType::Rotate, NOW);
    assert!(verify(&env, current.public_key(), &vi.with_context(&ctx)).is_ok());
    let attacker = RootSecret::from_bytes([0x99; 32]).derive_site_key(Suite::Ed25519, &rp_id, 0);
    let swapped = rotate_context(attacker.public_key(), 1);
    assert_eq!(
        verify(&env, current.public_key(), &vi.with_context(&swapped)),
        Err(Error::InvalidProof)
    );
}

#[test]
fn site_keys_are_separated() {
    let root = RootSecret::from_bytes([0x42; 32]);
    let a = root.derive_site_key(Suite::Ed25519, &RpId::new("a.example").unwrap(), 0);
    let b = root.derive_site_key(Suite::Ed25519, &RpId::new("b.example").unwrap(), 0);
    let a1 = root.derive_site_key(Suite::Ed25519, &RpId::new("a.example").unwrap(), 1);
    let again = root.derive_site_key(Suite::Ed25519, &RpId::new("a.example").unwrap(), 0);
    assert_ne!(a.public_key(), b.public_key());
    assert_ne!(a.public_key(), a1.public_key());
    assert_eq!(
        a.public_key(),
        again.public_key(),
        "derivation is deterministic"
    );
}

#[test]
fn registration_rejects_other_types() {
    let signer = key();
    let env = authenticate(&signer, &Metadata::default());
    let mut wire = env.encode();
    wire.extend_from_slice(signer.public_key().as_bytes());
    assert_eq!(Registration::decode(&wire), Err(Error::UnexpectedType));
}

#[test]
fn rp_id_validation() {
    for good in [
        "example.com",
        "a.b-c.d",
        "localhost",
        "xn--bcher-kva.example",
        "127.0.0.1",
    ] {
        assert!(RpId::new(good).is_ok(), "{good}");
    }
    let long_label = "a".repeat(64);
    let at_limit = ["a"; 127].join(".");
    assert!(RpId::new(&at_limit).is_ok(), "253 bytes is allowed");
    let too_long = ["a"; 128].join(".");
    for bad in [
        "",
        "Example.com",
        "example.com.",
        ".example.com",
        "exa mple.com",
        "example.com:443",
        "-a.com",
        "a-.com",
        "a..com",
        "https://example.com",
        long_label.as_str(),
        too_long.as_str(),
    ] {
        assert_eq!(RpId::new(bad), Err(Error::InvalidRpId), "{bad:?}");
    }
}

#[test]
fn external_signer_matches_prove() {
    use knossos_core::prove::prepare;
    let signer = key();
    let rp_id = rp();
    let md = sample_metadata();
    let inp = input(&rp_id, ProofType::Authenticate, &md, &[]);
    let prepared = prepare(signer.public_key(), &inp).unwrap();
    let sig = signer.0.sign_deterministic(prepared.transcript());
    let env = prepared.finish(&sig).unwrap();
    assert_eq!(env, prove(&signer, &inp).unwrap());

    let reg_input = input(&rp_id, ProofType::Register, &md, &[]);
    let prepared = prepare(signer.public_key(), &reg_input).unwrap();
    let sig = signer.0.sign_deterministic(prepared.transcript());
    let reg = prepared.finish_registration(&sig).unwrap();
    assert_eq!(reg, register(&signer, &reg_input).unwrap());
}

#[test]
fn external_signer_output_is_checked() {
    use knossos_core::prove::prepare;
    let signer = key();
    let rp_id = rp();
    let md = Metadata::default();
    let inp = input(&rp_id, ProofType::Authenticate, &md, &[]);
    let prepared = prepare(signer.public_key(), &inp).unwrap();
    let mut sig = signer.0.sign_deterministic(prepared.transcript());
    sig[0] ^= 1;
    assert_eq!(prepared.clone().finish(&sig), Err(Error::InvalidProof));
    let other = RootSecret::from_bytes([0x43; 32]).derive_site_key(Suite::Ed25519, &rp_id, 0);
    let foreign = other.sign_deterministic(prepared.transcript());
    assert_eq!(prepared.clone().finish(&foreign), Err(Error::InvalidProof));
    let good = signer.0.sign_deterministic(prepared.transcript());
    assert_eq!(
        prepared.finish_registration(&good).map(|_| ()),
        Err(Error::UnexpectedType)
    );
}
