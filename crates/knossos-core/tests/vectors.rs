//! Generates the cross-implementation test vectors in `spec/vectors/v1.json`
//! and checks that the committed file matches.
//!
//! Regenerate after an intentional change with:
//!
//! ```sh
//! KNOSSOS_UPDATE_VECTORS=1 cargo test -p knossos-core --test vectors
//! ```

mod common;

use std::path::PathBuf;

use common::Deterministic;
use knossos_core::envelope::Suite;
use knossos_core::{
    Error,
    envelope::{
        Envelope, ProofType, RecoveryBlock, RecoveryRequest, Registration, RotationRequest,
    },
    identity::{PublicKey, RootSecret, RpId},
    metadata::{Metadata, Platform},
    prove::{ProofInput, prove, recover, register, register_with_recovery, rotate},
    recovery::RescueCode,
    transcript::{self, TranscriptFields, body_digest, request_context, rotate_context},
    verify::{VerifyInput, verify, verify_recovery, verify_registration, verify_rotation},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const TS: u64 = 1_764_400_000_000;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/v1.json")
}

fn code(e: Error) -> &'static str {
    match e {
        Error::Truncated => "truncated",
        Error::TrailingBytes => "trailing_bytes",
        Error::UnsupportedSuite(_) => "unsupported_suite",
        Error::UnsupportedType(_) => "unsupported_type",
        Error::UnexpectedType => "unexpected_type",
        Error::MetadataTooLong => "metadata_too_long",
        Error::InvalidMetadata(_) => "invalid_metadata",
        Error::ContextTooLong => "context_too_long",
        Error::InvalidRpId => "invalid_rp_id",
        Error::InvalidAccountLabel => "invalid_account_label",
        Error::InvalidPublicKey => "invalid_public_key",
        Error::WeakPublicKey => "weak_public_key",
        Error::KeyIdMismatch => "key_id_mismatch",
        Error::SuiteMismatch => "suite_mismatch",
        Error::ClockSkew => "clock_skew",
        Error::InvalidProof => "invalid_proof",
        Error::Signer => "signer",
        Error::Randomness => "randomness",
        _ => "other",
    }
}

fn kind_name(k: ProofType) -> &'static str {
    match k {
        ProofType::Register => "register",
        ProofType::Authenticate => "authenticate",
        ProofType::Request => "request",
        ProofType::Rotate => "rotate",
        ProofType::Recover => "recover",
    }
}

fn metadata_json(md: &Metadata) -> Value {
    let mut o = serde_json::Map::new();
    if let Some(v) = &md.origin {
        o.insert("origin".into(), json!(v));
    }
    if let Some(v) = md.platform {
        o.insert("platform".into(), json!(v.as_str()));
    }
    if let Some(v) = &md.device_id {
        o.insert("device_id".into(), json!(hex::encode(v)));
    }
    if let Some(v) = &md.client_version {
        o.insert("client_version".into(), json!(v));
    }
    if let Some(v) = &md.challenge {
        o.insert("challenge".into(), json!(hex::encode(v)));
    }
    if let Some(v) = &md.channel_binding {
        o.insert("channel_binding".into(), json!(hex::encode(v)));
    }
    if let Some(v) = &md.site_token {
        o.insert("site_token".into(), json!(hex::encode(v)));
    }
    if !md.ext.is_empty() {
        o.insert("ext".into(), json!(md.ext));
    }
    Value::Object(o)
}

fn rich_metadata() -> Metadata {
    let mut md = Metadata {
        origin: Some("https://app.example.com".into()),
        platform: Some(Platform::Web),
        device_id: Some(*b"0123456789abcdef"),
        client_version: Some("knossos-web/0.1.0".into()),
        site_token: Some(b"invite-7f3a".to_vec()),
        ..Metadata::default()
    };
    md.ext.insert("tenant".into(), "acme".into());
    md.ext.insert("region".into(), "eu".into());
    md
}

struct Case {
    description: &'static str,
    root: [u8; 32],
    rp_id: &'static str,
    epoch: u32,
    kind: ProofType,
    nonce: [u8; 16],
    metadata: Metadata,
    context: Vec<u8>,
}

fn root(n: u8) -> [u8; 32] {
    core::array::from_fn(|i| n.wrapping_add(i as u8))
}

/// The same cases for every suite. Each rotates to the hybrid suite, as a
/// record moving to a stronger suite would.
fn valid_cases(suite: Suite) -> Vec<Case> {
    let r = root(0x10);
    let rp = RpId::new("example.com").unwrap();
    let _ = suite;
    let next = RootSecret::from_bytes(r).derive_site_key(Suite::P384MlDsa44, &rp, 1);
    vec![
        Case {
            description: "register, no metadata",
            root: r,
            rp_id: "example.com",
            epoch: 0,
            kind: ProofType::Register,
            nonce: [0x01; 16],
            metadata: Metadata::default(),
            context: vec![],
        },
        Case {
            description: "authenticate, no metadata",
            root: r,
            rp_id: "example.com",
            epoch: 0,
            kind: ProofType::Authenticate,
            nonce: [0x02; 16],
            metadata: Metadata::default(),
            context: vec![],
        },
        Case {
            description: "authenticate, with metadata",
            root: r,
            rp_id: "example.com",
            epoch: 0,
            kind: ProofType::Authenticate,
            nonce: [0x03; 16],
            metadata: rich_metadata(),
            context: vec![],
        },
        Case {
            description: "request proof for POST /v1/payments?dry_run=1",
            root: r,
            rp_id: "example.com",
            epoch: 0,
            kind: ProofType::Request,
            nonce: [0x04; 16],
            metadata: Metadata {
                platform: Some(Platform::Service),
                ..Metadata::default()
            },
            context: request_context(
                "POST",
                b"/v1/payments?dry_run=1",
                &body_digest(br#"{"amount":10}"#),
            )
            .unwrap()
            .to_vec(),
        },
        Case {
            description: "rotate from epoch 0 to a P-384 + ML-DSA-44 key at epoch 1, challenge mode",
            root: r,
            rp_id: "example.com",
            epoch: 0,
            kind: ProofType::Rotate,
            nonce: [0x05; 16],
            metadata: Metadata {
                challenge: Some(vec![0xcc; 32]),
                ..Metadata::default()
            },
            context: rotate_context(next.public_key(), 1),
        },
        Case {
            description: "authenticate to a different site with the same root",
            root: r,
            rp_id: "login.example.org",
            epoch: 0,
            kind: ProofType::Authenticate,
            nonce: [0x06; 16],
            metadata: Metadata::default(),
            context: vec![],
        },
    ]
}

fn generate() -> Value {
    // Key derivation.
    let mut derivation = vec![];
    for (r, rp, epoch) in [
        (root(0x00), "example.com", 0u32),
        (root(0x00), "example.com", 1),
        (root(0x00), "app.example.com", 0),
        (root(0x10), "example.com", 0),
        (root(0x10), "localhost", 0),
        (root(0x10), "xn--bcher-kva.example", 7),
    ] {
        let rs = RootSecret::from_bytes(r);
        let rp_id = RpId::new(rp).unwrap();
        for suite in common::suites() {
            let key = rs.derive_site_key(suite, &rp_id, epoch);
            derivation.push(json!({
                "suite": suite.name(),
                "root": hex::encode(r),
                "rp_id": rp,
                "epoch": epoch,
                "site_seed": hex::encode(rs.derive_site_seed(suite, &rp_id, epoch)),
                "public_key": hex::encode(key.public_key().as_bytes()),
                "key_id": hex::encode(key.key_id().0),
            }));
        }
    }

    // Labelled accounts and persona tags.
    let mut accounts = vec![];
    for (r, rp, label, epoch) in [
        (root(0x10), "example.com", "work", 0u32),
        (root(0x10), "example.com", "home", 0),
        (root(0x10), "example.com", "work", 1),
        (root(0x10), "login.example.org", "work", 0),
    ] {
        let rs = RootSecret::from_bytes(r);
        let rp_id = RpId::new(rp).unwrap();
        let account = knossos_core::identity::AccountLabel::new(label).unwrap();
        for suite in common::suites() {
            let key = rs.derive_account_key(suite, &rp_id, &account, epoch);
            accounts.push(json!({
                "suite": suite.name(),
                "root": hex::encode(r),
                "rp_id": rp,
                "account": label,
                "epoch": epoch,
                "site_seed": hex::encode(rs.derive_account_seed(suite, &rp_id, &account, epoch)),
                "public_key": hex::encode(key.public_key().as_bytes()),
                "key_id": hex::encode(key.key_id().0),
            }));
        }
    }
    let personas: Vec<Value> = [
        (root(0x10), "example.com"),
        (root(0x10), "login.example.org"),
        (root(0x00), "example.com"),
    ]
    .iter()
    .map(|(r, rp)| {
        let rp_id = RpId::new(rp).unwrap();
        json!({
            "root": hex::encode(r),
            "rp_id": rp,
            "persona": hex::encode(RootSecret::from_bytes(*r).site_persona(&rp_id)),
        })
    })
    .collect();

    // Request digests.
    let mut request_contexts = vec![];
    for (method, target, body) in [
        ("GET", "/", ""),
        ("GET", "/a", ""),
        ("GET", "/a?", ""),
        ("POST", "/v1/payments?dry_run=1", r#"{"amount":10}"#),
        ("DELETE", "/v1/sessions/42", ""),
    ] {
        let ctx =
            request_context(method, target.as_bytes(), &body_digest(body.as_bytes())).unwrap();
        request_contexts.push(json!({
            "method": method,
            "target": target,
            "body_hex": hex::encode(body),
            "context": hex::encode(ctx),
        }));
    }

    // Valid proofs.
    let mut proofs = vec![];
    let mut kept: Vec<(Envelope, PublicKey, RpId, ProofType, Vec<u8>)> = vec![];
    for (suite, c) in common::suites()
        .into_iter()
        .flat_map(|suite| valid_cases(suite).into_iter().map(move |c| (suite, c)))
    {
        let rp_id = RpId::new(c.rp_id).unwrap();
        let signer =
            Deterministic(RootSecret::from_bytes(c.root).derive_site_key(suite, &rp_id, c.epoch));
        let input = ProofInput {
            rp_id: &rp_id,
            kind: c.kind,
            timestamp_ms: TS,
            nonce: c.nonce,
            metadata: &c.metadata,
            context: &c.context,
        };
        let env = prove(&signer, &input).unwrap();
        let metadata_bytes = c.metadata.encode().unwrap();
        let m = transcript::build(&TranscriptFields {
            suite: env.suite(),
            kind: c.kind,
            rp_id: &rp_id,
            public_key: signer.0.public_key(),
            timestamp_ms: TS,
            nonce: &c.nonce,
            metadata: &metadata_bytes,
            context: &c.context,
        })
        .unwrap();
        let vi = VerifyInput::new(&rp_id, c.kind, TS).with_context(&c.context);
        let mut entry = json!({
            "suite": suite.name(),
            "description": c.description,
            "root": hex::encode(c.root),
            "rp_id": c.rp_id,
            "epoch": c.epoch,
            "public_key": hex::encode(signer.0.public_key().as_bytes()),
            "kind": kind_name(c.kind),
            "timestamp_ms": TS,
            "nonce": hex::encode(c.nonce),
            "metadata": metadata_json(&c.metadata),
            "metadata_hex": hex::encode(&metadata_bytes),
            "context_hex": hex::encode(&c.context),
            "transcript_hex": hex::encode(&m),
            "envelope_hex": hex::encode(env.encode()),
        });
        if c.kind == ProofType::Register {
            let reg = register(&signer, &input).unwrap();
            let _ =
                verify_registration(&Registration::decode(&reg.encode()).unwrap(), &vi).unwrap();
            entry["registration_hex"] = json!(hex::encode(reg.encode()));
        }
        let _ = verify(
            &Envelope::decode(&env.encode()).unwrap(),
            signer.0.public_key(),
            &vi,
        )
        .unwrap();
        proofs.push(entry);
        kept.push((
            env,
            signer.0.public_key().clone(),
            rp_id.clone(),
            c.kind,
            c.context.clone(),
        ));
    }

    // Invalid proofs, each derived from a valid one. kept[2], kept[8] and
    // kept[14] are "authenticate, with metadata" in each suite.
    let (auth, pk, rp_id, _, _) = kept[2].clone();
    let (p384_auth, p384_pk, _, _, _) = kept[8].clone();
    let (hybrid_auth, hybrid_pk, _, _, _) = kept[14].clone();
    assert_eq!(p384_auth.suite(), Suite::EcdsaP384);
    assert_eq!(hybrid_auth.suite(), Suite::P384MlDsa44);
    let auth_wire = auth.encode();
    let mut invalid = vec![];
    let mut push = |description: &str,
                    wire: Vec<u8>,
                    rp: &str,
                    kind: ProofType,
                    now: u64,
                    (suite, pk): (Suite, &[u8]),
                    expect: &str| {
        let rp_id = RpId::new(rp).unwrap();
        let vi = VerifyInput::new(&rp_id, kind, now);
        let outcome = PublicKey::from_bytes(suite, pk)
            .and_then(|pk| Envelope::decode(&wire).and_then(|e| verify(&e, &pk, &vi)));
        let got = outcome.err().map_or("ok", code);
        assert_eq!(got, expect, "{description}");
        invalid.push(json!({
            "description": description,
            "rp_id": rp,
            "kind": kind_name(kind),
            "now_ms": now,
            "max_skew_ms": knossos_core::DEFAULT_MAX_SKEW_MS,
            "public_key_suite": suite.name(),
            "public_key": hex::encode(pk),
            "context_hex": "",
            "envelope_hex": hex::encode(&wire),
            "expect": expect,
        }));
    };
    let pkb = (Suite::Ed25519, pk.as_bytes());
    let rp = rp_id.as_str();
    push(
        "verifier's rp_id differs",
        auth_wire.clone(),
        "example.net",
        ProofType::Authenticate,
        TS,
        pkb,
        "invalid_proof",
    );
    push(
        "timestamp 30001 ms in the past",
        auth_wire.clone(),
        rp,
        ProofType::Authenticate,
        TS + 30_001,
        pkb,
        "clock_skew",
    );
    push(
        "timestamp 30001 ms in the future",
        auth_wire.clone(),
        rp,
        ProofType::Authenticate,
        TS - 30_001,
        pkb,
        "clock_skew",
    );
    push(
        "timestamp exactly at the window edge",
        auth_wire.clone(),
        rp,
        ProofType::Authenticate,
        TS + 30_000,
        pkb,
        "ok",
    );
    push(
        "endpoint expects a request proof",
        auth_wire.clone(),
        rp,
        ProofType::Request,
        TS,
        pkb,
        "unexpected_type",
    );
    {
        let mut md = auth.metadata().clone();
        md.origin = Some("https://evil.example".into());
        let new_md = md.encode().unwrap();
        let mut w = auth_wire[..42].to_vec();
        w.extend_from_slice(&(new_md.len() as u16).to_be_bytes());
        w.extend_from_slice(&new_md);
        w.extend_from_slice(auth.proof());
        push(
            "metadata origin replaced, proof kept",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            pkb,
            "invalid_proof",
        );
    }
    {
        let mut w = auth_wire.clone();
        let n = w.len();
        // s + l, where l is the group order.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(w[n - 32 + i]) + u16::from(L[i]) + carry;
            w[n - 32 + i] = v as u8;
            carry = v >> 8;
        }
        push(
            "non-canonical s (s + l)",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            pkb,
            "invalid_proof",
        );
    }
    {
        let mut w = auth_wire.clone();
        w[26] ^= 0x01;
        push(
            "nonce altered",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            pkb,
            "invalid_proof",
        );
    }
    {
        let other = RootSecret::from_bytes(root(0x77)).derive_site_key(Suite::Ed25519, &rp_id, 0);
        push(
            "stored public key belongs to someone else",
            auth_wire.clone(),
            rp,
            ProofType::Authenticate,
            TS,
            (Suite::Ed25519, other.public_key().as_bytes()),
            "key_id_mismatch",
        );
    }
    push(
        "truncated by one byte",
        auth_wire[..auth_wire.len() - 1].to_vec(),
        rp,
        ProofType::Authenticate,
        TS,
        pkb,
        "truncated",
    );
    {
        let mut w = auth_wire.clone();
        w.push(0);
        push(
            "one trailing byte",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            pkb,
            "trailing_bytes",
        );
    }
    {
        let mut w = auth_wire.clone();
        w[0] = 0x7f;
        push(
            "unknown suite 0x7f",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            pkb,
            "unsupported_suite",
        );
    }
    {
        let mut w = auth_wire.clone();
        w[1] = 0x06;
        push(
            "unknown type 0x06",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            pkb,
            "unsupported_type",
        );
    }
    {
        let mut weak = [0u8; 32];
        weak[0] = 1;
        push(
            "stored public key is the identity point",
            auth_wire.clone(),
            rp,
            ProofType::Authenticate,
            TS,
            (Suite::Ed25519, &weak),
            "weak_public_key",
        );
    }
    {
        let mut w = auth_wire.clone();
        w[0] = Suite::EcdsaP384.to_byte();
        push(
            "suite byte changed to P-384, length no longer fits",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            pkb,
            "truncated",
        );
    }

    // P-384 and the hybrid suite.
    let p384_wire = p384_auth.encode();
    let p384_pkb = (Suite::EcdsaP384, p384_pk.as_bytes());
    let hybrid_wire = hybrid_auth.encode();
    let hybrid_pkb = (Suite::P384MlDsa44, hybrid_pk.as_bytes());
    push(
        "P-384: valid",
        p384_wire.clone(),
        rp,
        ProofType::Authenticate,
        TS,
        p384_pkb,
        "ok",
    );
    {
        // s -> n - s: the same signature with high s.
        const N: [u8; 48] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81,
            0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec,
            0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
        ];
        let mut w = p384_wire.clone();
        let n = w.len();
        let mut borrow = 0i16;
        for i in (0..48).rev() {
            let v = i16::from(N[i]) - i16::from(w[n - 48 + i]) - borrow;
            w[n - 48 + i] = v.rem_euclid(256) as u8;
            borrow = i16::from(v < 0);
        }
        push(
            "P-384: high-s twin of a valid signature",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            p384_pkb,
            "invalid_proof",
        );
    }
    {
        let mut w = p384_wire.clone();
        let n = w.len();
        w[n - 96..n - 48].fill(0);
        push(
            "P-384: r = 0",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            p384_pkb,
            "invalid_proof",
        );
    }
    {
        let mut w = p384_wire.clone();
        w[0] = Suite::Ed25519.to_byte();
        w.truncate(w.len() - 32);
        push(
            "P-384 key, envelope relabelled Ed25519",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            p384_pkb,
            "suite_mismatch",
        );
    }
    {
        let mut compressed = p384_pk.as_bytes().to_vec();
        compressed[0] ^= 0x01;
        push(
            "P-384: stored key with the other y parity",
            p384_wire.clone(),
            rp,
            ProofType::Authenticate,
            TS,
            (Suite::EcdsaP384, &compressed),
            "key_id_mismatch",
        );
        let mut uncompressed = vec![0x04];
        uncompressed.extend_from_slice(&[0u8; 96]);
        push(
            "P-384: stored key not in compressed form",
            p384_wire.clone(),
            rp,
            ProofType::Authenticate,
            TS,
            (Suite::EcdsaP384, &uncompressed),
            "invalid_public_key",
        );
    }
    push(
        "P-384 + ML-DSA-44: valid",
        hybrid_wire.clone(),
        rp,
        ProofType::Authenticate,
        TS,
        hybrid_pkb,
        "ok",
    );
    {
        let mut w = hybrid_wire.clone();
        let n = w.len();
        w[n - 1] ^= 0x01;
        push(
            "P-384 + ML-DSA-44: ML-DSA signature altered, ECDSA intact",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            hybrid_pkb,
            "invalid_proof",
        );
    }
    {
        let mut w = hybrid_wire.clone();
        let at = w.len() - 2420 - 1;
        w[at] ^= 0x01;
        push(
            "P-384 + ML-DSA-44: ECDSA signature altered, ML-DSA intact",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            hybrid_pkb,
            "invalid_proof",
        );
    }
    {
        // Strip the ML-DSA half and present the ECDSA half as a P-384 proof
        // under the hybrid key's P-384 component.
        let mut w = hybrid_wire.clone();
        w[0] = Suite::EcdsaP384.to_byte();
        w.truncate(w.len() - 2420);
        let ec_key = &hybrid_pk.as_bytes()[..49];
        let mut ec_id = Sha256::new();
        ec_id.update(b"knossos/v1/key-id");
        ec_id.update(ec_key);
        w[2..18].copy_from_slice(&ec_id.finalize()[..16]);
        push(
            "P-384 + ML-DSA-44: ML-DSA half stripped, ECDSA half as a P-384 proof",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            (Suite::EcdsaP384, ec_key),
            "invalid_proof",
        );
    }

    // The experimental RSA suites: a signature at or above the modulus, a
    // wrong PSS salt length, and a broken ML-DSA half of the RSA hybrid.
    #[cfg(feature = "rsa-keygen")]
    let mut invalid_public_keys = vec![];
    #[cfg(feature = "rsa-keygen")]
    for suite in [Suite::Rsa2048, Suite::Rsa3072, Suite::Rsa3072MlDsa44] {
        let rp_id = RpId::new("example.com").unwrap();
        let key =
            Deterministic(RootSecret::from_bytes(root(0x60)).derive_site_key(suite, &rp_id, 0));
        let md = Metadata::default();
        let input = ProofInput {
            rp_id: &rp_id,
            kind: ProofType::Authenticate,
            timestamp_ms: TS,
            nonce: [0x61; 16],
            metadata: &md,
            context: &[],
        };
        let wire = prove(&key, &input).unwrap().encode();
        let pk = key.0.public_key().as_bytes().to_vec();
        let n_len = if suite == Suite::Rsa2048 { 256 } else { 384 };
        let at = wire.len() - suite.proof_len();
        let mut high = wire.clone();
        high[at..at + n_len].copy_from_slice(&pk[..n_len]);
        push(
            &format!("{}: RSA signature equal to the modulus", suite.name()),
            high,
            "example.com",
            ProofType::Authenticate,
            TS,
            (suite, &pk),
            "invalid_proof",
        );
        if suite == Suite::Rsa3072MlDsa44 {
            let mut broken = wire.clone();
            broken[at + n_len + 7] ^= 1;
            push(
                "rsa3072-mldsa44: valid RSA half, broken ML-DSA half",
                broken,
                "example.com",
                ProofType::Authenticate,
                TS,
                (suite, &pk),
                "invalid_proof",
            );
        } else {
            let t = knossos_core::prove::prepare(key.0.public_key(), &input).unwrap();
            let sig = key
                .0
                .rsa_sign_with_salt_len_for_tests(t.transcript(), 0)
                .unwrap();
            let mut salted = wire.clone();
            salted[at..].copy_from_slice(&sig);
            push(
                &format!(
                    "{}: PSS salt of 0 bytes instead of the hash length",
                    suite.name()
                ),
                salted,
                "example.com",
                ProofType::Authenticate,
                TS,
                (suite, &pk),
                "invalid_proof",
            );
            let mut even = pk.clone();
            *even.last_mut().unwrap() &= 0xfe;
            let mut short = pk.clone();
            short[0] &= 0x7f;
            for (d, k) in [
                ("even modulus", even),
                ("modulus with its top bit clear", short),
            ] {
                assert!(PublicKey::from_bytes(suite, &k).is_err());
                invalid_public_keys.push(json!({
                    "description": format!("{}: {d}", suite.name()),
                    "suite": suite.name(),
                    "public_key": hex::encode(&k),
                }));
            }
        }
    }
    #[cfg(not(feature = "rsa-keygen"))]
    let invalid_public_keys: Vec<Value> = vec![];

    // Rotation requests, moving a record to the hybrid suite.
    let mut rotations = vec![];
    for (from, nonce) in [(Suite::Ed25519, 0x21u8), (Suite::EcdsaP384, 0x22)] {
        let rs = RootSecret::from_bytes(root(0x10));
        let rp_id = RpId::new("example.com").unwrap();
        let current = Deterministic(rs.derive_site_key(from, &rp_id, 0));
        let next = Deterministic(rs.derive_site_key(Suite::P384MlDsa44, &rp_id, 1));
        let md = Metadata {
            challenge: Some(vec![0xcc; 24]),
            ..Metadata::default()
        };
        let input = ProofInput {
            rp_id: &rp_id,
            kind: ProofType::Rotate,
            timestamp_ms: TS,
            nonce: [nonce; 16],
            metadata: &md,
            context: &[],
        };
        let req = rotate(&current, &next, 1, &input).unwrap();
        let wire = req.encode();
        let parsed = RotationRequest::decode(&wire).unwrap();
        let _ = verify_rotation(
            &parsed,
            current.0.public_key(),
            None,
            1,
            &VerifyInput::new(&rp_id, ProofType::Rotate, TS),
        )
        .unwrap();
        rotations.push(json!({
            "description": format!("rotate {} at epoch 0 to p384-mldsa44 at epoch 1", from.name()),
            "root": hex::encode(root(0x10)),
            "rp_id": "example.com",
            "current_suite": from.name(),
            "current_public_key": hex::encode(current.0.public_key().as_bytes()),
            "next_suite": Suite::P384MlDsa44.name(),
            "next_public_key": hex::encode(next.0.public_key().as_bytes()),
            "next_epoch": 1,
            "timestamp_ms": TS,
            "metadata_hex": hex::encode(md.encode().unwrap()),
            "current_context_hex": hex::encode(transcript::rotate_context(next.0.public_key(), 1)),
            "next_context_hex": hex::encode(transcript::rotate_accept_context(
                current.0.key_id(),
                &[nonce; 16]
            )),
            "rotation_hex": hex::encode(&wire),
        }));
    }

    // Recovery: rescue codes, enrolment at registration, and a recovery
    // request, all with one code per account.
    let recovery = {
        let rp_id = RpId::new("example.com").unwrap();
        let old = RescueCode::from_bytes([0x31; 16]);
        let new = RescueCode::from_bytes([0x32; 16]);
        let suite = Suite::P384MlDsa44;
        let block_of = |c: &RescueCode| {
            RecoveryBlock::new(
                c.recovery_key(suite, &rp_id).public_key().clone(),
                c.recovery_handle(&rp_id),
                Vec::new(),
            )
            .unwrap()
        };
        let account =
            Deterministic(RootSecret::from_bytes(root(0x40)).derive_site_key(suite, &rp_id, 0));
        let md = Metadata {
            origin: Some("https://example.com".into()),
            ..Metadata::default()
        };
        let input = |kind, nonce| ProofInput {
            rp_id: &rp_id,
            kind,
            timestamp_ms: TS,
            nonce,
            metadata: &md,
            context: &[],
        };
        let reg = register_with_recovery(
            &account,
            block_of(&old),
            &input(ProofType::Register, [0x41; 16]),
        )
        .unwrap();
        let reg_wire = reg.encode();
        let _ = verify_registration(
            &Registration::decode(&reg_wire).unwrap(),
            &VerifyInput::new(&rp_id, ProofType::Register, TS),
        )
        .unwrap();
        let recovery_key = Deterministic(old.recovery_key(suite, &rp_id));
        let next =
            Deterministic(RootSecret::from_bytes(root(0x50)).derive_site_key(suite, &rp_id, 1));
        let req = recover(
            &recovery_key,
            &next,
            1,
            block_of(&new),
            &input(ProofType::Recover, [0x42; 16]),
        )
        .unwrap();
        let req_wire = req.encode();
        let _ = verify_recovery(
            &RecoveryRequest::decode(&req_wire).unwrap(),
            recovery_key.0.public_key(),
            1,
            &VerifyInput::new(&rp_id, ProofType::Recover, TS),
        )
        .unwrap();
        let mut codes = vec![];
        for c in [&old, &new] {
            codes.push(json!({
                "bytes": hex::encode(c.expose_secret()),
                "code": &*c.encode(),
                "recovery_handle": hex::encode(c.recovery_handle(&rp_id)),
                "recovery_public_key": hex::encode(c.recovery_key(suite, &rp_id).public_key().as_bytes()),
            }));
        }
        #[cfg_attr(not(feature = "identity-lock"), allow(unused_mut))]
        let mut out = json!({
            "rp_id": "example.com",
            "suite": suite.name(),
            "rescue_codes": codes,
            "account_root": hex::encode(root(0x40)),
            "registration_hex": hex::encode(&reg_wire),
            "next_root": hex::encode(root(0x50)),
            "next_epoch": 1,
            "recovery_request_hex": hex::encode(&req_wire),
        });
        #[cfg(feature = "identity-lock")]
        {
            let person = knossos_core::recovery::IdentityCode::from_bytes([0x33; 32]);
            let lock = person.identity_lock();
            let block = lock.enrol(suite, &rp_id, None, &[0x34; 32]);
            assert_eq!(
                person
                    .unlock(suite, &rp_id, None, block.data())
                    .unwrap()
                    .public_key(),
                block.key()
            );
            out["identity_lock"] = json!({
                "code": &*person.encode(),
                "root": hex::encode(person.root().expose_secret()),
                "lock_hex": hex::encode(&*lock.to_bytes()),
                "entropy": hex::encode([0x34; 32]),
                "block_hex": hex::encode(block.encode()),
            });
        }
        out
    };

    // Metadata encodings that must be rejected.
    let invalid_metadata: Vec<Value> = [
        ("empty map; empty metadata is zero bytes", "a0"),
        ("keys out of order", "a202637765620160"),
        ("non-shortest integer", "a1180263776562"),
        ("unknown key 10", "a10a60"),
        (
            "persona of 15 bytes",
            "a1094f000000000000000000000000000000",
        ),
        ("indefinite-length map", "bf0160ff"),
        (
            "ext keys in string order instead of encoded order",
            "a108a262616160616260",
        ),
    ]
    .iter()
    .map(|(d, h)| {
        let bytes = hex::decode(h).unwrap();
        assert!(Metadata::decode(&bytes).is_err(), "{d}");
        json!({ "description": d, "metadata_hex": hex::encode(&bytes) })
    })
    .collect();

    json!({
        "protocol": knossos_core::PROTOCOL_TAG,
        "notes": "Generated by crates/knossos-core/tests/vectors.rs. Signatures are deterministic (Ed25519 per RFC 8032, ECDSA per RFC 6979 with low s, ML-DSA with rnd = 0, and RSA-PSS with salt and blinding drawn from the HMAC-SHA-512 stream keyed by HMAC-SHA-512(site_seed, \"knossos/v1/rsa-pss\" || 0x00 || 0x00 || M)) so envelopes are reproducible; production signers hedge, which changes the signatures but not their validity. Entries of the experimental RSA suites 0x04-0x06 that contain derived keys depend on the reference implementation's prime search (rsa 0.10.0, crypto-primes 0.7.2, crypto-bigint 0.7.12); other implementations need not reproduce them, and should check only that those proofs verify.",
        "derivation": derivation,
        "accounts": accounts,
        "personas": personas,
        "request_contexts": request_contexts,
        "proofs": proofs,
        "invalid_proofs": invalid,
        "rotations": rotations,
        "recovery": recovery,
        "invalid_metadata": invalid_metadata,
        "invalid_public_keys": invalid_public_keys,
    })
}

#[test]
fn vectors_match_committed_file() {
    let generated = serde_json::to_string_pretty(&generate()).unwrap() + "\n";
    let p = path();
    if std::env::var_os("KNOSSOS_UPDATE_VECTORS").is_some() {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &generated).unwrap();
        return;
    }
    let mut committed = std::fs::read_to_string(&p)
        .unwrap_or_else(|_| panic!("{} missing; run with KNOSSOS_UPDATE_VECTORS=1", p.display()));
    if !cfg!(feature = "rsa-keygen") {
        // Without RSA key generation the RSA vectors cannot be generated;
        // compare the rest.
        let mut v: Value = serde_json::from_str(&committed).unwrap();
        drop_rsa(&mut v);
        committed = serde_json::to_string_pretty(&v).unwrap() + "\n";
    }
    if !cfg!(feature = "identity-lock") {
        // Without the feature the identity-lock vectors cannot be generated;
        // compare the rest.
        let mut v: Value = serde_json::from_str(&committed).unwrap();
        if let Some(r) = v.get_mut("recovery").and_then(Value::as_object_mut) {
            r.remove("identity_lock");
        }
        committed = serde_json::to_string_pretty(&v).unwrap() + "\n";
    }
    assert!(
        committed == generated,
        "test vectors changed; review and regenerate with KNOSSOS_UPDATE_VECTORS=1"
    );
}

/// Removes every array element that belongs to an experimental RSA suite.
fn drop_rsa(v: &mut Value) {
    let is_rsa = |e: &Value| {
        ["suite", "public_key_suite", "description"]
            .iter()
            .any(|k| {
                e.get(*k)
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.starts_with("rsa"))
            })
    };
    match v {
        Value::Array(items) => {
            items.retain(|e| !is_rsa(e));
            items.iter_mut().for_each(drop_rsa);
        }
        Value::Object(map) => map.values_mut().for_each(drop_rsa),
        _ => {}
    }
}
