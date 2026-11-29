//! Generates the cross-implementation test vectors in `spec/vectors/v1.json`
//! and checks that the committed file matches.
//!
//! Regenerate after an intentional change with:
//!
//! ```sh
//! KNONOS_UPDATE_VECTORS=1 cargo test -p knonos-core --test vectors
//! ```

mod common;

use std::path::PathBuf;

use common::Deterministic;
use knonos_core::{
    Error,
    envelope::{Envelope, ProofType, Registration},
    identity::{PublicKey, RootSecret, RpId},
    metadata::{Metadata, Platform},
    prove::{ProofInput, prove, register},
    transcript::{self, TranscriptFields, body_digest, request_context, rotate_context},
    verify::{VerifyInput, verify, verify_registration},
};
use serde_json::{Value, json};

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
        Error::InvalidPublicKey => "invalid_public_key",
        Error::WeakPublicKey => "weak_public_key",
        Error::KeyIdMismatch => "key_id_mismatch",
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
        client_version: Some("knonos-web/0.1.0".into()),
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

fn valid_cases() -> Vec<Case> {
    let r = root(0x10);
    let rp = RpId::new("example.com").unwrap();
    let next = RootSecret::from_bytes(r).derive_site_key(&rp, 1);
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
            description: "rotate from epoch 0 to epoch 1, challenge mode",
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
        let key = rs.derive_site_key(&rp_id, epoch);
        derivation.push(json!({
            "root": hex::encode(r),
            "rp_id": rp,
            "epoch": epoch,
            "site_seed": hex::encode(rs.derive_site_seed(&rp_id, epoch)),
            "public_key": hex::encode(key.public_key().as_bytes()),
            "key_id": hex::encode(key.key_id().0),
        }));
    }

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
    for c in valid_cases() {
        let rp_id = RpId::new(c.rp_id).unwrap();
        let signer = Deterministic(RootSecret::from_bytes(c.root).derive_site_key(&rp_id, c.epoch));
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

    // Invalid proofs, each derived from a valid one.
    let (auth, pk, rp_id, _, _) = kept[2].clone();
    let auth_wire = auth.encode();
    let mut invalid = vec![];
    let mut push = |description: &str,
                    wire: Vec<u8>,
                    rp: &str,
                    kind: ProofType,
                    now: u64,
                    pk: &[u8; 32],
                    expect: &str| {
        let rp_id = RpId::new(rp).unwrap();
        let vi = VerifyInput::new(&rp_id, kind, now);
        let outcome = PublicKey::from_bytes(pk)
            .and_then(|pk| Envelope::decode(&wire).and_then(|e| verify(&e, &pk, &vi)));
        let got = outcome.err().map_or("ok", code);
        assert_eq!(got, expect, "{description}");
        invalid.push(json!({
            "description": description,
            "rp_id": rp,
            "kind": kind_name(kind),
            "now_ms": now,
            "max_skew_ms": knonos_core::DEFAULT_MAX_SKEW_MS,
            "public_key": hex::encode(pk),
            "context_hex": "",
            "envelope_hex": hex::encode(&wire),
            "expect": expect,
        }));
    };
    let pkb = *pk.as_bytes();
    let rp = rp_id.as_str();
    push(
        "verifier's rp_id differs",
        auth_wire.clone(),
        "example.net",
        ProofType::Authenticate,
        TS,
        &pkb,
        "invalid_proof",
    );
    push(
        "timestamp 30001 ms in the past",
        auth_wire.clone(),
        rp,
        ProofType::Authenticate,
        TS + 30_001,
        &pkb,
        "clock_skew",
    );
    push(
        "timestamp 30001 ms in the future",
        auth_wire.clone(),
        rp,
        ProofType::Authenticate,
        TS - 30_001,
        &pkb,
        "clock_skew",
    );
    push(
        "timestamp exactly at the window edge",
        auth_wire.clone(),
        rp,
        ProofType::Authenticate,
        TS + 30_000,
        &pkb,
        "ok",
    );
    push(
        "endpoint expects a request proof",
        auth_wire.clone(),
        rp,
        ProofType::Request,
        TS,
        &pkb,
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
            &pkb,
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
            &pkb,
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
            &pkb,
            "invalid_proof",
        );
    }
    {
        let other = RootSecret::from_bytes(root(0x77)).derive_site_key(&rp_id, 0);
        push(
            "stored public key belongs to someone else",
            auth_wire.clone(),
            rp,
            ProofType::Authenticate,
            TS,
            other.public_key().as_bytes(),
            "key_id_mismatch",
        );
    }
    push(
        "truncated by one byte",
        auth_wire[..auth_wire.len() - 1].to_vec(),
        rp,
        ProofType::Authenticate,
        TS,
        &pkb,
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
            &pkb,
            "trailing_bytes",
        );
    }
    {
        let mut w = auth_wire.clone();
        w[0] = 0x02;
        push(
            "unknown suite 0x02",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            &pkb,
            "unsupported_suite",
        );
    }
    {
        let mut w = auth_wire.clone();
        w[1] = 0x05;
        push(
            "unknown type 0x05",
            w,
            rp,
            ProofType::Authenticate,
            TS,
            &pkb,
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
            &weak,
            "weak_public_key",
        );
    }

    // Metadata encodings that must be rejected.
    let invalid_metadata: Vec<Value> = [
        ("empty map; empty metadata is zero bytes", "a0"),
        ("keys out of order", "a202637765620160"),
        ("non-shortest integer", "a1180263776562"),
        ("unknown key 9", "a10960"),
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
        "protocol": knonos_core::PROTOCOL_TAG,
        "notes": "Generated by crates/knonos-core/tests/vectors.rs. Signatures use deterministic Ed25519 (RFC 8032) so envelopes are reproducible; production signers hedge the nonce, which changes R and s but not validity.",
        "derivation": derivation,
        "request_contexts": request_contexts,
        "proofs": proofs,
        "invalid_proofs": invalid,
        "invalid_metadata": invalid_metadata,
    })
}

#[test]
fn vectors_match_committed_file() {
    let generated = serde_json::to_string_pretty(&generate()).unwrap() + "\n";
    let p = path();
    if std::env::var_os("KNONOS_UPDATE_VECTORS").is_some() {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&p)
        .unwrap_or_else(|_| panic!("{} missing; run with KNONOS_UPDATE_VECTORS=1", p.display()));
    assert!(
        committed == generated,
        "test vectors changed; review and regenerate with KNONOS_UPDATE_VECTORS=1"
    );
}
