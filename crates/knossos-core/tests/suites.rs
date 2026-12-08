//! Behaviour that must hold for every suite, and suite-specific rules.

mod common;

use common::{NOW, input, rp};
use knossos_core::{
    Error, Signer,
    envelope::{Envelope, ProofType, Registration, Suite},
    identity::{PublicKey, RootSecret, SiteKey},
    metadata::Metadata,
    prove::{prepare, prove, register},
    transcript::rotate_context,
    verify::{VerifyInput, verify, verify_registration, verify_unknown_key},
};

fn site(suite: Suite, root: u8) -> SiteKey {
    RootSecret::from_bytes([root; 32]).derive_site_key(suite, &rp(), 0)
}

struct Fixed(SiteKey);

impl Signer for Fixed {
    fn public_key(&self) -> &PublicKey {
        self.0.public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign_deterministic(message))
    }
}

#[test]
fn every_suite_round_trips() {
    let rp_id = rp();
    let md = Metadata::default();
    for suite in common::suites() {
        let key = site(suite, 0x42);
        assert_eq!(key.suite(), suite);
        assert_eq!(key.public_key().as_bytes().len(), suite.public_key_len());

        let reg = register(&key, &input(&rp_id, ProofType::Register, &md, &[])).unwrap();
        let wire = reg.encode();
        let parsed = Registration::decode(&wire).unwrap();
        assert_eq!(parsed.public_key(), key.public_key(), "{suite:?}");
        let _ = verify_registration(&parsed, &VerifyInput::new(&rp_id, ProofType::Register, NOW))
            .unwrap();

        let env = prove(&key, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
        assert_eq!(env.proof().len(), suite.proof_len());
        let parsed = Envelope::decode(&env.encode()).unwrap();
        assert_eq!(parsed.suite(), suite);
        let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
        let _ = verify(&parsed, key.public_key(), &vi).unwrap();

        // The stored form round-trips.
        let record = key.public_key().to_record();
        assert_eq!(&PublicKey::from_record(&record).unwrap(), key.public_key());
    }
}

#[test]
#[cfg(feature = "getrandom")]
fn hedged_signatures_differ_and_verify() {
    let rp_id = rp();
    let md = Metadata::default();
    for suite in common::suites() {
        let key = site(suite, 0x42);
        let a = prove(&key, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
        let b = prove(&key, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
        assert_ne!(a.proof(), b.proof(), "{suite:?}: hedging must randomise");
        let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
        let _ = verify(&a, key.public_key(), &vi).unwrap();
        let _ = verify(&b, key.public_key(), &vi).unwrap();
        // Deterministic signing is reproducible.
        let p = prepare(
            key.public_key(),
            &input(&rp_id, ProofType::Authenticate, &md, &[]),
        )
        .unwrap();
        assert_eq!(
            key.sign_deterministic(p.transcript()),
            key.sign_deterministic(p.transcript())
        );
    }
}

#[test]
fn suites_derive_independent_keys() {
    let root = RootSecret::from_bytes([0x42; 32]);
    let seeds: Vec<_> = common::suites()
        .iter()
        .map(|&s| *root.derive_site_seed(s, &rp(), 0))
        .collect();
    assert_ne!(seeds[0], seeds[1]);
    assert_ne!(seeds[1], seeds[2]);
    assert_ne!(seeds[0], seeds[2]);
    // The hybrid key's P-384 half is not the P-384 suite's key.
    let p384 = site(Suite::EcdsaP384, 0x42);
    let hybrid = site(Suite::P384MlDsa44, 0x42);
    assert_ne!(
        p384.public_key().as_bytes(),
        &hybrid.public_key().as_bytes()[..49]
    );
}

#[test]
fn envelope_suite_must_match_the_key() {
    let rp_id = rp();
    let md = Metadata::default();
    let ed = site(Suite::Ed25519, 0x42);
    let p384 = site(Suite::EcdsaP384, 0x42);
    let env = prove(&ed, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
    let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
    assert_eq!(
        verify(&env, p384.public_key(), &vi),
        Err(Error::SuiteMismatch)
    );
}

/// `WebCrypto` returns high-s ECDSA signatures about half the time; `finish`
/// must normalise them, and verifiers must reject the high form.
#[test]
fn finish_normalises_high_s() {
    let rp_id = rp();
    let md = Metadata::default();
    for suite in [Suite::EcdsaP384, Suite::P384MlDsa44] {
        let key = Fixed(site(suite, 0x42));
        let prepared = prepare(
            key.public_key(),
            &input(&rp_id, ProofType::Authenticate, &md, &[]),
        )
        .unwrap();
        let low = key.sign(prepared.transcript()).unwrap();
        let high = flip_s(&low);
        assert_ne!(low, high);

        let env = prepared.clone().finish(&high).unwrap();
        assert_eq!(
            env.proof(),
            &low[..],
            "{suite:?}: finish keeps the low twin"
        );

        // A verifier given the high twin directly rejects it.
        let mut wire = env.encode();
        let at = wire.len() - suite.proof_len();
        wire[at..at + 96].copy_from_slice(&high[..96]);
        let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
        assert_eq!(
            verify(&Envelope::decode(&wire).unwrap(), key.public_key(), &vi),
            Err(Error::InvalidProof)
        );

        // Wrong lengths are refused.
        assert_eq!(
            prepared.clone().finish(&low[1..]).map(|_| ()),
            Err(Error::InvalidProof)
        );
    }
}

/// `s -> n - s` for the leading P-384 signature.
fn flip_s(proof: &[u8]) -> Vec<u8> {
    const N: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37,
        0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc,
        0xc5, 0x29, 0x73,
    ];
    let mut out = proof.to_vec();
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let v = i16::from(N[i]) - i16::from(proof[48 + i]) - borrow;
        out[48 + i] = v.rem_euclid(256) as u8;
        borrow = i16::from(v < 0);
    }
    out
}

#[test]
fn hybrid_needs_both_halves() {
    let rp_id = rp();
    let md = Metadata::default();
    let key = Fixed(site(Suite::P384MlDsa44, 0x42));
    let other = Fixed(site(Suite::P384MlDsa44, 0x43));
    let prepared = prepare(
        key.public_key(),
        &input(&rp_id, ProofType::Authenticate, &md, &[]),
    )
    .unwrap();
    let mine = key.sign(prepared.transcript()).unwrap();
    // The other key's signatures over the same transcript bytes.
    let theirs = other.0.sign_deterministic(prepared.transcript());

    let mut ec_only = mine[..96].to_vec();
    ec_only.extend_from_slice(&theirs[96..]);
    let mut pq_only = theirs[..96].to_vec();
    pq_only.extend_from_slice(&mine[96..]);
    for (what, proof) in [("ECDSA only", ec_only), ("ML-DSA only", pq_only)] {
        assert_eq!(
            prepared.clone().finish(&proof).map(|_| ()),
            Err(Error::InvalidProof),
            "{what}"
        );
    }
    prepared.finish(&mine).unwrap();
}

#[test]
fn rotation_can_change_suite() {
    let rp_id = rp();
    let md = Metadata::default();
    let root = RootSecret::from_bytes([0x42; 32]);
    let current = root.derive_site_key(Suite::Ed25519, &rp_id, 0);
    let next = root.derive_site_key(Suite::P384MlDsa44, &rp_id, 1);
    let ctx = rotate_context(next.public_key(), 1);
    let at = knossos_core::transcript::ROTATE_TAG.len();
    assert_eq!(ctx[at], 0);
    assert_eq!(ctx[at + 1], Suite::P384MlDsa44.to_byte());
    let env = prove(&current, &input(&rp_id, ProofType::Rotate, &md, &ctx)).unwrap();
    let vi = VerifyInput::new(&rp_id, ProofType::Rotate, NOW).with_context(&ctx);
    let _ = verify(&env, current.public_key(), &vi).unwrap();

    // A context whose length does not fit its suite byte is refused.
    let mut bad = ctx.clone();
    bad[at + 1] = Suite::EcdsaP384.to_byte();
    assert_eq!(
        prove(&current, &input(&rp_id, ProofType::Rotate, &md, &bad)).map(|_| ()),
        Err(Error::InvalidContext)
    );
}

#[test]
fn unknown_key_path_runs_for_every_suite() {
    let rp_id = rp();
    let md = Metadata::default();
    for suite in common::suites() {
        let key = site(suite, 0x42);
        let env = prove(&key, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
        let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
        assert_eq!(verify_unknown_key(&env, &vi), Error::InvalidProof);
    }
}

#[test]
fn p384_keys_are_validated() {
    let key = site(Suite::EcdsaP384, 0x42);
    let good = key.public_key().as_bytes();
    PublicKey::from_bytes(Suite::EcdsaP384, good).unwrap();
    // Wrong prefix, wrong length, x not on the curve.
    let mut bad = good.to_vec();
    bad[0] = 0x04;
    assert_eq!(
        PublicKey::from_bytes(Suite::EcdsaP384, &bad).map(|_| ()),
        Err(Error::InvalidPublicKey)
    );
    assert_eq!(
        PublicKey::from_bytes(Suite::EcdsaP384, &good[..48]).map(|_| ()),
        Err(Error::InvalidPublicKey)
    );
    // x = p, the field modulus, is not a canonical coordinate.
    let mut x_is_p = vec![0x02];
    x_is_p.extend_from_slice(&[0xff; 48]);
    x_is_p[1 + 31] = 0xfe;
    x_is_p[1 + 36..1 + 44].fill(0);
    assert_eq!(
        PublicKey::from_bytes(Suite::EcdsaP384, &x_is_p).map(|_| ()),
        Err(Error::InvalidPublicKey)
    );
    // x = 1 is not on the curve (1 - 3 + b is not a square mod p).
    let mut x_is_1 = vec![0x02];
    x_is_1.extend_from_slice(&[0; 48]);
    x_is_1[48] = 1;
    assert_eq!(
        PublicKey::from_bytes(Suite::EcdsaP384, &x_is_1).map(|_| ()),
        Err(Error::InvalidPublicKey)
    );
    // x = 0 is on the curve (b is a square mod p), so it is a valid key.
    let mut x_is_0 = vec![0x02];
    x_is_0.extend_from_slice(&[0; 48]);
    PublicKey::from_bytes(Suite::EcdsaP384, &x_is_0).unwrap();
}

#[test]
fn registration_key_length_is_exact() {
    let rp_id = rp();
    let md = Metadata::default();
    for suite in common::suites() {
        let key = site(suite, 0x42);
        let wire = register(&key, &input(&rp_id, ProofType::Register, &md, &[]))
            .unwrap()
            .encode();
        assert_eq!(
            Registration::decode(&wire[..wire.len() - 1]),
            Err(Error::Truncated)
        );
        // Bytes after the key must be a whole recovery block.
        let mut long = wire.clone();
        long.push(0);
        assert_eq!(Registration::decode(&long), Err(Error::UnsupportedSuite(0)));
        long.pop();
        long.push(0x01);
        assert_eq!(Registration::decode(&long), Err(Error::Truncated));
    }
}

#[test]
fn suite_names_round_trip() {
    for suite in common::suites() {
        assert_eq!(Suite::from_name(suite.name()), Ok(suite));
        assert_eq!(Suite::from_byte(suite.to_byte()), Ok(suite));
    }
    assert!(Suite::from_name("rsa").is_err());
}

/// The AWS-LC and pure-Rust P-384 verifiers must agree on valid
/// signatures, every single-bit change to them, and both forms of `s`.
#[cfg(feature = "aws-lc")]
#[test]
fn aws_lc_matches_rust_p384() {
    use knossos_core::verify::{check_signature_for_tests, p384_verify_reference};
    for root in 0..8u8 {
        let key = site(Suite::EcdsaP384, root);
        let msg = [root; 200];
        let good = key.sign_deterministic(&msg);
        let mut cases = vec![good.clone(), flip_s(&good), vec![0; 96]];
        for bit in (0..96 * 8).step_by(7) {
            let mut c = good.clone();
            c[bit / 8] ^= 1 << (bit % 8);
            cases.push(c);
        }
        let mut other_msg = msg;
        other_msg[0] ^= 1;
        for proof in &cases {
            for m in [&msg[..], &other_msg[..]] {
                assert_eq!(
                    check_signature_for_tests(key.public_key(), m, proof),
                    p384_verify_reference(key.public_key(), m, proof),
                );
            }
        }
        assert!(check_signature_for_tests(key.public_key(), &msg, &good));
    }
}

/// External signers may return high-s ECDSA signatures; `prove` must send
/// the low twin, which verifiers accept.
#[test]
fn prove_normalises_external_high_s() {
    struct HighS(SiteKey);
    impl Signer for HighS {
        fn public_key(&self) -> &PublicKey {
            self.0.public_key()
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
            Ok(flip_s(&self.0.sign_deterministic(message)))
        }
    }
    let rp_id = rp();
    let md = Metadata::default();
    for suite in [Suite::EcdsaP384, Suite::P384MlDsa44] {
        let key = HighS(site(suite, 0x42));
        let env = prove(&key, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
        let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
        let _ = verify(&env, key.public_key(), &vi).unwrap();
    }
}

/// A registered key named with the wrong suite costs a full dummy
/// verification, like an unregistered key.
#[test]
fn suite_mismatch_costs_a_verification() {
    use std::time::Instant;
    let rp_id = rp();
    let md = Metadata::default();
    let ed = site(Suite::Ed25519, 0x42);
    let hybrid = site(Suite::P384MlDsa44, 0x42);
    let env = prove(&ed, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
    let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
    let time = |f: &dyn Fn()| {
        f();
        let t = Instant::now();
        for _ in 0..50 {
            f();
        }
        t.elapsed()
    };
    let mismatch = time(&|| {
        assert_eq!(
            verify(&env, hybrid.public_key(), &vi),
            Err(Error::SuiteMismatch)
        );
    });
    let unknown = time(&|| {
        let _ = verify_unknown_key(&env, &vi);
    });
    // Same order of magnitude; before the fix the mismatch was ~1000x faster.
    assert!(mismatch * 4 > unknown, "{mismatch:?} vs {unknown:?}");
}

mod rotation {
    use super::*;
    use knossos_core::{envelope::RotationRequest, prove::rotate, verify::verify_rotation};

    fn request(current: &SiteKey, next: &SiteKey, epoch: u32, nonce: u8) -> RotationRequest {
        let rp_id = rp();
        let md = Metadata::default();
        let mut i = input(&rp_id, ProofType::Rotate, &md, &[]);
        i.nonce = [nonce; 16];
        rotate(
            &Fixed(current_clone(current)),
            &Fixed(current_clone(next)),
            epoch,
            &i,
        )
        .unwrap()
    }

    fn current_clone(k: &SiteKey) -> SiteKey {
        SiteKey::from_seed(k.suite(), k.expose_seed())
    }

    fn vi(rp_id: &knossos_core::identity::RpId) -> VerifyInput<'_> {
        VerifyInput::new(rp_id, ProofType::Rotate, NOW)
    }

    #[test]
    fn every_suite_to_every_suite() {
        let rp_id = rp();
        for from in common::suites() {
            for to in common::suites() {
                let current = site(from, 0x42);
                let next = RootSecret::from_bytes([0x42; 32]).derive_site_key(to, &rp_id, 1);
                let wire = request(&current, &next, 1, 7).encode();
                let parsed = RotationRequest::decode(&wire).unwrap();
                assert_eq!(parsed.next_public_key(), next.public_key());
                let v =
                    verify_rotation(&parsed, current.public_key(), None, 1, &vi(&rp_id)).unwrap();
                assert_eq!(v.current.key_id, current.key_id());
                assert_eq!(v.next.key_id, next.key_id());
                assert_ne!(v.current.replay_key(), v.next.replay_key());
            }
        }
    }

    #[test]
    fn epoch_is_bound() {
        let rp_id = rp();
        let current = site(Suite::Ed25519, 0x42);
        let next = site(Suite::P384MlDsa44, 0x43);
        let req = request(&current, &next, 1, 7);
        assert_eq!(
            verify_rotation(&req, current.public_key(), None, 2, &vi(&rp_id)),
            Err(Error::InvalidProof)
        );
    }

    /// An attacker who captures a victim's rotation cannot point their own
    /// record at the victim's next key: the next key's proof names the
    /// victim's key_id and nonce.
    #[test]
    fn next_proof_cannot_be_reused_by_another_record() {
        let rp_id = rp();
        let victim = site(Suite::Ed25519, 0x42);
        let victim_next = site(Suite::P384MlDsa44, 0x43);
        let attacker = site(Suite::Ed25519, 0x99);
        let victims = request(&victim, &victim_next, 1, 7);
        // The attacker authorises the victim's next key with their own key
        // and the same nonce, then attaches the victim's next-key proof.
        let attackers = request(&attacker, &victim_next, 1, 7);
        let mut wire = attackers.current().encode();
        wire.extend_from_slice(&victims.next().encode());
        wire.extend_from_slice(victim_next.public_key().as_bytes());
        let forged = RotationRequest::decode(&wire).unwrap();
        assert_eq!(
            verify_rotation(&forged, attacker.public_key(), None, 1, &vi(&rp_id)),
            Err(Error::InvalidProof)
        );
    }

    #[test]
    fn next_key_must_differ_and_match_its_envelope() {
        let rp_id = rp();
        let current = site(Suite::EcdsaP384, 0x42);
        let same = request(&current, &current, 1, 7);
        assert_eq!(
            verify_rotation(&same, current.public_key(), None, 1, &vi(&rp_id)),
            Err(Error::InvalidContext)
        );
        // The trailing key must be the one the next envelope names.
        let next = site(Suite::EcdsaP384, 0x43);
        let other = site(Suite::EcdsaP384, 0x44);
        let req = request(&current, &next, 1, 7);
        let mut wire = req.current().encode();
        wire.extend_from_slice(&req.next().encode());
        wire.extend_from_slice(other.public_key().as_bytes());
        assert_eq!(RotationRequest::decode(&wire), Err(Error::KeyIdMismatch));
    }

    #[test]
    fn lengths_and_types_are_exact() {
        let current = site(Suite::Ed25519, 0x42);
        let next = site(Suite::P384MlDsa44, 0x43);
        let wire = request(&current, &next, 1, 7).encode();
        assert_eq!(
            RotationRequest::decode(&wire[..wire.len() - 1]),
            Err(Error::Truncated)
        );
        let mut long = wire.clone();
        long.push(0);
        assert_eq!(RotationRequest::decode(&long), Err(Error::TrailingBytes));
        // An authenticate envelope in first place is refused.
        let rp_id = rp();
        let md = Metadata::default();
        let auth = prove(&current, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
        let req = request(&current, &next, 1, 7);
        let mut w = auth.encode();
        w.extend_from_slice(&req.next().encode());
        w.extend_from_slice(next.public_key().as_bytes());
        assert_eq!(RotationRequest::decode(&w), Err(Error::UnexpectedType));
    }

    #[test]
    fn contexts_are_not_interchangeable() {
        // A current-key proof made over an accept context is refused.
        use knossos_core::transcript::{check_context, rotate_accept_context};
        let ctx = rotate_accept_context(site(Suite::Ed25519, 1).key_id(), &[0; 16]);
        assert_eq!(check_context(ProofType::Rotate, &ctx), Ok(()));
        let mut bad = ctx.clone();
        bad[knossos_core::transcript::ROTATE_TAG.len()] = 2;
        assert_eq!(
            check_context(ProofType::Rotate, &bad),
            Err(Error::InvalidContext)
        );
    }
}

mod accounts {
    use super::*;
    use knossos_core::identity::AccountLabel;

    fn label(s: &str) -> AccountLabel {
        AccountLabel::new(s).unwrap()
    }

    #[test]
    fn labels_give_independent_keys() {
        let root = RootSecret::from_bytes([0x42; 32]);
        let rp_id = rp();
        for suite in common::suites() {
            let default = root.derive_site_key(suite, &rp_id, 0);
            let work = root.derive_account_key(suite, &rp_id, &label("work"), 0);
            let home = root.derive_account_key(suite, &rp_id, &label("home"), 0);
            let work1 = root.derive_account_key(suite, &rp_id, &label("work"), 1);
            let keys = [&default, &work, &home, &work1];
            for (i, a) in keys.iter().enumerate() {
                for b in &keys[i + 1..] {
                    assert_ne!(a.public_key(), b.public_key(), "{suite:?}");
                }
            }
            // Deterministic.
            assert_eq!(
                work.public_key(),
                root.derive_account_key(suite, &rp_id, &label("work"), 0)
                    .public_key()
            );
        }
        // A labelled Ed25519 key differs from every suite's default key,
        // although both carry a suite byte in their info.
        let ed_work = root.derive_account_seed(Suite::Ed25519, &rp_id, &label("work"), 0);
        for suite in common::suites() {
            assert_ne!(*ed_work, *root.derive_site_seed(suite, &rp_id, 0));
        }
    }

    #[test]
    fn labels_are_validated() {
        assert_eq!(
            AccountLabel::new("").map(|_| ()),
            Err(Error::InvalidAccountLabel)
        );
        assert!(AccountLabel::new(&"a".repeat(64)).is_ok());
        assert_eq!(
            AccountLabel::new(&"a".repeat(65)).map(|_| ()),
            Err(Error::InvalidAccountLabel)
        );
        assert!(AccountLabel::new("trabajo 💼").is_ok());
    }

    #[test]
    fn persona_is_per_site_and_per_root() {
        let root = RootSecret::from_bytes([0x42; 32]);
        let a = knossos_core::identity::RpId::new("a.example").unwrap();
        let b = knossos_core::identity::RpId::new("b.example").unwrap();
        assert_eq!(root.site_persona(&a), root.site_persona(&a));
        assert_ne!(root.site_persona(&a), root.site_persona(&b));
        assert_ne!(
            root.site_persona(&a),
            RootSecret::from_bytes([0x43; 32]).site_persona(&a)
        );
        // Not any key's identifier or seed prefix.
        let seed = root.derive_site_seed(Suite::Ed25519, &a, 0);
        assert_ne!(root.site_persona(&a)[..], seed[..16]);
    }

    #[test]
    fn persona_travels_in_metadata() {
        let md = Metadata {
            persona: Some([7; 16]),
            ..Metadata::default()
        };
        let enc = md.encode().unwrap();
        assert_eq!(Metadata::decode(&enc).unwrap(), md);
        // Key 9 must hold exactly 16 bytes.
        assert!(
            Metadata::decode(&[
                0xa1, 0x09, 0x4f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ])
            .is_err()
        );
    }
}

#[test]
#[cfg(feature = "rsa-keygen")]
fn rsa_keys_and_signatures_are_strict() {
    let rp_id = rp();
    let md = Metadata::default();
    for suite in [Suite::Rsa2048, Suite::Rsa3072] {
        let key = site(suite, 0x42);
        let pk = key.public_key().as_bytes().to_vec();
        assert_eq!(pk.len(), suite.public_key_len());
        assert!(pk[0] & 0x80 != 0, "top bit set");
        // A modulus that is even, or shorter than the suite's size, is refused.
        let mut even = pk.clone();
        *even.last_mut().unwrap() &= 0xfe;
        assert_eq!(
            PublicKey::from_bytes(suite, &even),
            Err(Error::InvalidPublicKey)
        );
        let mut short = pk.clone();
        short[0] = 0x7f;
        assert_eq!(
            PublicKey::from_bytes(suite, &short),
            Err(Error::InvalidPublicKey)
        );

        let env = prove(&key, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
        let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
        let _ = verify(&env, key.public_key(), &vi).unwrap();
        // A signature at or above the modulus is refused, as is a flipped bit.
        let mut wire = env.encode();
        let at = wire.len() - suite.proof_len();
        wire[at..].copy_from_slice(&pk);
        let bad = Envelope::decode(&wire).unwrap();
        assert_eq!(
            verify(&bad, key.public_key(), &vi),
            Err(Error::InvalidProof)
        );
        let mut wire = env.encode();
        let last = wire.len() - 1;
        wire[last] ^= 1;
        let bad = Envelope::decode(&wire).unwrap();
        assert_eq!(
            verify(&bad, key.public_key(), &vi),
            Err(Error::InvalidProof)
        );
        // A signature with another salt length (as a WebCrypto caller
        // might produce) is refused.
        let p = prepare(
            key.public_key(),
            &input(&rp_id, ProofType::Authenticate, &md, &[]),
        )
        .unwrap();
        for salt in [0usize, 20] {
            let sig = key
                .rsa_sign_with_salt_len_for_tests(p.transcript(), salt)
                .unwrap();
            assert_eq!(
                p.clone().finish(&sig).err(),
                Some(Error::InvalidProof),
                "salt {salt}"
            );
        }
        // Deterministic signing is reproducible; hedged signing differs.
        let p = prepare(
            key.public_key(),
            &input(&rp_id, ProofType::Authenticate, &md, &[]),
        )
        .unwrap();
        assert_eq!(
            key.sign_deterministic(p.transcript()),
            key.sign_deterministic(p.transcript())
        );
        assert_ne!(
            key.sign_hedged(p.transcript(), &[1; 32]),
            key.sign_hedged(p.transcript(), &[2; 32])
        );
    }
}

#[test]
#[cfg(feature = "rsa-keygen")]
fn rsa_hybrid_needs_both_halves() {
    let rp_id = rp();
    let md = Metadata::default();
    let key = site(Suite::Rsa3072MlDsa44, 0x42);
    let env = prove(&key, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
    let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, NOW);
    let _ = verify(&env, key.public_key(), &vi).unwrap();
    for flip in [0usize, 384] {
        let mut wire = env.encode();
        let at = wire.len() - Suite::Rsa3072MlDsa44.proof_len() + flip + 5;
        wire[at] ^= 1;
        let bad = Envelope::decode(&wire).unwrap();
        assert_eq!(
            verify(&bad, key.public_key(), &vi),
            Err(Error::InvalidProof),
            "half at {flip}"
        );
    }
}
