//! Recovery keys: enrolment at registration, recovery requests, rescue
//! codes and the identity lock.

mod common;

use common::{NOW, input, rp};
use knossos_core::{
    Error, Signer,
    envelope::{ProofType, RecoveryBlock, RecoveryRequest, Registration, Suite},
    identity::{PublicKey, RootSecret, RpId, SiteKey},
    metadata::Metadata,
    prove::{prove, recover, register, register_with_recovery},
    recovery::{RESCUE_CODE_CHARS, RescueCode},
    transcript::{check_context, enrol_context},
    verify::{VerifyInput, verify, verify_recovery, verify_registration},
};

fn code(b: u8) -> RescueCode {
    RescueCode::from_bytes([b; 16])
}

fn account_key(suite: Suite) -> SiteKey {
    RootSecret::from_bytes([0x42; 32]).derive_site_key(suite, &rp(), 0)
}

fn block(code: &RescueCode, suite: Suite) -> RecoveryBlock {
    let rp_id = rp();
    RecoveryBlock::new(
        code.recovery_key(suite, &rp_id).public_key().clone(),
        code.recovery_handle(&rp_id),
        Vec::new(),
    )
    .unwrap()
}

fn vi(kind: ProofType) -> VerifyInput<'static> {
    static RP: std::sync::OnceLock<RpId> = std::sync::OnceLock::new();
    VerifyInput::new(RP.get_or_init(rp), kind, NOW)
}

#[test]
fn registration_enrols_a_recovery_key_under_the_proof() {
    let rp_id = rp();
    let md = Metadata::default();
    for suite in common::suites() {
        let key = account_key(Suite::P384MlDsa44);
        let blk = block(&code(7), suite);
        let reg = register_with_recovery(
            &key,
            blk.clone(),
            &input(&rp_id, ProofType::Register, &md, &[]),
        )
        .unwrap();
        let wire = reg.encode();
        let parsed = Registration::decode(&wire).unwrap();
        assert_eq!(parsed.recovery(), Some(&blk));
        let _ = verify_registration(&parsed, &vi(ProofType::Register)).unwrap();

        // Stripping the block breaks the proof, which covered it.
        let stripped = &wire[..wire.len() - blk.encoded_len()];
        let parsed = Registration::decode(stripped).unwrap();
        assert_eq!(
            verify_registration(&parsed, &vi(ProofType::Register)),
            Err(Error::InvalidProof)
        );
        // So does swapping in another recovery key.
        let mut swapped = stripped.to_vec();
        swapped.extend_from_slice(&block(&code(8), suite).encode());
        let parsed = Registration::decode(&swapped).unwrap();
        assert_eq!(
            verify_registration(&parsed, &vi(ProofType::Register)),
            Err(Error::InvalidProof)
        );
    }
    // And a plain registration still has an empty context.
    let key = account_key(Suite::Ed25519);
    let reg = register(&key, &input(&rp_id, ProofType::Register, &md, &[])).unwrap();
    assert!(
        Registration::decode(&reg.encode())
            .unwrap()
            .recovery()
            .is_none()
    );
}

#[test]
fn recovery_key_cannot_be_the_account_key() {
    let rp_id = rp();
    let md = Metadata::default();
    let key = account_key(Suite::EcdsaP384);
    let same = RecoveryBlock::new(key.public_key().clone(), [1; 16], Vec::new()).unwrap();
    let reg =
        register_with_recovery(&key, same, &input(&rp_id, ProofType::Register, &md, &[])).unwrap();
    assert_eq!(
        verify_registration(&reg, &vi(ProofType::Register)),
        Err(Error::InvalidRecovery)
    );
}

#[test]
fn recovery_replaces_the_key_and_the_recovery_key() {
    let rp_id = rp();
    let md = Metadata::default();
    let old = code(7);
    let new = code(9);
    let recovery_key = old.recovery_key(Suite::P384MlDsa44, &rp_id);
    let next = RootSecret::from_bytes([0x55; 32]).derive_site_key(Suite::P384MlDsa44, &rp_id, 0);
    let next_block = block(&new, Suite::P384MlDsa44);
    let req = recover(
        &recovery_key,
        &next,
        4,
        next_block.clone(),
        &input(&rp_id, ProofType::Recover, &md, &[]),
    )
    .unwrap();
    let wire = req.encode();
    let parsed = RecoveryRequest::decode(&wire).unwrap();
    assert_eq!(parsed.next_recovery(), &next_block);
    assert_eq!(parsed.recovery().key_id(), recovery_key.key_id());
    let ok = verify_recovery(
        &parsed,
        recovery_key.public_key(),
        4,
        &vi(ProofType::Recover),
    )
    .unwrap();
    assert_eq!(ok.next.key_id, next.key_id());

    // The epoch is bound: the site computes it.
    assert_eq!(
        verify_recovery(
            &parsed,
            recovery_key.public_key(),
            5,
            &vi(ProofType::Recover)
        ),
        Err(Error::InvalidProof)
    );
    // Another account's recovery key does not authorise it.
    let other = code(8).recovery_key(Suite::P384MlDsa44, &rp_id);
    assert_eq!(
        verify_recovery(&parsed, other.public_key(), 4, &vi(ProofType::Recover)),
        Err(Error::KeyIdMismatch)
    );
    // Neither proof passes as a login, a rotation or each other's half.
    assert_eq!(
        verify(
            parsed.recovery(),
            recovery_key.public_key(),
            &vi(ProofType::Authenticate)
        ),
        Err(Error::UnexpectedType)
    );
    // The new block is bound: swap it and the recovery proof fails.
    let mut tampered = wire[..wire.len() - next_block.encoded_len()].to_vec();
    tampered.extend_from_slice(&block(&code(10), Suite::P384MlDsa44).encode());
    let parsed = RecoveryRequest::decode(&tampered).unwrap();
    assert_eq!(
        verify_recovery(
            &parsed,
            recovery_key.public_key(),
            4,
            &vi(ProofType::Recover)
        ),
        Err(Error::InvalidProof)
    );
}

#[test]
fn recovery_must_install_a_different_recovery_key() {
    let rp_id = rp();
    let md = Metadata::default();
    let old = code(7);
    let recovery_key = old.recovery_key(Suite::P384MlDsa44, &rp_id);
    let next = account_key(Suite::P384MlDsa44);
    let req = recover(
        &recovery_key,
        &next,
        1,
        block(&old, Suite::P384MlDsa44),
        &input(&rp_id, ProofType::Recover, &md, &[]),
    )
    .unwrap();
    assert_eq!(
        verify_recovery(&req, recovery_key.public_key(), 1, &vi(ProofType::Recover)),
        Err(Error::InvalidRecovery)
    );
}

#[test]
fn a_captured_next_key_proof_cannot_be_reused() {
    let rp_id = rp();
    let md = Metadata::default();
    let a = code(7).recovery_key(Suite::P384MlDsa44, &rp_id);
    let next = account_key(Suite::P384MlDsa44);
    let req = recover(
        &a,
        &next,
        1,
        block(&code(9), Suite::P384MlDsa44),
        &input(&rp_id, ProofType::Recover, &md, &[]),
    )
    .unwrap();
    // A different recovery proof (new nonce) with the captured next proof.
    let mut other_input = input(&rp_id, ProofType::Recover, &md, &[]);
    other_input.nonce = [0x22; 16];
    let fresh = recover(
        &a,
        &next,
        1,
        block(&code(9), Suite::P384MlDsa44),
        &other_input,
    )
    .unwrap();
    let mut spliced = fresh.recovery().encode();
    spliced.extend_from_slice(&req.next().encode());
    spliced.extend_from_slice(next.public_key().as_bytes());
    spliced.extend_from_slice(&block(&code(9), Suite::P384MlDsa44).encode());
    let parsed = RecoveryRequest::decode(&spliced).unwrap();
    assert_eq!(
        verify_recovery(&parsed, a.public_key(), 1, &vi(ProofType::Recover)),
        Err(Error::InvalidProof)
    );
}

#[test]
fn rescue_codes_round_trip_and_catch_typos() {
    for b in [0u8, 0x5a, 0xff] {
        let c = RescueCode::from_bytes([b; 16]);
        let text = c.encode();
        assert_eq!(text.len(), RESCUE_CODE_CHARS + 6);
        assert_eq!(text.split('-').count(), 7);
        let back = RescueCode::parse(&text).unwrap();
        assert_eq!(back.expose_secret(), c.expose_secret());
        // Lower case, spaces and look-alikes are accepted.
        let loose = text
            .to_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        assert_eq!(
            RescueCode::parse(&loose).unwrap().expose_secret(),
            c.expose_secret()
        );
    }
    let text = RescueCode::from_bytes(*b"0123456789abcdef").encode();
    // One changed character is caught by the check byte or the padding.
    for i in [0usize, 10, 33] {
        let mut chars: Vec<char> = text.chars().collect();
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert_eq!(
            RescueCode::parse(&typo).err(),
            Some(Error::InvalidRecovery),
            "{typo}"
        );
    }
    assert!(RescueCode::parse("ABCD").is_err());
    assert!(RescueCode::parse(&format!("{}-0000", *text)).is_err());
    assert!(RescueCode::parse(&text.replace('-', "U")).is_err());
}

#[test]
fn per_account_recovery_keys_are_independent() {
    let rp_id = rp();
    let other = RpId::new("example.org").unwrap();
    let c = code(7);
    let a = c.recovery_key(Suite::P384MlDsa44, &rp_id);
    let b = c.recovery_key(Suite::P384MlDsa44, &other);
    let e = c.recovery_key(Suite::Ed25519, &rp_id);
    let d = code(8).recovery_key(Suite::P384MlDsa44, &rp_id);
    assert_ne!(a.public_key(), b.public_key());
    assert_ne!(a.public_key(), d.public_key());
    assert_ne!(c.recovery_handle(&rp_id), c.recovery_handle(&other));
    assert_ne!(c.recovery_handle(&rp_id), code(8).recovery_handle(&rp_id));
    assert_eq!(e.suite(), Suite::Ed25519);
}

#[test]
fn enrol_context_is_checked() {
    let blk = block(&code(7), Suite::Ed25519);
    assert!(check_context(ProofType::Register, &enrol_context(&blk)).is_ok());
    assert!(check_context(ProofType::Register, &[]).is_ok());
    let mut bad = enrol_context(&blk);
    bad.push(0);
    assert_eq!(
        check_context(ProofType::Register, &bad),
        Err(Error::InvalidContext)
    );
    assert_eq!(
        check_context(ProofType::Authenticate, &enrol_context(&blk)),
        Err(Error::InvalidContext)
    );
}

#[cfg(feature = "identity-lock")]
mod identity_lock {
    use super::*;
    use knossos_core::recovery::{
        IDENTITY_CODE_CHARS, IDENTITY_LOCK_CIPHERTEXT_LEN, IdentityCode, IdentityLock,
    };

    fn identity(b: u8) -> IdentityCode {
        IdentityCode::from_bytes([b; 32])
    }

    #[test]
    fn the_lock_enrols_keys_only_the_code_can_recover() {
        let rp_id = rp();
        let person = identity(3);
        let lock = person.identity_lock();
        // The everyday client stores the lock, not the code.
        let stored = IdentityLock::from_bytes(&lock.to_bytes()).unwrap();
        let blk = stored.enrol(Suite::P384MlDsa44, &rp_id, None, &[9; 32]);
        assert_eq!(blk.data().len(), IDENTITY_LOCK_CIPHERTEXT_LEN);
        assert_eq!(blk.handle(), &person.identity_lock().handle(&rp_id, None));

        let recovered = person
            .unlock(Suite::P384MlDsa44, &rp_id, None, blk.data())
            .unwrap();
        assert_eq!(recovered.public_key(), blk.key());

        // Fresh entropy gives an unrelated key and ciphertext.
        let again = stored.enrol(Suite::P384MlDsa44, &rp_id, None, &[10; 32]);
        assert_ne!(again.key(), blk.key());
        assert_ne!(again.data(), blk.data());
        // Another code cannot recover it.
        let stranger = identity(4)
            .unlock(Suite::P384MlDsa44, &rp_id, None, blk.data())
            .unwrap();
        assert_ne!(stranger.public_key(), blk.key());
        // Garbage is refused.
        assert_eq!(
            person
                .unlock(Suite::P384MlDsa44, &rp_id, None, &blk.data()[1..])
                .err(),
            Some(Error::InvalidRecovery)
        );
    }

    #[test]
    fn identity_codes_are_56_characters_with_a_strong_check() {
        let c = identity(9);
        let text = c.encode();
        assert_eq!(text.len(), IDENTITY_CODE_CHARS + 13);
        assert!(IdentityCode::parse(&text).is_ok());
        // A rescue code is not an identity code, nor the reverse.
        assert!(RescueCode::parse(&text).is_err());
        assert!(IdentityCode::parse(&code(1).encode()).is_err());
        let mut chars: Vec<char> = text.chars().collect();
        chars[3] = if chars[3] == 'A' { 'B' } else { 'A' };
        assert!(IdentityCode::parse(&chars.into_iter().collect::<String>()).is_err());
    }

    #[test]
    fn the_code_restores_the_root() {
        let person = identity(3);
        let rp_id = rp();
        let a = person.root().derive_site_key(Suite::Ed25519, &rp_id, 0);
        let b = IdentityCode::parse(&person.encode())
            .unwrap()
            .root()
            .derive_site_key(Suite::Ed25519, &rp_id, 0);
        assert_eq!(a.public_key(), b.public_key());
    }

    #[test]
    fn root_secret_client_recovers_end_to_end() {
        let rp_id = rp();
        let md = Metadata::default();
        let person = identity(3);
        let lock = person.identity_lock();
        // Registration by the everyday client.
        let root = person.root();
        let x = root.derive_site_key(Suite::P384MlDsa44, &rp_id, 0);
        let blk = lock.enrol(Suite::P384MlDsa44, &rp_id, None, &[1; 32]);
        let reg = register_with_recovery(
            &x,
            blk.clone(),
            &input(&rp_id, ProofType::Register, &md, &[]),
        )
        .unwrap();
        let _ = verify_registration(&reg, &vi(ProofType::Register)).unwrap();

        // The root is stolen. The owner makes a new code and recovers with
        // the old one, using the data the site returns for the handle.
        let new_person = identity(5);
        let r = person
            .unlock(Suite::P384MlDsa44, &rp_id, None, blk.data())
            .unwrap();
        let x2 = new_person
            .root()
            .derive_site_key(Suite::P384MlDsa44, &rp_id, 1);
        let blk2 = new_person
            .identity_lock()
            .enrol(Suite::P384MlDsa44, &rp_id, None, &[2; 32]);
        let req = recover(
            &r,
            &x2,
            1,
            blk2,
            &input(&rp_id, ProofType::Recover, &md, &[]),
        )
        .unwrap();
        let parsed = RecoveryRequest::decode(&req.encode()).unwrap();
        let _ = verify_recovery(&parsed, blk.key(), 1, &vi(ProofType::Recover)).unwrap();
    }
}

#[test]
fn signer_trait_covers_recovery_keys() {
    // Recovery keys sign through the same interface as site keys.
    let rp_id = rp();
    let md = Metadata::default();
    let r = code(7).recovery_key(Suite::EcdsaP384, &rp_id);
    let env = prove(&r, &input(&rp_id, ProofType::Authenticate, &md, &[])).unwrap();
    let pk: &PublicKey = Signer::public_key(&r);
    let _ = verify(&env, pk, &vi(ProofType::Authenticate)).unwrap();
}

#[test]
fn every_single_substitution_and_adjacent_swap_is_caught() {
    let alphabet: Vec<char> = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".chars().collect();
    for seed in [0u8, 0x37, 0xa5] {
        let mut bytes = [0u8; 16];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8 * 17);
        }
        let text: Vec<char> = RescueCode::from_bytes(bytes)
            .encode()
            .chars()
            .filter(|c| *c != '-')
            .collect();
        assert_eq!(text.len(), RESCUE_CODE_CHARS);
        for i in 0..text.len() {
            for &c in &alphabet {
                if c == text[i] {
                    continue;
                }
                let mut t = text.clone();
                t[i] = c;
                let typo: String = t.into_iter().collect();
                assert!(RescueCode::parse(&typo).is_err(), "substitution at {i}");
            }
            if i + 1 < text.len() && text[i] != text[i + 1] {
                let mut t = text.clone();
                t.swap(i, i + 1);
                let typo: String = t.into_iter().collect();
                assert!(RescueCode::parse(&typo).is_err(), "swap at {i}");
            }
        }
    }
}
