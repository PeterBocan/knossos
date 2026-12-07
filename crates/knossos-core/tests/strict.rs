//! Strict-verification edge cases and conformance with RFC 8032.

mod common;

use common::{NOW, authenticate, key, rp};
use knossos_core::envelope::Suite;
use knossos_core::{
    Error, Signer,
    envelope::{Envelope, ProofType},
    identity::{PublicKey, SiteKey},
    metadata::Metadata,
    verify::{VerifyInput, verify},
};

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// RFC 8032 section 7.1, test 1: unhedged signing is plain Ed25519.
#[test]
fn deterministic_signing_matches_rfc8032() {
    let key = SiteKey::from_seed(
        Suite::Ed25519,
        &unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
    );
    assert_eq!(
        hex::encode(key.public_key().as_bytes()),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    assert_eq!(
        hex::encode(key.sign_deterministic(b"")),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
}

/// Group order l, little-endian.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn add_le(a: &[u8], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(a[i]) + u16::from(b[i]) + carry;
        out[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    out
}

#[test]
fn non_canonical_s_is_rejected() {
    let signer = key();
    let env = authenticate(&signer, &Metadata::default());
    let mut wire = env.encode();
    let s_start = wire.len() - 32;
    let s_plus_l = add_le(&wire[s_start..], &L);
    wire[s_start..].copy_from_slice(&s_plus_l);
    let malleated = Envelope::decode(&wire).unwrap();
    assert_eq!(
        verify(
            &malleated,
            signer.public_key(),
            &VerifyInput::new(&rp(), ProofType::Authenticate, NOW)
        ),
        Err(Error::InvalidProof)
    );
}

#[test]
fn small_order_public_keys_are_rejected() {
    let identity = {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    };
    let order_8: [u8; 32] =
        unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
    for k in [identity, order_8] {
        assert_eq!(
            PublicKey::from_bytes(Suite::Ed25519, &k),
            Err(Error::WeakPublicKey),
            "{}",
            hex::encode(k)
        );
    }
}

#[test]
fn non_canonical_public_key_encodings_are_rejected() {
    // p = 2^255 - 19. For small y0, y0 + p < 2^255 is a non-canonical
    // encoding of the same y coordinate.
    let p: [u8; 32] = {
        let mut b = [0xff; 32];
        b[0] = 0xed;
        b[31] = 0x7f;
        b
    };
    let mut tested = 0;
    for y0 in 0u8..19 {
        let mut canonical = [0u8; 32];
        canonical[0] = y0;
        if PublicKey::from_bytes(Suite::Ed25519, &canonical).is_err() {
            continue;
        }
        let mut y = [0u8; 32];
        y[0] = y0;
        let non_canonical = add_le(&y, &p);
        assert_eq!(
            PublicKey::from_bytes(Suite::Ed25519, &non_canonical),
            Err(Error::InvalidPublicKey),
            "y0 = {y0}"
        );
        tested += 1;
    }
    assert!(tested > 0, "found no valid small y to test with");
}

#[test]
fn mixed_order_key_fails_prime_order_check() {
    let signer = key();
    // Adding the order-2 point (0, -1) to X: negate y's sign handling is
    // fiddly, so use the curve library through the public key's own
    // arithmetic: X + T where T has order 8.
    let x = curve_add(
        &signer.public_key().as_bytes().try_into().unwrap(),
        &unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    );
    let pk = PublicKey::from_bytes(Suite::Ed25519, &x).expect("canonical and not small order");
    assert_eq!(pk.check_prime_order(), Err(Error::WeakPublicKey));
    assert_eq!(signer.public_key().check_prime_order(), Ok(()));
}

fn curve_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    let pa = CompressedEdwardsY(*a).decompress().unwrap();
    let pb = CompressedEdwardsY(*b).decompress().unwrap();
    (pa + pb).compress().to_bytes()
}
