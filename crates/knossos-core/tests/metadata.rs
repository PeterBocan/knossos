//! Deterministic CBOR metadata: round trips and rejection of every
//! non-canonical form.

use knossos_core::{
    Error,
    envelope::{Envelope, Registration},
    metadata::{MAX_METADATA_LEN, Metadata, Platform},
};

fn full() -> Metadata {
    let mut md = Metadata {
        origin: Some("https://app.example.com".into()),
        platform: Some(Platform::Native),
        device_id: Some([7; 16]),
        client_version: Some("sdk/1".into()),
        challenge: Some(vec![1, 2, 3]),
        channel_binding: Some(vec![9; 32]),
        site_token: Some(b"invite".to_vec()),
        ..Metadata::default()
    };
    md.ext.insert("zz".into(), "1".into());
    md.ext.insert("b".into(), "2".into());
    md.ext.insert("aaa".into(), "3".into());
    md
}

#[test]
fn round_trip() {
    let md = full();
    let bytes = md.encode().unwrap();
    assert_eq!(Metadata::decode(&bytes).unwrap(), md);
}

#[test]
fn empty_is_zero_bytes() {
    assert!(Metadata::default().encode().unwrap().is_empty());
    assert_eq!(Metadata::decode(&[]).unwrap(), Metadata::default());
    assert!(matches!(
        Metadata::decode(&[0xa0]),
        Err(Error::InvalidMetadata(_))
    ));
}

#[test]
fn known_encoding() {
    let md = Metadata {
        platform: Some(Platform::Web),
        ..Metadata::default()
    };
    // {2: "web"}
    assert_eq!(md.encode().unwrap(), [0xa1, 0x02, 0x63, b'w', b'e', b'b']);
}

#[test]
fn ext_keys_sort_by_encoded_bytes() {
    let mut md = Metadata::default();
    md.ext.insert("b".into(), String::new());
    md.ext.insert("aa".into(), String::new());
    let bytes = md.encode().unwrap();
    // {8: {"b": "", "aa": ""}}: the shorter key sorts first.
    assert_eq!(
        bytes,
        [0xa1, 0x08, 0xa2, 0x61, b'b', 0x60, 0x62, b'a', b'a', 0x60]
    );
    // The string-ordered form is rejected.
    let swapped = [0xa1, 0x08, 0xa2, 0x62, b'a', b'a', 0x60, 0x61, b'b', 0x60];
    assert!(matches!(
        Metadata::decode(&swapped),
        Err(Error::InvalidMetadata(_))
    ));
}

#[test]
fn rejects_non_canonical_forms() {
    let cases: &[(&str, &[u8])] = &[
        (
            "keys out of order",
            &[0xa2, 0x02, 0x63, b'w', b'e', b'b', 0x01, 0x60],
        ),
        ("duplicate key", &[0xa2, 0x01, 0x60, 0x01, 0x60]),
        (
            "non-shortest key",
            &[0xa1, 0x18, 0x02, 0x63, b'w', b'e', b'b'],
        ),
        ("non-shortest length", &[0xa1, 0x01, 0x78, 0x01, b'x']),
        ("indefinite map", &[0xbf, 0x01, 0x60, 0xff]),
        ("indefinite text", &[0xa1, 0x01, 0x7f, 0x61, b'x', 0xff]),
        ("unknown key", &[0xa1, 0x09, 0x60]),
        ("key zero", &[0xa1, 0x00, 0x60]),
        ("text key", &[0xa1, 0x61, b'a', 0x60]),
        ("wrong value type", &[0xa1, 0x01, 0x41, b'x']),
        ("unknown platform", &[0xa1, 0x02, 0x63, b'w', b'a', b'p']),
        ("short device_id", &[0xa1, 0x03, 0x41, 0x00]),
        ("bad utf-8", &[0xa1, 0x01, 0x61, 0xff]),
        ("empty ext", &[0xa1, 0x08, 0xa0]),
        ("not a map", &[0x80]),
    ];
    for (why, bytes) in cases {
        assert!(Metadata::decode(bytes).is_err(), "{why} was accepted");
    }
    assert_eq!(
        Metadata::decode(&[0xa1, 0x01, 0x60, 0x00]),
        Err(Error::TrailingBytes)
    );
    assert_eq!(
        Metadata::decode(&[0xa1, 0x01, 0x65, b'x']),
        Err(Error::Truncated)
    );
}

#[test]
fn length_limit() {
    let at_limit = Metadata {
        // map(1) + key(1) + text head(3) = 5 bytes of overhead.
        origin: Some("x".repeat(MAX_METADATA_LEN - 5)),
        ..Metadata::default()
    };
    assert_eq!(at_limit.encode().unwrap().len(), MAX_METADATA_LEN);
    let over = Metadata {
        origin: Some("x".repeat(MAX_METADATA_LEN - 4)),
        ..Metadata::default()
    };
    assert_eq!(over.encode(), Err(Error::MetadataTooLong));
}

/// xorshift64*, so the test is reproducible without a dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn decoders_never_panic_on_random_or_mutated_input() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let seed = full().encode().unwrap();
    for i in 0..50_000 {
        let input = if i % 2 == 0 {
            let n = (rng.next() % 200) as usize;
            rng.bytes(n)
        } else {
            let mut m = seed.clone();
            for _ in 0..1 + rng.next() % 4 {
                let at = (rng.next() as usize) % m.len();
                m[at] = rng.next() as u8;
            }
            m.truncate((rng.next() as usize) % (m.len() + 1));
            m
        };
        let _ = Metadata::decode(&input);
        let _ = Envelope::decode(&input);
        let _ = Registration::decode(&input);
        // Anything that decodes must re-encode to the same bytes.
        if let Ok(md) = Metadata::decode(&input) {
            assert_eq!(md.encode().unwrap(), input, "non-unique encoding accepted");
        }
    }
}
