//! Rough timings for each suite (the whitepaper's performance section).
//!
//! ```sh
//! cargo run --release -p knossos-core --features aws-lc --example bench
//! cargo run --release -p knossos-core --example bench   # pure-Rust P-384
//! ```
//!
//! Reports the median and 99th percentile of individual calls. This is a
//! smoke test against the acceptance thresholds, not a rigorous benchmark.
//! It also compares rejecting a bad proof under a registered key with
//! rejecting a proof for an unregistered key, which should cost the same.

use std::{hint::black_box, time::Instant};

use knossos_core::envelope::Suite;
use knossos_core::{
    envelope::{Envelope, ProofType},
    identity::{PublicKey, RootSecret, RpId},
    metadata::{Metadata, Platform},
    prove::{ProofInput, prove},
    verify::{VerifyInput, verify, verify_unknown_key},
};

fn measure(name: &str, iterations: usize, mut f: impl FnMut()) {
    for _ in 0..iterations / 10 {
        f();
    }
    let mut samples: Vec<u128> = (0..iterations)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_nanos()
        })
        .collect();
    samples.sort_unstable();
    let p = |q: f64| {
        samples[((samples.len() as f64 * q) as usize).min(samples.len() - 1)] as f64 / 1000.0
    };
    println!(
        "{name:<34} median {:>8.1} us   p99 {:>8.1} us",
        p(0.5),
        p(0.99)
    );
}

fn main() {
    let root = RootSecret::from_bytes([0x42; 32]);
    let rp_id = RpId::new("example.com").unwrap();
    let mut md = Metadata {
        origin: Some("https://app.example.com".into()),
        platform: Some(Platform::Web),
        device_id: Some([7; 16]),
        client_version: Some("knossos-web/0.1.0".into()),
        ..Metadata::default()
    };
    md.ext.insert("tenant".into(), "acme".into());
    let input = ProofInput {
        rp_id: &rp_id,
        kind: ProofType::Authenticate,
        timestamp_ms: 1_764_400_000_000,
        nonce: [1; 16],
        metadata: &md,
        context: &[],
    };
    let vi = VerifyInput::new(&rp_id, ProofType::Authenticate, 1_764_400_000_000);

    for suite in Suite::ALL {
        let key = root.derive_site_key(suite, &rp_id, 0);
        let env = prove(&key, &input).unwrap();
        let wire = env.encode();
        let pk_bytes = key.public_key().as_bytes().to_vec();
        let pk = PublicKey::from_bytes(suite, &pk_bytes).unwrap();
        let n = match suite {
            Suite::P384MlDsa44 | Suite::Rsa3072MlDsa44 => 2_000,
            Suite::Rsa2048 | Suite::Rsa3072 => 5_000,
            _ => 20_000,
        };
        // RSA key derivation is a prime search, tens to hundreds of ms.
        let n_derive = if suite.name().starts_with("rsa") {
            20
        } else {
            n
        };

        println!(
            "\n{}: envelope with typical metadata {} bytes, public key {} bytes",
            suite.name(),
            wire.len(),
            pk_bytes.len()
        );
        measure("derive site key", n_derive, || {
            black_box(root.derive_site_key(suite, black_box(&rp_id), 0));
        });
        measure("prove (hedged, incl. getrandom)", n, || {
            black_box(prove(&key, black_box(&input)).unwrap());
        });
        measure("parse key", n, || {
            black_box(PublicKey::from_bytes(suite, black_box(&pk_bytes)).unwrap());
        });
        measure("parse envelope, verify (key parsed)", n, || {
            let e = Envelope::decode(black_box(&wire)).unwrap();
            let _ = black_box(verify(&e, &pk, &vi).unwrap());
        });
        // A valid-looking proof with one bit flipped: rejected under the
        // registered key after a full check, and against the dummy key.
        let mut bad = wire.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let bad = Envelope::decode(&bad).unwrap();
        measure("reject bad proof, registered key", n, || {
            let _ = black_box(verify(black_box(&bad), &pk, &vi));
        });
        measure("reject proof, unregistered key", n, || {
            let _ = black_box(verify_unknown_key(black_box(&bad), &vi));
        });
        // A proof of all ones bytes: out of range for every suite.
        let mut high = wire.clone();
        let at = high.len() - suite.proof_len();
        high[at..].fill(0xff);
        let high = Envelope::decode(&high).unwrap();
        measure("reject out-of-range proof, registered key", n, || {
            let _ = black_box(verify(black_box(&high), &pk, &vi));
        });
        measure("reject out-of-range proof, unregistered key", n, || {
            let _ = black_box(verify_unknown_key(black_box(&high), &vi));
        });
        let t = Instant::now();
        for _ in 0..n {
            let e = Envelope::decode(black_box(&wire)).unwrap();
            let _ = black_box(verify(&e, &pk, &vi).unwrap());
        }
        println!(
            "verification throughput: {:.0} per second on one core",
            n as f64 / t.elapsed().as_secs_f64()
        );
    }
}
