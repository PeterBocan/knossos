//! How long deriving an RSA site key takes (the prime search), over 30
//! seeds. The RSA hybrid runs the same RSA-3072 search.
use std::time::Instant;

use knossos_core::{envelope::Suite, identity::RootSecret, identity::RpId};

fn main() {
    let rp = RpId::new("example.com").unwrap();
    for suite in [Suite::Rsa2048, Suite::Rsa3072] {
        let mut times = vec![];
        for i in 0..30u8 {
            let root = RootSecret::from_bytes([i; 32]);
            let t = Instant::now();
            let _ = root.derive_site_key(suite, &rp, 0);
            times.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "{}: derive median {:.0} ms, min {:.0} ms, max {:.0} ms",
            suite.name(),
            times[15],
            times[0],
            times[29]
        );
    }
}
