//! The Redis replay cache against a real server. Skipped unless
//! `KNOSSOS_REDIS_URL` is set, e.g. to `redis://127.0.0.1:6390/`.
#![cfg(feature = "redis")]

use knossos_server::{Insert, RedisReplayCache, ReplayCache};

async fn cache(test: &str) -> Option<RedisReplayCache> {
    let Ok(url) = std::env::var("KNOSSOS_REDIS_URL") else {
        eprintln!("KNOSSOS_REDIS_URL not set; skipping");
        return None;
    };
    // A fresh prefix per run keeps tests independent.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    Some(
        RedisReplayCache::connect(&url)
            .await
            .unwrap()
            .with_prefix(format!("knossos-test:{test}:{nanos}:"))
            .with_per_key_limit(3)
            .with_clock_margin_ms(100),
    )
}

fn k(id: u8, nonce: u8) -> [u8; 32] {
    let mut k = [nonce; 32];
    k[..16].fill(id);
    k
}

fn now() -> u64 {
    knossos_core::now_ms()
}

#[tokio::test]
async fn accepts_once_and_enforces_the_quota() {
    let Some(c) = cache("quota").await else {
        return;
    };
    let t = now();
    assert_eq!(
        c.insert_if_absent(k(1, 0), t + 5_000, t).await,
        Ok(Insert::New)
    );
    assert_eq!(
        c.insert_if_absent(k(1, 0), t + 5_000, t).await,
        Ok(Insert::Seen)
    );
    assert_eq!(
        c.insert_if_absent(k(1, 1), t + 5_000, t).await,
        Ok(Insert::New)
    );
    assert_eq!(
        c.insert_if_absent(k(1, 2), t + 5_000, t).await,
        Ok(Insert::New)
    );
    assert_eq!(
        c.insert_if_absent(k(1, 3), t + 5_000, t).await,
        Ok(Insert::OverQuota)
    );
    assert_eq!(
        c.insert_if_absent(k(2, 3), t + 5_000, t).await,
        Ok(Insert::New)
    );
}

#[tokio::test]
async fn entries_expire() {
    let Some(c) = cache("expiry").await else {
        return;
    };
    let t = now();
    for n in 0..3 {
        assert_eq!(
            c.insert_if_absent(k(1, n), t + 200, t).await,
            Ok(Insert::New)
        );
    }
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let t = now();
    assert_eq!(
        c.insert_if_absent(k(1, 0), t + 200, t).await,
        Ok(Insert::New)
    );
    assert_eq!(
        c.insert_if_absent(k(1, 9), t + 200, t).await,
        Ok(Insert::New)
    );
}

#[tokio::test]
async fn concurrent_inserts_accept_once() {
    let Some(c) = cache("race").await else { return };
    let t = now();
    let tasks: Vec<_> = (0..32)
        .map(|_| {
            let c = c.clone();
            tokio::spawn(async move { c.insert_if_absent(k(7, 7), t + 5_000, t).await })
        })
        .collect();
    let mut new = 0;
    for task in tasks {
        if task.await.unwrap() == Ok(Insert::New) {
            new += 1;
        }
    }
    assert_eq!(new, 1);
}

#[tokio::test]
async fn lagging_server_still_sees_the_proof() {
    // Server A accepts a proof that expires, by A's clock, at t + 200.
    // Server B's clock is 50 ms behind (within the 100 ms margin), so at
    // real time t + 250 B still finds the proof fresh. The margin must keep
    // the entry alive until then.
    let Some(c) = cache("lag").await else { return };
    let t = now();
    assert_eq!(
        c.insert_if_absent(k(4, 4), t + 200, t).await,
        Ok(Insert::New)
    );
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let b_now = now() - 50;
    assert_eq!(
        c.insert_if_absent(k(4, 4), b_now + 300, b_now).await,
        Ok(Insert::Seen)
    );
}
