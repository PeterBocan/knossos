//! The axum extractors inside a real router.
#![cfg(feature = "axum")]

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
    routing::post,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use knossos_core::{
    envelope::ProofType,
    identity::{KeyId, PublicKey, RootSecret, RpId, SiteKey},
    metadata::Metadata,
    now_ms,
    prove::{ProofInput, prove, register},
    transcript::{body_digest, request_context},
};
use knossos_server::{
    MemoryReplayCache, Verifier,
    challenge::ChallengeKey,
    http::{Authenticated, ProofVerifier, Registered, SignedRequest},
};
use tower::ServiceExt;

struct App {
    verifier: Verifier<MemoryReplayCache>,
    keys: Mutex<HashMap<KeyId, PublicKey>>,
}

impl ProofVerifier for App {
    type Cache = MemoryReplayCache;
    fn verifier(&self) -> &Verifier<MemoryReplayCache> {
        &self.verifier
    }
    fn public_key(&self, key_id: KeyId) -> impl Future<Output = Option<PublicKey>> + Send {
        std::future::ready(self.keys.lock().unwrap().get(&key_id).cloned())
    }
}

fn rp() -> RpId {
    RpId::new("example.com").unwrap()
}

fn router() -> Router {
    let app = Arc::new(App {
        verifier: Verifier::new(
            rp(),
            MemoryReplayCache::default(),
            ChallengeKey::from_bytes([3; 32]),
        ),
        keys: Mutex::default(),
    });
    let api = Router::new().route(
        "/pay",
        post(|req: SignedRequest| async move { format!("paid {}", req.body.len()) }),
    );
    Router::new()
        .route(
            "/register",
            post(
                |axum::extract::State(app): axum::extract::State<Arc<App>>,
                 Registered(r): Registered| async move {
                    app.keys
                        .lock()
                        .unwrap()
                        .insert(r.verified.key_id, r.public_key.clone());
                    "registered"
                },
            ),
        )
        .route(
            "/login",
            post(|Authenticated(_): Authenticated| async { "welcome" }),
        )
        .route(
            "/login/challenge",
            post(|Authenticated(_): Authenticated<true>| async { "welcome" }),
        )
        .nest("/api", api)
        .with_state(app)
}

fn key() -> SiteKey {
    RootSecret::from_bytes([0x42; 32]).derive_site_key(
        knossos_core::envelope::Suite::P384MlDsa44,
        &rp(),
        0,
    )
}

fn wire(kind: ProofType, nonce: u8, ctx: &[u8]) -> String {
    let rp_id = rp();
    let md = Metadata {
        origin: Some(format!("https://{}", rp_id.as_str())),
        ..Metadata::default()
    };
    let input = ProofInput {
        rp_id: &rp_id,
        kind,
        timestamp_ms: now_ms(),
        nonce: [nonce; 16],
        metadata: &md,
        context: ctx,
    };
    let bytes = if kind == ProofType::Register {
        register(&key(), &input).unwrap().encode()
    } else {
        prove(&key(), &input).unwrap().encode()
    };
    URL_SAFE_NO_PAD.encode(bytes)
}

fn form(uri: &str, value: &str) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("knossos={value}")))
        .unwrap()
}

async fn send(router: &Router, req: Request<Body>) -> (StatusCode, String) {
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn register_login_and_signed_request() {
    let r = router();
    let reg = wire(ProofType::Register, 1, &[]);
    assert_eq!(send(&r, form("/register", &reg)).await.0, StatusCode::OK);
    assert_eq!(
        send(&r, form("/register", &reg)).await,
        (
            StatusCode::UNAUTHORIZED,
            r#"{"error":"invalid_proof"}"#.into()
        )
    );

    let login = wire(ProofType::Authenticate, 2, &[]);
    assert_eq!(
        send(&r, form("/login", &login)).await,
        (StatusCode::OK, "welcome".into())
    );
    // Same proof again, now at the challenge-mode route: refused (no
    // challenge, and already used).
    assert_eq!(
        send(&r, form("/login/challenge", &login)).await.0,
        StatusCode::UNAUTHORIZED
    );

    // The client signs the path it sends, /api/pay?x=1, although the nested
    // router sees /pay?x=1.
    let body = br#"{"amount":5}"#;
    let ctx = request_context("POST", b"/api/pay?x=1", &body_digest(body)).unwrap();
    let proof = wire(ProofType::Request, 3, &ctx);
    let req = Request::post("/api/pay?x=1")
        .header(header::AUTHORIZATION, format!("Knossos {proof}"))
        .body(Body::from(body.to_vec()))
        .unwrap();
    assert_eq!(send(&r, req).await, (StatusCode::OK, "paid 12".into()));

    // A different body under the same proof is refused.
    let req = Request::post("/api/pay?x=1")
        .header(header::AUTHORIZATION, format!("Knossos {proof}"))
        .body(Body::from(br#"{"amount":500}"#.to_vec()))
        .unwrap();
    assert_eq!(send(&r, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unknown_key_is_uniform() {
    let r = router();
    let login = wire(ProofType::Authenticate, 2, &[]);
    assert_eq!(
        send(&r, form("/login", &login)).await,
        (
            StatusCode::UNAUTHORIZED,
            r#"{"error":"invalid_proof"}"#.into()
        )
    );
}
