//! Knonos demo site: registration, login, request proofs and challenge mode.
//!
//! ```sh
//! scripts/build-web.sh
//! cargo run -p knonos-demo -- --addr 127.0.0.1:8080 --rp-id localhost
//! ```
//!
//! Then open <http://localhost:8080>. Everything is held in memory.
//!
//! Unlike a real deployment, the demo shows the server's internal rejection
//! reasons in its event log. Clients still receive only `invalid_proof` or
//! `clock_skew`.

use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use knonos_core::{
    envelope::{Envelope, ProofType},
    identity::{KeyId, PublicKey, RpId},
    metadata::Platform,
    now_ms,
};
use knonos_server::{
    Accepted, Freshness, MemoryReplayCache, Reason, Rejection, Verifier, challenge::ChallengeKey,
    http as carriers,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::services::ServeDir;

const SESSION_COOKIE: &str = "knonos_session";
const MAX_NAME: usize = 40;
const LOG_LEN: usize = 60;
const SESSION_TTL_MS: u64 = 12 * 60 * 60 * 1000;

/// What the server keeps per account: the 77 bytes from DESIGN.md
/// section 5, plus a display name for the demo.
#[derive(Clone)]
struct Account {
    user_id: [u8; 16],
    key_id: KeyId,
    public_key: PublicKey,
    epoch: u32,
    created_at_ms: u64,
    name: String,
    balance: i64,
}

impl Account {
    fn json(&self) -> Value {
        json!({
            "user_id": hex(&self.user_id),
            "key_id": hex(&self.key_id.0),
            "public_key": hex(self.public_key.as_bytes()),
            "suite": 1,
            "epoch": self.epoch,
            "created_at_ms": self.created_at_ms,
            "stored_bytes": 16 + 16 + 32 + 1 + 4 + 8,
            "name": self.name,
            "balance": self.balance,
        })
    }
}

struct Event {
    at_ms: u64,
    action: &'static str,
    outcome: String,
    detail: String,
}

struct App {
    verifier: Verifier<MemoryReplayCache>,
    /// The only origin allowed to post to the API, e.g. `http://localhost:8080`.
    origin: String,
    accounts: Mutex<HashMap<KeyId, Account>>,
    /// Session token to (account, expiry).
    sessions: Mutex<HashMap<String, (KeyId, u64)>>,
    events: Mutex<VecDeque<Event>>,
    accounts_created: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("writing to a String");
    }
    s
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("operating system randomness");
    b
}

impl App {
    fn log(&self, action: &'static str, outcome: impl Into<String>, detail: impl Into<String>) {
        let mut events = lock(&self.events);
        if events.len() == LOG_LEN {
            events.pop_back();
        }
        events.push_front(Event {
            at_ms: now_ms(),
            action,
            outcome: outcome.into(),
            detail: detail.into(),
        });
    }

    fn reject(&self, action: &'static str, r: Rejection) -> Response {
        let detail = match &r {
            Rejection::InvalidProof(reason) => describe(reason),
            Rejection::ClockSkew { server_time_ms } => {
                format!("timestamp outside the window; told client server time {server_time_ms}")
            }
        };
        let outcome = match r {
            Rejection::InvalidProof(_) => "401 invalid_proof",
            Rejection::ClockSkew { .. } => "401 clock_skew",
        };
        self.log(action, outcome, detail);
        r.into_response()
    }

    fn lookup(&self, id: KeyId) -> impl Future<Output = Option<PublicKey>> + use<> {
        let pk = lock(&self.accounts).get(&id).map(|a| a.public_key.clone());
        std::future::ready(pk)
    }

    fn session(&self, headers: &HeaderMap) -> Option<Account> {
        let token = cookie(headers, SESSION_COOKIE)?;
        let (key_id, expiry) = *lock(&self.sessions).get(&token)?;
        if expiry <= now_ms() {
            lock(&self.sessions).remove(&token);
            return None;
        }
        lock(&self.accounts).get(&key_id).cloned()
    }

    fn start_session(&self, key_id: KeyId) -> String {
        let token = URL_SAFE_NO_PAD.encode(random::<32>());
        let now = now_ms();
        let mut sessions = lock(&self.sessions);
        sessions.retain(|_, (_, expiry)| *expiry > now);
        sessions.insert(token.clone(), (key_id, now + SESSION_TTL_MS));
        drop(sessions);
        format!(
            "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
            SESSION_TTL_MS / 1000
        )
    }

    /// Refuses API posts from other origins: a cross-site form could
    /// otherwise sign the visitor in to the attacker's account (login CSRF).
    fn bad_origin(&self, action: &'static str, headers: &HeaderMap) -> Option<Response> {
        let seen = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if seen == Some(self.origin.as_str()) {
            return None;
        }
        self.log(
            action,
            "403",
            format!("Origin header {seen:?} is not {}", self.origin),
        );
        Some(
            (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "bad_origin" })),
            )
                .into_response(),
        )
    }

    /// Site policy on top of the proof: the origin the client signed must
    /// be this site's.
    fn bad_claimed_origin(&self, action: &'static str, accepted: &Accepted) -> Option<Response> {
        let claimed = accepted.envelope.metadata().origin.as_deref();
        if claimed == Some(self.origin.as_str()) {
            return None;
        }
        self.log(
            action,
            "401 invalid_proof",
            format!("proof valid, but it claims origin {claimed:?}"),
        );
        Some(Rejection::InvalidProof(Reason::Carrier("origin policy")).into_response())
    }
}

fn describe(reason: &Reason) -> String {
    match reason {
        Reason::Carrier(what) => format!("carrier: {what}"),
        Reason::Malformed(e) => format!("malformed envelope: {e}"),
        Reason::WrongType => "wrong proof type for this endpoint".into(),
        Reason::UnknownKey => "no account for this key_id".into(),
        Reason::Proof(e) => format!("proof check failed: {e}"),
        Reason::Challenge => "challenge missing, forged or expired".into(),
        Reason::Replay => "replay: this (key_id, nonce) was already accepted".into(),
        Reason::CacheUnavailable => "replay cache unavailable; failing closed".into(),
        other => format!("{other:?}"),
    }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

/// The envelope as the server parsed it, for the demo's inspector.
fn inspect(env: &Envelope, accepted: &Accepted, headers: &HeaderMap, verify_us: u128) -> Value {
    let md = env.metadata();
    let observed_origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let origin_matches = match (&md.origin, observed_origin) {
        (Some(claimed), Some(seen)) => Some(claimed == seen),
        _ => None,
    };
    json!({
        "type": format!("{:?}", env.kind()).to_lowercase(),
        "suite": env.suite().to_byte(),
        "key_id": hex(&env.key_id().0),
        "timestamp_ms": env.timestamp_ms(),
        "server_time_ms": now_ms(),
        "nonce": hex(env.nonce()),
        "metadata_len": env.metadata_bytes().len(),
        "envelope_len": env.encoded_len(),
        "proof": hex(env.proof()),
        "challenged": accepted.challenged,
        "verify_us": verify_us,
        "metadata": {
            "origin": md.origin,
            "platform": md.platform.map(|p| match p {
                Platform::Web => "web",
                Platform::Native => "native",
                Platform::Service => "service",
            }),
            "device_id": md.device_id.map(|d| hex(&d)),
            "client_version": md.client_version,
            "challenge": md.challenge.as_deref().map(hex),
            "site_token": md.site_token.as_deref().map(hex),
            "ext": md.ext,
        },
        "observed_origin": observed_origin,
        "origin_matches": origin_matches,
    })
}

fn mode_label(f: Freshness) -> &'static str {
    match f {
        Freshness::Timestamp => "timestamp",
        Freshness::Challenge => "challenge",
    }
}

async fn config(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!({
        "rp_id": app.verifier.rp_id().as_str(),
        "max_skew_ms": app.verifier.max_skew_ms,
        "challenge_ttl_ms": app.verifier.challenge_ttl_ms,
        "server_time_ms": now_ms(),
    }))
}

async fn challenge(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if let Some(r) = app.bad_origin("challenge", &headers) {
        return r;
    }
    let now = now_ms();
    let c = app.verifier.issue_challenge(now);
    app.log(
        "challenge",
        "200",
        "issued a stateless challenge (nothing stored)",
    );
    Json(json!({
        "challenge": URL_SAFE_NO_PAD.encode(c),
        "expires_at_ms": now + app.verifier.challenge_ttl_ms,
    }))
    .into_response()
}

/// Registration. The freshness mode is fixed by the route, never chosen by
/// the client.
async fn register(
    app: Arc<App>,
    freshness: Freshness,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(r) = app.bad_origin("register", &headers) {
        return r;
    }
    let wire = match carriers::envelope(&headers, &body) {
        Ok(w) => w,
        Err(r) => return app.reject("register", r),
    };
    let started = Instant::now();
    let accepted = match app.verifier.register(&wire, now_ms(), freshness).await {
        Ok(a) => a,
        Err(r) => return app.reject("register", r),
    };
    if let Some(r) = app.bad_claimed_origin("register", &accepted) {
        return r;
    }
    let verify_us = started.elapsed().as_micros();
    let key_id = accepted.verified.key_id;
    let name = accepted
        .envelope
        .metadata()
        .ext
        .get("name")
        .map(|n| n.trim().chars().take(MAX_NAME).collect::<String>())
        .filter(|n| !n.is_empty());
    let account = {
        let mut accounts = lock(&app.accounts);
        if accounts.contains_key(&key_id) {
            drop(accounts);
            app.log(
                "register",
                "409",
                "proof valid, but this key already has an account",
            );
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "already_registered" })),
            )
                .into_response();
        }
        let n = app.accounts_created.fetch_add(1, Ordering::Relaxed) + 1;
        let account = Account {
            user_id: random(),
            key_id,
            public_key: accepted.public_key.clone(),
            epoch: 0,
            created_at_ms: now_ms(),
            name: name.unwrap_or_else(|| format!("Persona {n}")),
            balance: 1_000,
        };
        accounts.insert(key_id, account.clone());
        account
    };
    app.log(
        "register",
        "200",
        format!(
            "new account {} for key {} ({} mode, verified in {verify_us} us)",
            account.name,
            hex(&key_id.0[..4]),
            mode_label(freshness)
        ),
    );
    let cookie = app.start_session(key_id);
    let proof = inspect(&accepted.envelope, &accepted, &headers, verify_us);
    (
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "account": account.json(), "proof": proof })),
    )
        .into_response()
}

/// Login. The freshness mode is fixed by the route.
async fn login(app: Arc<App>, freshness: Freshness, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = app.bad_origin("login", &headers) {
        return r;
    }
    let wire = match carriers::envelope(&headers, &body) {
        Ok(w) => w,
        Err(r) => return app.reject("login", r),
    };
    let started = Instant::now();
    let result = app
        .verifier
        .verify(
            &wire,
            ProofType::Authenticate,
            &[],
            now_ms(),
            freshness,
            |id| app.lookup(id),
        )
        .await;
    let verify_us = started.elapsed().as_micros();
    let accepted = match result {
        Ok(a) => a,
        Err(r) => return app.reject("login", r),
    };
    if let Some(r) = app.bad_claimed_origin("login", &accepted) {
        return r;
    }
    let key_id = accepted.verified.key_id;
    let Some(account) = lock(&app.accounts).get(&key_id).cloned() else {
        return app.reject("login", Rejection::InvalidProof(Reason::UnknownKey));
    };
    app.log(
        "login",
        "200",
        format!(
            "{} signed in ({} mode, verified in {verify_us} us)",
            account.name,
            mode_label(freshness)
        ),
    );
    let cookie = app.start_session(key_id);
    let proof = inspect(&accepted.envelope, &accepted, &headers, verify_us);
    (
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "account": account.json(), "proof": proof })),
    )
        .into_response()
}

async fn me(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    match app.session(&headers) {
        Some(a) => Json(json!({ "account": a.json() })).into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "no_session" })),
        )
            .into_response(),
    }
}

async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    if let Some(r) = app.bad_origin("logout", &headers) {
        return r;
    }
    if let Some(token) = cookie(&headers, SESSION_COOKIE) {
        lock(&app.sessions).remove(&token);
    }
    (
        [(
            header::SET_COOKIE,
            format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),
        )],
        StatusCode::NO_CONTENT,
    )
        .into_response()
}

#[derive(Deserialize)]
struct Transfer {
    to: String,
    amount: i64,
}

/// A sensitive call authorised by a request proof alone, with no session.
async fn transfer(
    State(app): State<Arc<App>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(r) = app.bad_origin("transfer", &headers) {
        return r;
    }
    let (wire, ctx) = match carriers::request_proof(&method, &uri, &headers, &body) {
        Ok(x) => x,
        Err(r) => return app.reject("transfer", r),
    };
    let started = Instant::now();
    let result = app
        .verifier
        .verify(
            &wire,
            ProofType::Request,
            &ctx,
            now_ms(),
            Freshness::Timestamp,
            |id| app.lookup(id),
        )
        .await;
    let verify_us = started.elapsed().as_micros();
    let accepted = match result {
        Ok(a) => a,
        Err(r) => return app.reject("transfer", r),
    };
    if let Some(r) = app.bad_claimed_origin("transfer", &accepted) {
        return r;
    }
    // Only now, with the body proven to be what the key holder signed, is
    // it worth parsing.
    let t: Transfer = match serde_json::from_slice(&body) {
        Ok(t) => t,
        Err(_) => {
            app.log("transfer", "400", "proof valid, body is not a transfer");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "bad_request" })),
            )
                .into_response();
        }
    };
    let to: String = t.to.trim().chars().take(MAX_NAME).collect();
    let key_id = accepted.verified.key_id;
    let account = {
        let mut accounts = lock(&app.accounts);
        let Some(a) = accounts.get_mut(&key_id) else {
            drop(accounts);
            return app.reject("transfer", Rejection::InvalidProof(Reason::UnknownKey));
        };
        if t.amount <= 0 || t.amount > a.balance || to.is_empty() {
            let detail = format!("proof valid, but {} cannot send {}", a.name, t.amount);
            drop(accounts);
            app.log("transfer", "422", detail);
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": "rejected_by_policy" })),
            )
                .into_response();
        }
        a.balance -= t.amount;
        a.clone()
    };
    app.log(
        "transfer",
        "200",
        format!(
            "{} sent {} to {to}; request bound to {method} {} and body (verified in {verify_us} us)",
            account.name,
            t.amount,
            uri.path_and_query().map_or("/", |p| p.as_str())
        ),
    );
    let proof = inspect(&accepted.envelope, &accepted, &headers, verify_us);
    Json(json!({
        "receipt": { "to": to, "amount": t.amount, "balance": account.balance },
        "proof": proof,
    }))
    .into_response()
}

async fn events(State(app): State<Arc<App>>) -> Json<Value> {
    let events = lock(&app.events);
    let list: Vec<Value> = events
        .iter()
        .map(|e| {
            json!({ "at_ms": e.at_ms, "action": e.action, "outcome": e.outcome, "detail": e.detail })
        })
        .collect();
    Json(json!({
        "events": list,
        "accounts": lock(&app.accounts).len(),
        "replay_cache_entries": app.verifier.cache().len(),
    }))
}

struct Args {
    addr: SocketAddr,
    rp_id: String,
    origin: Option<String>,
}

fn args() -> Result<Args, String> {
    let mut out = Args {
        addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
        rp_id: "localhost".into(),
        origin: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--addr" => out.addr = value()?.parse().map_err(|e| format!("--addr: {e}"))?,
            "--rp-id" => out.rp_id = value()?,
            "--origin" => out.origin = Some(value()?),
            "-h" | "--help" => {
                return Err(
                    "usage: knonos-demo [--addr 127.0.0.1:8080] [--rp-id localhost] [--origin http://localhost:8080]".into(),
                );
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(out)
}

#[tokio::main]
async fn main() {
    let args = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let rp_id = match RpId::new(&args.rp_id) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("--rp-id {}: {e}", args.rp_id);
            std::process::exit(2);
        }
    };
    let static_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/static");
    if !std::path::Path::new(static_dir)
        .join("vendor/index.js")
        .exists()
    {
        eprintln!("the browser SDK is not built; run scripts/build-web.sh first");
        std::process::exit(1);
    }
    let origin = args
        .origin
        .clone()
        .unwrap_or_else(|| format!("http://{}:{}", args.rp_id, args.addr.port()));
    let app = Arc::new(App {
        origin: origin.clone(),
        verifier: Verifier::new(
            rp_id,
            MemoryReplayCache::default(),
            ChallengeKey::generate().expect("operating system randomness"),
        ),
        accounts: Mutex::default(),
        sessions: Mutex::default(),
        events: Mutex::default(),
        accounts_created: AtomicU64::new(0),
    });
    let router = Router::new()
        .route("/api/config", get(config))
        .route("/api/challenge", post(challenge))
        .route(
            "/api/register",
            post(|State(a), h, b| register(a, Freshness::Timestamp, h, b)),
        )
        .route(
            "/api/register/challenge",
            post(|State(a), h, b| register(a, Freshness::Challenge, h, b)),
        )
        .route(
            "/api/login",
            post(|State(a), h, b| login(a, Freshness::Timestamp, h, b)),
        )
        .route(
            "/api/login/challenge",
            post(|State(a), h, b| login(a, Freshness::Challenge, h, b)),
        )
        .route("/api/me", get(me))
        .route("/api/logout", post(logout))
        .route("/api/transfer", post(transfer))
        .route("/api/events", get(events))
        .fallback_service(ServeDir::new(static_dir))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(args.addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("cannot listen on {}: {e}", args.addr);
            std::process::exit(1);
        });
    println!("knonos demo on {origin} (rp_id {})", args.rp_id);
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
}
