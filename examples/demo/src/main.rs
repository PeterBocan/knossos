//! Knossos demo site: registration, login, request proofs and challenge mode.
//!
//! ```sh
//! scripts/build-web.sh
//! cargo run -p knossos-demo -- --addr 127.0.0.1:8080 --rp-id localhost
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
    Extension, Json, Router,
    extract::{OriginalUri, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use knossos_core::{
    envelope::{Envelope, Suite},
    identity::{KeyId, PublicKey, RpId},
    metadata::Platform,
    now_ms,
};
use knossos_server::{
    Accepted, MemoryReplayCache, Reason, Rejection, Verifier,
    challenge::ChallengeKey,
    http::{Authenticated, ProofVerifier, Registered, Rotation, RotationVerifier, SignedRequest},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::services::ServeDir;

const SESSION_COOKIE: &str = "knossos_session";
const MAX_NAME: usize = 40;
const LOG_LEN: usize = 60;
const SESSION_TTL_MS: u64 = 12 * 60 * 60 * 1000;
const MAX_ACCOUNTS: usize = 10_000;
/// Registrations accepted per second, across all clients. Each one takes a
/// replay-cache entry under a new key, which per-key quotas cannot limit.
const REGISTRATIONS_PER_SECOND: u32 = 20;
/// Rotations accepted per second, across all accounts.
const ROTATIONS_PER_SECOND: u32 = 20;

/// What the server keeps per account: identifiers, the public key, suite,
/// epoch and creation time (77 bytes for Ed25519, 1406 for the hybrid
/// suite), plus a display name and balance for the demo.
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
            "suite": self.public_key.suite().name(),
            "epoch": self.epoch,
            "created_at_ms": self.created_at_ms,
            "stored_bytes": 16 + 16 + 1 + self.public_key.as_bytes().len() + 4 + 8,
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
    /// (second, registrations in it), for the registration rate limit.
    registration_window: Mutex<(u64, u32)>,
    /// (second, rotations in it), for the rotation rate limit.
    rotation_window: Mutex<(u64, u32)>,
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

    fn allow_registration(&self) -> bool {
        let second = now_ms() / 1000;
        let mut w = lock(&self.registration_window);
        if w.0 != second {
            *w = (second, 0);
        }
        w.1 += 1;
        w.1 <= REGISTRATIONS_PER_SECOND && lock(&self.accounts).len() < MAX_ACCOUNTS
    }

    /// Every rotation brings fresh key ids into the replay cache, which
    /// per-key quotas do not bound, so rotations are rate-limited like
    /// registrations. A real site would also limit each account.
    fn allow_rotation(&self) -> bool {
        let second = now_ms() / 1000;
        let mut w = lock(&self.rotation_window);
        if w.0 != second {
            *w = (second, 0);
        }
        w.1 += 1;
        w.1 <= ROTATIONS_PER_SECOND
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

impl ProofVerifier for App {
    type Cache = MemoryReplayCache;

    fn verifier(&self) -> &Verifier<MemoryReplayCache> {
        &self.verifier
    }

    fn public_key(&self, key_id: KeyId) -> impl Future<Output = Option<PublicKey>> + Send {
        let pk = lock(&self.accounts)
            .get(&key_id)
            .map(|a| a.public_key.clone());
        std::future::ready(pk)
    }
}

impl RotationVerifier for App {
    fn record(&self, key_id: KeyId) -> impl Future<Output = Option<(PublicKey, u32)>> + Send {
        let record = lock(&self.accounts)
            .get(&key_id)
            .map(|a| (a.public_key.clone(), a.epoch));
        std::future::ready(record)
    }
}

fn describe(reason: &Reason) -> String {
    match reason {
        Reason::Carrier(what) => format!("carrier: {what}"),
        Reason::Malformed(e) => format!("malformed envelope: {e}"),
        Reason::WrongType => "wrong proof type for this endpoint".into(),
        Reason::Suite(s) => format!("suite {} is not accepted here", s.name()),
        Reason::UnknownKey => "no account for this key_id".into(),
        Reason::Proof(e) => format!("proof check failed: {e}"),
        Reason::Challenge => "challenge missing, forged or expired".into(),
        Reason::Replay => "replay: this (key_id, nonce) was already accepted".into(),
        Reason::OverQuota => "this key has too many live proofs; over its quota".into(),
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
        "suite": env.suite().name(),
        "proof_len": env.proof().len(),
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

async fn config(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!({
        "rp_id": app.verifier.rp_id().as_str(),
        "max_skew_ms": app.verifier.max_skew_ms,
        "challenge_ttl_ms": app.verifier.challenge_ttl_ms,
        "suites": app.verifier.suites().iter().map(|s| s.name()).collect::<Vec<_>>(),
        "server_time_ms": now_ms(),
    }))
}

async fn challenge(State(app): State<Arc<App>>) -> Response {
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

fn mode(challenge: bool) -> &'static str {
    if challenge { "challenge" } else { "timestamp" }
}

/// Registration. The freshness mode is fixed by the route
/// (`register::<true>` requires a challenge), never chosen by the client.
async fn register<const CHALLENGE: bool>(
    State(app): State<Arc<App>>,
    Extension(Started(started)): Extension<Started>,
    headers: HeaderMap,
    proof: Result<Registered<CHALLENGE>, Rejection>,
) -> Response {
    let accepted = match proof {
        Ok(Registered(a)) => a,
        Err(r) => return app.reject("register", r),
    };
    if let Some(r) = app.bad_claimed_origin("register", &accepted) {
        return r;
    }
    let server_us = started.elapsed().as_micros();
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
        if accounts.len() >= MAX_ACCOUNTS {
            drop(accounts);
            app.log("register", "503", "demo account limit reached");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "full" })),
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
            "new account {} for key {} ({} mode, {server_us} us on the server)",
            account.name,
            hex(&key_id.0[..4]),
            mode(CHALLENGE)
        ),
    );
    let cookie = app.start_session(key_id);
    let proof = inspect(&accepted.envelope, &accepted, &headers, server_us);
    (
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "account": account.json(), "proof": proof })),
    )
        .into_response()
}

/// Login. The freshness mode is fixed by the route.
async fn login<const CHALLENGE: bool>(
    State(app): State<Arc<App>>,
    Extension(Started(started)): Extension<Started>,
    headers: HeaderMap,
    proof: Result<Authenticated<CHALLENGE>, Rejection>,
) -> Response {
    let accepted = match proof {
        Ok(Authenticated(a)) => a,
        Err(r) => return app.reject("login", r),
    };
    if let Some(r) = app.bad_claimed_origin("login", &accepted) {
        return r;
    }
    let server_us = started.elapsed().as_micros();
    let key_id = accepted.verified.key_id;
    let Some(account) = lock(&app.accounts).get(&key_id).cloned() else {
        return app.reject("login", Rejection::InvalidProof(Reason::UnknownKey));
    };
    app.log(
        "login",
        "200",
        format!(
            "{} signed in ({} mode, {server_us} us on the server)",
            account.name,
            mode(CHALLENGE)
        ),
    );
    let cookie = app.start_session(key_id);
    let proof = inspect(&accepted.envelope, &accepted, &headers, server_us);
    (
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "account": account.json(), "proof": proof })),
    )
        .into_response()
}

/// Moves the account to a new key, possibly of another suite. Requires a
/// server challenge (`Rotation` defaults to challenge mode).
async fn rotate(
    State(app): State<Arc<App>>,
    Extension(Started(started)): Extension<Started>,
    headers: HeaderMap,
    proof: Result<Rotation, Rejection>,
) -> Response {
    let rotated = match proof {
        Ok(Rotation(r)) => r,
        Err(r) => return app.reject("rotate", r),
    };
    for half in [&rotated.current, &rotated.next] {
        if let Some(r) = app.bad_claimed_origin("rotate", half) {
            return r;
        }
    }
    let server_us = started.elapsed().as_micros();
    let old_id = rotated.current.verified.key_id;
    let new_id = rotated.next.verified.key_id;
    let conflict = |detail: &str| {
        app.log("rotate", "409", format!("proof valid, but {detail}"));
        (StatusCode::CONFLICT, Json(json!({ "error": "conflict" }))).into_response()
    };
    let account = {
        let mut accounts = lock(&app.accounts);
        if accounts.contains_key(&new_id) {
            drop(accounts);
            return conflict("the new key already has an account");
        }
        // The record must still be the one the proof was checked against.
        let unchanged = accounts.get(&old_id).is_some_and(|a| {
            a.public_key == rotated.current.public_key
                && a.epoch.checked_add(1) == Some(rotated.next_epoch)
        });
        if !unchanged {
            drop(accounts);
            return conflict("the account changed while the rotation was checked");
        }
        let mut account = accounts.remove(&old_id).expect("checked above");
        account.key_id = new_id;
        account.public_key = rotated.next.public_key.clone();
        account.epoch = rotated.next_epoch;
        accounts.insert(new_id, account.clone());
        account
    };
    // Sessions of the old key end with it.
    lock(&app.sessions).retain(|_, (k, _)| *k != old_id);
    app.log(
        "rotate",
        "200",
        format!(
            "{} moved from {} key {} to {} key {} at epoch {} ({server_us} us on the server)",
            account.name,
            rotated.current.public_key.suite().name(),
            hex(&old_id.0[..4]),
            rotated.next.public_key.suite().name(),
            hex(&new_id.0[..4]),
            account.epoch,
        ),
    );
    let cookie = app.start_session(new_id);
    let proof = inspect(&rotated.next.envelope, &rotated.next, &headers, server_us);
    (
        [
            (header::SET_COOKIE, cookie),
            (
                header::HeaderName::from_static("knossos-key-id"),
                rotated.key_id_header(),
            ),
        ],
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
    Extension(Started(started)): Extension<Started>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    signed: Result<SignedRequest, Rejection>,
) -> Response {
    let SignedRequest {
        proof: accepted,
        body,
    } = match signed {
        Ok(s) => s,
        Err(r) => return app.reject("transfer", r),
    };
    if let Some(r) = app.bad_claimed_origin("transfer", &accepted) {
        return r;
    }
    let server_us = started.elapsed().as_micros();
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
            "{} sent {} to {to}; request bound to {method} {} and body ({server_us} us on the server)",
            account.name,
            t.amount,
            uri.path_and_query().map_or("/", |p| p.as_str())
        ),
    );
    let proof = inspect(&accepted.envelope, &accepted, &headers, server_us);
    Json(json!({
        "receipt": { "to": to, "amount": t.amount, "balance": account.balance },
        "proof": proof,
    }))
    .into_response()
}

/// When the request arrived, for the demo's server-time figure.
#[derive(Clone, Copy)]
struct Started(Instant);

/// Stamps each API request, and refuses posts from other origins: a
/// cross-site form could otherwise sign the visitor in to the attacker's
/// account (login CSRF).
async fn guard(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    req.extensions_mut().insert(Started(Instant::now()));
    if req.method() == Method::POST {
        let action = match req.uri().path() {
            "/api/register" | "/api/register/challenge" => "register",
            "/api/login" | "/api/login/challenge" => "login",
            "/api/transfer" => "transfer",
            "/api/challenge" => "challenge",
            "/api/logout" => "logout",
            "/api/rotate" => "rotate",
            _ => "post",
        };
        if let Some(r) = app.bad_origin(action, req.headers()) {
            return r;
        }
        // Checked before the proof is verified, so refused registrations
        // consume nothing.
        if action == "rotate" && !app.allow_rotation() {
            app.log("rotate", "429", "rotation rate limit reached");
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "slow_down" })),
            )
                .into_response();
        }
        if action == "register" && !app.allow_registration() {
            app.log("register", "429", "registration rate limit reached");
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "slow_down" })),
            )
                .into_response();
        }
    }
    next.run(req).await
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
    suites: Vec<Suite>,
}

fn args() -> Result<Args, String> {
    let mut out = Args {
        addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
        rp_id: "localhost".into(),
        origin: None,
        suites: Suite::ALL.to_vec(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--addr" => out.addr = value()?.parse().map_err(|e| format!("--addr: {e}"))?,
            "--rp-id" => out.rp_id = value()?,
            "--origin" => out.origin = Some(value()?),
            "--suites" => {
                out.suites = value()?
                    .split(',')
                    .map(|n| {
                        Suite::from_name(n.trim())
                            .map_err(|_| format!("--suites: unknown suite {n}"))
                    })
                    .collect::<Result<_, _>>()?;
            }
            "-h" | "--help" => {
                return Err(
                    "usage: knossos-demo [--addr 127.0.0.1:8080] [--rp-id localhost] [--origin http://localhost:8080] [--suites ed25519,p384,p384-mldsa44]".into(),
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
        )
        .with_suites(&args.suites),
        accounts: Mutex::default(),
        sessions: Mutex::default(),
        events: Mutex::default(),
        accounts_created: AtomicU64::new(0),
        registration_window: Mutex::default(),
        rotation_window: Mutex::default(),
    });
    let router = Router::new()
        .route("/api/config", get(config))
        .route("/api/challenge", post(challenge))
        .route("/api/register", post(register::<false>))
        .route("/api/register/challenge", post(register::<true>))
        .route("/api/login", post(login::<false>))
        .route("/api/login/challenge", post(login::<true>))
        .route("/api/me", get(me))
        .route("/api/logout", post(logout))
        .route("/api/rotate", post(rotate))
        .route("/api/transfer", post(transfer))
        .route("/api/events", get(events))
        .route_layer(middleware::from_fn_with_state(app.clone(), guard))
        .fallback_service(ServeDir::new(static_dir))
        .with_state(app);
    let listener = tokio::net::TcpListener::bind(args.addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("cannot listen on {}: {e}", args.addr);
            std::process::exit(1);
        });
    println!("knossos demo on {origin} (rp_id {})", args.rp_id);
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
}
