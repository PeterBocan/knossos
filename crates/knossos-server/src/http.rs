//! HTTP carriers and responses for axum (spec section 5.1).
//!
//! An envelope travels as base64url without padding, either in the
//! `knossos` field of an `application/x-www-form-urlencoded` body or in an
//! `Authorization: Knossos <envelope>` header. Request proofs must use the
//! header. A request carrying both is rejected.

use std::{future::Future, sync::Arc};

use axum::{
    body::{Body, Bytes},
    extract::{FromRequest, OriginalUri, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use knossos_core::{
    envelope::ProofType,
    identity::{KeyId, PublicKey},
    transcript,
};

use crate::{
    replay::ReplayCache,
    verifier::{
        Accepted, Freshness, Reason, Recovered, Rejection, Rotated, RotationRecord, Verifier,
    },
};

/// The form field that carries an envelope.
pub const FORM_FIELD: &str = "knossos";

/// The response header that confirms which key a record now has, as
/// lowercase hex of the key identifier.
pub const KEY_ID_HEADER: &str = "Knossos-Key-Id";

/// The response header that says a confirmed rotation takes effect only
/// after a cooling-off period, in milliseconds (spec section 6.5). Until
/// then the current key keeps working and can cancel the rotation.
pub const ROTATION_DELAY_HEADER: &str = "Knossos-Rotation-Delay-Ms";

/// The `Authorization` scheme that carries an envelope.
pub const AUTH_SCHEME: &str = "Knossos";

/// Upper bound on an encoded request, in characters: the largest registration, rotation or recovery request of
/// any suites in base64url.
const MAX_ENCODED: usize = (max(
    knossos_core::envelope::MAX_RECOVERY_LEN,
    max(
        knossos_core::envelope::MAX_ROTATION_LEN,
        knossos_core::envelope::MAX_REGISTRATION_LEN,
    ),
) * 4)
    .div_ceil(3);

const fn max(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

fn carrier_err(what: &'static str) -> Rejection {
    Rejection::InvalidProof(Reason::Carrier(what))
}

fn decode(text: &str) -> Result<Vec<u8>, Rejection> {
    if text.len() > MAX_ENCODED {
        return Err(carrier_err("envelope too long"));
    }
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| carrier_err("bad base64url"))
}

/// The envelope from `Authorization: Knossos <...>`, if present.
///
/// # Errors
///
/// If there is more than one `Authorization` header, or the value is not
/// base64url.
pub fn from_header(headers: &HeaderMap) -> Result<Option<Vec<u8>>, Rejection> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(carrier_err("several Authorization headers"));
    }
    let value = value
        .to_str()
        .map_err(|_| carrier_err("bad Authorization header"))?;
    let Some((scheme, rest)) = value.split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case(AUTH_SCHEME) {
        return Ok(None);
    }
    decode(rest.trim()).map(Some)
}

/// The envelope from the `knossos` field of a URL-encoded form body, if the
/// body is such a form and has the field.
///
/// # Errors
///
/// If the field appears more than once or is not base64url.
pub fn from_form(headers: &HeaderMap, body: &[u8]) -> Result<Option<Vec<u8>>, Rejection> {
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return Ok(None);
    }
    let mut found = None;
    for pair in body.split(|&b| b == b'&') {
        let (name, value) = match pair.iter().position(|&b| b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &pair[pair.len()..]),
        };
        if name != FORM_FIELD.as_bytes() {
            continue;
        }
        if found.is_some() {
            return Err(carrier_err("several knossos fields"));
        }
        // base64url never needs percent-encoding, so accept only its
        // alphabet; anything else is not a valid envelope.
        let text = core::str::from_utf8(value).map_err(|_| carrier_err("bad form field"))?;
        found = Some(decode(text)?);
    }
    Ok(found)
}

/// The envelope for a login or registration form: from the form field or
/// the header, but not both.
///
/// # Errors
///
/// If neither or both carriers are present, or the value is malformed.
pub fn envelope(headers: &HeaderMap, body: &[u8]) -> Result<Vec<u8>, Rejection> {
    match (from_header(headers)?, from_form(headers, body)?) {
        (Some(e), None) | (None, Some(e)) => Ok(e),
        (Some(_), Some(_)) => Err(carrier_err("both carriers present")),
        (None, None) => Err(carrier_err("no envelope")),
    }
}

/// The envelope and server-computed context for a request proof. The
/// envelope must be in the header; the body is the request's payload.
///
/// `uri` must be the URI as the client sent it. Inside a router mounted with
/// `Router::nest`, or behind a proxy that rewrites paths, pass axum's
/// `OriginalUri` (or the external path), not the stripped `Uri`. The method
/// is hashed exactly as received.
///
/// # Errors
///
/// If the header is missing, the body also carries an envelope, or the
/// target is too long.
pub fn request_proof(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), Rejection> {
    let env = from_header(headers)?.ok_or(carrier_err("request proofs use the header"))?;
    if from_form(headers, body)?.is_some() {
        return Err(carrier_err("both carriers present"));
    }
    let target = uri.path_and_query().map_or("/", |pq| pq.as_str());
    let ctx = transcript::request_context(
        method.as_str(),
        target.as_bytes(),
        &transcript::body_digest(body),
    )
    .map_err(|_| carrier_err("request target too long"))?;
    Ok((env, ctx))
}

impl IntoResponse for Rejection {
    /// `401 {"error":"invalid_proof"}` for every failure except clock skew,
    /// which is `401 {"error":"clock_skew","server_time_ms":...}`.
    fn into_response(self) -> Response {
        let body = match self {
            Rejection::InvalidProof(_) => serde_json::json!({ "error": "invalid_proof" }),
            Rejection::ClockSkew { server_time_ms } => serde_json::json!({
                "error": "clock_skew",
                "server_time_ms": server_time_ms,
            }),
        };
        let mut res = Response::new(Body::from(body.to_string()));
        *res.status_mut() = StatusCode::UNAUTHORIZED;
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(AUTH_SCHEME),
        );
        res
    }
}

/// Application state the extractors verify with. Implement it for your
/// router's state type.
///
/// The extractors check the proof only. Site policy stays with the caller:
/// compare the metadata `origin` with the expected origin (spec section
/// 4, key 1), check the `Origin` header against cross-site posts, and
/// rate-limit registration. Every registration brings a fresh `key_id`, so
/// per-key replay quotas do not bound it.
pub trait ProofVerifier: Send + Sync {
    /// The replay cache the verifier uses.
    type Cache: ReplayCache;

    /// The verifier for this relying party.
    fn verifier(&self) -> &Verifier<Self::Cache>;

    /// The stored public key for `key_id`, if an account has it.
    ///
    /// Return an already parsed key, for example from an in-memory cache.
    /// Parsing a stored record costs up to about 70 µs for the hybrid suite
    /// (ML-DSA key expansion), and a lookup miss does no parsing, so parsing
    /// here would let response times reveal which keys are registered.
    fn public_key(&self, key_id: KeyId) -> impl Future<Output = Option<PublicKey>> + Send;
}

impl<T: ProofVerifier> ProofVerifier for Arc<T> {
    type Cache = T::Cache;

    fn verifier(&self) -> &Verifier<Self::Cache> {
        (**self).verifier()
    }

    fn public_key(&self, key_id: KeyId) -> impl Future<Output = Option<PublicKey>> + Send {
        (**self).public_key(key_id)
    }
}

fn freshness(challenge: bool) -> Freshness {
    if challenge {
        Freshness::Challenge
    } else {
        Freshness::Timestamp
    }
}

async fn body_bytes<S: Send + Sync>(req: Request, state: &S) -> Result<Bytes, Rejection> {
    Bytes::from_request(req, state)
        .await
        .map_err(|_| carrier_err("unreadable body"))
}

/// A verified registration request, from the form field or the header. The
/// handler stores the account.
///
/// With `CHALLENGE = true` the proof must carry a valid server challenge.
#[derive(Debug, Clone)]
pub struct Registered<const CHALLENGE: bool = false>(pub Accepted);

impl<S: ProofVerifier, const CHALLENGE: bool> FromRequest<S> for Registered<CHALLENGE> {
    type Rejection = Rejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Rejection> {
        let headers = req.headers().clone();
        let body = body_bytes(req, state).await?;
        let wire = envelope(&headers, &body)?;
        state
            .verifier()
            .register(&wire, knossos_core::now_ms(), freshness(CHALLENGE))
            .await
            .map(Self)
    }
}

/// A verified authentication proof, from the form field or the header.
///
/// With `CHALLENGE = true` the proof must carry a valid server challenge.
#[derive(Debug, Clone)]
pub struct Authenticated<const CHALLENGE: bool = false>(pub Accepted);

impl<S: ProofVerifier, const CHALLENGE: bool> FromRequest<S> for Authenticated<CHALLENGE> {
    type Rejection = Rejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Rejection> {
        let headers = req.headers().clone();
        let body = body_bytes(req, state).await?;
        let wire = envelope(&headers, &body)?;
        state
            .verifier()
            .verify(
                &wire,
                ProofType::Authenticate,
                &[],
                knossos_core::now_ms(),
                freshness(CHALLENGE),
                |id| state.public_key(id),
            )
            .await
            .map(Self)
    }
}

/// A request authorised by a request proof in the `Authorization` header,
/// bound to the method, the path and query as the client sent them, and the
/// body. The body is returned for the handler to parse, now that it is
/// known to be what the key holder signed.
#[derive(Debug, Clone)]
pub struct SignedRequest<const CHALLENGE: bool = false> {
    /// The verified proof.
    pub proof: Accepted,
    /// The request body.
    pub body: Bytes,
}

impl<S: ProofVerifier, const CHALLENGE: bool> FromRequest<S> for SignedRequest<CHALLENGE> {
    type Rejection = Rejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Rejection> {
        let method = req.method().clone();
        // The URI before any `Router::nest` stripped its prefix.
        let uri = req
            .extensions()
            .get::<OriginalUri>()
            .map_or_else(|| req.uri().clone(), |o| o.0.clone());
        let headers = req.headers().clone();
        let body = body_bytes(req, state).await?;
        let (wire, ctx) = request_proof(&method, &uri, &headers, &body)?;
        let proof = state
            .verifier()
            .verify(
                &wire,
                ProofType::Request,
                &ctx,
                knossos_core::now_ms(),
                freshness(CHALLENGE),
                |id| state.public_key(id),
            )
            .await?;
        Ok(Self { proof, body })
    }
}

/// A site that supports key rotation: it can also return a record's epoch.
pub trait RotationVerifier: ProofVerifier {
    /// The stored public key and epoch for `key_id`, if an account has it.
    /// As for [`ProofVerifier::public_key`], return an already parsed key.
    fn record(&self, key_id: KeyId) -> impl Future<Output = Option<RotationRecord>> + Send;
}

impl<T: RotationVerifier> RotationVerifier for Arc<T> {
    fn record(&self, key_id: KeyId) -> impl Future<Output = Option<RotationRecord>> + Send {
        (**self).record(key_id)
    }
}

/// A verified rotation request, from the form field or the header. The
/// handler replaces the record, after checking that no other record already
/// has the next key.
///
/// Challenge mode is the default (`CHALLENGE = true`), since rotation hands
/// the account to a new key. Rate-limit this endpoint per account: each
/// rotation brings a fresh `key_id`, which per-key replay quotas do not
/// bound.
///
/// Answer a successful rotation with [`KEY_ID_HEADER`] set to
/// [`Rotated::key_id_header`]: the browser SDK adopts the new key only when
/// the response confirms it, and keeps it pending otherwise.
#[derive(Debug, Clone)]
pub struct Rotation<const CHALLENGE: bool = true>(pub Rotated);

impl<S: RotationVerifier, const CHALLENGE: bool> FromRequest<S> for Rotation<CHALLENGE> {
    type Rejection = Rejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Rejection> {
        let headers = req.headers().clone();
        let body = body_bytes(req, state).await?;
        let wire = envelope(&headers, &body)?;
        state
            .verifier()
            .rotate(&wire, knossos_core::now_ms(), freshness(CHALLENGE), |id| {
                state.record(id)
            })
            .await
            .map(Self)
    }
}

/// Lookup of a record by its recovery key, for [`Recovery`].
pub trait RecoveryVerifier: ProofVerifier {
    /// The stored recovery key and the record's epoch, for the recovery
    /// key's identifier.
    fn recovery_record(
        &self,
        recovery_key_id: KeyId,
    ) -> impl Future<Output = Option<(PublicKey, u32)>> + Send;
}

impl<T: RecoveryVerifier> RecoveryVerifier for Arc<T> {
    fn recovery_record(
        &self,
        recovery_key_id: KeyId,
    ) -> impl Future<Output = Option<(PublicKey, u32)>> + Send {
        (**self).recovery_record(recovery_key_id)
    }
}

/// A verified recovery request from the `knossos` form field. Timestamp
/// mode by default: the recovery key is held offline, so a proof made with
/// it cannot be pre-computed by script that borrowed the account's key.
#[derive(Debug, Clone)]
pub struct Recovery<const CHALLENGE: bool = false>(pub Recovered);

impl<S: RecoveryVerifier, const CHALLENGE: bool> FromRequest<S> for Recovery<CHALLENGE> {
    type Rejection = Rejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Rejection> {
        let headers = req.headers().clone();
        let body = body_bytes(req, state).await?;
        let wire = envelope(&headers, &body)?;
        state
            .verifier()
            .recover(&wire, knossos_core::now_ms(), freshness(CHALLENGE), |id| {
                state.recovery_record(id)
            })
            .await
            .map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(header::HeaderName, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(k.clone(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    #[test]
    fn reads_either_carrier() {
        let h = headers(&[(header::AUTHORIZATION, "Knossos AQID")]);
        assert_eq!(envelope(&h, b""), Ok(vec![1, 2, 3]));
        let h = headers(&[(header::AUTHORIZATION, "knossos AQID")]);
        assert_eq!(envelope(&h, b""), Ok(vec![1, 2, 3]));
        let h = headers(&[(header::CONTENT_TYPE, FORM)]);
        assert_eq!(envelope(&h, b"a=b&knossos=AQID&c"), Ok(vec![1, 2, 3]));
    }

    #[test]
    fn rejects_ambiguous_or_missing() {
        let both = headers(&[
            (header::AUTHORIZATION, "Knossos AQID"),
            (header::CONTENT_TYPE, FORM),
        ]);
        assert!(envelope(&both, b"knossos=AQID").is_err());
        let form = headers(&[(header::CONTENT_TYPE, FORM)]);
        assert!(envelope(&form, b"knossos=AQID&knossos=AQID").is_err());
        assert!(envelope(&form, b"knossos=AQID%3D").is_err());
        assert!(envelope(&form, b"knossos=AQI=").is_err(), "padding");
        assert!(envelope(&form, b"other=1").is_err());
        let two = headers(&[
            (header::AUTHORIZATION, "Knossos AQID"),
            (header::AUTHORIZATION, "Knossos AQID"),
        ]);
        assert!(envelope(&two, b"").is_err());
        let bearer = headers(&[(header::AUTHORIZATION, "Bearer AQID")]);
        assert!(envelope(&bearer, b"").is_err());
    }

    #[test]
    fn request_proofs_need_the_header() {
        let uri: Uri = "/pay?x=1".parse().unwrap();
        let form = headers(&[(header::CONTENT_TYPE, FORM)]);
        assert!(request_proof(&Method::POST, &uri, &form, b"knossos=AQID").is_err());
        let h = headers(&[(header::AUTHORIZATION, "Knossos AQID")]);
        let (env, ctx) = request_proof(&Method::POST, &uri, &h, b"{}").unwrap();
        assert_eq!(env, vec![1, 2, 3]);
        let expected =
            transcript::request_context("POST", b"/pay?x=1", &transcript::body_digest(b"{}"))
                .unwrap();
        assert_eq!(ctx, expected);
    }
}
