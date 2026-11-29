//! HTTP carriers and responses for axum (DESIGN.md section 6, Envelope).
//!
//! An envelope travels as base64url without padding, either in the
//! `knonos` field of an `application/x-www-form-urlencoded` body or in an
//! `Authorization: Knonos <envelope>` header. Request proofs must use the
//! header. A request carrying both is rejected.

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use knonos_core::transcript;

use crate::verifier::{Reason, Rejection};

/// The form field that carries an envelope.
pub const FORM_FIELD: &str = "knonos";

/// The `Authorization` scheme that carries an envelope.
pub const AUTH_SCHEME: &str = "Knonos";

/// Upper bound on an encoded envelope or registration, in characters.
const MAX_ENCODED: usize = 2048;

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

/// The envelope from `Authorization: Knonos <...>`, if present.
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

/// The envelope from the `knonos` field of a URL-encoded form body, if the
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
            return Err(carrier_err("several knonos fields"));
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
        let h = headers(&[(header::AUTHORIZATION, "Knonos AQID")]);
        assert_eq!(envelope(&h, b""), Ok(vec![1, 2, 3]));
        let h = headers(&[(header::AUTHORIZATION, "knonos AQID")]);
        assert_eq!(envelope(&h, b""), Ok(vec![1, 2, 3]));
        let h = headers(&[(header::CONTENT_TYPE, FORM)]);
        assert_eq!(envelope(&h, b"a=b&knonos=AQID&c"), Ok(vec![1, 2, 3]));
    }

    #[test]
    fn rejects_ambiguous_or_missing() {
        let both = headers(&[
            (header::AUTHORIZATION, "Knonos AQID"),
            (header::CONTENT_TYPE, FORM),
        ]);
        assert!(envelope(&both, b"knonos=AQID").is_err());
        let form = headers(&[(header::CONTENT_TYPE, FORM)]);
        assert!(envelope(&form, b"knonos=AQID&knonos=AQID").is_err());
        assert!(envelope(&form, b"knonos=AQID%3D").is_err());
        assert!(envelope(&form, b"knonos=AQI=").is_err(), "padding");
        assert!(envelope(&form, b"other=1").is_err());
        let two = headers(&[
            (header::AUTHORIZATION, "Knonos AQID"),
            (header::AUTHORIZATION, "Knonos AQID"),
        ]);
        assert!(envelope(&two, b"").is_err());
        let bearer = headers(&[(header::AUTHORIZATION, "Bearer AQID")]);
        assert!(envelope(&bearer, b"").is_err());
    }

    #[test]
    fn request_proofs_need_the_header() {
        let uri: Uri = "/pay?x=1".parse().unwrap();
        let form = headers(&[(header::CONTENT_TYPE, FORM)]);
        assert!(request_proof(&Method::POST, &uri, &form, b"knonos=AQID").is_err());
        let h = headers(&[(header::AUTHORIZATION, "Knonos AQID")]);
        let (env, ctx) = request_proof(&Method::POST, &uri, &h, b"{}").unwrap();
        assert_eq!(env, vec![1, 2, 3]);
        let expected =
            transcript::request_context("POST", b"/pay?x=1", &transcript::body_digest(b"{}"))
                .unwrap();
        assert_eq!(ctx, expected);
    }
}
