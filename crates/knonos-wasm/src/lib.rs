//! WebAssembly bindings for `knonos-core`, used by the browser SDK.
//!
//! Signing is split in two so that the key can stay inside `WebCrypto`:
//! [`prepare`] builds the transcript, the SDK signs it with a
//! non-extractable Ed25519 key, and [`PreparedProof::finish`] checks the
//! signature and produces the envelope. [`WasmKey`] is the fallback signer
//! for browsers without `WebCrypto` Ed25519.
//!
//! Randomness comes from the caller (`crypto.getRandomValues`), so the
//! module has no imports beyond what wasm-bindgen generates.

use knonos_core::{
    envelope::ProofType,
    identity::{PublicKey, RpId, SiteKey},
    metadata::{Metadata, Platform},
    prove::{self, Prepared, ProofInput},
    transcript,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn js_err(e: knonos_core::Error) -> JsError {
    JsError::new(&e.to_string())
}

fn array<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], JsError> {
    bytes
        .try_into()
        .map_err(|_| JsError::new(&format!("{what} must be {N} bytes")))
}

fn proof_type(name: &str) -> Result<ProofType, JsError> {
    Ok(match name {
        "register" => ProofType::Register,
        "authenticate" => ProofType::Authenticate,
        "request" => ProofType::Request,
        "rotate" => ProofType::Rotate,
        _ => return Err(JsError::new("unknown proof type")),
    })
}

fn timestamp(ms: f64) -> Result<u64, JsError> {
    // Date.now() values are integers well below 2^53.
    if ms.is_finite() && ms >= 0.0 && ms.fract() == 0.0 && ms < 9_007_199_254_740_992.0 {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(ms as u64)
    } else {
        Err(JsError::new("timestamp must be a non-negative integer"))
    }
}

/// Metadata to bind into a proof. Fields left unset are omitted.
#[wasm_bindgen]
#[derive(Default)]
pub struct MetadataBuilder {
    inner: Metadata,
}

#[wasm_bindgen]
impl MetadataBuilder {
    /// Empty metadata.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The page origin, e.g. `https://app.example.com`.
    pub fn origin(&mut self, origin: String) {
        self.inner.origin = Some(origin);
    }

    /// `web`, `native` or `service`.
    ///
    /// # Errors
    ///
    /// For any other value.
    pub fn platform(&mut self, platform: &str) -> Result<(), JsError> {
        self.inner.platform = Some(match platform {
            "web" => Platform::Web,
            "native" => Platform::Native,
            "service" => Platform::Service,
            _ => return Err(JsError::new("unknown platform")),
        });
        Ok(())
    }

    /// 16 random bytes created once per installation.
    ///
    /// # Errors
    ///
    /// If `id` is not 16 bytes.
    pub fn device_id(&mut self, id: &[u8]) -> Result<(), JsError> {
        self.inner.device_id = Some(array(id, "device_id")?);
        Ok(())
    }

    /// SDK name and version.
    pub fn client_version(&mut self, version: String) {
        self.inner.client_version = Some(version);
    }

    /// A challenge issued by the server, in challenge mode.
    pub fn challenge(&mut self, challenge: Vec<u8>) {
        self.inner.challenge = Some(challenge);
    }

    /// An opaque token issued by the site, such as an invitation.
    pub fn site_token(&mut self, token: Vec<u8>) {
        self.inner.site_token = Some(token);
    }

    /// An application-defined entry.
    pub fn ext(&mut self, key: String, value: String) {
        self.inner.ext.insert(key, value);
    }
}

/// A proof whose transcript is ready to sign.
#[wasm_bindgen]
pub struct PreparedProof {
    inner: Option<Prepared>,
}

impl PreparedProof {
    fn take(&mut self) -> Result<Prepared, JsError> {
        self.inner
            .take()
            .ok_or_else(|| JsError::new("proof already finished"))
    }
}

#[wasm_bindgen]
impl PreparedProof {
    /// The bytes to sign with plain Ed25519.
    ///
    /// # Errors
    ///
    /// If the proof was already finished.
    pub fn transcript(&self) -> Result<Vec<u8>, JsError> {
        self.inner
            .as_ref()
            .map(|p| p.transcript().to_vec())
            .ok_or_else(|| JsError::new("proof already finished"))
    }

    /// Checks the 64-byte signature and returns the encoded envelope.
    ///
    /// # Errors
    ///
    /// If the signature is malformed or does not verify.
    pub fn finish(&mut self, signature: &[u8]) -> Result<Vec<u8>, JsError> {
        let sig = array(signature, "signature")?;
        Ok(self.take()?.finish(sig).map_err(js_err)?.encode())
    }

    /// Like `finish`, for registration: returns the public key followed by
    /// the envelope.
    ///
    /// # Errors
    ///
    /// If this is not a registration proof, or as for `finish`.
    pub fn finish_registration(&mut self, signature: &[u8]) -> Result<Vec<u8>, JsError> {
        let sig = array(signature, "signature")?;
        Ok(self
            .take()?
            .finish_registration(sig)
            .map_err(js_err)?
            .encode())
    }
}

/// Builds the transcript for a proof.
///
/// `kind` is `register`, `authenticate`, `request` or `rotate`. `context` is
/// empty except for request and rotation proofs.
///
/// # Errors
///
/// If any input is malformed, or the context does not suit the proof type.
#[wasm_bindgen]
pub fn prepare(
    kind: &str,
    rp_id: &str,
    public_key: &[u8],
    timestamp_ms: f64,
    nonce: &[u8],
    metadata: &MetadataBuilder,
    context: &[u8],
) -> Result<PreparedProof, JsError> {
    let rp_id = RpId::new(rp_id).map_err(js_err)?;
    let public_key = PublicKey::from_bytes(&array(public_key, "public key")?).map_err(js_err)?;
    let prepared = prove::prepare(
        &public_key,
        &ProofInput {
            rp_id: &rp_id,
            kind: proof_type(kind)?,
            timestamp_ms: timestamp(timestamp_ms)?,
            nonce: array(nonce, "nonce")?,
            metadata: &metadata.inner,
            context,
        },
    )
    .map_err(js_err)?;
    Ok(PreparedProof {
        inner: Some(prepared),
    })
}

/// The context for a request proof: `target` is the path and query exactly
/// as sent, and `body` the raw request body.
///
/// # Errors
///
/// If the method is empty or a field is too long.
#[wasm_bindgen]
pub fn request_context(method: &str, target: &str, body: &[u8]) -> Result<Vec<u8>, JsError> {
    transcript::request_context(method, target.as_bytes(), &transcript::body_digest(body))
        .map(|c| c.to_vec())
        .map_err(js_err)
}

/// The 16-byte key identifier for a public key.
///
/// # Errors
///
/// If the key is malformed or weak.
#[wasm_bindgen]
pub fn key_id(public_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let pk = PublicKey::from_bytes(&array(public_key, "public key")?).map_err(js_err)?;
    Ok(pk.key_id().0.to_vec())
}

/// Checks that `rp_id` is a valid relying-party identifier.
///
/// # Errors
///
/// If it is not a lowercase host name.
#[wasm_bindgen]
pub fn check_rp_id(rp_id: &str) -> Result<(), JsError> {
    RpId::new(rp_id).map(|_| ()).map_err(js_err)
}

/// A site key held in WebAssembly memory: the fallback for browsers whose
/// `WebCrypto` lacks Ed25519. Call `free()` when done; the key is erased then.
#[wasm_bindgen]
pub struct WasmKey {
    key: SiteKey,
}

#[wasm_bindgen]
impl WasmKey {
    /// A key from a 32-byte seed taken from `crypto.getRandomValues`.
    ///
    /// # Errors
    ///
    /// If the seed is not 32 bytes.
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(seed: &[u8]) -> Result<WasmKey, JsError> {
        let seed = Zeroizing::new(array::<32>(seed, "seed")?);
        Ok(Self {
            key: SiteKey::from_seed(&seed),
        })
    }

    /// The 32-byte public key.
    #[wasm_bindgen(js_name = publicKey)]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.key.public_key().as_bytes().to_vec()
    }

    /// Signs a transcript with a hedged nonce; `entropy` is 32 fresh random
    /// bytes.
    ///
    /// # Errors
    ///
    /// If `entropy` is not 32 bytes.
    pub fn sign(&self, transcript: &[u8], entropy: &[u8]) -> Result<Vec<u8>, JsError> {
        let entropy = Zeroizing::new(array::<32>(entropy, "entropy")?);
        Ok(self.key.sign_hedged(transcript, &entropy).to_vec())
    }
}
