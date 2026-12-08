//! WebAssembly bindings for `knossos-core`, used by the browser SDK.
//!
//! Signing is split in two so that keys can stay inside `WebCrypto`:
//! [`prepare`] builds the transcript, the SDK signs it with non-extractable
//! keys, and [`PreparedProof::finish`] checks the proof and produces the
//! envelope. [`WasmKey`] is the fallback signer for an algorithm the
//! browser's `WebCrypto` lacks (Ed25519 in older browsers, ML-DSA-44 in all
//! but Chromium).
//!
//! Suites are named as in [`Suite::name`]: `ed25519`, `p384` and
//! `p384-mldsa44`, and the experimental `rsa2048`, `rsa3072` and
//! `rsa3072-mldsa44`, whose keys are always `WebCrypto` keys. A hybrid
//! proof is the classical signature followed by the ML-DSA-44 signature,
//! each over the same transcript.
//!
//! Randomness comes from the caller (`crypto.getRandomValues`), so the
//! module has no imports beyond what wasm-bindgen generates.

use knossos_core::{
    envelope::{ProofType, RecoveryBlock, Suite},
    identity::{KeyId, PublicKey, RpId, SiteKey},
    metadata::{Metadata, Platform},
    prove::{self, Prepared, ProofInput},
    recovery::RescueCode,
    transcript,
};
use ml_dsa::{ExpandedSigningKey, MlDsa44};
use p384::ecdsa::VerifyingKey as P384Key;
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

fn js_err(e: knossos_core::Error) -> JsError {
    JsError::new(&e.to_string())
}

fn array<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], JsError> {
    bytes
        .try_into()
        .map_err(|_| JsError::new(&format!("{what} must be {N} bytes")))
}

fn suite(name: &str) -> Result<Suite, JsError> {
    Suite::from_name(name).map_err(|_| JsError::new("unknown suite"))
}

fn proof_type(name: &str) -> Result<ProofType, JsError> {
    Ok(match name {
        "register" => ProofType::Register,
        "authenticate" => ProofType::Authenticate,
        "request" => ProofType::Request,
        "rotate" => ProofType::Rotate,
        "recover" => ProofType::Recover,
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

    /// The site persona tag, 16 bytes, sent at registration only when the
    /// site allows one account per person.
    ///
    /// # Errors
    ///
    /// If the tag is not 16 bytes.
    pub fn persona(&mut self, tag: &[u8]) -> Result<(), JsError> {
        self.inner.persona = Some(array(tag, "persona")?);
        Ok(())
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
    /// The bytes to sign: with Ed25519 (RFC 8032), ECDSA P-384 with
    /// SHA-384, and ML-DSA-44 with an empty context, as the suite requires.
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

    /// The suite name.
    ///
    /// # Errors
    ///
    /// If the proof was already finished.
    pub fn suite(&self) -> Result<String, JsError> {
        self.inner
            .as_ref()
            .map(|p| p.suite().name().into())
            .ok_or_else(|| JsError::new("proof already finished"))
    }

    /// Checks the proof (for the hybrid suite, the P-384 signature followed
    /// by the ML-DSA-44 signature) and returns the encoded envelope. A
    /// high-`s` ECDSA signature from `WebCrypto` is normalised first.
    ///
    /// # Errors
    ///
    /// If the proof is malformed or does not verify.
    pub fn finish(&mut self, proof: &[u8]) -> Result<Vec<u8>, JsError> {
        Ok(self.take()?.finish(proof).map_err(js_err)?.encode())
    }

    /// Like `finish`, for registration: returns the envelope followed by
    /// the public key.
    ///
    /// # Errors
    ///
    /// If this is not a registration proof, or as for `finish`.
    pub fn finish_registration(&mut self, proof: &[u8]) -> Result<Vec<u8>, JsError> {
        Ok(self
            .take()?
            .finish_registration(proof)
            .map_err(js_err)?
            .encode())
    }

    /// Like `finish_registration`, appending the recovery block the proof
    /// was prepared over (context `enrol_context(block)`).
    ///
    /// # Errors
    ///
    /// If the block is malformed, or as for `finish_registration`.
    pub fn finish_registration_with_recovery(
        &mut self,
        proof: &[u8],
        block: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        let block = RecoveryBlock::decode(block).map_err(js_err)?;
        Ok(self
            .take()?
            .finish_registration_with_recovery(proof, block)
            .map_err(js_err)?
            .encode())
    }
}

/// Builds the transcript for a proof.
///
/// `kind` is `register`, `authenticate`, `request` or `rotate`. `suite` is
/// `ed25519`, `p384` or `p384-mldsa44`, and `public_key` that suite's
/// encoding. `context` is empty except for request and rotation proofs.
///
/// # Errors
///
/// If any input is malformed, or the context does not suit the proof type.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    kind: &str,
    rp_id: &str,
    suite_name: &str,
    public_key: &[u8],
    timestamp_ms: f64,
    nonce: &[u8],
    metadata: &MetadataBuilder,
    context: &[u8],
) -> Result<PreparedProof, JsError> {
    let rp_id = RpId::new(rp_id).map_err(js_err)?;
    let public_key = PublicKey::from_bytes(suite(suite_name)?, public_key).map_err(js_err)?;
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

/// The context the current key signs in a rotation request: binds the next
/// key, its suite and its epoch.
///
/// # Errors
///
/// If the suite is unknown or the key is malformed.
#[wasm_bindgen]
pub fn rotate_context(
    next_suite: &str,
    next_public_key: &[u8],
    next_epoch: u32,
) -> Result<Vec<u8>, JsError> {
    let pk = PublicKey::from_bytes(suite(next_suite)?, next_public_key).map_err(js_err)?;
    Ok(transcript::rotate_context(&pk, next_epoch))
}

/// The context the next key signs in a rotation request: binds the current
/// key's identifier and the nonce of its rotate proof.
///
/// # Errors
///
/// If the key identifier or nonce is not 16 bytes.
#[wasm_bindgen]
pub fn rotate_accept_context(
    current_key_id: &[u8],
    current_nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    Ok(transcript::rotate_accept_context(
        knossos_core::identity::KeyId(array(current_key_id, "key id")?),
        &array(current_nonce, "nonce")?,
    ))
}

fn rescue_code(bytes: &[u8]) -> Result<RescueCode, JsError> {
    Ok(RescueCode::from_bytes(array(bytes, "rescue code")?))
}

/// Formats 16 random bytes as a rescue code: 28 characters in groups of
/// four, with a check value.
///
/// # Errors
///
/// If `bytes` is not 16 bytes.
#[wasm_bindgen]
pub fn rescue_code_encode(bytes: Vec<u8>) -> Result<String, JsError> {
    let raw = Zeroizing::new(bytes);
    Ok(rescue_code(&raw)?.encode().to_string())
}

/// Parses a rescue code as the user typed it into its 16 bytes.
///
/// # Errors
///
/// If it is mistyped: wrong length, unknown character or wrong check value.
#[wasm_bindgen]
pub fn rescue_code_parse(code: &str) -> Result<Vec<u8>, JsError> {
    Ok(RescueCode::parse(code)
        .map_err(|_| JsError::new("that rescue code is mistyped"))?
        .expose_secret()
        .to_vec())
}

/// The recovery handle for an account at this site, from its rescue code.
/// The account label does not enter it: the code is already per account.
///
/// # Errors
///
/// If the code is not 16 bytes, or the host name is invalid.
#[wasm_bindgen]
pub fn recovery_handle(code: Vec<u8>, rp_id: &str) -> Result<Vec<u8>, JsError> {
    let raw = Zeroizing::new(code);
    let rp_id = RpId::new(rp_id).map_err(js_err)?;
    Ok(rescue_code(&raw)?.recovery_handle(&rp_id).to_vec())
}

/// Encodes a recovery block: `suite || R || handle || u16(len(data)) ||
/// data`.
///
/// # Errors
///
/// If the key or handle is malformed, or the data too long.
#[wasm_bindgen]
pub fn recovery_block(
    suite_name: &str,
    public_key: &[u8],
    handle: &[u8],
    data: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    let key = PublicKey::from_bytes(suite(suite_name)?, public_key).map_err(js_err)?;
    let block = RecoveryBlock::new(key, array(handle, "handle")?, data).map_err(js_err)?;
    Ok(block.encode())
}

/// The context of a register proof that enrols `block`.
///
/// # Errors
///
/// If the block is malformed.
#[wasm_bindgen]
pub fn enrol_context(block: &[u8]) -> Result<Vec<u8>, JsError> {
    let block = RecoveryBlock::decode(block).map_err(js_err)?;
    Ok(transcript::enrol_context(&block))
}

/// The context the recovery key signs: binds the next key, its suite and
/// epoch, and the next recovery block.
///
/// # Errors
///
/// If the suite is unknown or a key or the block is malformed.
#[wasm_bindgen]
pub fn recover_context(
    next_suite: &str,
    next_public_key: &[u8],
    next_epoch: u32,
    next_block: &[u8],
) -> Result<Vec<u8>, JsError> {
    let pk = PublicKey::from_bytes(suite(next_suite)?, next_public_key).map_err(js_err)?;
    let block = RecoveryBlock::decode(next_block).map_err(js_err)?;
    Ok(transcript::recover_context(&pk, next_epoch, &block))
}

/// The context the next key signs in a recovery request: binds the
/// recovery key's identifier and the nonce of its proof.
///
/// # Errors
///
/// If the key identifier or nonce is not 16 bytes.
#[wasm_bindgen]
pub fn recover_accept_context(
    recovery_key_id: &[u8],
    recovery_nonce: &[u8],
) -> Result<Vec<u8>, JsError> {
    Ok(transcript::recover_accept_context(
        KeyId(array(recovery_key_id, "key id")?),
        &array(recovery_nonce, "nonce")?,
    ))
}

/// The 16-byte key identifier for a `suite` public key.
///
/// # Errors
///
/// If the suite is unknown or the key is malformed or weak.
#[wasm_bindgen]
pub fn key_id(suite_name: &str, public_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let pk = PublicKey::from_bytes(suite(suite_name)?, public_key).map_err(js_err)?;
    Ok(pk.key_id().0.to_vec())
}

/// The 49-byte compressed form of a P-384 public key, from the 97-byte
/// uncompressed form `WebCrypto` exports as `raw`.
///
/// # Errors
///
/// If the bytes are not a point on P-384.
#[wasm_bindgen]
pub fn p384_compress(sec1: &[u8]) -> Result<Vec<u8>, JsError> {
    let key = P384Key::from_sec1_bytes(sec1).map_err(|_| JsError::new("invalid P-384 key"))?;
    Ok(key.to_sec1_point(true).as_bytes().to_vec())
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

/// One algorithm's key held in WebAssembly memory: the fallback for an
/// algorithm the browser's `WebCrypto` lacks. Call `free()` when done; the
/// key is erased then.
#[wasm_bindgen]
pub struct WasmKey {
    inner: Key,
}

enum Key {
    /// Ed25519 or ECDSA P-384, as a one-algorithm site key; or a recovery
    /// key of any suite.
    Site(Box<SiteKey>),
    /// ML-DSA-44, the post-quantum half of the hybrid suite.
    MlDsa44(Box<ExpandedSigningKey<MlDsa44>>, Vec<u8>),
}

#[wasm_bindgen]
impl WasmKey {
    /// A key for `algorithm` (`ed25519`, `p384` or `ml-dsa-44`) from 32
    /// random bytes taken from `crypto.getRandomValues`. For ML-DSA-44 the
    /// bytes are the key-generation seed ξ of FIPS 204.
    ///
    /// # Errors
    ///
    /// If the algorithm is unknown or the seed is not 32 bytes.
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(algorithm: &str, seed: Vec<u8>) -> Result<WasmKey, JsError> {
        // Owned, so the copy wasm-bindgen made in WebAssembly memory is
        // erased here rather than freed with the seed still in it.
        let raw = Zeroizing::new(seed);
        let seed = Zeroizing::new(array::<32>(&raw, "seed")?);
        let inner = match algorithm {
            "ed25519" => Key::Site(Box::new(SiteKey::from_seed(Suite::Ed25519, &seed))),
            "p384" => Key::Site(Box::new(SiteKey::from_seed(Suite::EcdsaP384, &seed))),
            "ml-dsa-44" => {
                let mut xi = ml_dsa::Seed::default();
                xi.copy_from_slice(&seed[..]);
                let key = Box::new(ExpandedSigningKey::<MlDsa44>::from_seed(&xi));
                xi.zeroize();
                let public = key.verifying_key().encode().to_vec();
                Key::MlDsa44(key, public)
            }
            _ => return Err(JsError::new("unknown algorithm")),
        };
        Ok(Self { inner })
    }

    /// The recovery key of an account at this site, of `suite`, derived
    /// from its rescue code (16 bytes). Use it to sign one recovery request,
    /// then call `free()`.
    ///
    /// # Errors
    ///
    /// If the code is not 16 bytes, or the suite or host name is invalid.
    pub fn recovery(code: Vec<u8>, suite_name: &str, rp_id: &str) -> Result<WasmKey, JsError> {
        let raw = Zeroizing::new(code);
        let rp_id = RpId::new(rp_id).map_err(js_err)?;
        let suite = suite(suite_name)?;
        // This build cannot derive RSA keys (no prime search).
        if suite.is_experimental() {
            return Err(JsError::new(
                "recovery keys of the RSA suites are not supported here",
            ));
        }
        let key = rescue_code(&raw)?.recovery_key(suite, &rp_id);
        Ok(Self {
            inner: Key::Site(Box::new(key)),
        })
    }

    /// The public key: 32 bytes for Ed25519, 49 (compressed) for P-384,
    /// 1312 for ML-DSA-44, and for a recovery key of the hybrid suite both
    /// concatenated (1361).
    #[wasm_bindgen(js_name = publicKey)]
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        match &self.inner {
            Key::Site(k) => k.public_key().as_bytes().to_vec(),
            Key::MlDsa44(_, public) => public.clone(),
        }
    }

    /// Signs a transcript, hedged with `entropy`, 32 fresh random bytes.
    ///
    /// # Errors
    ///
    /// If `entropy` is not 32 bytes.
    pub fn sign(&self, transcript: &[u8], entropy: Vec<u8>) -> Result<Vec<u8>, JsError> {
        let raw = Zeroizing::new(entropy);
        let entropy = Zeroizing::new(array::<32>(&raw, "entropy")?);
        Ok(match &self.inner {
            Key::Site(k) => k.sign_hedged(transcript, &entropy),
            Key::MlDsa44(k, _) => {
                let mut rnd = ml_dsa::B32::default();
                rnd.copy_from_slice(&entropy[..]);
                // ML-DSA.Sign with an empty context string.
                let sig = k.sign_internal(&[&[0u8, 0u8], transcript], &rnd);
                rnd.zeroize();
                sig.encode().to_vec()
            }
        })
    }
}
