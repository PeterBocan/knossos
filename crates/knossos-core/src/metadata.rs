//! Request metadata: what the client asserts about where a proof comes from.
//!
//! Metadata is encoded as a deterministic CBOR map with integer keys and
//! hashed into the proof, so it cannot be altered or removed. It is a claim by
//! the key holder, not a fact: verifiers should compare it with what they
//! observe directly.
//!
//! | Key | Field | CBOR type |
//! | --- | --- | --- |
//! | 1 | `origin` | text |
//! | 2 | `platform` | text: `web`, `native` or `service` |
//! | 3 | `device_id` | bytes, exactly 16 |
//! | 4 | `client_version` | text |
//! | 5 | `challenge` | bytes |
//! | 6 | `channel_binding` | bytes |
//! | 7 | `site_token` | bytes |
//! | 8 | `ext` | map of text to text, non-empty |
//! | 9 | `persona` | bytes, exactly 16: the site persona tag, at registration when the site asks |
//!
//! Empty metadata is encoded as zero bytes, never as an empty map. Absent
//! fields are omitted. Unknown keys are rejected.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use crate::{
    Error,
    cbor::{self, MAJOR_MAP, MAJOR_UINT, Reader},
};

/// Maximum encoded metadata length in bytes.
pub const MAX_METADATA_LEN: usize = 1024;

const KEY_ORIGIN: u64 = 1;
const KEY_PLATFORM: u64 = 2;
const KEY_DEVICE_ID: u64 = 3;
const KEY_CLIENT_VERSION: u64 = 4;
const KEY_CHALLENGE: u64 = 5;
const KEY_CHANNEL_BINDING: u64 = 6;
const KEY_SITE_TOKEN: u64 = 7;
const KEY_EXT: u64 = 8;
const KEY_PERSONA: u64 = 9;

/// The kind of environment the proof was produced in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Platform {
    /// A web page or browser extension.
    Web,
    /// A native application.
    Native,
    /// A server or other unattended process.
    Service,
}

impl Platform {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Native => "native",
            Self::Service => "service",
        }
    }

    fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "web" => Ok(Self::Web),
            "native" => Ok(Self::Native),
            "service" => Ok(Self::Service),
            _ => Err(Error::InvalidMetadata("unknown platform")),
        }
    }
}

/// The metadata map. Every field is optional.
///
/// `Debug` shows only the lengths of `challenge`, `channel_binding` and
/// `site_token`, so they do not end up in logs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    /// Full origin as the client sees it, e.g. `https://app.example.com`.
    pub origin: Option<String>,
    /// Environment the proof was produced in.
    pub platform: Option<Platform>,
    /// Random identifier created per installation; not a hardware identifier.
    pub device_id: Option<[u8; 16]>,
    /// SDK name and version.
    pub client_version: Option<String>,
    /// Server challenge, in challenge mode only.
    pub challenge: Option<Vec<u8>>,
    /// TLS exporter value; native clients only.
    pub channel_binding: Option<Vec<u8>>,
    /// Opaque token issued by the site, e.g. an invitation.
    pub site_token: Option<Vec<u8>>,
    /// Application-defined entries. Empty means absent.
    pub ext: BTreeMap<String, String>,
    /// The persona tag for this site
    /// ([`RootSecret::site_persona`](crate::identity::RootSecret::site_persona)),
    /// sent at registration only when the site allows one account per
    /// person.
    pub persona: Option<[u8; 16]>,
}

impl core::fmt::Debug for Metadata {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        struct Redacted(Option<usize>);
        impl core::fmt::Debug for Redacted {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self.0 {
                    Some(n) => write!(f, "<{n} bytes>"),
                    None => f.write_str("None"),
                }
            }
        }
        f.debug_struct("Metadata")
            .field("origin", &self.origin)
            .field("platform", &self.platform)
            .field("device_id", &self.device_id)
            .field("client_version", &self.client_version)
            .field(
                "challenge",
                &Redacted(self.challenge.as_ref().map(Vec::len)),
            )
            .field(
                "channel_binding",
                &Redacted(self.channel_binding.as_ref().map(Vec::len)),
            )
            .field(
                "site_token",
                &Redacted(self.site_token.as_ref().map(Vec::len)),
            )
            .field("ext", &self.ext)
            .field("persona", &Redacted(self.persona.map(|p| p.len())))
            .finish()
    }
}

impl Metadata {
    /// Whether no field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entry_count() == 0
    }

    fn entry_count(&self) -> u64 {
        u64::from(self.origin.is_some())
            + u64::from(self.platform.is_some())
            + u64::from(self.device_id.is_some())
            + u64::from(self.client_version.is_some())
            + u64::from(self.challenge.is_some())
            + u64::from(self.channel_binding.is_some())
            + u64::from(self.site_token.is_some())
            + u64::from(!self.ext.is_empty())
            + u64::from(self.persona.is_some())
    }

    /// Encodes the map canonically.
    ///
    /// # Errors
    ///
    /// [`Error::MetadataTooLong`] if the encoding exceeds
    /// [`MAX_METADATA_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let count = self.entry_count();
        if count == 0 {
            return Ok(out);
        }
        cbor::write_head(&mut out, MAJOR_MAP, count);
        let key = |out: &mut Vec<u8>, k| cbor::write_head(out, MAJOR_UINT, k);
        if let Some(v) = &self.origin {
            key(&mut out, KEY_ORIGIN);
            cbor::write_text(&mut out, v);
        }
        if let Some(v) = self.platform {
            key(&mut out, KEY_PLATFORM);
            cbor::write_text(&mut out, v.as_str());
        }
        if let Some(v) = &self.device_id {
            key(&mut out, KEY_DEVICE_ID);
            cbor::write_bytes(&mut out, v);
        }
        if let Some(v) = &self.client_version {
            key(&mut out, KEY_CLIENT_VERSION);
            cbor::write_text(&mut out, v);
        }
        if let Some(v) = &self.challenge {
            key(&mut out, KEY_CHALLENGE);
            cbor::write_bytes(&mut out, v);
        }
        if let Some(v) = &self.channel_binding {
            key(&mut out, KEY_CHANNEL_BINDING);
            cbor::write_bytes(&mut out, v);
        }
        if let Some(v) = &self.site_token {
            key(&mut out, KEY_SITE_TOKEN);
            cbor::write_bytes(&mut out, v);
        }
        if !self.ext.is_empty() {
            key(&mut out, KEY_EXT);
            cbor::write_head(&mut out, MAJOR_MAP, self.ext.len() as u64);
            // Deterministic CBOR orders map keys by their encoded bytes,
            // which differs from string order when lengths differ.
            let mut entries: Vec<(Vec<u8>, &String)> = self
                .ext
                .iter()
                .map(|(k, v)| {
                    let mut ek = Vec::with_capacity(k.len() + 3);
                    cbor::write_text(&mut ek, k);
                    (ek, v)
                })
                .collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            for (ek, v) in entries {
                out.extend_from_slice(&ek);
                cbor::write_text(&mut out, v);
            }
        }
        if let Some(v) = &self.persona {
            key(&mut out, KEY_PERSONA);
            cbor::write_bytes(&mut out, v);
        }
        if out.len() > MAX_METADATA_LEN {
            return Err(Error::MetadataTooLong);
        }
        Ok(out)
    }

    /// Decodes metadata, accepting only the canonical encoding.
    ///
    /// # Errors
    ///
    /// [`Error::MetadataTooLong`], [`Error::Truncated`],
    /// [`Error::TrailingBytes`] or [`Error::InvalidMetadata`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_METADATA_LEN {
            return Err(Error::MetadataTooLong);
        }
        let mut md = Self::default();
        if bytes.is_empty() {
            return Ok(md);
        }
        let mut r = Reader::new(bytes);
        let count = r.expect(MAJOR_MAP, "metadata must be a map")?;
        if count == 0 {
            return Err(Error::InvalidMetadata(
                "empty map must be encoded as no bytes",
            ));
        }
        let mut last_key = 0u64;
        for _ in 0..count {
            let k = r.expect(MAJOR_UINT, "map keys must be unsigned integers")?;
            if k <= last_key {
                return Err(Error::InvalidMetadata("keys not in ascending order"));
            }
            last_key = k;
            match k {
                KEY_ORIGIN => md.origin = Some(r.text()?.into()),
                KEY_PLATFORM => md.platform = Some(Platform::parse(r.text()?)?),
                KEY_DEVICE_ID => {
                    let raw = r.bytes()?;
                    md.device_id = Some(
                        raw.try_into()
                            .map_err(|_| Error::InvalidMetadata("device_id must be 16 bytes"))?,
                    );
                }
                KEY_CLIENT_VERSION => md.client_version = Some(r.text()?.into()),
                KEY_CHALLENGE => md.challenge = Some(r.bytes()?.into()),
                KEY_CHANNEL_BINDING => md.channel_binding = Some(r.bytes()?.into()),
                KEY_SITE_TOKEN => md.site_token = Some(r.bytes()?.into()),
                KEY_EXT => md.ext = decode_ext(&mut r)?,
                KEY_PERSONA => {
                    let raw = r.bytes()?;
                    md.persona = Some(
                        raw.try_into()
                            .map_err(|_| Error::InvalidMetadata("persona must be 16 bytes"))?,
                    );
                }
                _ => return Err(Error::InvalidMetadata("unknown key")),
            }
        }
        if !r.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(md)
    }
}

fn decode_ext(r: &mut Reader<'_>) -> Result<BTreeMap<String, String>, Error> {
    let count = r.expect(MAJOR_MAP, "ext must be a map")?;
    if count == 0 {
        return Err(Error::InvalidMetadata("empty ext must be omitted"));
    }
    let mut ext = BTreeMap::new();
    let mut previous: Option<&[u8]> = None;
    for _ in 0..count {
        let start = r.position();
        let key = r.text()?;
        // Keys must be strictly ascending by their encoded bytes, which also
        // rules out duplicates.
        let encoded = r.slice(start, r.position());
        if previous.is_some_and(|p| p >= encoded) {
            return Err(Error::InvalidMetadata("ext keys not in canonical order"));
        }
        previous = Some(encoded);
        let value = r.text()?;
        ext.insert(String::from(key), String::from(value));
    }
    Ok(ext)
}
