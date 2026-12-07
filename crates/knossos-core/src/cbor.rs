//! The subset of deterministic CBOR (RFC 8949 section 4.2.1) that metadata
//! uses: unsigned integers, byte strings, text strings and maps, with
//! definite lengths and shortest-form heads only.

use alloc::vec::Vec;

use crate::Error;

pub(crate) const MAJOR_UINT: u8 = 0;
pub(crate) const MAJOR_BYTES: u8 = 2;
pub(crate) const MAJOR_TEXT: u8 = 3;
pub(crate) const MAJOR_MAP: u8 = 5;

// Additional-information values that announce a 1, 2, 4 or 8 byte argument.
const INFO_U8: u8 = 0x18;
const INFO_U16: u8 = 0x19;
const INFO_U32: u8 = 0x1a;
const INFO_U64: u8 = 0x1b;

/// Appends a head with the shortest encoding of `value`.
pub(crate) fn write_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    // The casts below are guarded by the range checks.
    #[allow(clippy::cast_possible_truncation)]
    match value {
        0..=23 => out.push(m | value as u8),
        24..=0xff => out.extend_from_slice(&[m | INFO_U8, value as u8]),
        0x100..=0xffff => {
            out.push(m | INFO_U16);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | INFO_U32);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(m | INFO_U64);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

pub(crate) fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_head(out, MAJOR_BYTES, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

pub(crate) fn write_text(out: &mut Vec<u8>, text: &str) {
    write_head(out, MAJOR_TEXT, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

/// A strict reader that rejects anything a deterministic encoder would not
/// produce.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

const NON_CANONICAL: Error = Error::InvalidMetadata("non-canonical integer encoding");

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    pub(crate) fn slice(&self, from: usize, to: usize) -> &'a [u8] {
        &self.buf[from..to]
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// Reads a head and returns its major type and argument.
    pub(crate) fn head(&mut self) -> Result<(u8, u64), Error> {
        let [initial] = self.take_array::<1>()?;
        let major = initial >> 5;
        let value = match initial & 0x1f {
            info @ 0..=23 => u64::from(info),
            INFO_U8 => {
                let v = u64::from(self.take_array::<1>()?[0]);
                if v < 24 {
                    return Err(NON_CANONICAL);
                }
                v
            }
            INFO_U16 => {
                let v = u64::from(u16::from_be_bytes(self.take_array()?));
                if v <= 0xff {
                    return Err(NON_CANONICAL);
                }
                v
            }
            INFO_U32 => {
                let v = u64::from(u32::from_be_bytes(self.take_array()?));
                if v <= 0xffff {
                    return Err(NON_CANONICAL);
                }
                v
            }
            INFO_U64 => {
                let v = u64::from_be_bytes(self.take_array()?);
                if v <= 0xffff_ffff {
                    return Err(NON_CANONICAL);
                }
                v
            }
            _ => return Err(Error::InvalidMetadata("indefinite or reserved length")),
        };
        Ok((major, value))
    }

    /// Reads a head that must have the given major type.
    pub(crate) fn expect(&mut self, major: u8, what: &'static str) -> Result<u64, Error> {
        let (m, v) = self.head()?;
        if m == major {
            Ok(v)
        } else {
            Err(Error::InvalidMetadata(what))
        }
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = self.expect(MAJOR_BYTES, "expected a byte string")?;
        self.take(usize::try_from(len).map_err(|_| Error::Truncated)?)
    }

    pub(crate) fn text(&mut self) -> Result<&'a str, Error> {
        let len = self.expect(MAJOR_TEXT, "expected a text string")?;
        let raw = self.take(usize::try_from(len).map_err(|_| Error::Truncated)?)?;
        core::str::from_utf8(raw).map_err(|_| Error::InvalidMetadata("text is not UTF-8"))
    }
}
