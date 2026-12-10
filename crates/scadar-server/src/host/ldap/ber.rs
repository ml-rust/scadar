//! The subset of BER (X.690) LDAP needs: single-byte tags, definite lengths of at most four
//! length octets, and a 1 MiB cap on any element, checked before anything is allocated.

use thiserror::Error;
use zeroize::Zeroizing;

/// Largest accepted LDAP message, header included.
pub(crate) const MAX_MESSAGE: usize = 1_024 * 1_024;

/// `BOOLEAN`.
pub(crate) const BOOLEAN: u8 = 0x01;
/// `INTEGER`.
pub(crate) const INTEGER: u8 = 0x02;
/// `OCTET STRING`.
pub(crate) const OCTET_STRING: u8 = 0x04;
/// `ENUMERATED`.
pub(crate) const ENUMERATED: u8 = 0x0a;
/// `SEQUENCE` (constructed).
pub(crate) const SEQUENCE: u8 = 0x30;
/// `SET` (constructed).
pub(crate) const SET: u8 = 0x31;

/// Why bytes are not acceptable BER.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum BerError {
    /// The element ends past the bytes available.
    #[error("truncated element")]
    Truncated,
    /// Indefinite length (`0x80`), which LDAP forbids.
    #[error("indefinite length")]
    Indefinite,
    /// More than four length octets.
    #[error("length field too long")]
    LengthTooLong,
    /// An element larger than [`MAX_MESSAGE`].
    #[error("element of {0} bytes exceeds 1 MiB")]
    Oversized(usize),
    /// A multi-byte tag number, which LDAP never uses.
    #[error("multi-byte tag")]
    HighTag,
    /// A different element than the protocol expects here.
    #[error("expected tag {expected:#04x}, found {found:#04x}")]
    Unexpected {
        /// Tag the protocol expects.
        expected: u8,
        /// Tag received.
        found: u8,
    },
    /// A protocol operation the client does not know, such as a request sent to a client.
    #[error("unknown protocol operation tag {0:#04x}")]
    UnknownOperation(u8),
    /// An empty or too long integer.
    #[error("malformed integer")]
    Integer,
    /// A string that is not UTF-8.
    #[error("text is not UTF-8")]
    Utf8,
    /// Bytes left over inside a finished element.
    #[error("trailing bytes")]
    Trailing,
}

/// Header size and content length of the element starting `bytes`, or `None` while the
/// header is incomplete.
///
/// # Errors
///
/// A [`BerError`] for a multi-byte tag, an indefinite or over-long length field, or a
/// content length past [`MAX_MESSAGE`].
pub(crate) fn header(bytes: &[u8]) -> Result<Option<(usize, usize)>, BerError> {
    let (Some(&tag), Some(&first)) = (bytes.first(), bytes.get(1)) else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f {
        return Err(BerError::HighTag);
    }
    if first < 0x80 {
        return Ok(Some((2, usize::from(first))));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 {
        return Err(BerError::Indefinite);
    }
    if count > 4 {
        return Err(BerError::LengthTooLong);
    }
    let Some(octets) = bytes.get(2..2_usize.saturating_add(count)) else {
        return Ok(None);
    };
    let len = octets.iter().fold(0_usize, |acc, b| {
        acc.saturating_mul(256).saturating_add(usize::from(*b))
    });
    if len > MAX_MESSAGE {
        return Err(BerError::Oversized(len));
    }
    Ok(Some((2_usize.saturating_add(count), len)))
}

/// Append the definite length `len`.
fn push_len(out: &mut Vec<u8>, len: usize) {
    if let Ok(short) = u8::try_from(len)
        && short < 0x80
    {
        out.push(short);
        return;
    }
    let be = len.to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count();
    let octets = be.get(skip..).unwrap_or_default();
    out.push(0x80 | u8::try_from(octets.len()).unwrap_or(0x7f));
    out.extend_from_slice(octets);
}

/// `tag`, length, and `content` as one element. The buffer is wiped on drop, as it may
/// hold a password.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(content.len().saturating_add(6)));
    out.push(tag);
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// Elements concatenated and wrapped in `tag`.
pub(crate) fn constructed(tag: u8, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut content = Zeroizing::new(Vec::new());
    for part in parts {
        content.extend_from_slice(part);
    }
    tlv(tag, &content)
}

/// Minimal two's-complement integer under `tag`.
pub(crate) fn integer(tag: u8, value: i64) -> Zeroizing<Vec<u8>> {
    let be = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (Some(&b), Some(&next)) = (be.get(start), be.get(start.saturating_add(1))) else {
            break;
        };
        let redundant = (b == 0x00 && next & 0x80 == 0) || (b == 0xff && next & 0x80 != 0);
        if !redundant {
            break;
        }
        start = start.saturating_add(1);
    }
    tlv(tag, be.get(start..).unwrap_or_default())
}

/// Cursor over the elements of one BER content.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reader over `bytes`.
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// True when every element was read.
    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Next element's tag and content.
    ///
    /// # Errors
    ///
    /// [`BerError::Truncated`] when it does not fit, or a header error.
    pub(crate) fn any(&mut self) -> Result<(u8, &'a [u8]), BerError> {
        let (head, len) = header(self.rest)?.ok_or(BerError::Truncated)?;
        let end = head.checked_add(len).ok_or(BerError::Truncated)?;
        let content = self.rest.get(head..end).ok_or(BerError::Truncated)?;
        let tag = self.rest.first().copied().ok_or(BerError::Truncated)?;
        self.rest = self.rest.get(end..).unwrap_or_default();
        Ok((tag, content))
    }

    /// Content of the next element, which must carry `tag`.
    ///
    /// # Errors
    ///
    /// [`BerError::Unexpected`] for another tag, or a framing error.
    pub(crate) fn expect(&mut self, tag: u8) -> Result<&'a [u8], BerError> {
        let (found, content) = self.any()?;
        if found == tag {
            Ok(content)
        } else {
            Err(BerError::Unexpected {
                expected: tag,
                found,
            })
        }
    }

    /// Integer under `tag` that fits an `i64`.
    ///
    /// # Errors
    ///
    /// [`BerError::Integer`] when empty or longer than eight bytes.
    pub(crate) fn integer(&mut self, tag: u8) -> Result<i64, BerError> {
        let content = self.expect(tag)?;
        if content.is_empty() || content.len() > 8 {
            return Err(BerError::Integer);
        }
        let negative = content.first().is_some_and(|b| b & 0x80 != 0);
        let seed: i64 = if negative { -1 } else { 0 };
        Ok(content
            .iter()
            .fold(seed, |acc, b| (acc << 8) | i64::from(*b)))
    }

    /// Fail unless every element was read.
    ///
    /// # Errors
    ///
    /// [`BerError::Trailing`] when bytes remain.
    pub(crate) fn finish(&self) -> Result<(), BerError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(BerError::Trailing)
        }
    }
}
