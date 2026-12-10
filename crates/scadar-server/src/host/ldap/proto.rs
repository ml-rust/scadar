//! LDAPv3 messages (RFC 4511) the sign-in needs: simple bind, subtree search, StartTLS,
//! and unbind requests; bind, search, and extended responses.

use zeroize::Zeroizing;

use super::ber::{
    BOOLEAN, BerError, ENUMERATED, INTEGER, OCTET_STRING, Reader, SEQUENCE, SET, constructed,
    integer, tlv,
};
use crate::config::Filter;

/// OID of the StartTLS extended operation.
pub(crate) const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";

const BIND_REQUEST: u8 = 0x60;
const BIND_RESPONSE: u8 = 0x61;
const UNBIND_REQUEST: u8 = 0x42;
const SEARCH_REQUEST: u8 = 0x63;
const SEARCH_ENTRY: u8 = 0x64;
const SEARCH_DONE: u8 = 0x65;
const SEARCH_REFERENCE: u8 = 0x73;
const EXTENDED_REQUEST: u8 = 0x77;
const EXTENDED_RESPONSE: u8 = 0x78;
/// `[0]` simple authentication of a bind request.
const SIMPLE_AUTH: u8 = 0x80;
/// `[0]` request name of an extended request.
const EXTENDED_NAME: u8 = 0x80;

const FILTER_AND: u8 = 0xa0;
const FILTER_OR: u8 = 0xa1;
const FILTER_NOT: u8 = 0xa2;
const FILTER_EQUAL: u8 = 0xa3;
const FILTER_GREATER: u8 = 0xa5;
const FILTER_LESS: u8 = 0xa6;
const FILTER_PRESENT: u8 = 0x87;
const FILTER_APPROX: u8 = 0xa8;

/// Search scope `wholeSubtree`.
const SCOPE_SUBTREE: i64 = 2;
/// Alias dereferencing `neverDerefAliases`.
const DEREF_NEVER: i64 = 0;

/// One attribute of a search entry with its values.
pub(crate) type Attribute = (String, Vec<Vec<u8>>);

/// The protocol operation of a received message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Response {
    /// Result code of a bind.
    Bind(u32),
    /// One search result entry: its DN and attributes.
    Entry {
        /// Distinguished name.
        dn: String,
        /// Attributes returned.
        attributes: Vec<Attribute>,
    },
    /// A search continuation reference; never followed.
    Reference,
    /// Result code ending a search.
    SearchDone(u32),
    /// Result code of an extended operation.
    Extended(u32),
}

/// Message `id` around the operation `op`.
fn message(id: i32, op: &[u8]) -> Zeroizing<Vec<u8>> {
    constructed(SEQUENCE, &[&integer(INTEGER, i64::from(id)), op])
}

/// Simple bind as `dn` with `password`; the returned bytes are wiped on drop.
pub(crate) fn bind_request(id: i32, dn: &str, password: &[u8]) -> Zeroizing<Vec<u8>> {
    let op = constructed(
        BIND_REQUEST,
        &[
            &integer(INTEGER, 3),
            &tlv(OCTET_STRING, dn.as_bytes()),
            &tlv(SIMPLE_AUTH, password),
        ],
    );
    message(id, &op)
}

/// StartTLS extended request.
pub(crate) fn starttls_request(id: i32) -> Zeroizing<Vec<u8>> {
    let op = constructed(
        EXTENDED_REQUEST,
        &[&tlv(EXTENDED_NAME, STARTTLS_OID.as_bytes())],
    );
    message(id, &op)
}

/// Unbind request.
pub(crate) fn unbind_request(id: i32) -> Zeroizing<Vec<u8>> {
    message(id, &tlv(UNBIND_REQUEST, &[]))
}

/// Whole-subtree search of `base` for `filter`, returning at most `size_limit` entries
/// with `attributes`, never dereferencing aliases.
pub(crate) fn search_request(
    id: i32,
    base: &str,
    filter: &Filter,
    size_limit: i64,
    time_limit_s: i64,
    attributes: &[&str],
) -> Zeroizing<Vec<u8>> {
    let mut wanted = Zeroizing::new(Vec::new());
    for attribute in attributes {
        wanted.extend_from_slice(&tlv(OCTET_STRING, attribute.as_bytes()));
    }
    let op = constructed(
        SEARCH_REQUEST,
        &[
            &tlv(OCTET_STRING, base.as_bytes()),
            &integer(ENUMERATED, SCOPE_SUBTREE),
            &integer(ENUMERATED, DEREF_NEVER),
            &integer(INTEGER, size_limit),
            &integer(INTEGER, time_limit_s),
            &tlv(BOOLEAN, &[0x00]),
            &encode_filter(filter),
            &tlv(SEQUENCE, &wanted),
        ],
    );
    message(id, &op)
}

fn assertion(tag: u8, attribute: &str, value: &[u8]) -> Zeroizing<Vec<u8>> {
    constructed(
        tag,
        &[
            &tlv(OCTET_STRING, attribute.as_bytes()),
            &tlv(OCTET_STRING, value),
        ],
    )
}

/// BER form of `filter`.
pub(crate) fn encode_filter(filter: &Filter) -> Zeroizing<Vec<u8>> {
    let set = |tag, items: &[Filter]| {
        let mut content = Zeroizing::new(Vec::new());
        for item in items {
            content.extend_from_slice(&encode_filter(item));
        }
        tlv(tag, &content)
    };
    match filter {
        Filter::And(items) => set(FILTER_AND, items),
        Filter::Or(items) => set(FILTER_OR, items),
        Filter::Not(inner) => tlv(FILTER_NOT, &encode_filter(inner)),
        Filter::Equal(a, v) => assertion(FILTER_EQUAL, a, v),
        Filter::GreaterOrEqual(a, v) => assertion(FILTER_GREATER, a, v),
        Filter::LessOrEqual(a, v) => assertion(FILTER_LESS, a, v),
        Filter::Approx(a, v) => assertion(FILTER_APPROX, a, v),
        Filter::Present(a) => tlv(FILTER_PRESENT, a.as_bytes()),
    }
}

fn text(bytes: &[u8]) -> Result<String, BerError> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| BerError::Utf8)
}

/// Result code of an `LDAPResult`; the matched DN, diagnostic text, and any referral or
/// trailing fields are skipped.
fn result_code(content: &[u8]) -> Result<u32, BerError> {
    let mut r = Reader::new(content);
    let code = r.integer(ENUMERATED)?;
    r.expect(OCTET_STRING)?;
    r.expect(OCTET_STRING)?;
    u32::try_from(code).map_err(|_| BerError::Integer)
}

fn entry(content: &[u8]) -> Result<Response, BerError> {
    let mut r = Reader::new(content);
    let dn = text(r.expect(OCTET_STRING)?)?;
    let mut list = Reader::new(r.expect(SEQUENCE)?);
    r.finish()?;
    let mut attributes = Vec::new();
    while !list.is_empty() {
        let mut attr = Reader::new(list.expect(SEQUENCE)?);
        let name = text(attr.expect(OCTET_STRING)?)?;
        let mut vals = Reader::new(attr.expect(SET)?);
        attr.finish()?;
        let mut values = Vec::new();
        while !vals.is_empty() {
            values.push(vals.expect(OCTET_STRING)?.to_vec());
        }
        attributes.push((name, values));
    }
    Ok(Response::Entry { dn, attributes })
}

/// Message id and operation of one whole received message. Controls are ignored.
///
/// # Errors
///
/// A [`BerError`] for malformed BER or bytes left over;
/// [`BerError::UnknownOperation`] for an operation tag that is not a response handled here.
pub(crate) fn decode(bytes: &[u8]) -> Result<(i32, Response), BerError> {
    let mut outer = Reader::new(bytes);
    let content = outer.expect(SEQUENCE)?;
    outer.finish()?;
    let mut r = Reader::new(content);
    let id = i32::try_from(r.integer(INTEGER)?).map_err(|_| BerError::Integer)?;
    let (tag, op) = r.any()?;
    let response = match tag {
        BIND_RESPONSE => Response::Bind(result_code(op)?),
        SEARCH_ENTRY => entry(op)?,
        SEARCH_REFERENCE => Response::Reference,
        SEARCH_DONE => Response::SearchDone(result_code(op)?),
        EXTENDED_RESPONSE => Response::Extended(result_code(op)?),
        unknown => return Err(BerError::UnknownOperation(unknown)),
    };
    Ok((id, response))
}
