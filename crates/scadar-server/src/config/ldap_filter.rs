//! LDAP search filters in their RFC 4515 string form: escaping of the login name and a
//! bounded parser of `auth.ldap.user_filter` into a [`Filter`] tree.
//!
//! Supported: `&`, `|`, `!`, equality, presence (`attr=*`), `>=`, `<=`, and `~=`.
//! Substring and extensible matches are refused.

use super::ldap::LDAP_USERNAME_PLACEHOLDER;

/// Longest accepted filter text in bytes, after the username is inserted.
const MAX_FILTER_LEN: usize = 4_096;
/// Deepest accepted nesting of `&`, `|`, and `!`.
const MAX_DEPTH: usize = 16;

/// One search filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Filter {
    /// Every sub-filter matches.
    And(Vec<Filter>),
    /// Any sub-filter matches.
    Or(Vec<Filter>),
    /// The sub-filter does not match.
    Not(Box<Filter>),
    /// `attr=value`.
    Equal(String, Vec<u8>),
    /// `attr>=value`.
    GreaterOrEqual(String, Vec<u8>),
    /// `attr<=value`.
    LessOrEqual(String, Vec<u8>),
    /// `attr~=value`.
    Approx(String, Vec<u8>),
    /// `attr=*`.
    Present(String),
}

/// `username` escaped for a filter value per RFC 4515: `*`, `(`, `)`, `\`, NUL, and every
/// byte that is not printable ASCII become `\XX`, so the name can only ever be a literal
/// value and never change the filter's structure.
#[must_use]
pub(crate) fn escape_value(username: &str) -> String {
    let mut out = String::with_capacity(username.len());
    for b in username.bytes() {
        if b.is_ascii_graphic() && !matches!(b, b'*' | b'(' | b')' | b'\\') || b == b' ' {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("\\{b:02x}"));
        }
    }
    out
}

/// `template` with every `{username}` replaced by the escaped `username`, parsed.
///
/// # Errors
///
/// A reason when the result is not a supported filter.
pub(crate) fn user_filter(template: &str, username: &str) -> Result<Filter, String> {
    parse_filter(&template.replace(LDAP_USERNAME_PLACEHOLDER, &escape_value(username)))
}

/// Check that `template` parses with a sample username inserted.
///
/// # Errors
///
/// The parse failure.
pub(crate) fn check_filter(template: &str) -> Result<(), String> {
    user_filter(template, "sample").map(|_| ())
}

/// Parse one parenthesised filter that spans all of `text`.
///
/// # Errors
///
/// A reason naming the malformed part.
pub(crate) fn parse_filter(text: &str) -> Result<Filter, String> {
    if text.len() > MAX_FILTER_LEN {
        return Err(format!("filter longer than {MAX_FILTER_LEN} bytes"));
    }
    let mut parser = Parser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let filter = parser.filter(0)?;
    if parser.pos != parser.bytes.len() {
        return Err("text after the filter".to_owned());
    }
    Ok(filter)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek() == Some(b) {
            self.pos = self.pos.saturating_add(1);
            Ok(())
        } else {
            Err(format!("expected '{}'", char::from(b)))
        }
    }

    fn filter(&mut self, depth: usize) -> Result<Filter, String> {
        if depth > MAX_DEPTH {
            return Err(format!("filter nested deeper than {MAX_DEPTH}"));
        }
        self.expect(b'(')?;
        let filter = match self.peek() {
            Some(b'&') => {
                self.pos = self.pos.saturating_add(1);
                Filter::And(self.list(depth)?)
            }
            Some(b'|') => {
                self.pos = self.pos.saturating_add(1);
                Filter::Or(self.list(depth)?)
            }
            Some(b'!') => {
                self.pos = self.pos.saturating_add(1);
                Filter::Not(Box::new(self.filter(depth.saturating_add(1))?))
            }
            _ => self.item()?,
        };
        self.expect(b')')?;
        Ok(filter)
    }

    fn list(&mut self, depth: usize) -> Result<Vec<Filter>, String> {
        let mut items = Vec::new();
        while self.peek() == Some(b'(') {
            items.push(self.filter(depth.saturating_add(1))?);
        }
        if items.is_empty() {
            return Err("empty & or | filter".to_owned());
        }
        Ok(items)
    }

    fn item(&mut self) -> Result<Filter, String> {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b';')
        {
            self.pos = self.pos.saturating_add(1);
        }
        let attr = self
            .bytes
            .get(start..self.pos)
            .and_then(|a| std::str::from_utf8(a).ok())
            .filter(|a| !a.is_empty())
            .ok_or_else(|| "missing attribute name".to_owned())?
            .to_owned();
        let op = match (self.peek(), self.bytes.get(self.pos.saturating_add(1))) {
            (Some(b'='), _) => 1,
            (Some(b'>' | b'<' | b'~'), Some(b'=')) => 2,
            (Some(b':'), _) => return Err("extensible match filters are not supported".to_owned()),
            _ => return Err(format!("attribute {attr}: expected an operator")),
        };
        let kind = self.peek();
        self.pos = self.pos.saturating_add(op);
        if kind == Some(b'=') && self.bytes.get(self.pos..self.pos.saturating_add(2)) == Some(b"*)")
        {
            self.pos = self.pos.saturating_add(1);
            return Ok(Filter::Present(attr));
        }
        let value = self.value()?;
        Ok(match kind {
            Some(b'>') => Filter::GreaterOrEqual(attr, value),
            Some(b'<') => Filter::LessOrEqual(attr, value),
            Some(b'~') => Filter::Approx(attr, value),
            _ => Filter::Equal(attr, value),
        })
    }

    fn value(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None | Some(b')') => return Ok(out),
                Some(b'(') => return Err("unescaped ( in a value".to_owned()),
                Some(b'*') => return Err("substring filters are not supported".to_owned()),
                Some(b'\\') => {
                    let hex = self
                        .bytes
                        .get(self.pos.saturating_add(1)..self.pos.saturating_add(3))
                        .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                        .and_then(|h| std::str::from_utf8(h).ok())
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                        .ok_or_else(|| "bad \\XX escape in a value".to_owned())?;
                    out.push(hex);
                    self.pos = self.pos.saturating_add(3);
                }
                Some(b) => {
                    out.push(b);
                    self.pos = self.pos.saturating_add(1);
                }
            }
        }
    }
}
