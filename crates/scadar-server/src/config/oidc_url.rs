//! `https://` URLs of an OpenID Connect provider and of this node's callback, and the
//! percent-encoding of query and form values.

use std::fmt::Write as _;

/// Path of this node's sign-in callback; `auth.oidc.redirect_url` must end with it.
pub const OIDC_CALLBACK_PATH: &str = "/auth/oidc/callback";

/// Longest accepted URL in bytes.
const MAX_URL_LEN: usize = 2_048;

/// An absolute `https://` URL split into the parts a request needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HttpsUrl {
    /// Host name or IP literal, without brackets.
    pub(crate) host: String,
    /// TCP port; 443 when the URL names none.
    pub(crate) port: u16,
    /// Origin-form target: path and optional `?query`, never empty.
    pub(crate) target: String,
}

impl HttpsUrl {
    /// Parse `text`, refusing any scheme but `https`, user info, a fragment, whitespace,
    /// control characters, and URLs longer than 2048 bytes.
    pub(crate) fn parse(text: &str) -> Result<Self, &'static str> {
        if text.len() > MAX_URL_LEN {
            return Err("longer than 2048 bytes");
        }
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("holds a space, control, or non-ASCII character");
        }
        let rest = text
            .strip_prefix("https://")
            .ok_or("must start with https://")?;
        if rest.contains('#') {
            return Err("must not hold a fragment");
        }
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(split);
        if authority.contains('@') {
            return Err("must not hold user info");
        }
        let (host, port) = split_authority(authority)?;
        let target = match target {
            "" => "/".to_owned(),
            t if t.starts_with('?') => format!("/{t}"),
            t => t.to_owned(),
        };
        Ok(Self {
            host: host.to_owned(),
            port,
            target,
        })
    }

    /// Path without the query.
    pub(crate) fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// True when the URL has a query.
    pub(crate) fn has_query(&self) -> bool {
        self.target.contains('?')
    }

    /// `Host` header value: the host, bracketed when IPv6, with the port unless 443.
    pub(crate) fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// `HOST:PORT` for the resolver.
    pub(crate) fn socket_authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn split_authority(authority: &str) -> Result<(&str, u16), &'static str> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or("unclosed IPv6 literal")?;
        match after {
            "" => (host, None),
            p => (host, Some(p.strip_prefix(':').ok_or("bad port")?)),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err("has no host");
    }
    let port = match port {
        None => 443,
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or("bad port")?,
    };
    Ok((host, port))
}

/// Percent-encode `value` for a query or form field: RFC 3986 unreserved bytes stay.
pub(crate) fn pct_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Decode one form-encoded query value: `%XX` escapes and `+` as a space.
///
/// `None` for a malformed escape or a result that is not UTF-8.
pub(crate) fn pct_decode(value: &str) -> Option<String> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'%' => {
                let hi = bytes.next().and_then(hex_digit)?;
                let lo = bytes.next().and_then(hex_digit)?;
                out.push((hi << 4) | lo);
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
    }
    String::from_utf8(out).ok()
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// `application/x-www-form-urlencoded` body of `pairs`.
pub(crate) fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}
