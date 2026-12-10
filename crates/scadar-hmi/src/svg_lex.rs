//! Minimal XML tokenizer for SVG sanitising: no DTD, no external entities, no namespaces
//! beyond literal prefixed names. Entity references are decoded, so later checks see the
//! text a browser would see.

use crate::error::{HmiError, HmiResult};

/// One lexical item of an SVG document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token<'a> {
    /// Start tag with its decoded attributes, in document order.
    Open {
        /// Element name as written, prefix included.
        name: &'a str,
        /// `(name, decoded value)` pairs.
        attrs: Vec<(&'a str, String)>,
        /// True for `<name ... />`.
        self_closing: bool,
    },
    /// End tag.
    Close {
        /// Element name as written.
        name: &'a str,
    },
    /// Character data, entity references decoded; CDATA sections are taken verbatim.
    Text(String),
}

/// Most attributes accepted on one element; bounds the duplicate-attribute check.
pub(crate) const MAX_ATTRS: usize = 256;

fn malformed(reason: &str) -> HmiError {
    HmiError::MalformedSvg(reason.to_owned())
}

/// True for a character XML 1.0 allows in a document (`Char` production): NUL and most
/// C0 controls are not, written raw or as a character reference.
fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}')
        || c >= '\u{10000}'
}

/// Split `src` into tokens. Comments and processing instructions are skipped; a
/// `<!DOCTYPE>` or any other markup declaration is refused, which also refuses internal
/// entity definitions (the "billion laughs" expansion).
pub(crate) fn tokenize(src: &str) -> HmiResult<Vec<Token<'_>>> {
    if !src.chars().all(is_xml_char) {
        return Err(malformed("control character not allowed in XML"));
    }
    let mut out = Vec::new();
    let mut rest = src;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("<!--") {
            let end = after
                .find("-->")
                .ok_or_else(|| malformed("unterminated comment"))?;
            rest = after.get(end + 3..).unwrap_or_default();
        } else if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let end = after
                .find("]]>")
                .ok_or_else(|| malformed("unterminated CDATA"))?;
            out.push(Token::Text(after.get(..end).unwrap_or_default().to_owned()));
            rest = after.get(end + 3..).unwrap_or_default();
        } else if rest.starts_with("<!") {
            return Err(HmiError::UnsafeSvg {
                reason: "DOCTYPE and entity declarations are refused".to_owned(),
            });
        } else if let Some(after) = rest.strip_prefix("<?") {
            let end = after
                .find("?>")
                .ok_or_else(|| malformed("unterminated processing instruction"))?;
            rest = after.get(end + 2..).unwrap_or_default();
        } else if let Some(after) = rest.strip_prefix("</") {
            let end = after
                .find('>')
                .ok_or_else(|| malformed("unterminated end tag"))?;
            let name = after.get(..end).unwrap_or_default().trim();
            check_name(name)?;
            out.push(Token::Close { name });
            rest = after.get(end + 1..).unwrap_or_default();
        } else if let Some(after) = rest.strip_prefix('<') {
            let end = tag_end(after)?;
            out.push(start_tag(after.get(..end).unwrap_or_default())?);
            rest = after.get(end + 1..).unwrap_or_default();
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            out.push(Token::Text(decode(rest.get(..end).unwrap_or_default())?));
            rest = rest.get(end..).unwrap_or_default();
        }
    }
    Ok(out)
}

/// Byte offset of the `>` closing a start tag, skipping quoted attribute values.
fn tag_end(body: &str) -> HmiResult<usize> {
    let mut quote: Option<char> = None;
    for (i, c) in body.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '<' => return Err(malformed("'<' inside a start tag")),
            None if c == '>' => return Ok(i),
            None => {}
        }
    }
    Err(malformed("unterminated start tag"))
}

/// True for the characters an element or attribute name may hold here.
fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')
}

fn check_name(name: &str) -> HmiResult<()> {
    let starts_ok = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if starts_ok && name.chars().all(name_char) {
        Ok(())
    } else {
        Err(HmiError::MalformedSvg(format!("invalid name '{name}'")))
    }
}

fn start_tag(body: &str) -> HmiResult<Token<'_>> {
    let (body, self_closing) = match body.strip_suffix('/') {
        Some(b) => (b, true),
        None => (body, false),
    };
    let name_end = body
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(body.len());
    let name = body.get(..name_end).unwrap_or_default();
    check_name(name)?;
    let mut attrs: Vec<(&str, String)> = Vec::new();
    let mut rest = body.get(name_end..).unwrap_or_default().trim_start();
    while !rest.is_empty() {
        let eq = rest.find('=').ok_or_else(|| {
            HmiError::MalformedSvg(format!("attribute without value in <{name}>"))
        })?;
        let attr = rest.get(..eq).unwrap_or_default().trim_end();
        check_name(attr)?;
        let after = rest.get(eq + 1..).unwrap_or_default().trim_start();
        let quote = after
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')
            .ok_or_else(|| HmiError::MalformedSvg(format!("unquoted value of '{attr}'")))?;
        let inner = after.get(1..).unwrap_or_default();
        let close = inner
            .find(quote)
            .ok_or_else(|| HmiError::MalformedSvg(format!("unterminated value of '{attr}'")))?;
        let value = decode(inner.get(..close).unwrap_or_default())?;
        if attrs.len() >= MAX_ATTRS {
            return Err(HmiError::UnsafeSvg {
                reason: format!("more than {MAX_ATTRS} attributes on <{name}>"),
            });
        }
        if attrs.iter().any(|(n, _)| *n == attr) {
            return Err(HmiError::MalformedSvg(format!(
                "duplicate attribute '{attr}' in <{name}>"
            )));
        }
        attrs.push((attr, value));
        let next = inner.get(close + 1..).unwrap_or_default();
        if !next.is_empty() && !next.starts_with(|c: char| c.is_ascii_whitespace()) {
            return Err(malformed("attributes must be separated by whitespace"));
        }
        rest = next.trim_start();
    }
    Ok(Token::Open {
        name,
        attrs,
        self_closing,
    })
}

/// Decode the five predefined entities and numeric character references; any other
/// entity reference is refused, since no DTD may declare it.
fn decode(raw: &str) -> HmiResult<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(rest.get(..at).unwrap_or_default());
        let after = rest.get(at + 1..).unwrap_or_default();
        let semi = after
            .find(';')
            .filter(|s| *s <= 10)
            .ok_or_else(|| malformed("unterminated entity reference"))?;
        let entity = after.get(..semi).unwrap_or_default();
        out.push(entity_char(entity)?);
        rest = after.get(semi + 1..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

fn entity_char(entity: &str) -> HmiResult<char> {
    let code = if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(dec) = entity.strip_prefix('#') {
        dec.parse::<u32>().ok()
    } else {
        return match entity {
            "lt" => Ok('<'),
            "gt" => Ok('>'),
            "amp" => Ok('&'),
            "quot" => Ok('"'),
            "apos" => Ok('\''),
            _ => Err(HmiError::UnsafeSvg {
                reason: format!("undeclared entity '&{entity};'"),
            }),
        };
    };
    code.and_then(char::from_u32)
        .filter(|c| is_xml_char(*c))
        .ok_or_else(|| HmiError::MalformedSvg(format!("invalid character reference '&{entity};'")))
}
