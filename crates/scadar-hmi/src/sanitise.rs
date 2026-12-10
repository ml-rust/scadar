//! Allow-list SVG sanitiser for process graphics served to browsers.
//!
//! The input is tokenized ([`crate::svg_lex`]) and re-serialised from scratch: only
//! allow-listed elements and attributes reach the output, every value is re-escaped, and
//! the root gets the SVG namespace. Active content is refused outright, so an engineer
//! learns about it at `check-config` instead of shipping a silently altered graphic.

mod allow;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_attacks;

use std::fmt::Write as _;

use crate::error::{HmiError, HmiResult};
use crate::svg_lex::{Token, tokenize};

pub use allow::{ALLOWED_SVG_ELEMENTS, PRESENTATION_ATTRS, RANGE_ATTRS};
use allow::{CSS_FETCH_FUNCTIONS, IMAGE_DATA_PREFIXES, REFUSED_ELEMENTS, STRUCTURE_ATTRS};

/// Largest SVG document accepted by [`sanitise_svg`], in bytes.
pub const MAX_SVG_BYTES: usize = 2 * 1024 * 1024;
/// Deepest element nesting accepted by [`sanitise_svg`].
pub const MAX_SVG_DEPTH: usize = 64;
/// Most elements accepted by [`sanitise_svg`].
pub const MAX_SVG_ELEMENTS: usize = 50_000;

fn is_finite_number(value: &str) -> bool {
    value.trim().parse::<f64>().is_ok_and(f64::is_finite)
}

fn unsafe_svg(reason: String) -> HmiError {
    HmiError::UnsafeSvg { reason }
}

/// Sanitise an SVG document for serving to browsers.
///
/// Refused ([`HmiError::UnsafeSvg`]): `<!DOCTYPE>` and entity declarations, undeclared
/// entities, `<script>`, `<foreignObject>`, `<iframe>`, `<embed>`, `<object>`, `on*`
/// event-handler attributes, `javascript:`/`vbscript:` anywhere in a value, links that are
/// not same-document `#fragment`s (a base64 raster `data:image` URI is allowed on
/// `<image>`), `url(...)` references that are not `url(#id)`, CSS functions that fetch
/// without `url(...)` (`image-set()` and the like), and elements or tags beyond the
/// size bounds.
///
/// Dropped silently: elements outside [`ALLOWED_SVG_ELEMENTS`] with their content (for
/// example `<style>`, `<a>`, `<metadata>`), comments, processing instructions, and
/// attributes outside the allow-list. A `style` attribute is converted into the
/// [`PRESENTATION_ATTRS`] it sets; other declarations are dropped.
pub fn sanitise_svg(svg: &str) -> HmiResult<String> {
    if svg.len() > MAX_SVG_BYTES {
        return Err(unsafe_svg(format!("larger than {MAX_SVG_BYTES} bytes")));
    }
    // A UTF-8 byte order mark from an editor is not text outside the root.
    let svg = svg.strip_prefix('\u{feff}').unwrap_or(svg);
    let mut out = String::with_capacity(svg.len());
    // Per open element: whether it is emitted.
    let mut stack: Vec<(&str, bool)> = Vec::new();
    let mut skip_depth = 0usize;
    let mut elements = 0usize;
    let mut root_done = false;
    for token in tokenize(svg)? {
        match token {
            Token::Open {
                name,
                attrs,
                self_closing,
            } => {
                elements += 1;
                if elements > MAX_SVG_ELEMENTS {
                    return Err(unsafe_svg(format!("more than {MAX_SVG_ELEMENTS} elements")));
                }
                // Judged by local name, so `svg:script` is refused like `script`.
                let local = name.rsplit(':').next().unwrap_or(name);
                if REFUSED_ELEMENTS.contains(&local.to_ascii_lowercase().as_str()) {
                    return Err(unsafe_svg(format!("<{name}> is refused")));
                }
                if root_done || (stack.is_empty() && name != "svg") {
                    return Err(HmiError::MalformedSvg(
                        "the document must have exactly one <svg> root".to_owned(),
                    ));
                }
                let kept_attrs = filter_attrs(name, &attrs)?;
                let keep = skip_depth == 0 && ALLOWED_SVG_ELEMENTS.contains(&name);
                if keep {
                    emit_open(&mut out, name, stack.is_empty(), &kept_attrs, self_closing);
                } else {
                    skip_depth += usize::from(!self_closing);
                }
                if self_closing {
                    root_done |= stack.is_empty();
                } else {
                    stack.push((name, keep));
                    if stack.len() > MAX_SVG_DEPTH {
                        return Err(unsafe_svg(format!("nested deeper than {MAX_SVG_DEPTH}")));
                    }
                }
            }
            Token::Close { name } => {
                let (open, kept) = stack
                    .pop()
                    .ok_or_else(|| HmiError::MalformedSvg(format!("unexpected </{name}>")))?;
                if open != name {
                    return Err(HmiError::MalformedSvg(format!("</{name}> closes <{open}>")));
                }
                if kept {
                    let _ = write!(out, "</{name}>");
                } else {
                    skip_depth = skip_depth.saturating_sub(1);
                }
                root_done |= stack.is_empty();
            }
            Token::Text(text) => {
                if stack.is_empty() {
                    if !text.trim().is_empty() {
                        return Err(HmiError::MalformedSvg(
                            "text outside the <svg> root".to_owned(),
                        ));
                    }
                } else if skip_depth == 0 {
                    push_escaped(&mut out, &text);
                }
            }
        }
    }
    if !stack.is_empty() || !root_done {
        return Err(HmiError::MalformedSvg(
            "unclosed elements or no <svg> root".to_owned(),
        ));
    }
    Ok(out)
}

fn emit_open(out: &mut String, name: &str, root: bool, attrs: &[(String, String)], empty: bool) {
    let _ = write!(out, "<{name}");
    if root {
        out.push_str(" xmlns=\"http://www.w3.org/2000/svg\"");
    }
    for (k, v) in attrs {
        let _ = write!(out, " {k}=\"");
        push_escaped(out, v);
        out.push('"');
    }
    out.push_str(if empty { "/>" } else { ">" });
}

fn push_escaped(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
}

/// Lowercase `value` with whitespace and control characters removed, as browsers ignore
/// them inside URL schemes.
fn squash(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Refuse script schemes, resource-fetching CSS functions in `style` and presentation
/// attributes, and any `url(...)` that is not a same-document `url(#id)`.
fn check_value(element: &str, attr: &str, value: &str) -> HmiResult<()> {
    let flat = squash(value);
    if flat.contains("javascript:") || flat.contains("vbscript:") {
        return Err(unsafe_svg(format!("script URL in {attr} of <{element}>")));
    }
    let css = attr == "style" || PRESENTATION_ATTRS.contains(&attr);
    if css && CSS_FETCH_FUNCTIONS.iter().any(|f| flat.contains(f)) {
        return Err(unsafe_svg(format!(
            "resource-loading CSS function in {attr} of <{element}>"
        )));
    }
    let mut rest = flat.as_str();
    while let Some(at) = rest.find("url(") {
        let target = rest.get(at + 4..).unwrap_or_default();
        let target = target.trim_start_matches(['"', '\'']);
        if !target.starts_with('#') {
            return Err(unsafe_svg(format!(
                "external url() reference in {attr} of <{element}>"
            )));
        }
        rest = target;
    }
    Ok(())
}

/// True for a same-document fragment such as `#pump-body`.
fn is_fragment(value: &str) -> bool {
    value.strip_prefix('#').is_some_and(|id| {
        !id.is_empty()
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    })
}

fn is_image_data(element: &str, value: &str) -> bool {
    element == "image"
        && IMAGE_DATA_PREFIXES.iter().any(|p| {
            value.strip_prefix(p).is_some_and(|b64| {
                b64.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            })
        })
}

/// Checked, allow-listed attributes of one element; refuses active content.
fn filter_attrs(element: &str, attrs: &[(&str, String)]) -> HmiResult<Vec<(String, String)>> {
    let mut kept: Vec<(String, String)> = Vec::new();
    let mut style: Option<&str> = None;
    for (name, value) in attrs {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("on") {
            return Err(unsafe_svg(format!("event handler {name} on <{element}>")));
        }
        if lower == "href" || lower.ends_with(":href") {
            let target = value.trim();
            if !is_fragment(target) && !is_image_data(element, target) {
                return Err(unsafe_svg(format!(
                    "{name} on <{element}> must be a #fragment"
                )));
            }
            if !kept.iter().any(|(k, _)| k == "href") {
                kept.push(("href".to_owned(), target.to_owned()));
            }
            continue;
        }
        check_value(element, name, value)?;
        if *name == "style" {
            style = Some(value);
        } else if STRUCTURE_ATTRS.contains(name)
            || (PRESENTATION_ATTRS.contains(name) && !value.contains('\\'))
            || (RANGE_ATTRS.contains(name) && is_finite_number(value))
        {
            kept.push(((*name).to_owned(), value.clone()));
        }
    }
    if let Some(style) = style {
        for (prop, value) in style_declarations(style) {
            kept.retain(|(k, _)| k != prop);
            kept.push((prop.to_owned(), value.to_owned()));
        }
    }
    Ok(kept)
}

/// Usable presentation declarations of a `style` value, in order. A later duplicate
/// replaces an earlier one, as in a browser.
fn style_declarations(style: &str) -> Vec<(&str, &str)> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    for decl in style.split(';') {
        let Some((prop, value)) = decl.split_once(':') else {
            continue;
        };
        let (prop, value) = (prop.trim(), value.trim());
        if PRESENTATION_ATTRS.contains(&prop) && !value.is_empty() && !value.contains('\\') {
            out.retain(|(k, _)| *k != prop);
            out.push((prop, value));
        }
    }
    out
}
