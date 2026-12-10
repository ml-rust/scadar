//! Directory group values to a role: with `group_match: dn` a `role_map` key must equal the
//! group's DN, ignoring ASCII case and spaces around commas; with `group_match: cn` it may
//! also name the group's leading `CN`. The most privileged match wins.

use std::collections::BTreeMap;

use scadar_core::Role;

use crate::config::{GroupMatch, role_rank};

/// Value of the leading RDN of `dn` when its type is `CN`, with `\` escapes removed.
fn leading_cn(dn: &str) -> Option<String> {
    let (kind, rest) = dn.split_once('=')?;
    if !kind.trim().eq_ignore_ascii_case("cn") {
        return None;
    }
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push(chars.next()?),
            ',' | '+' => break,
            c => out.push(c),
        }
    }
    Some(out.trim().to_owned())
}

/// `dn` in ASCII lowercase, trimmed, without whitespace around unescaped commas; escaped
/// characters are kept as they are.
fn normalise_dn(dn: &str) -> String {
    let mut out = String::with_capacity(dn.len());
    let mut chars = dn.trim().chars();
    let mut after_comma = false;
    // Length up to the last escaped character, which trimming must keep.
    let mut escaped_end = 0;
    while let Some(c) = chars.next() {
        match c {
            c if after_comma && c.is_whitespace() => {}
            '\\' => {
                after_comma = false;
                out.push('\\');
                if let Some(next) = chars.next() {
                    out.push(next.to_ascii_lowercase());
                }
                escaped_end = out.len();
            }
            ',' => {
                let kept = out
                    .trim_end_matches(char::is_whitespace)
                    .len()
                    .max(escaped_end);
                out.truncate(kept);
                out.push(',');
                after_comma = true;
            }
            c => {
                after_comma = false;
                out.push(c.to_ascii_lowercase());
            }
        }
    }
    out
}

/// True when the `role_map` key `key` names the group `value` under `mode`.
fn names(key: &str, value: &str, mode: GroupMatch) -> bool {
    normalise_dn(key) == normalise_dn(value)
        || (mode == GroupMatch::Cn
            && leading_cn(value).is_some_and(|cn| key.trim().eq_ignore_ascii_case(&cn)))
}

/// Most privileged role of `role_map` naming any of `groups` under `mode`; `None` when
/// none does. Values that are not UTF-8 are skipped.
pub(crate) fn map_role(
    groups: &[Vec<u8>],
    role_map: &BTreeMap<String, Role>,
    mode: GroupMatch,
) -> Option<Role> {
    groups
        .iter()
        .filter_map(|g| std::str::from_utf8(g).ok())
        .flat_map(|g| {
            role_map
                .iter()
                .filter(move |(key, _)| names(key, g, mode))
                .map(|(_, role)| *role)
        })
        .max_by_key(|role| role_rank(*role))
}
