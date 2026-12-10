//! Template field language: a number, `${name}`, or `${name} + N` with a whole `N`.
//! Nothing else is evaluated.

use std::collections::BTreeMap;

use scadar_drivers::spec::WordOrder;

use super::equipment::TemplateValue;

/// Why a template field could not be evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum EvalError {
    /// The value of parameter `name` does not fit the field.
    Param {
        /// Parameter name.
        name: String,
        /// What is wrong.
        message: String,
    },
    /// The field itself is malformed.
    Field(String),
}

/// A `${name} [+ N]` reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ParamRef<'a> {
    /// Parameter name.
    pub(super) name: &'a str,
    /// Whole offset added to the parameter value.
    pub(super) offset: u32,
}

const SYNTAX: &str = "must be a number, ${name}, or ${name} + N";

/// Parse `${name}` or `${name} + N`.
pub(super) fn parse_ref(text: &str) -> Result<ParamRef<'_>, String> {
    let rest = text.trim().strip_prefix("${").ok_or(SYNTAX)?;
    let (name, tail) = rest.split_once('}').ok_or(SYNTAX)?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(format!("'{name}' is not a parameter name"));
    }
    let tail = tail.trim();
    if tail.is_empty() {
        return Ok(ParamRef { name, offset: 0 });
    }
    let offset = tail
        .strip_prefix('+')
        .map(str::trim)
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u32>().ok())
        .ok_or(SYNTAX)?;
    Ok(ParamRef { name, offset })
}

/// Parameter referenced by a numeric field, if any; an error for malformed text.
pub(super) fn numeric_ref(value: &TemplateValue) -> Result<Option<ParamRef<'_>>, String> {
    match value {
        TemplateValue::Text(text) => parse_ref(text).map(Some),
        TemplateValue::Int(_) | TemplateValue::Float(_) => Ok(None),
    }
}

/// Parameter referenced by a text field, if any; an error for a malformed reference.
pub(super) fn text_ref(text: &str) -> Result<Option<&str>, String> {
    if !text.trim_start().starts_with("${") {
        return Ok(None);
    }
    let r = parse_ref(text)?;
    if r.offset != 0 {
        return Err("a text field takes ${name} without an offset".to_owned());
    }
    Ok(Some(r.name))
}

enum Num {
    Int(i64),
    Float(f64),
}

fn lookup<'a>(
    name: &str,
    params: &'a BTreeMap<String, TemplateValue>,
) -> Result<&'a TemplateValue, EvalError> {
    params.get(name).ok_or_else(|| EvalError::Param {
        name: name.to_owned(),
        message: "has no value".to_owned(),
    })
}

fn number(
    value: &TemplateValue,
    params: &BTreeMap<String, TemplateValue>,
) -> Result<Num, EvalError> {
    let r = match value {
        TemplateValue::Int(i) => return Ok(Num::Int(*i)),
        TemplateValue::Float(f) => return Ok(Num::Float(*f)),
        TemplateValue::Text(text) => parse_ref(text).map_err(EvalError::Field)?,
    };
    let param_err = |message: String| EvalError::Param {
        name: r.name.to_owned(),
        message,
    };
    match lookup(r.name, params)? {
        TemplateValue::Int(i) => i
            .checked_add(i64::from(r.offset))
            .map(Num::Int)
            .ok_or_else(|| param_err(format!("{i} + {} overflows", r.offset))),
        TemplateValue::Float(f) => Ok(Num::Float(f + f64::from(r.offset))),
        TemplateValue::Text(t) => Err(param_err(format!("'{t}' is not a number"))),
    }
}

/// Error naming the parameter behind `value`, or the field when it is a literal.
fn blame(value: &TemplateValue, message: String) -> EvalError {
    match numeric_ref(value) {
        Ok(Some(r)) => EvalError::Param {
            name: r.name.to_owned(),
            message,
        },
        _ => EvalError::Field(message),
    }
}

/// `i` as an `f64` when its magnitude is at most 2^53, where every integer is exact.
///
/// Built from two 32-bit halves with `f64::from`, so no narrowing cast is involved.
fn exact_f64(i: i64) -> Option<f64> {
    let magnitude = i.unsigned_abs();
    if magnitude > 1 << 53 {
        return None;
    }
    let high = f64::from(u32::try_from(magnitude >> 32).ok()?);
    let low = f64::from(u32::try_from(magnitude & 0xFFFF_FFFF).ok()?);
    let v = high * 4_294_967_296.0 + low;
    Some(if i < 0 { -v } else { v })
}

/// Evaluate a numeric field to a finite `f64`.
pub(super) fn eval_f64(
    value: &TemplateValue,
    params: &BTreeMap<String, TemplateValue>,
) -> Result<f64, EvalError> {
    let v = match number(value, params)? {
        Num::Float(f) => f,
        Num::Int(i) => exact_f64(i).ok_or_else(|| {
            blame(
                value,
                format!("{i} is not exactly representable as a float"),
            )
        })?,
    };
    if v.is_finite() {
        Ok(v)
    } else {
        Err(blame(value, "must be finite".to_owned()))
    }
}

/// Evaluate a numeric field to a register address `0..=65535`.
pub(super) fn eval_u16(
    value: &TemplateValue,
    params: &BTreeMap<String, TemplateValue>,
) -> Result<u16, EvalError> {
    match number(value, params)? {
        Num::Int(i) => {
            u16::try_from(i).map_err(|_| blame(value, format!("address {i} is outside 0..=65535")))
        }
        Num::Float(f) => Err(blame(value, format!("address {f} is not a whole number"))),
    }
}

/// Evaluate a text field: plain text as is, `${name}` to the parameter's value.
pub(super) fn eval_text(
    text: &str,
    params: &BTreeMap<String, TemplateValue>,
) -> Result<String, EvalError> {
    let Some(name) = text_ref(text).map_err(EvalError::Field)? else {
        return Ok(text.to_owned());
    };
    Ok(match lookup(name, params)? {
        TemplateValue::Text(t) => t.clone(),
        TemplateValue::Int(i) => i.to_string(),
        TemplateValue::Float(f) => f.to_string(),
    })
}

/// `big` or `little`.
pub(super) fn parse_word_order(text: &str) -> Option<WordOrder> {
    match text {
        "big" => Some(WordOrder::Big),
        "little" => Some(WordOrder::Little),
        _ => None,
    }
}

/// Evaluate a word order field: `big`, `little`, or `${name}` naming one of them.
pub(super) fn eval_word_order(
    text: &str,
    params: &BTreeMap<String, TemplateValue>,
) -> Result<WordOrder, EvalError> {
    let value = eval_text(text, params)?;
    parse_word_order(&value).ok_or_else(|| {
        let message = format!("word order '{value}' must be big or little");
        match text_ref(text) {
            Ok(Some(name)) => EvalError::Param {
                name: name.to_owned(),
                message,
            },
            _ => EvalError::Field(message),
        }
    })
}
