use scadar_core::{Permission, TagValue, VtqSample};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::auth::{self, TokenSource};
use super::error::ApiError;
use super::history::{self, HISTORY_AGG_PATH, HISTORY_RAW_PATH};
use super::request::Request;
use super::response::{JSON, NDJSON, PROMETHEUS, Response};
use super::routes_config;
use super::routes_oidc::{self, OIDC_PREFIX};
use super::routes_ui::{
    self, ALARMS_PATH, LOGOUT_PATH, METHODS_PATH, MIMICS_PATH, MIMICS_PREFIX, SESSION_PATH,
    TAGS_PATH, UI_PREFIX,
};
use super::state::{ApiBackend, ControlVerb, HA_LEASE_PATH, HA_MAC_HEADER, OperatorRequest};

/// Default `limit` of `GET /api/audit`.
pub const DEFAULT_AUDIT_LIMIT: u32 = 1_000;
/// Largest `limit` of `GET /api/audit`.
pub const MAX_AUDIT_LIMIT: u32 = 10_000;
pub(super) const MAX_TAG_LEN: usize = 128;
const MAX_FIELD_LEN: usize = 256;
/// Longest login username in bytes.
const MAX_USER_LEN: usize = 64;

/// Shortest and longest accepted lease nonce, in hex characters.
const NONCE_HEX_LEN: std::ops::RangeInclusive<usize> = 32..=64;

/// Path of the incident bundle export.
const INCIDENT_PATH: &str = "/api/incident/export";
/// Prefix of the configuration reload routes.
const CONFIG_PREFIX: &str = "/api/config/";

const KNOWN_PATHS: [&str; 19] = [
    "/",
    MIMICS_PATH,
    METHODS_PATH,
    SESSION_PATH,
    LOGOUT_PATH,
    ALARMS_PATH,
    TAGS_PATH,
    "/healthz",
    "/readyz",
    "/metrics",
    "/api/login",
    "/api/cvt",
    "/api/control",
    "/api/audit",
    HISTORY_RAW_PATH,
    HISTORY_AGG_PATH,
    INCIDENT_PATH,
    HA_LEASE_PATH,
    "/ws",
];

/// Serve every non-upgrade route.
pub(super) fn handle(backend: &dyn ApiBackend, req: &mut Request, peer: &str) -> Response {
    let method = req.method.clone();
    let path = req.path.clone();
    if path.starts_with(OIDC_PREFIX) {
        return routes_oidc::handle(backend, req, peer);
    }
    let result = match (method.as_str(), path.as_str()) {
        ("GET", "/") => Ok(routes_ui::asset(req, "index.html")),
        ("GET", path) if path.starts_with(UI_PREFIX) => {
            let name = path.get(UI_PREFIX.len()..).unwrap_or_default();
            Ok(routes_ui::asset(req, name))
        }
        ("GET", METHODS_PATH) => Ok(routes_ui::methods(backend)),
        ("GET", SESSION_PATH) => routes_ui::session(backend, req),
        ("POST", LOGOUT_PATH) => routes_ui::logout(backend, req),
        ("GET", ALARMS_PATH) => routes_ui::alarms(backend, req),
        ("GET", TAGS_PATH) => routes_ui::tags(backend, req),
        ("GET", MIMICS_PATH) => routes_ui::mimics(backend, req),
        ("GET", path) if path.starts_with(MIMICS_PREFIX) => {
            let id = path.get(MIMICS_PREFIX.len()..).unwrap_or_default();
            routes_ui::mimic(backend, req, id)
        }
        ("GET", "/healthz") => Ok(health(backend, true)),
        ("GET", "/readyz") => Ok(health(backend, false)),
        ("GET", "/metrics") => Ok(Response::ok(PROMETHEUS, backend.metrics().into_bytes())),
        ("POST", "/api/login") => login(backend, req, peer),
        ("GET", "/api/cvt") => cvt(backend, req),
        ("POST", "/api/control") => control(backend, req, peer),
        ("GET", "/api/audit") => audit(backend, req),
        ("GET", HISTORY_RAW_PATH) => history::raw(backend, req),
        ("GET", HISTORY_AGG_PATH) => history::aggregates(backend, req),
        ("POST", INCIDENT_PATH) => incident(backend, req),
        ("GET", HA_LEASE_PATH) => ha_lease(backend, req),
        (_, path) if path.starts_with(CONFIG_PREFIX) => {
            routes_config::handle(backend, req, path.trim_start_matches(CONFIG_PREFIX))
        }
        (_, path) if KNOWN_PATHS.contains(&path) => Err(ApiError::MethodNotAllowed),
        _ => Err(ApiError::NotFound),
    };
    let resp = result.unwrap_or_else(|err| Response::error(&err));
    if path.starts_with("/api/") {
        resp.no_store()
    } else {
        resp
    }
}

fn health(backend: &dyn ApiBackend, live: bool) -> Response {
    let view = backend.health();
    let up = if live { view.live } else { view.ready };
    let status = if up {
        (200, "OK")
    } else {
        (503, "Service Unavailable")
    };
    Response::json(status, &view)
}

fn parse_json<T: DeserializeOwned>(req: &Request) -> Result<T, ApiError> {
    auth::require_json(req)?;
    serde_json::from_slice(&req.body).map_err(|e| ApiError::BadRequest(e.to_string()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBody {
    user: String,
    password: String,
    /// One-time code of an account with a second factor.
    #[serde(default)]
    code: Option<String>,
}

#[derive(Serialize)]
struct LoginReply<'a> {
    token: &'a str,
}

fn login(backend: &dyn ApiBackend, req: &mut Request, peer: &str) -> Result<Response, ApiError> {
    let parsed = parse_json::<LoginBody>(req);
    req.body.zeroize();
    let mut body = parsed?;
    let malformed = body.user.is_empty()
        || body.user.len() > MAX_USER_LEN
        || body.user.chars().any(char::is_control);
    let result = if malformed {
        Err(ApiError::BadRequest("invalid user".into()))
    } else {
        backend.login(&body.user, &body.password, body.code.as_deref(), peer)
    };
    body.password.zeroize();
    body.code.zeroize();
    let token = result?;
    Ok(Response::json(
        (200, "OK"),
        &LoginReply {
            token: token.as_str(),
        },
    )
    .with_header("Set-Cookie", auth::session_cookie(&token, req.secure)))
}

#[derive(Serialize)]
struct CvtReply {
    samples: Vec<VtqSample>,
}

fn cvt(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ViewTelemetry,
    )?;
    Ok(Response::json(
        (200, "OK"),
        &CvtReply {
            samples: backend.snapshot(),
        },
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlBody {
    action: ControlVerb,
    tag: String,
    #[serde(default)]
    command_id: Option<String>,
    #[serde(default)]
    value: Option<serde_json::Value>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    duration_ms: Option<i64>,
}

/// JSON bool or number to a tag value; integers stay integers.
fn tag_value(value: &serde_json::Value) -> Result<TagValue, ApiError> {
    match value {
        serde_json::Value::Bool(b) => Ok(TagValue::Bool(*b)),
        serde_json::Value::Number(n) => n
            .as_i64()
            .map(TagValue::Int)
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(TagValue::Float))
            .ok_or_else(|| ApiError::BadRequest("value out of range".into())),
        _ => Err(ApiError::BadRequest(
            "value must be a number or bool".into(),
        )),
    }
}

fn bounded(field: Option<&String>, name: &str, max: usize) -> Result<(), ApiError> {
    match field {
        Some(v) if v.is_empty() || v.len() > max => Err(ApiError::BadRequest(format!(
            "field '{name}' must be 1..={max} bytes"
        ))),
        _ => Ok(()),
    }
}

fn control(backend: &dyn ApiBackend, req: &Request, peer: &str) -> Result<Response, ApiError> {
    let (token, _) = auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ViewTelemetry,
    )?;
    let body: ControlBody = parse_json(req)?;
    bounded(Some(&body.tag), "tag", MAX_TAG_LEN)?;
    bounded(body.command_id.as_ref(), "command_id", MAX_TAG_LEN)?;
    bounded(body.reason.as_ref(), "reason", MAX_FIELD_LEN)?;
    let value = body.value.as_ref().map(tag_value).transpose()?;
    let request = OperatorRequest {
        token,
        peer: peer.to_owned(),
        verb: body.action,
        tag: body.tag,
        command_id: body.command_id,
        value,
        reason: body.reason,
        duration_ms: body.duration_ms,
    };
    request.to_action(0)?;
    let reply = backend.operator(request)?;
    Ok(Response::json((200, "OK"), &reply))
}

pub(super) fn query_number<T: std::str::FromStr>(
    req: &Request,
    key: &str,
    default: T,
) -> Result<T, ApiError> {
    req.query_param(key).map_or(Ok(default), |raw| {
        raw.parse()
            .map_err(|_| ApiError::BadRequest(format!("invalid '{key}'")))
    })
}

fn audit(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    let (token, _) = auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ExportAudit,
    )?;
    let from = query_number(req, "from", 0_u64)?;
    let limit = query_number(req, "limit", DEFAULT_AUDIT_LIMIT)?;
    if limit == 0 || limit > MAX_AUDIT_LIMIT {
        return Err(ApiError::BadRequest(format!(
            "limit must be 1..={MAX_AUDIT_LIMIT}"
        )));
    }
    let lines = backend.audit_export(&token, from, limit)?;
    Ok(Response::ok(NDJSON, lines))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncidentBody {
    from: serde_json::Value,
    to: serde_json::Value,
}

/// Window bound as Unix milliseconds or an RFC 3339 string.
fn bound(value: &serde_json::Value, name: &str) -> Result<i64, ApiError> {
    match value {
        serde_json::Value::Number(n) => n.as_i64(),
        serde_json::Value::String(s) => crate::incident::parse_time_ms(s).ok(),
        _ => None,
    }
    .ok_or_else(|| {
        ApiError::BadRequest(format!(
            "'{name}' must be Unix milliseconds or an RFC 3339 timestamp"
        ))
    })
}

/// Signed incident bundle for a time window; needs `export_audit`.
fn incident(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    let (token, _) = auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ExportAudit,
    )?;
    let body: IncidentBody = parse_json(req)?;
    let bundle =
        backend.incident_export(&token, bound(&body.from, "from")?, bound(&body.to, "to")?)?;
    Ok(Response::ok(JSON, bundle))
}

/// Peer lease for an HA pair: no session, the reply is authenticated by its HMAC.
fn ha_lease(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    let nonce = req
        .query_param("nonce")
        .filter(|n| {
            NONCE_HEX_LEN.contains(&n.len())
                && n.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| ApiError::BadRequest("nonce must be 32..=64 lowercase hex".into()))?;
    let lease = backend.ha_lease(nonce)?;
    Ok(Response::ok(JSON, lease.body).with_header(HA_MAC_HEADER, lease.mac))
}
