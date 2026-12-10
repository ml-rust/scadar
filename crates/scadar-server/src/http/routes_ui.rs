//! Routes of the built-in operator screens: the app shell at `/`, its files under `/ui/`,
//! and the small JSON API the screens need beyond login and control.

use serde::Serialize;

use super::assets;
use super::auth::{self, TokenSource};
use super::error::ApiError;
use super::request::Request;
use super::response::{Response, SVG};
use super::state::{ApiBackend, TagMeta};
use crate::engine::AlarmView;
use scadar_core::Permission;

/// Prefix of the operator screen files.
pub(super) const UI_PREFIX: &str = "/ui/";
/// Sign-in methods, readable without a session.
pub(super) const METHODS_PATH: &str = "/api/auth/methods";
/// Signed-in user, role, and node.
pub(super) const SESSION_PATH: &str = "/api/session";
/// Revoke the session and clear its cookie.
pub(super) const LOGOUT_PATH: &str = "/api/logout";
/// Alarms needing attention.
pub(super) const ALARMS_PATH: &str = "/api/alarms";
/// Catalog metadata of every tag.
pub(super) const TAGS_PATH: &str = "/api/tags";
/// Process graphics: id and title of each.
pub(super) const MIMICS_PATH: &str = "/api/mimics";
/// One process graphic's sanitised SVG, by id.
pub(super) const MIMICS_PREFIX: &str = "/api/mimics/";
/// Content Security Policy of a served mimic SVG: nothing runs or loads, should the file
/// be opened directly; same-origin stylesheets only.
pub(super) const MIMIC_CSP: &str = "default-src 'none'; style-src 'self'";

/// Serve an embedded file with `Cache-Control: no-cache` and a strong `ETag`; a matching
/// `If-None-Match` answers `304`.
pub(super) fn asset(req: &Request, name: &str) -> Response {
    let Some(file) = assets::find(name) else {
        return Response::error(&ApiError::NotFound);
    };
    let etag = format!("\"{:016x}\"", file.hash);
    let fresh = req
        .header("if-none-match")
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag));
    let resp = if fresh {
        Response::new((304, "Not Modified"), file.content_type, Vec::new())
    } else {
        Response::ok(file.content_type, file.body.as_bytes().to_vec())
    };
    resp.with_header("Cache-Control", "no-cache".into())
        .with_header("ETag", etag)
}

#[derive(Serialize)]
struct Methods {
    password: bool,
    oidc: bool,
}

/// Sign-in methods offered by this node; no other detail.
pub(super) fn methods(backend: &dyn ApiBackend) -> Response {
    Response::json(
        (200, "OK"),
        &Methods {
            password: true,
            oidc: backend.oidc_enabled(),
        },
    )
}

#[derive(Serialize)]
struct SessionReply<'a> {
    user: &'a str,
    role: &'a str,
    node: String,
    can_ack: bool,
    can_shelve: bool,
}

/// The caller's session: user, role, node id, and which alarm actions the role permits.
pub(super) fn session(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    let token = auth::request_token(req, TokenSource::HeaderOrCookie)?;
    let info = backend.session(&token).ok_or(ApiError::Unauthorized)?;
    Ok(Response::json(
        (200, "OK"),
        &SessionReply {
            user: &info.username,
            role: info.role.as_str(),
            node: backend.node_id(),
            can_ack: info.role.has_permission(Permission::AckAlarm),
            can_shelve: info.role.has_permission(Permission::ManageBypass),
        },
    ))
}

#[derive(Serialize)]
struct SignedOut {
    signed_out: bool,
}

/// Revoke the presented session, if any, and clear the cookie. JSON only, so a plain
/// cross-site form cannot sign an operator out.
pub(super) fn logout(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    auth::require_json(req)?;
    if let Ok(token) = auth::request_token(req, TokenSource::HeaderOrCookie) {
        backend.logout(&token)?;
    }
    Ok(Response::json((200, "OK"), &SignedOut { signed_out: true })
        .with_header("Set-Cookie", auth::clear_session_cookie(req.secure)))
}

#[derive(Serialize)]
struct AlarmsReply {
    alarms: Vec<AlarmView>,
    rev: u64,
}

/// Alarms needing attention and the list's revision; needs `view_telemetry`.
///
/// The revision is read first, so the rows are at least as new as it.
pub(super) fn alarms(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ViewTelemetry,
    )?;
    let rev = backend.alarm_rev();
    Ok(Response::json(
        (200, "OK"),
        &AlarmsReply {
            alarms: backend.alarms(),
            rev,
        },
    ))
}

#[derive(Serialize)]
struct TagsReply {
    tags: Vec<TagMeta>,
}

/// Catalog metadata of every tag (id, name, unit, data type); needs `view_telemetry`.
pub(super) fn tags(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ViewTelemetry,
    )?;
    Ok(Response::json(
        (200, "OK"),
        &TagsReply {
            tags: backend.tags(),
        },
    ))
}

#[derive(Serialize)]
struct MimicEntry<'a> {
    id: &'a str,
    title: &'a str,
}

#[derive(Serialize)]
struct MimicsReply<'a> {
    mimics: Vec<MimicEntry<'a>>,
}

/// Id and title of every process graphic, in configuration order; needs `view_telemetry`.
pub(super) fn mimics(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ViewTelemetry,
    )?;
    let mimics = backend
        .mimics()
        .iter()
        .map(|m| MimicEntry {
            id: &m.id,
            title: &m.title,
        })
        .collect();
    Ok(Response::json((200, "OK"), &MimicsReply { mimics }))
}

/// Sanitised SVG of process graphic `id` under a locked-down policy; needs
/// `view_telemetry`.
pub(super) fn mimic(
    backend: &dyn ApiBackend,
    req: &Request,
    id: &str,
) -> Result<Response, ApiError> {
    auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ViewTelemetry,
    )?;
    let mimic = backend
        .mimics()
        .iter()
        .find(|m| m.id == id)
        .ok_or(ApiError::NotFound)?;
    Ok(Response::ok(SVG, mimic.svg.clone().into_bytes()).with_csp(MIMIC_CSP))
}
