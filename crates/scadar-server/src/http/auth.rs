use scadar_core::Permission;

use super::error::ApiError;
use super::request::Request;
use super::state::{ApiBackend, SessionInfo, SessionToken};

/// Session cookie name.
pub const SESSION_COOKIE: &str = "scadar_session";

/// Where a token may come from besides the header and cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TokenSource {
    /// `Authorization: Bearer` or the session cookie.
    HeaderOrCookie,
    /// Also the `token` query parameter (WebSocket upgrade only).
    WithQuery,
}

fn bearer(req: &Request) -> Option<&str> {
    let value = req.header("authorization")?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
}

fn cookie(req: &Request) -> Option<&str> {
    req.headers
        .iter()
        .filter(|(n, _)| n == "cookie")
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == SESSION_COOKIE)
        .map(|(_, v)| v)
}

/// Token presented by the request, if any.
pub(super) fn request_token(req: &Request, source: TokenSource) -> Result<SessionToken, ApiError> {
    let raw = bearer(req)
        .or_else(|| cookie(req))
        .or_else(|| match source {
            TokenSource::WithQuery => req.query_param("token"),
            TokenSource::HeaderOrCookie => None,
        })
        .ok_or(ApiError::Unauthorized)?;
    SessionToken::new(raw)
}

/// Resolve the request's session and check `permission`.
pub(super) fn require(
    backend: &dyn ApiBackend,
    req: &Request,
    source: TokenSource,
    permission: Permission,
) -> Result<(SessionToken, SessionInfo), ApiError> {
    let token = request_token(req, source)?;
    let info = backend.session(&token).ok_or(ApiError::Unauthorized)?;
    if !info.role.has_permission(permission) {
        return Err(ApiError::Forbidden(format!(
            "role '{}' lacks '{}'",
            info.role.as_str(),
            permission.as_str()
        )));
    }
    Ok((token, info))
}

/// `Set-Cookie` value for a new session; `secure` (a TLS request) adds `Secure`, so the
/// browser never sends the cookie in clear text.
pub(super) fn session_cookie(token: &SessionToken, secure: bool) -> String {
    let flag = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Strict{flag}",
        token.as_str()
    )
}

/// `Set-Cookie` value that removes the session cookie.
pub(super) fn clear_session_cookie(secure: bool) -> String {
    let flag = if secure { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{flag}")
}

/// Refuse a POST body that is not JSON, so plain HTML forms cannot submit it.
pub(super) fn require_json(req: &Request) -> Result<(), ApiError> {
    let ct = req.header("content-type").unwrap_or_default();
    let media = ct.split(';').next().unwrap_or_default().trim();
    if media.eq_ignore_ascii_case("application/json") {
        Ok(())
    } else {
        Err(ApiError::UnsupportedMediaType)
    }
}
