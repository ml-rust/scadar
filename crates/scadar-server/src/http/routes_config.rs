//! Configuration reload routes under `/api/config/`.

use scadar_core::Permission;

use super::auth::{self, TokenSource};
use super::error::ApiError;
use super::request::Request;
use super::response::Response;
use super::state::ApiBackend;

/// Media types accepted for a staged configuration; HTML forms cannot send them.
const YAML_TYPES: [&str; 3] = ["application/yaml", "application/x-yaml", "text/yaml"];

fn require_yaml(req: &Request) -> Result<(), ApiError> {
    let ct = req.header("content-type").unwrap_or_default();
    let media = ct.split(';').next().unwrap_or_default().trim();
    if YAML_TYPES.iter().any(|t| media.eq_ignore_ascii_case(t)) {
        Ok(())
    } else {
        Err(ApiError::UnsupportedMediaType)
    }
}

fn staged_id(raw: &str) -> Result<u64, ApiError> {
    raw.parse()
        .map_err(|_| ApiError::BadRequest(format!("invalid staged id '{raw}'")))
}

/// Serve `POST /api/config/{stage,approve/ID,apply/ID,rollback}`; `rest` follows the prefix.
///
/// Every route needs `edit_config`. Stage takes the YAML as the body; the other routes take
/// an `application/json` content type so plain HTML forms cannot reach them.
pub(super) fn handle(
    backend: &dyn ApiBackend,
    req: &Request,
    rest: &str,
) -> Result<Response, ApiError> {
    let route = match rest.split_once('/') {
        Some((verb, id)) => (verb, Some(id)),
        None => (rest, None),
    };
    let known = matches!(
        route,
        ("stage" | "rollback", None) | ("approve" | "apply", Some(_))
    );
    if !known {
        return Err(ApiError::NotFound);
    }
    if req.method != "POST" {
        return Err(ApiError::MethodNotAllowed);
    }
    let required = auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::EditConfig,
    );
    let (token, _) = match required {
        Ok(ok) => ok,
        Err(err @ ApiError::Forbidden(_)) => {
            // Only an authenticated caller reaches here, so the token is present.
            if let Ok(token) = auth::request_token(req, TokenSource::HeaderOrCookie) {
                backend.config_forbidden(&token, &format!("/api/config/{}", route.0));
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let value = match route {
        ("stage", None) => {
            require_yaml(req)?;
            backend.config_stage(&token, &req.body)?
        }
        ("approve", Some(id)) => {
            auth::require_json(req)?;
            backend.config_approve(&token, staged_id(id)?)?
        }
        ("apply", Some(id)) => {
            auth::require_json(req)?;
            backend.config_apply(&token, staged_id(id)?)?
        }
        _ => {
            auth::require_json(req)?;
            backend.config_rollback(&token)?
        }
    };
    Ok(Response::json((200, "OK"), &value))
}
