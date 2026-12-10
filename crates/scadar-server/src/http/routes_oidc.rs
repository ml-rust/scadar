//! Browser routes of directory sign-in: `GET /auth/oidc/login` redirects to the provider
//! and `GET /auth/oidc/callback` opens a session. Failures show a generic page; the
//! detail goes to the security event only.

use super::auth::session_cookie;
use super::error::ApiError;
use super::request::Request;
use super::response::{HTML, Response};
use super::state::{ApiBackend, OidcCallback};
use crate::config::{OIDC_CALLBACK_PATH, pct_decode};

/// Prefix of the directory sign-in routes.
pub(super) const OIDC_PREFIX: &str = "/auth/oidc/";
/// Path that starts a directory sign-in.
const LOGIN_PATH: &str = "/auth/oidc/login";
/// Cookie binding a sign-in's `state` to the browser that started it.
const STATE_COOKIE: &str = "scadar_oidc_state";
/// Lifetime of the state cookie in seconds, as long as a sign-in may take.
const STATE_COOKIE_AGE_S: u32 = 300;

/// The callback page moves on with a same-site navigation, so the `SameSite=Strict`
/// session cookie set here is sent with the next request.
const SIGNED_IN: &str = "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url=/\"><title>Signed in</title><p>Signed in. <a href=\"/\">Continue</a></p>";
const FAILED: &str = "<!doctype html><meta charset=\"utf-8\"><title>Sign-in failed</title><p>Sign-in failed. <a href=\"/\">Back</a></p>";
/// Page of a peer past its share of sign-ins in progress.
const BUSY: &str = "<!doctype html><meta charset=\"utf-8\"><title>Too many sign-ins</title><p>Too many sign-ins in progress from this address. Try again in a few minutes.</p>";
const UNAVAILABLE: &str = "<!doctype html><meta charset=\"utf-8\"><title>Sign-in unavailable</title><p>Directory sign-in is unavailable. Sign in with a local account.</p>";

/// Serve a route under [`OIDC_PREFIX`].
pub(super) fn handle(backend: &dyn ApiBackend, req: &Request, peer: &str) -> Response {
    let resp = match (req.method.as_str(), req.path.as_str()) {
        ("GET", LOGIN_PATH) => begin(backend, req, peer),
        ("GET", OIDC_CALLBACK_PATH) => finish(backend, req, peer),
        (_, LOGIN_PATH | OIDC_CALLBACK_PATH) => Response::error(&ApiError::MethodNotAllowed),
        _ => Response::error(&ApiError::NotFound),
    };
    resp.no_store()
}

fn page(status: (u16, &'static str), body: &str) -> Response {
    Response::new(status, HTML, body.as_bytes().to_vec())
}

fn state_cookie(value: &str, max_age: u32, secure: bool) -> String {
    let flag = if secure { "; Secure" } else { "" };
    // Lax, not Strict: the provider's redirect back is a cross-site navigation.
    format!(
        "{STATE_COOKIE}={value}; Path=/auth/oidc; Max-Age={max_age}; HttpOnly; SameSite=Lax{flag}"
    )
}

fn begin(backend: &dyn ApiBackend, req: &Request, peer: &str) -> Response {
    match backend.oidc_begin(peer) {
        Ok(redirect) => page((302, "Found"), "")
            .with_header("Location", redirect.location)
            .with_header(
                "Set-Cookie",
                state_cookie(&redirect.state, STATE_COOKIE_AGE_S, req.secure),
            ),
        Err(ApiError::NotFound) => Response::error(&ApiError::NotFound),
        Err(ApiError::TooManyRequests) => page((429, "Too Many Requests"), BUSY),
        Err(_) => page((503, "Service Unavailable"), UNAVAILABLE),
    }
}

fn cookie<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .filter(|(n, _)| n == "cookie")
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn finish(backend: &dyn ApiBackend, req: &Request, peer: &str) -> Response {
    let param = |key| req.query_param(key).and_then(pct_decode);
    let (code, state, error) = (param("code"), param("state"), param("error"));
    let callback = OidcCallback {
        code: code.as_deref(),
        state: state.as_deref(),
        error: error.as_deref(),
        browser_state: cookie(req, STATE_COOKIE),
    };
    let clear = state_cookie("", 0, req.secure);
    match backend.oidc_finish(&callback, peer) {
        Ok(token) => page((200, "OK"), SIGNED_IN)
            .with_header("Set-Cookie", session_cookie(&token, req.secure))
            .with_header("Set-Cookie", clear),
        Err(ApiError::NotFound) => Response::error(&ApiError::NotFound),
        Err(_) => page((401, "Unauthorized"), FAILED).with_header("Set-Cookie", clear),
    }
}
