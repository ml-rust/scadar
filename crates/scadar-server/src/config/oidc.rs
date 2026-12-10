//! `auth.oidc`: directory sign-in through an OpenID Connect provider, and its validation.

use std::collections::BTreeMap;
use std::path::PathBuf;

use scadar_core::Role;
use scadar_drivers::spec::SecretSource;
use serde::Deserialize;

use super::model::ServerConfig;
use super::oidc_url::{HttpsUrl, OIDC_CALLBACK_PATH};
use super::validate::Issues;

/// Directory sign-in through an OpenID Connect provider (Keycloak, Entra ID, Okta,
/// Authentik, ...): Authorization Code flow with PKCE, groups mapped to roles.
///
/// Local accounts keep working beside it. Needs `http.tls`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Issuer URL, `https://`; its `/.well-known/openid-configuration` is read at start
    /// and every ID token must name it exactly as `iss`.
    pub issuer: String,
    /// Client id registered at the provider.
    pub client_id: String,
    /// Client secret, as `env:VAR` or `file:PATH`.
    pub client_secret: SecretSource,
    /// This node's `https://` URL ending in `/auth/oidc/callback`, registered at the
    /// provider as a redirect URI.
    pub redirect_url: String,
    /// Requested scopes; default `openid profile email groups`; must hold `openid`.
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// ID token claim listing the user's groups; default `groups`.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Group name to role; the most privileged mapped role wins (viewer, auditor,
    /// operator, engineer, admin, in rising order). A user in no mapped group is refused.
    pub role_map: BTreeMap<String, Role>,
    /// ID token claim holding the username; default `preferred_username`.
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    /// PEM CA certificates trusted for the provider instead of the operating system's
    /// store; relative paths resolve against the config file's directory.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// ID token claim proving the provider checked a second factor. When set, it lets
    /// roles in `security.mfa_required_roles` sign in through the provider; when unset,
    /// those roles are refused directory sign-in.
    #[serde(default)]
    pub require_mfa_claim: Option<MfaClaim>,
}

/// ID token claim that proves a second factor, such as `amr` holding `mfa`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfaClaim {
    /// Claim name; default `amr`. The claim may be a string or a list of strings.
    #[serde(default = "default_mfa_claim")]
    pub claim: String,
    /// Any one of these values proves a second factor; default `mfa`, `otp`.
    #[serde(default = "default_mfa_values")]
    pub values: Vec<String>,
}

fn default_scopes() -> Vec<String> {
    ["openid", "profile", "email", "groups"]
        .map(str::to_owned)
        .to_vec()
}

fn default_groups_claim() -> String {
    "groups".to_owned()
}

fn default_username_claim() -> String {
    "preferred_username".to_owned()
}

fn default_mfa_claim() -> String {
    "amr".to_owned()
}

fn default_mfa_values() -> Vec<String> {
    vec!["mfa".to_owned(), "otp".to_owned()]
}

/// Privilege rank used to pick the winning role of a user in several mapped groups.
#[must_use]
pub(crate) const fn role_rank(role: Role) -> u8 {
    match role {
        Role::Viewer => 0,
        Role::Auditor => 1,
        Role::Operator => 2,
        Role::Engineer => 3,
        Role::Admin => 4,
    }
}

fn is_word(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic())
}

/// Check `auth.oidc` when present.
pub(super) fn validate_oidc(cfg: &ServerConfig, out: &mut Issues) {
    let Some(oidc) = &cfg.auth.oidc else { return };
    let p = "auth.oidc";
    if cfg.http.tls.is_none() {
        out.add(
            p,
            "needs http.tls: the sign-in callback carries an authorization code",
        );
    }
    match HttpsUrl::parse(&oidc.issuer) {
        Ok(url) if url.has_query() => out.add(format!("{p}.issuer"), "must not hold a query"),
        Ok(_) => {}
        Err(e) => out.add(format!("{p}.issuer"), e),
    }
    if !is_word(&oidc.client_id) {
        out.add(
            format!("{p}.client_id"),
            "must be non-empty without spaces or control characters",
        );
    }
    match HttpsUrl::parse(&oidc.redirect_url) {
        Ok(url) if url.has_query() || !url.path().ends_with(OIDC_CALLBACK_PATH) => out.add(
            format!("{p}.redirect_url"),
            format!("must end with {OIDC_CALLBACK_PATH} and hold no query"),
        ),
        Ok(_) => {}
        Err(e) => out.add(format!("{p}.redirect_url"), e),
    }
    if !oidc.scopes.iter().any(|s| s == "openid") {
        out.add(format!("{p}.scopes"), "must hold openid");
    }
    if !oidc.scopes.iter().all(|s| is_word(s)) {
        out.add(format!("{p}.scopes"), "a scope must be one word");
    }
    out.blank(&format!("{p}.groups_claim"), &oidc.groups_claim);
    out.blank(&format!("{p}.username_claim"), &oidc.username_claim);
    if oidc.role_map.is_empty() {
        out.add(format!("{p}.role_map"), "must map at least one group");
    }
    if oidc.role_map.keys().any(|g| g.trim().is_empty()) {
        out.add(format!("{p}.role_map"), "a group name must not be empty");
    }
    if let Some(ca) = &oidc.ca {
        out.blank_path(&format!("{p}.ca"), ca);
    }
    if let Some(mfa) = &oidc.require_mfa_claim {
        out.blank(&format!("{p}.require_mfa_claim.claim"), &mfa.claim);
        if mfa.values.is_empty() || mfa.values.iter().any(|v| v.is_empty()) {
            out.add(
                format!("{p}.require_mfa_claim.values"),
                "must list at least one non-empty value",
            );
        }
    }
}
