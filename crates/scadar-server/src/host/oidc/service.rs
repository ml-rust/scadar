//! Directory sign-in: the authorization redirect (state, nonce, PKCE S256) and the callback
//! (one-shot state, code exchange, ID token signature and claims, groups to role).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ring::digest::{SHA256, digest};
use scadar_core::{DIRECTORY_USER_PREFIX, Role};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::claims::{Expect, RolePolicy, check_claims};
use super::error::OidcError;
use super::https::HttpsClient;
use super::jose::parse_jws;
use super::pending::{MAX_PENDING, MAX_PENDING_PER_PEER, Pending, PendingTable};
use super::provider::{Provider, ok_body};
use crate::config::{OidcConfig, form_encode, pct_encode};
use crate::host::build::resolve;
use crate::host::error::HostError;
use crate::host::health::HealthState;
use crate::host::health_auth::OidcHealth;
use crate::host::sessions::os_random;
use crate::host::tls_files::load_certs;
use crate::http::{encode, encode_url};

/// Random bytes in a state, nonce, or PKCE verifier.
const RANDOM_BYTES: usize = 32;

/// Where to send the browser, and the state to bind to it with a cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Redirect {
    /// Authorization request URL.
    pub(crate) location: String,
    /// `state` of the request.
    pub(crate) state: String,
}

/// A user the provider vouched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    /// `oidc:<username>`.
    pub(crate) actor: String,
    /// Mapped role.
    pub(crate) role: Role,
}

/// A refused callback: the actor for the security event and the failed check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// `oidc:<username>` once the token was verified, else `oidc`.
    pub(crate) actor: String,
    /// What failed.
    pub(crate) error: OidcError,
}

#[derive(Deserialize)]
struct TokenReply {
    #[serde(default)]
    id_token: Option<String>,
}

/// Configured directory sign-in.
#[derive(Debug)]
pub(crate) struct OidcService {
    provider: Provider,
    client_id: String,
    secret: Zeroizing<String>,
    redirect_url: String,
    scope: String,
    policy: RolePolicy,
    pending: PendingTable,
    health: Arc<HealthState>,
}

fn setup(reason: impl ToString) -> HostError {
    HostError::Oidc {
        reason: reason.to_string(),
    }
}

fn random_text() -> Result<String, OidcError> {
    let mut raw = Zeroizing::new([0_u8; RANDOM_BYTES]);
    os_random(raw.as_mut_slice()).map_err(|e| OidcError::Random(e.to_string()))?;
    Ok(encode_url(raw.as_slice()))
}

impl OidcService {
    /// Service for `cfg`: resolves the client secret and loads the trusted CA; roles in
    /// `mfa_roles` need the configured second-factor claim. Nothing is fetched yet.
    ///
    /// # Errors
    ///
    /// [`HostError::Oidc`] when the secret or CA cannot be read or the issuer is invalid.
    pub(crate) fn build(
        cfg: &OidcConfig,
        mfa_roles: &[Role],
        base_dir: Option<&Path>,
        health: Arc<HealthState>,
    ) -> Result<Self, HostError> {
        let secret = cfg
            .client_secret
            .resolve()
            .map_err(|e| setup(format!("client_secret: {e}")))?;
        let ca = cfg
            .ca
            .as_ref()
            .map(|p| load_certs(&resolve(base_dir, p)))
            .transpose()
            .map_err(|e| setup(format!("ca: {e}")))?;
        let client = HttpsClient::new(ca).map_err(setup)?;
        let provider = Provider::new(client, &cfg.issuer).map_err(setup)?;
        health
            .oidc
            .store(OidcHealth::Unknown.as_u8(), Ordering::Release);
        Ok(Self {
            provider,
            client_id: cfg.client_id.clone(),
            secret,
            redirect_url: cfg.redirect_url.clone(),
            scope: cfg.scopes.join(" "),
            policy: RolePolicy {
                username_claim: cfg.username_claim.clone(),
                groups_claim: cfg.groups_claim.clone(),
                role_map: cfg.role_map.clone(),
                mfa_claim: cfg.require_mfa_claim.clone(),
                mfa_roles: mfa_roles.to_vec(),
            },
            pending: PendingTable::new(MAX_PENDING, MAX_PENDING_PER_PEER),
            health,
        })
    }

    /// Configured issuer.
    pub(crate) fn issuer(&self) -> &str {
        self.provider.issuer()
    }

    /// True when the provider is not known to be usable: the last discovery, key set, or
    /// probe fetch failed, or no probe has completed yet.
    pub(crate) fn is_down(&self) -> bool {
        self.health.oidc.load(Ordering::Acquire) != OidcHealth::Ok.as_u8()
    }

    /// Record the provider's state from `result`; an error for which `fault` holds marks
    /// it unreachable and its discovery stale.
    fn track_with<T>(
        &self,
        result: Result<T, OidcError>,
        fault: fn(&OidcError) -> bool,
    ) -> Result<T, OidcError> {
        let state = match &result {
            Ok(_) => Some(OidcHealth::Ok),
            Err(e) if fault(e) => {
                self.provider.mark_stale();
                Some(OidcHealth::Unreachable)
            }
            Err(_) => None,
        };
        if let Some(state) = state {
            self.health.oidc.store(state.as_u8(), Ordering::Release);
        }
        result
    }

    /// Track a discovery, key set, or probe fetch: any provider fault marks it down.
    fn track<T>(&self, result: Result<T, OidcError>) -> Result<T, OidcError> {
        self.track_with(result, OidcError::is_provider_fault)
    }

    /// Refetch the discovery document and record whether the provider answered.
    pub(crate) fn probe(&self, now_ms: i64) {
        let _ = self.track(self.provider.probe(now_ms));
    }

    /// Start a sign-in for `peer` at `now_ms`: a fresh state, nonce, and PKCE verifier kept
    /// for five minutes, and the authorization URL to send the browser to.
    ///
    /// # Errors
    ///
    /// [`OidcError::Busy`] when `peer` already has its share of sign-ins in progress; a
    /// provider failure otherwise.
    pub(crate) fn begin(&self, peer: &str, now_ms: i64) -> Result<Redirect, OidcError> {
        let discovery = self.track(self.provider.discovery(now_ms))?;
        let state = random_text()?;
        let nonce = random_text()?;
        let verifier = Zeroizing::new(random_text()?);
        let challenge = encode_url(digest(&SHA256, verifier.as_bytes()).as_ref());
        let query = form_encode(&[
            ("response_type", "code"),
            ("client_id", &self.client_id),
            ("redirect_uri", &self.redirect_url),
            ("scope", &self.scope),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let auth = &discovery.authorization;
        let sep = if auth.has_query() { '&' } else { '?' };
        let location = format!("https://{}{}{sep}{query}", auth.host_header(), auth.target);
        self.pending.insert(
            state.clone(),
            Pending::new(nonce, verifier, peer, now_ms),
            now_ms,
        )?;
        Ok(Redirect { location, state })
    }

    /// Finish a sign-in from the callback's `code` and `state` at `now_ms`.
    pub(crate) fn finish(&self, code: &str, state: &str, now_ms: i64) -> Result<Identity, Refusal> {
        let refuse = |error| Refusal {
            actor: "oidc".to_owned(),
            error,
        };
        let pending = self.pending.take(state, now_ms).map_err(refuse)?;
        let id_token = self.exchange(code, &pending, now_ms).map_err(refuse)?;
        let jws = parse_jws(&id_token).map_err(refuse)?;
        let discovery = self
            .track(self.provider.discovery(now_ms))
            .map_err(refuse)?;
        let keys = self
            .track(
                self.provider
                    .keys(&discovery, jws.kid.as_deref(), jws.alg, now_ms),
            )
            .map_err(refuse)?;
        if !keys
            .iter()
            .any(|k| k.verify(jws.alg, &jws.signing_input, &jws.signature))
        {
            return Err(refuse(OidcError::Signature));
        }
        let expect = Expect {
            issuer: self.provider.issuer(),
            client_id: &self.client_id,
            nonce: &pending.nonce,
            now_s: now_ms.div_euclid(1_000),
        };
        check_claims(&jws.claims, &expect).map_err(refuse)?;
        let username = self.policy.username(&jws.claims).map_err(refuse)?;
        let actor = format!("{DIRECTORY_USER_PREFIX}{username}");
        match self.policy.role(&jws.claims) {
            Ok(role) => Ok(Identity { actor, role }),
            Err(error) => Err(Refusal { actor, error }),
        }
    }

    /// Trade `code` for the ID token at the token endpoint.
    fn exchange(&self, code: &str, pending: &Pending, now_ms: i64) -> Result<String, OidcError> {
        let discovery = self.track(self.provider.discovery(now_ms))?;
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_url.as_str()),
            ("code_verifier", pending.verifier.as_str()),
            ("client_id", self.client_id.as_str()),
        ];
        let basic = discovery.basic_auth.then(|| {
            Zeroizing::new(encode(
                format!(
                    "{}:{}",
                    pct_encode(&self.client_id),
                    pct_encode(&self.secret)
                )
                .as_bytes(),
            ))
        });
        if basic.is_none() {
            fields.push(("client_secret", self.secret.as_str()));
        }
        let body = Zeroizing::new(form_encode(&fields));
        let reply = self.track_with(
            self.provider.client().post_form(
                &discovery.token,
                &body,
                basic.as_deref().map(String::as_str),
            ),
            OidcError::is_unreachable,
        )?;
        let body = Zeroizing::new(ok_body(reply)?);
        let reply: TokenReply =
            serde_json::from_slice(&body).map_err(|_| OidcError::Malformed("token response"))?;
        reply
            .id_token
            .ok_or(OidcError::Malformed("token response without id_token"))
    }
}
