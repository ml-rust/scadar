//! The provider's discovery document and signing keys, fetched over HTTPS and cached; a
//! failed or stale discovery and an unknown key id refetch at most once a minute.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::Deserialize;

use super::error::OidcError;
use super::https::{HttpsClient, Reply};
use super::jose::{Alg, Jwk, parse_jwks};
use crate::config::HttpsUrl;

/// Least spacing of refetches after a failure, a stale mark, or an unknown key id.
pub(crate) const REFETCH_INTERVAL_MS: i64 = 60_000;
/// Discovery path under the issuer.
const WELL_KNOWN: &str = "/.well-known/openid-configuration";

/// Endpoints and client authentication method of the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Discovery {
    /// Authorization endpoint the browser is sent to.
    pub(crate) authorization: HttpsUrl,
    /// Token endpoint.
    pub(crate) token: HttpsUrl,
    /// Key set.
    pub(crate) jwks: HttpsUrl,
    /// `client_secret_basic` when true, else `client_secret_post`.
    pub(crate) basic_auth: bool,
}

#[derive(Deserialize)]
struct RawDiscovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
}

#[derive(Debug, Default)]
struct Cache {
    discovery: Option<Arc<Discovery>>,
    stale: bool,
    last_discovery_try_ms: Option<i64>,
    keys: Vec<Jwk>,
    last_keys_fetch_ms: Option<i64>,
}

fn due(last: Option<i64>, now_ms: i64) -> bool {
    last.is_none_or(|t| now_ms < t || now_ms.saturating_sub(t) >= REFETCH_INTERVAL_MS)
}

/// One configured provider.
#[derive(Debug)]
pub(crate) struct Provider {
    client: HttpsClient,
    issuer: String,
    discovery_url: HttpsUrl,
    cache: Mutex<Cache>,
}

/// Body of a `200` reply; any other status is an error.
pub(crate) fn ok_body(reply: Reply) -> Result<Vec<u8>, OidcError> {
    if reply.status == 200 {
        Ok(reply.body)
    } else {
        Err(OidcError::Status(reply.status))
    }
}

fn endpoint(text: &str) -> Result<HttpsUrl, OidcError> {
    HttpsUrl::parse(text).map_err(|_| OidcError::Discovery("endpoint is not an https URL"))
}

impl Provider {
    /// Provider at `issuer`, reached through `client`.
    ///
    /// # Errors
    ///
    /// [`OidcError::Discovery`] when `issuer` is not an `https://` URL.
    pub(crate) fn new(client: HttpsClient, issuer: &str) -> Result<Self, OidcError> {
        let discovery_url = endpoint(&format!("{}{WELL_KNOWN}", issuer.trim_end_matches('/')))?;
        Ok(Self {
            client,
            issuer: issuer.to_owned(),
            discovery_url,
            cache: Mutex::new(Cache::default()),
        })
    }

    /// Configured issuer.
    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    /// HTTPS client of this provider.
    pub(crate) const fn client(&self) -> &HttpsClient {
        &self.client
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn fetch_discovery(&self) -> Result<Discovery, OidcError> {
        let body = ok_body(self.client.get(&self.discovery_url)?)?;
        let raw: RawDiscovery = serde_json::from_slice(&body)
            .map_err(|_| OidcError::Malformed("discovery document"))?;
        if raw.issuer != self.issuer {
            return Err(OidcError::Discovery("issuer differs from auth.oidc.issuer"));
        }
        if raw
            .code_challenge_methods_supported
            .as_ref()
            .is_some_and(|m| !m.iter().any(|m| m == "S256"))
        {
            return Err(OidcError::Discovery("provider does not offer PKCE S256"));
        }
        // OpenID Connect Discovery: an absent list means client_secret_basic.
        let basic_auth = match &raw.token_endpoint_auth_methods_supported {
            None => true,
            Some(m) if m.iter().any(|m| m == "client_secret_basic") => true,
            Some(m) if m.iter().any(|m| m == "client_secret_post") => false,
            Some(_) => {
                return Err(OidcError::Discovery(
                    "token endpoint offers neither client_secret_basic nor client_secret_post",
                ));
            }
        };
        Ok(Discovery {
            authorization: endpoint(&raw.authorization_endpoint)?,
            token: endpoint(&raw.token_endpoint)?,
            jwks: endpoint(&raw.jwks_uri)?,
            basic_auth,
        })
    }

    /// Cached discovery document; fetched when absent or marked stale, at most once a
    /// minute.
    pub(crate) fn discovery(&self, now_ms: i64) -> Result<Arc<Discovery>, OidcError> {
        let mut cache = self.cache();
        let due = due(cache.last_discovery_try_ms, now_ms);
        match &cache.discovery {
            Some(d) if !cache.stale || !due => return Ok(Arc::clone(d)),
            None if !due => {
                return Err(OidcError::Unreachable(
                    "discovery failed within the last minute".to_owned(),
                ));
            }
            _ => {}
        }
        cache.last_discovery_try_ms = Some(now_ms);
        let fresh = Arc::new(self.fetch_discovery()?);
        cache.discovery = Some(Arc::clone(&fresh));
        cache.stale = false;
        Ok(fresh)
    }

    /// Refetch discovery now, for the health probe.
    pub(crate) fn probe(&self, now_ms: i64) -> Result<(), OidcError> {
        let fresh = Arc::new(self.fetch_discovery()?);
        let mut cache = self.cache();
        cache.last_discovery_try_ms = Some(now_ms);
        cache.discovery = Some(fresh);
        cache.stale = false;
        Ok(())
    }

    /// Mark discovery stale after a provider failure, so the next use refetches it.
    pub(crate) fn mark_stale(&self) {
        self.cache().stale = true;
    }

    /// Keys that may have signed a token of `alg` with key id `kid`; on a miss the key
    /// set is refetched, at most once a minute.
    pub(crate) fn keys(
        &self,
        discovery: &Discovery,
        kid: Option<&str>,
        alg: Alg,
        now_ms: i64,
    ) -> Result<Vec<Jwk>, OidcError> {
        let pick = |keys: &[Jwk]| -> Vec<Jwk> {
            keys.iter()
                .filter(|k| k.fits(alg) && kid.is_none_or(|kid| k.kid.as_deref() == Some(kid)))
                .cloned()
                .collect()
        };
        let mut cache = self.cache();
        let found = pick(&cache.keys);
        if !found.is_empty() {
            return Ok(found);
        }
        if !due(cache.last_keys_fetch_ms, now_ms) {
            return Err(OidcError::UnknownKey);
        }
        cache.last_keys_fetch_ms = Some(now_ms);
        let body = ok_body(self.client.get(&discovery.jwks)?)?;
        cache.keys = parse_jwks(&body)?;
        let found = pick(&cache.keys);
        if found.is_empty() {
            Err(OidcError::UnknownKey)
        } else {
            Ok(found)
        }
    }
}
