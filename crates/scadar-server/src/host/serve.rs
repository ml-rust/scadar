//! HTTP front end startup for a host.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, PoisonError};
use std::thread::JoinHandle;

use super::api::HostApi;
use super::api_parts::ApiParts;
use super::bridge::{ApiCall, Fanout};
use super::engine_loop::CvtSnapshot;
use super::error::HostError;
use super::ha_poll::PairSecret;
use super::health::HealthProbe;
use super::incident::IncidentParts;
use super::ldap::{LdapService, spawn_probe as spawn_ldap_probe};
use super::oidc::{OidcService, spawn_probe};
use super::options::HostOptions;
use super::paths::resolve;
use super::reload::ReloadService;
use super::secrets;
use super::user_book::UserBook;
use super::web_tls::{self, ExpiryWatch};
use crate::config::{LDAP_NEEDS_TLS, LoadedConfig};
use crate::engine::EngineInput;
use crate::http::{ApiBackend, HttpHandle, HttpLimits, HttpServer, TagMeta};

/// Host state the HTTP backend reads and drives.
pub(super) struct ServeParts {
    pub(super) cvt: CvtSnapshot,
    pub(super) fanout: Arc<Fanout>,
    pub(super) probe: HealthProbe,
    pub(super) calls: SyncSender<ApiCall>,
    pub(super) auth: SyncSender<EngineInput>,
    /// Count of login audit inputs dropped on a full queue.
    pub(super) auth_dropped: Arc<AtomicU64>,
    pub(super) db_path: PathBuf,
    pub(super) tick_ms: u64,
    pub(super) stop: Arc<AtomicBool>,
    /// Pair secret signing `/api/ha/lease`; `None` outside a pair.
    pub(super) ha_secret: Option<PairSecret>,
    /// Loaded user store.
    pub(super) users: Arc<UserBook>,
    /// Configuration reload service.
    pub(super) reload: Arc<ReloadService>,
}

/// What [`start_http`] leaves running.
pub(super) struct Served {
    /// HTTP server.
    pub(super) http: HttpHandle,
    /// Expiry watch of the HTTPS certificate.
    pub(super) cert: Option<ExpiryWatch>,
    /// Directory sign-in reachability probe.
    pub(super) oidc_probe: Option<JoinHandle<()>>,
    /// LDAP directory reachability probe.
    pub(super) ldap_probe: Option<JoinHandle<()>>,
}

/// Directory sign-in service and its probe thread.
type OidcStart = (Arc<OidcService>, JoinHandle<()>);

/// Directory sign-in of `auth.oidc` and its reachability probe, stopped with `stop`.
fn start_oidc(
    loaded: &LoadedConfig,
    options: &HostOptions,
    parts: &ServeParts,
) -> Result<Option<OidcStart>, HostError> {
    let cfg = &loaded.config;
    let Some(oidc) = &cfg.auth.oidc else {
        return Ok(None);
    };
    if cfg.http.tls.is_none() {
        return Err(HostError::Oidc {
            reason: "needs http.tls: the sign-in callback carries an authorization code".to_owned(),
        });
    }
    let service = Arc::new(OidcService::build(
        oidc,
        &cfg.security.mfa_required_roles,
        options.base_dir.as_deref(),
        Arc::clone(&parts.probe.state),
    )?);
    let probe = spawn_probe(
        Arc::clone(&service),
        Arc::clone(&options.clock),
        Arc::clone(&parts.stop),
    )?;
    Ok(Some((service, probe)))
}

/// LDAP sign-in service and its probe thread.
type LdapStart = (Arc<LdapService>, JoinHandle<()>);

/// LDAP sign-in of `auth.ldap` and its reachability probe, stopped with `stop`.
fn start_ldap(
    loaded: &LoadedConfig,
    options: &HostOptions,
    parts: &ServeParts,
) -> Result<Option<LdapStart>, HostError> {
    let cfg = &loaded.config;
    let Some(ldap) = &cfg.auth.ldap else {
        return Ok(None);
    };
    if cfg.http.tls.is_none() {
        return Err(HostError::Ldap {
            reason: LDAP_NEEDS_TLS.to_owned(),
        });
    }
    let service = Arc::new(LdapService::build(
        ldap,
        options.base_dir.as_deref(),
        Arc::clone(&parts.probe.state),
    )?);
    let probe = spawn_ldap_probe(Arc::clone(&service), Arc::clone(&parts.stop))?;
    Ok(Some((service, probe)))
}

/// Bind the HTTP server on `http.bind` or the override, over HTTPS when `http.tls` is set.
///
/// Returns the expiry watch of the HTTPS certificate, already checked once, and with
/// `auth.oidc` or `auth.ldap` their reachability probe threads. Serving clear
/// text on a non-loopback address logs a warning and sets `http.cleartext_remote`.
///
/// # Errors
///
/// [`HostError::Random`] without a random source, [`HostError::WebTls`] when the HTTPS
/// certificate or key cannot be used, [`HostError::Oidc`] when directory sign-in cannot be
/// set up, [`HostError::Ldap`] when LDAP sign-in cannot be set up, and [`HostError::Http`] when the address cannot be
/// bound.
pub(super) fn start_http(
    loaded: &LoadedConfig,
    options: &HostOptions,
    parts: ServeParts,
) -> Result<Served, HostError> {
    let cfg = &loaded.config;
    let (oidc, oidc_probe) = start_oidc(loaded, options, &parts)?.unzip();
    let (ldap, ldap_probe) = start_ldap(loaded, options, &parts)?.unzip();
    let base = options.base_dir.as_deref();
    let tls = cfg
        .http
        .tls
        .as_ref()
        .map(|files| web_tls::load(&resolve(base, &files.cert), &resolve(base, &files.key)))
        .transpose()?;
    let bind = options.http_bind.as_deref().unwrap_or(&cfg.http.bind);
    let warning = cfg.http.cleartext_warning(bind);
    if let Some(warning) = &warning {
        eprintln!("scadar: warning: {warning}");
    }
    let state = Arc::clone(&parts.probe.state);
    {
        let mut health = state.http.lock().unwrap_or_else(PoisonError::into_inner);
        health.tls = tls.is_some();
        health.tls_not_after_ms = tls.as_ref().map(|t| t.not_after_ms);
        health.cleartext_remote = warning.is_some();
    }
    let mut watch = tls
        .as_ref()
        .map(|t| ExpiryWatch::new(t.not_after_ms, parts.auth.clone(), Arc::clone(&state)));
    if let Some(watch) = &mut watch {
        watch.poll(i64::try_from(options.clock.now_ms()).unwrap_or(i64::MAX));
    }
    let tags = loaded
        .catalog
        .tags
        .iter()
        .map(|t| (t.name.clone(), (t.id, t.data_type)))
        .collect();
    let catalog = loaded
        .catalog
        .tags
        .iter()
        .map(|t| TagMeta {
            id: t.id,
            name: t.name.clone(),
            unit: t.unit.clone(),
            data_type: t.data_type,
        })
        .collect();
    let incident = IncidentParts {
        signer: secrets::signer(&cfg.audit)?,
    };
    let backend: Arc<dyn ApiBackend> = Arc::new(HostApi::new(ApiParts {
        cvt: parts.cvt,
        fanout: parts.fanout,
        probe: parts.probe,
        calls: parts.calls,
        auth: parts.auth,
        auth_dropped: parts.auth_dropped,
        clock: Arc::clone(&options.clock),
        tags,
        catalog,
        mimics: loaded.mimics.clone().into(),
        users: parts.users,
        db_path: parts.db_path,
        tick_ms: parts.tick_ms,
        ha_secret: parts.ha_secret,
        incident,
        reload: parts.reload,
        oidc,
        ldap,
    })?);
    let limits = HttpLimits {
        max_clients: usize::try_from(cfg.http.max_clients).unwrap_or(usize::MAX),
        ..options.http_limits
    };
    let handle = match tls {
        Some(tls) => HttpServer::spawn_tls(bind, limits, backend, parts.stop, tls.config)?,
        None => HttpServer::spawn(bind, limits, backend, parts.stop)?,
    };
    Ok(Served {
        http: handle,
        cert: watch,
        oidc_probe,
        ldap_probe,
    })
}
