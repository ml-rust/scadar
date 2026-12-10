//! Quality to OPC UA status mapping, and logins of accounts needing a second factor.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{Receiver, sync_channel};
use std::time::Duration;

use opcua::types::StatusCode;
use scadar_core::{AuthConfig, CredentialStore, MIN_PASSWORD_SALT_BYTES, Quality, Role};
use scadar_drivers::SystemClock;
use tokio::sync::Semaphore;

use super::super::mfa::MfaGate;
use super::super::user_book::UserBook;
use super::auth::Gate;
use super::space::status;
use crate::engine::EngineInput;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn quality_maps_to_status_codes() {
    for (q, s) in [
        (Quality::Good, StatusCode::Good),
        (Quality::Uncertain, StatusCode::Uncertain),
        (Quality::BadCommFailure, StatusCode::BadCommunicationError),
        (Quality::BadSensorFailure, StatusCode::BadSensorFailure),
        (Quality::Stale, StatusCode::UncertainLastUsableValue),
        (Quality::ConfigError, StatusCode::BadConfigurationError),
        (Quality::Substituted, StatusCode::GoodLocalOverride),
    ] {
        assert_eq!(status(q), s, "{q:?}");
    }
}

/// Gate over a store with one viewer and one engineer, engineers needing a second factor.
fn mfa_gate() -> Result<(Gate, Receiver<EngineInput>), Box<dyn std::error::Error>> {
    let mut store = CredentialStore::new(AuthConfig::default())?;
    let salt = [7_u8; MIN_PASSWORD_SALT_BYTES];
    store.upsert_user("view", Role::Viewer, "view-pass-1", &salt)?;
    store.upsert_user("eng", Role::Engineer, "eng-pass-1", &salt)?;
    let path = std::env::temp_dir().join(format!("scadar-ua-mfa-{}.json", std::process::id()));
    let users = UserBook::new(store, path, MfaGate::for_roles(vec![Role::Engineer]));
    let (auth, rx) = sync_channel(8);
    let gate = Gate {
        users: Arc::new(users),
        auth,
        clock: Arc::new(SystemClock),
        wait: Duration::from_secs(1),
        auth_dropped: Arc::new(AtomicU64::new(0)),
        hashing: Arc::new(Semaphore::new(1)),
        hash_wait: Duration::from_secs(1),
    };
    Ok((gate, rx))
}

#[test]
fn account_needing_a_second_factor_is_refused_with_a_security_event() -> TestResult {
    let (gate, rx) = mfa_gate()?;
    let refused = gate.login("eng", "eng-pass-1");
    assert_eq!(
        refused.err().map(|e| e.status()),
        Some(StatusCode::BadUserAccessDenied)
    );
    let Ok(EngineInput::AuthFailure { actor, reason, .. }) = rx.try_recv() else {
        return Err("no failed-login event".into());
    };
    assert_eq!(actor, "eng");
    assert!(reason.is_some_and(|r| r.contains("second factor")));
    gate.login("view", "view-pass-1")?;
    assert!(matches!(
        rx.try_recv(),
        Ok(EngineInput::AuthSuccess { actor }) if actor == "view"
    ));
    Ok(())
}
