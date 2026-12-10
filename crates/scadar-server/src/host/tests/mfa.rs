//! Two-step web login on a real host: enrolment checks at start and in `check-config`,
//! the `mfa_required` prompt, wrong and replayed codes, and lockout.

use std::error::Error;
use std::net::SocketAddr;

use scadar_core::Role;

use super::api::{login, token_of};
use super::client::{Reply, request};
use super::support::{TempDir, TestResult, loaded, options, stored_chain};
use crate::config::{LoadedConfig, SecretSource, UserAuthSpec};
use crate::host::totp::{decode_secret, hotp, step_at};
use crate::host::totp_enrol::{totp_enrolment, write_totp_secret};
use crate::host::{Host, HostError, add_user, check_mfa_enrolment};
use scadar_drivers::{Clock, SystemClock};

const ENG_PASS: &str = "eng-pass-1";

/// Config requiring a code of engineers and admins, with an engineer and an admin user;
/// `enrol` gives both a secret file and returns the engineer's decoded key.
fn mfa_config(dir: &TempDir, enrol: bool) -> Result<(LoadedConfig, Vec<u8>), Box<dyn Error>> {
    let mut loaded = loaded(dir, 1_000)?;
    loaded.config.security.mfa_required_roles = vec![Role::Engineer, Role::Admin];
    for (user, role) in [
        ("eng", Role::Engineer),
        ("adm", Role::Admin),
        ("op", Role::Operator),
    ] {
        add_user(&loaded, Some(dir.0.as_path()), user, role, ENG_PASS)?;
    }
    let mut key = Vec::new();
    if enrol {
        for user in ["eng", "adm"] {
            let enrolment = totp_enrolment(user, "node-a")?;
            let path = dir.0.join(format!("{user}.totp"));
            write_totp_secret(&path, &enrolment)?;
            if user == "eng" {
                key = decode_secret(&enrolment.secret)?.to_vec();
            }
            loaded.config.auth.users.insert(
                user.to_owned(),
                UserAuthSpec {
                    totp: Some(SecretSource::File(path)),
                },
            );
        }
    }
    Ok((loaded, key))
}

fn serve(dir: &TempDir, loaded: LoadedConfig) -> Result<(Host, SocketAddr), Box<dyn Error>> {
    let mut opts = options(dir);
    opts.serve_http = true;
    opts.http_bind = Some("127.0.0.1:0".to_owned());
    let host = Host::build(loaded, opts)?;
    let addr = host.http_addr().ok_or("http not served")?;
    Ok((host, addr))
}

fn login_code(addr: SocketAddr, user: &str, code: &str) -> Result<Reply, Box<dyn Error>> {
    let body = serde_json::json!({ "user": user, "password": ENG_PASS, "code": code });
    request(addr, "POST", "/api/login", None, Some(&body.to_string()))
}

fn current_code(key: &[u8]) -> Result<String, Box<dyn Error>> {
    let now = i64::try_from(SystemClock.now_ms())?;
    let step = step_at(now).ok_or("clock before 1970")?;
    Ok(format!("{:06}", hotp(key, step).ok_or("no code")?))
}

/// A six-digit code that is not valid at any step near now.
fn wrong_code(key: &[u8]) -> Result<String, Box<dyn Error>> {
    let now = i64::try_from(SystemClock.now_ms())?;
    let step = step_at(now).ok_or("clock before 1970")?;
    let near: Vec<u32> = (step.saturating_sub(2)..=step.saturating_add(2))
        .filter_map(|s| hotp(key, s))
        .collect();
    let wrong = (0..1_000_000_u32)
        .find(|c| !near.contains(c))
        .ok_or("no wrong code")?;
    Ok(format!("{wrong:06}"))
}

#[test]
fn unenrolled_engineer_is_refused_at_check_and_start() -> TestResult {
    let dir = TempDir::new("mfa-unenrolled")?;
    let (loaded, _) = mfa_config(&dir, false)?;
    let checked = check_mfa_enrolment(&loaded, Some(dir.0.as_path()));
    let Err(HostError::MfaNotEnrolled { users }) = checked else {
        return Err(format!("check passed: {checked:?}").into());
    };
    assert_eq!(users, "adm, eng");
    let built = serve(&dir, loaded.clone());
    assert!(
        built
            .as_ref()
            .err()
            .is_some_and(|e| e.to_string().contains("adm, eng")),
        "host started without enrolment"
    );
    let mut opted_out = loaded;
    opted_out.config.security.mfa_required_roles.clear();
    assert_eq!(check_mfa_enrolment(&opted_out, Some(dir.0.as_path()))?, 0);
    Ok(())
}

#[test]
fn engineer_logs_in_with_password_and_code_once() -> TestResult {
    let dir = TempDir::new("mfa-login")?;
    let (loaded, key) = mfa_config(&dir, true)?;
    assert_eq!(check_mfa_enrolment(&loaded, Some(dir.0.as_path()))?, 2);
    let (host, addr) = serve(&dir, loaded)?;

    let prompt = login(addr, "eng", ENG_PASS)?;
    assert_eq!(prompt.status, 401);
    assert!(prompt.body.contains("\"mfa_required\""), "{}", prompt.body);
    let bad_password = login(addr, "eng", "wrong")?;
    assert_eq!(bad_password.status, 401);
    assert!(!bad_password.body.contains("mfa_required"));

    let wrong = login_code(addr, "eng", &wrong_code(&key)?)?;
    assert_eq!(wrong.status, 401);
    assert!(!wrong.body.contains("mfa_required"));

    let code = current_code(&key)?;
    let ok = login_code(addr, "eng", &code)?;
    assert_eq!(ok.status, 200, "{}", ok.body);
    token_of(&ok)?;
    let replay = login_code(addr, "eng", &code)?;
    assert_eq!(replay.status, 401, "a used code logged in again");

    // Operators are not listed, so the password alone still logs in.
    assert_eq!(login(addr, "op", ENG_PASS)?.status, 200);

    // Wrong codes count toward lockout: after the grace attempts the right code fails.
    let adm_key = adm_key(&dir)?;
    for _ in 0..4 {
        assert_eq!(login_code(addr, "adm", &wrong_code(&adm_key)?)?.status, 401);
    }
    let locked = login_code(addr, "adm", &current_code(&adm_key)?)?;
    assert_eq!(locked.status, 401, "locked account logged in");

    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let chain = stored_chain(&dir.db())?;
    assert!(
        chain.iter().any(
            |r| r.event_type == "security.auth" && r.payload.contains("one-time code rejected")
        ),
        "no rejected-code security event"
    );
    Ok(())
}

fn adm_key(dir: &TempDir) -> Result<Vec<u8>, Box<dyn Error>> {
    let text = std::fs::read_to_string(dir.0.join("adm.totp"))?;
    Ok(decode_secret(text.trim())?.to_vec())
}

#[test]
fn missing_code_raises_security_event_without_lockout() -> TestResult {
    let dir = TempDir::new("mfa-prompt-event")?;
    let (loaded, key) = mfa_config(&dir, true)?;
    let (host, addr) = serve(&dir, loaded)?;
    for _ in 0..8 {
        let prompt = login(addr, "eng", ENG_PASS)?;
        assert!(prompt.body.contains("\"mfa_required\""), "{}", prompt.body);
    }
    let ok = login_code(addr, "eng", &current_code(&key)?)?;
    assert_eq!(
        ok.status, 200,
        "prompts counted toward lockout: {}",
        ok.body
    );
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let chain = stored_chain(&dir.db())?;
    assert!(
        chain.iter().any(
            |r| r.event_type == "security.auth" && r.payload.contains("one-time code required")
        ),
        "no code-required security event"
    );
    Ok(())
}

#[test]
fn auth_users_naming_missing_or_disabled_accounts_are_refused() -> TestResult {
    let dir = TempDir::new("mfa-unknown")?;
    let (mut loaded, _) = mfa_config(&dir, true)?;
    let spec = UserAuthSpec {
        totp: Some(SecretSource::File(dir.0.join("eng.totp"))),
    };
    loaded.config.auth.users.insert("engg".to_owned(), spec);
    let checked = check_mfa_enrolment(&loaded, Some(dir.0.as_path()));
    let Err(HostError::MfaUnknownUser { users }) = checked else {
        return Err(format!("check passed: {checked:?}").into());
    };
    assert_eq!(users, "engg");
    let built = serve(&dir, loaded);
    assert!(
        built
            .as_ref()
            .err()
            .is_some_and(|e| e.to_string().contains("engg")),
        "host started with a typo'd account"
    );
    Ok(())
}

#[test]
fn check_reports_bad_and_missing_secret_files_without_material() -> TestResult {
    let dir = TempDir::new("mfa-secret-check")?;
    let (mut loaded, _) = mfa_config(&dir, true)?;
    let bad = dir.0.join("bad.totp");
    std::fs::write(&bad, "not*base32-SECRET\n")?;
    loaded.config.auth.users.insert(
        "eng".to_owned(),
        UserAuthSpec {
            totp: Some(SecretSource::File(bad)),
        },
    );
    let checked = check_mfa_enrolment(&loaded, Some(dir.0.as_path()));
    let Err(HostError::TotpSecret { user, reason }) = checked else {
        return Err(format!("bad secret passed: {checked:?}").into());
    };
    assert_eq!(user, "eng");
    assert!(!reason.contains("SECRET"), "{reason}");
    loaded.config.auth.users.insert(
        "eng".to_owned(),
        UserAuthSpec {
            totp: Some(SecretSource::File(dir.0.join("absent.totp"))),
        },
    );
    assert!(matches!(
        check_mfa_enrolment(&loaded, Some(dir.0.as_path())),
        Err(HostError::TotpSecret { .. })
    ));
    Ok(())
}
