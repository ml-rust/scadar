//! Local lockout of directory users: charged per typed name and per canonical actor, the
//! canonical actor taken from the entry whatever alias was typed, and parallel attempts
//! held to the grace attempts.

use std::thread;
use std::time::Duration;

use super::ldap::{
    ALICE_PASS, ENGINEERS, directory, ldap_config, login, node, service, session_role, token_of,
    user,
};
use super::ldap_server::Mode;
use super::oidc::chain_payloads;
use super::support::{TempDir, TestResult};
use crate::host::ldap::LdapError;

/// Attempts reaching the directory before the lockout: the default three grace attempts,
/// then the failure that starts the backoff.
const ADMITTED: usize = 4;

#[test]
fn wrong_passwords_are_refused_and_lock_the_directory_user_out_locally() -> TestResult {
    let dir = TempDir::new("ldap-lockout")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    let (host, web) = node(&dir, ldap_config(&dir, &fake.url, fake.ca.clone())?, |_| {})?;
    // The default grace is three attempts; the fourth failure starts the backoff.
    for _ in 0..ADMITTED {
        assert_eq!(login(&web, "alice", "wrong-pass")?.status, 401);
    }
    assert_eq!(fake.script().user_binds.len(), ADMITTED);
    let locked = login(&web, "alice", ALICE_PASS)?;
    assert_eq!(locked.status, 401, "{}", locked.body);
    assert_eq!(
        fake.script().user_binds.len(),
        ADMITTED,
        "locked user reached the directory"
    );
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let failures: Vec<String> = chain_payloads(&dir)?
        .into_iter()
        .filter(|p| p.contains("authentication failed for ldap:alice"))
        .collect();
    assert!(
        failures
            .iter()
            .any(|p| p.contains("directory refused the password"))
    );
    assert!(failures.iter().any(|p| p.contains("account locked")));
    assert!(!failures.iter().any(|p| p.contains("wrong-pass")));
    Ok(())
}

#[test]
fn a_directory_slower_than_the_backoff_still_locks_the_user_out() -> TestResult {
    let dir = TempDir::new("ldap-slow")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    let (host, web) = node(&dir, ldap_config(&dir, &fake.url, fake.ca.clone())?, |_| {})?;
    for _ in 1..ADMITTED {
        assert_eq!(login(&web, "alice", "wrong-pass")?.status, 401);
    }
    // The failure that starts the 2 s backoff is answered only after it would have run out.
    fake.script().user_bind_delay = Duration::from_millis(2_500);
    assert_eq!(login(&web, "alice", "wrong-pass")?.status, 401);
    fake.script().user_bind_delay = Duration::ZERO;
    let locked = login(&web, "alice", ALICE_PASS)?;
    assert_eq!(locked.status, 401, "{}", locked.body);
    assert_eq!(
        fake.script().user_binds.len(),
        ADMITTED,
        "locked user reached the directory"
    );
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    Ok(())
}

#[test]
fn failures_through_a_mail_alias_lock_the_canonical_account() -> TestResult {
    let dir = TempDir::new("ldap-alias")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    if let Some(alice) = fake.script().users.first_mut() {
        alice.mail.push("a.smith@plant.example".to_owned());
    }
    let mut cfg = ldap_config(&dir, &fake.url, fake.ca.clone())?;
    cfg.user_filter = "(|(sAMAccountName={username})(mail={username}))".to_owned();
    cfg.username_attribute = "sAMAccountName".to_owned();
    let (host, web) = node(&dir, cfg, |_| {})?;
    for _ in 0..ADMITTED {
        assert_eq!(
            login(&web, "Alice@Plant.Example", "wrong-pass")?.status,
            401
        );
    }
    assert_eq!(fake.script().user_binds.len(), ADMITTED);
    // The canonical name is locked before contact; another alias is found but never bound.
    for name in ["alice", "a.smith@plant.example"] {
        assert_eq!(login(&web, name, ALICE_PASS)?.status, 401, "{name}");
    }
    assert_eq!(
        fake.script().user_binds.len(),
        ADMITTED,
        "locked user reached the directory"
    );
    // A sign-in through an alias opens a session for the canonical actor.
    let reply = login(&web, "eve@plant.example", "eve-pass-1")?;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let body = session_role(&web, &token_of(&reply)?)?;
    assert!(
        body.contains("ldap:eve") && !body.contains("plant.example"),
        "{body}"
    );
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let payloads = chain_payloads(&dir)?;
    assert!(
        payloads
            .iter()
            .any(|p| p.contains("authentication succeeded for ldap:eve"))
    );
    assert!(payloads.iter().any(|p| {
        p.contains("authentication failed for ldap:alice") && p.contains("account locked")
    }));
    Ok(())
}

#[test]
fn parallel_attempts_cannot_exceed_the_grace_attempts() -> TestResult {
    let dir = TempDir::new("ldap-parallel")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    let (host, web) = node(&dir, ldap_config(&dir, &fake.url, fake.ca.clone())?, |l| {
        l.config.http.max_clients = 32;
    })?;
    let statuses = thread::scope(|scope| {
        let workers: Vec<_> = (0..12)
            .map(|_| {
                scope.spawn(|| {
                    login(&web, "alice", "wrong-pass")
                        .map(|r| r.status)
                        .map_err(|e| e.to_string())
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().map_err(|_| "worker panicked"))
            .collect::<Vec<_>>()
    });
    for status in statuses {
        assert_eq!(status??, 401);
    }
    let binds = fake.script().user_binds.len();
    assert!(
        binds <= ADMITTED,
        "{binds} user binds reached the directory"
    );
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    Ok(())
}

#[test]
fn a_non_ascii_canonical_name_is_refused_before_the_users_bind() -> TestResult {
    let dir = TempDir::new("ldap-non-ascii")?;
    let fake = directory(&dir, Mode::Ldaps)?;
    fake.script().users.push(user("jos\u{e9}", &[ENGINEERS]));
    let ldap = service(&dir, &fake)?;
    let refused = ldap.authenticate("jos\u{e9}", "jos\u{e9}-pass-1", |_| Ok(()));
    assert!(
        matches!(refused, Err(LdapError::CanonicalName(_))),
        "{refused:?}"
    );
    assert!(fake.script().user_binds.is_empty());
    Ok(())
}
