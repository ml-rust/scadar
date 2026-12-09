//! User store file permissions: wide stores are refused, writes never inherit a wide mode.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;

use scadar_core::Role;

use super::support::{TempDir, TestResult, loaded, options};
use crate::host::{Host, HostError, add_user};

#[test]
fn world_readable_store_is_refused_at_build_and_by_add_user() -> TestResult {
    let dir = TempDir::new("users-wide")?;
    let loaded = loaded(&dir, 1_000)?;
    let path = add_user(
        &loaded,
        Some(dir.0.as_path()),
        "op",
        Role::Operator,
        "op-pass-1",
    )?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;

    let again = add_user(
        &loaded,
        Some(dir.0.as_path()),
        "op",
        Role::Operator,
        "op-pass-2",
    );
    assert!(matches!(
        again,
        Err(HostError::UserStoreInsecure { mode: 0o644, .. })
    ));

    let mut options = options(&dir);
    options.serve_http = true;
    options.http_bind = Some("127.0.0.1:0".to_owned());
    let built = Host::build(loaded, options);
    assert!(matches!(
        built,
        Err(HostError::UserStoreInsecure { mode: 0o644, .. })
    ));
    Ok(())
}

#[test]
fn stale_wide_temporary_file_does_not_leak_its_mode() -> TestResult {
    let dir = TempDir::new("users-tmp")?;
    let loaded = loaded(&dir, 1_000)?;
    let tmp = dir.0.join("users.tmp");
    fs::write(&tmp, b"stale")?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o666))?;

    let path = add_user(
        &loaded,
        Some(dir.0.as_path()),
        "op",
        Role::Operator,
        "op-pass-1",
    )?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert!(!tmp.exists());
    assert!(fs::read_to_string(&path)?.contains("\"op\""));
    Ok(())
}
