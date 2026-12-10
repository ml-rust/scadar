use std::fs;
use std::path::PathBuf;

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn temp_dir(name: &str) -> Result<PathBuf, std::io::Error> {
    let dir = std::env::temp_dir().join(format!("scadar-drivers-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn secret_parse_rules() -> TestResult {
    assert_eq!(
        SecretSource::parse("env:A_1")?,
        SecretSource::Env("A_1".into())
    );
    assert_eq!(
        SecretSource::parse("file:/x/y")?,
        SecretSource::File(PathBuf::from("/x/y"))
    );
    for bad in ["", "env:", "env:A B", "file:", "literal", "ENV:A"] {
        assert!(SecretSource::parse(bad).is_err(), "{bad}");
    }
    Ok(())
}

#[test]
fn secret_env_resolution() -> TestResult {
    assert!(!SecretSource::Env("PATH".into()).resolve()?.is_empty());
    let missing = SecretSource::Env("SCADAR_SERVER_TEST_SURELY_UNSET".into());
    assert!(matches!(
        missing.resolve(),
        Err(SecretError::EnvUnavailable { .. })
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn secret_file_permissions() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("secret")?;
    let file = dir.join("seed");
    fs::write(&file, "abc123\n")?;
    let src = SecretSource::File(file.clone());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        src.resolve(),
        Err(SecretError::FileInsecure { mode: 0o644, .. })
    ));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    assert_eq!(src.resolve()?.as_str(), "abc123");
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn secret_file_over_the_cap_is_refused() -> TestResult {
    let dir = temp_dir("secret-cap")?;
    let file = dir.join("big");
    #[cfg(unix)]
    let write = |text: &str| -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&file, text)?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
        Ok(())
    };
    #[cfg(not(unix))]
    let write = |text: &str| -> TestResult { Ok(fs::write(&file, text)?) };
    let src = SecretSource::File(file.clone());
    write(&"a".repeat(MAX_SECRET_BYTES))?;
    assert_eq!(src.resolve()?.len(), MAX_SECRET_BYTES);
    write(&"a".repeat(MAX_SECRET_BYTES + 1))?;
    assert!(matches!(
        src.resolve(),
        Err(SecretError::FileTooLarge { limit, .. }) if limit == MAX_SECRET_BYTES
    ));
    fs::remove_dir_all(dir)?;
    Ok(())
}
