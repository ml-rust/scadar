use std::fs;

use super::secret::MAX_SECRET_BYTES;
use super::tests::{TestResult, temp_dir};
use super::*;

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
        Err(ServerError::SecretFileTooLarge { limit, .. }) if limit == MAX_SECRET_BYTES
    ));
    fs::remove_dir_all(dir)?;
    Ok(())
}
