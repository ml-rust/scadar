//! User store file: the JSON form of a [`CredentialStore`], read at start and rewritten
//! atomically when a user is added or a login upgrades a password hash.

use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use scadar_core::{AuthConfig, CredentialStore, MIN_PASSWORD_SALT_BYTES, Role};

use super::error::HostError;
use super::sessions::os_random;
use crate::config::{LoadedConfig, wide_mode};

fn store_error(path: &Path, reason: impl ToString) -> HostError {
    HostError::UserStore {
        path: path.display().to_string(),
        reason: reason.to_string(),
    }
}

/// `auth.store_path` resolved against `base_dir` when relative.
pub(super) fn store_path(loaded: &LoadedConfig, base_dir: Option<&Path>) -> PathBuf {
    let path = &loaded.config.auth.store_path;
    match base_dir {
        Some(base) if path.is_relative() => base.join(path),
        _ => path.clone(),
    }
}

/// Permission bits a user store file must not grant: any group or other access.
const STORE_FORBIDDEN_MODE: u32 = 0o077;

/// Read the store at `path` under `config`; a missing file is an empty store.
///
/// On unix a file granting any group or other access is refused with
/// [`HostError::UserStoreInsecure`].
pub(super) fn load_store(path: &Path, config: AuthConfig) -> Result<CredentialStore, HostError> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return CredentialStore::new(config).map_err(|e| store_error(path, e));
        }
        Err(e) => return Err(store_error(path, e)),
    };
    if let Some(mode) = wide_mode(&file, STORE_FORBIDDEN_MODE).map_err(|e| store_error(path, e))? {
        return Err(HostError::UserStoreInsecure {
            path: path.display().to_string(),
            mode,
        });
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| store_error(path, e))?;
    serde_json::from_slice::<CredentialStore>(&bytes)
        .map_err(|e| store_error(path, e))?
        .with_config(config)
        .map_err(|e| store_error(path, e))
}

/// Write `json` to `path` atomically: a stale temporary file is removed, a fresh one is
/// created exclusively (mode 0600 on unix), written, synced, renamed over `path`, and the
/// parent directory is synced so the rename survives a power loss.
pub(super) fn write_store(path: &Path, json: &[u8]) -> Result<(), HostError> {
    if let Some(dir) = parent_dir(path) {
        fs::create_dir_all(dir).map_err(|e| store_error(path, e))?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    // A leftover from an interrupted write may carry a wider mode; never reuse it.
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(store_error(&tmp, e)),
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| store_error(&tmp, e))?;
    file.write_all(json)
        .and_then(|()| file.sync_all())
        .map_err(|e| store_error(&tmp, e))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|e| store_error(path, e))?;
    sync_parent_dir(path)
}

fn parent_dir(path: &Path) -> Option<&Path> {
    path.parent().filter(|d| !d.as_os_str().is_empty())
}

/// Sync the directory holding `path` so a rename into it is durable; a no-op off unix.
fn sync_parent_dir(path: &Path) -> Result<(), HostError> {
    #[cfg(unix)]
    {
        let dir = parent_dir(path).unwrap_or_else(|| Path::new("."));
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| store_error(dir, e))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Serialize `store` for [`write_store`].
pub(super) fn encode_store(store: &CredentialStore, path: &Path) -> Result<Vec<u8>, HostError> {
    serde_json::to_vec_pretty(store).map_err(|e| store_error(path, e))
}

/// Create or replace `username` with `role` in the user store named by `loaded`.
///
/// The store path is `auth.store_path`, resolved against `base_dir` when relative; the
/// password is hashed under `auth.config` with a fresh random salt. A missing store file is
/// created with mode 0600 on Unix. Restart the node to load the change.
///
/// # Errors
///
/// [`HostError::UserStore`] when the store cannot be read, the password is refused, or the
/// file cannot be written; [`HostError::UserStoreInsecure`] when the existing file grants
/// group or other access; [`HostError::Random`] when no random salt can be drawn.
pub fn add_user(
    loaded: &LoadedConfig,
    base_dir: Option<&Path>,
    username: &str,
    role: Role,
    password: &str,
) -> Result<PathBuf, HostError> {
    let path = store_path(loaded, base_dir);
    let mut store = load_store(&path, loaded.config.auth.config)?;
    let mut salt = [0_u8; MIN_PASSWORD_SALT_BYTES];
    os_random(&mut salt)?;
    store
        .upsert_user(username, role, password, &salt)
        .map_err(|e| store_error(&path, e))?;
    let json = encode_store(&store, &path)?;
    write_store(&path, &json)?;
    Ok(path)
}
