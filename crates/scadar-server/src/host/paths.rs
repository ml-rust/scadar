//! Paths of the node's files: config-relative resolution and the storage files, whose
//! parent directories are created.

use std::path::{Path, PathBuf};

use super::error::HostError;
use super::options::HostOptions;
use crate::config::LoadedConfig;

/// `path` resolved against `base` when relative and a base is given.
pub(super) fn resolve(base: Option<&Path>, path: &Path) -> PathBuf {
    match base {
        Some(base) if path.is_relative() => base.join(path),
        _ => path.to_path_buf(),
    }
}

fn ensure_parent(path: &Path) -> Result<(), HostError> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => {
            std::fs::create_dir_all(dir).map_err(|source| HostError::Io {
                path: dir.display().to_string(),
                source,
            })
        }
        _ => Ok(()),
    }
}

/// Database and spill paths after resolving against `base_dir`; parents are created.
pub(super) fn storage_paths(
    loaded: &LoadedConfig,
    options: &HostOptions,
) -> Result<(PathBuf, PathBuf), HostError> {
    let storage = &loaded.config.storage;
    let base = options.base_dir.as_deref();
    let db = resolve(base, &storage.db_path);
    let spill = resolve(base, &storage.spill.path);
    ensure_parent(&db)?;
    ensure_parent(&spill)?;
    Ok((db, spill))
}
