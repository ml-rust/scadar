use std::fs;
use std::path::{Component, Path, PathBuf};

use scadar_core::TagCatalogConfig;
pub use scadar_worm::sha256_hex;
use serde::Deserialize;

use super::error::{ServerError, ServerResult};
use super::hmi::{LoadedMimic, load_mimics};
use super::model::{SERVER_SCHEMA_VERSION, ServerConfig};
use super::validate::validate;

/// Where a loaded configuration came from and the digests of its exact bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigSource {
    /// Directory a relative `catalog` path resolves against.
    pub dir: PathBuf,
    /// Lowercase hex SHA-256 of the configuration bytes.
    pub config_sha: String,
    /// Lowercase hex SHA-256 of the tag catalog bytes.
    pub catalog_sha: String,
}

/// A validated configuration together with its resolved tag catalog.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedConfig {
    /// The parsed configuration.
    pub config: ServerConfig,
    /// The tag catalog the configuration refers to.
    pub catalog: TagCatalogConfig,
    /// Catalog path after resolving against the config file's directory.
    pub catalog_path: PathBuf,
    /// Origin and digests of the configuration and catalog bytes.
    pub source: ConfigSource,
    /// Sanitised process graphics of `hmi.mimics`, in configuration order.
    pub mimics: Vec<LoadedMimic>,
}

#[derive(Deserialize)]
struct Probe {
    schema_version: u32,
}

/// Parse configuration text and check `schema_version`; does not cross-validate.
pub fn parse(text: &str) -> ServerResult<ServerConfig> {
    let probe: Probe = serde_saphyr::from_str(text).map_err(|e| ServerError::Parse {
        message: e.to_string(),
    })?;
    if probe.schema_version != SERVER_SCHEMA_VERSION {
        return Err(ServerError::UnsupportedSchemaVersion {
            expected: SERVER_SCHEMA_VERSION,
            found: probe.schema_version,
        });
    }
    serde_saphyr::from_str(text).map_err(|e| ServerError::Parse {
        message: e.to_string(),
    })
}

fn read(path: &Path) -> ServerResult<String> {
    fs::read_to_string(path).map_err(|source| ServerError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Read, parse, and cross-validate a configuration file and its tag catalog.
///
/// A relative `catalog` path resolves against the directory of `path`. All validation
/// findings are returned together in [`ServerError::Validation`].
pub fn load(path: &Path) -> ServerResult<LoadedConfig> {
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    load_text(&read(path)?, base)
}

/// [`load`] for configuration text already in memory; a relative `catalog` path resolves
/// against `dir`. Runs the same checks as `scadar check-config`.
pub fn load_text(text: &str, dir: &Path) -> ServerResult<LoadedConfig> {
    load_parsed(text, dir, false)
}

/// [`load_text`] for configuration text submitted over the API: the `catalog` path must
/// be relative, free of `..`, and stay under `dir`, and the file is not read otherwise.
pub fn load_text_scoped(text: &str, dir: &Path) -> ServerResult<LoadedConfig> {
    load_parsed(text, dir, true)
}

/// True when `path` joined onto `dir` cannot leave `dir`.
pub(super) fn stays_inside(path: &Path, dir: &Path) -> bool {
    let plain = path
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    plain && !path.has_root() && dir.join(path).starts_with(dir)
}

fn load_parsed(text: &str, dir: &Path, scoped: bool) -> ServerResult<LoadedConfig> {
    let config = parse(text)?;
    if scoped && !stays_inside(&config.catalog, dir) {
        return Err(ServerError::CatalogScope);
    }
    let catalog_path = dir.join(&config.catalog);
    let catalog_text = read(&catalog_path)?;
    let catalog =
        TagCatalogConfig::from_yaml_str(&catalog_text).map_err(|source| ServerError::Catalog {
            path: catalog_path.display().to_string(),
            source,
        })?;
    let issues = validate(&config, &catalog);
    if !issues.is_empty() {
        return Err(ServerError::Validation { issues });
    }
    let mimics = load_mimics(&config, &catalog, dir, scoped)
        .map_err(|issues| ServerError::Validation { issues })?;
    Ok(LoadedConfig {
        config,
        catalog,
        catalog_path,
        source: ConfigSource {
            dir: dir.to_path_buf(),
            config_sha: sha256_hex(text.as_bytes()),
            catalog_sha: sha256_hex(catalog_text.as_bytes()),
        },
        mimics,
    })
}
