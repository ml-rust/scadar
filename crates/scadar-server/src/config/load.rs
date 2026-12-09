use std::fs;
use std::path::{Path, PathBuf};

use scadar_core::TagCatalogConfig;
use scadar_worm::sha256_hex;
use serde::Deserialize;

use super::error::{ServerError, ServerResult};
use super::model::{SERVER_SCHEMA_VERSION, ServerConfig};
use super::validate::validate;

/// A validated configuration together with its resolved tag catalog.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedConfig {
    /// The parsed configuration.
    pub config: ServerConfig,
    /// The tag catalog the configuration refers to.
    pub catalog: TagCatalogConfig,
    /// Catalog path after resolving against the config file's directory.
    pub catalog_path: PathBuf,
    /// Lowercase hex SHA-256 of the configuration file bytes as loaded.
    pub config_sha256: String,
    /// Lowercase hex SHA-256 of the tag catalog file bytes as loaded.
    pub catalog_sha256: String,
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
    let text = read(path)?;
    let config = parse(&text)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let catalog_path = base.join(&config.catalog);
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
    Ok(LoadedConfig {
        config,
        catalog,
        catalog_path,
        config_sha256: sha256_hex(text.as_bytes()),
        catalog_sha256: sha256_hex(catalog_text.as_bytes()),
    })
}
