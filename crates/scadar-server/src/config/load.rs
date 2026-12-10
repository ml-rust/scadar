use std::fs;
use std::path::{Component, Path, PathBuf};

use scadar_core::TagCatalogConfig;
pub use scadar_worm::sha256_hex;
use serde::Deserialize;

use super::equipment_load::{apply_equipment, read_packs};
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
    /// Lowercase hex SHA-256 over the SHA-256 digests of the `equipment_types` files, one
    /// per line in configuration order; `None` when the configuration lists none.
    pub equipment_sha: Option<String>,
}

/// A validated configuration together with its resolved tag catalog.
///
/// Equipment instances are already expanded: their tags are in `catalog`, their alarms in
/// `config.alarms`, and their points in the points of their driver.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedConfig {
    /// The parsed configuration, with equipment alarms and points appended.
    pub config: ServerConfig,
    /// The tag catalog the configuration refers to, with equipment tags appended.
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

/// Largest configuration, tag catalog, or equipment type pack file read, in bytes.
pub(super) const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Read a UTF-8 text file, refusing one larger than `cap` bytes before reading it.
pub(super) fn read_text_capped(path: &Path, cap: u64) -> std::io::Result<String> {
    let size = fs::metadata(path)?.len();
    if size > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {cap} bytes"),
        ));
    }
    fs::read_to_string(path)
}

fn read(path: &Path) -> ServerResult<String> {
    read_text_capped(path, MAX_CONFIG_FILE_BYTES).map_err(|source| ServerError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// Read, parse, and cross-validate a configuration file, its tag catalog, and its
/// equipment type packs, expanding every equipment instance.
///
/// Relative `catalog` and `equipment_types` paths resolve against the directory of `path`. All validation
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

/// [`load_text`] for configuration text submitted over the API: the `catalog` and
/// `equipment_types` paths must be relative, free of `..`, and stay under `dir`, and the
/// files are not read otherwise.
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
    let mut config = parse(text)?;
    if scoped && !stays_inside(&config.catalog, dir) {
        return Err(ServerError::CatalogScope);
    }
    let catalog_path = dir.join(&config.catalog);
    let catalog_text = read(&catalog_path)?;
    let catalog_error = |source| ServerError::Catalog {
        path: catalog_path.display().to_string(),
        source,
    };
    let mut catalog = TagCatalogConfig::from_yaml_str(&catalog_text).map_err(catalog_error)?;
    let packs =
        read_packs(&config, dir, scoped).map_err(|issues| ServerError::Validation { issues })?;
    let (origins, mut issues) = apply_equipment(&mut config, &mut catalog, &packs.packs);
    issues.extend(origins.remap(validate(&config, &catalog)));
    if !issues.is_empty() {
        return Err(ServerError::Validation { issues });
    }
    catalog.validate().map_err(catalog_error)?;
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
            equipment_sha: packs.sha,
        },
        mimics,
    })
}
