//! `hmi` section: process graphics (mimics) shown on the built-in operator screens.
//!
//! Each mimic SVG is read at load, sanitised with [`scadar_hmi::sanitise_svg`], and its
//! bindings checked against the tag catalog, so `scadar check-config` and node start both
//! refuse a graphic that is unsafe or names an unknown tag.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use scadar_core::TagCatalogConfig;
use scadar_hmi::{MAX_SVG_BYTES, sanitise_svg, validate_svg_bindings};
use serde::Deserialize;

use super::error::ConfigIssue;
use super::load::stays_inside;
use super::model::ServerConfig;
use super::validate::Issues;

/// Longest mimic id in bytes.
pub const MAX_MIMIC_ID_LEN: usize = 64;

/// One process graphic of the operator screens.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MimicSpec {
    /// Stable id used in `/api/mimics/<id>`: 1 to 64 ASCII letters, digits, `-`, or `_`.
    pub id: String,
    /// Title shown in the Graphics tab.
    pub title: String,
    /// SVG file, relative to the configuration file's directory.
    pub file: PathBuf,
}

/// Operator screen settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HmiSection {
    /// Process graphics, in the order the Graphics tab lists them.
    pub mimics: Vec<MimicSpec>,
}

/// A mimic after loading: its sanitised SVG, ready to serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedMimic {
    /// Mimic id.
    pub id: String,
    /// Title.
    pub title: String,
    /// Sanitised SVG document.
    pub svg: String,
}

/// Check mimic ids and titles; no file access.
pub(super) fn validate_hmi(cfg: &ServerConfig, out: &mut Issues) {
    let mut seen = BTreeSet::new();
    for (i, mimic) in cfg.hmi.mimics.iter().enumerate() {
        let path = format!("hmi.mimics[{i}]");
        let id_ok = !mimic.id.is_empty()
            && mimic.id.len() <= MAX_MIMIC_ID_LEN
            && mimic
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !id_ok {
            out.add(
                format!("{path}.id"),
                format!("must be 1..={MAX_MIMIC_ID_LEN} ASCII letters, digits, '-' or '_'"),
            );
        }
        if !seen.insert(mimic.id.as_str()) {
            out.add(format!("{path}.id"), format!("duplicate id '{}'", mimic.id));
        }
        out.blank(&format!("{path}.title"), &mimic.title);
        out.blank_path(&format!("{path}.file"), &mimic.file);
    }
}

/// Read, sanitise, and validate every mimic. A relative `file` resolves against `dir`;
/// when `scoped`, it must also stay inside `dir`. Returns every finding together.
pub(super) fn load_mimics(
    cfg: &ServerConfig,
    catalog: &TagCatalogConfig,
    dir: &Path,
    scoped: bool,
) -> Result<Vec<LoadedMimic>, Vec<ConfigIssue>> {
    let mut issues = Vec::new();
    let mut mimics = Vec::with_capacity(cfg.hmi.mimics.len());
    for (i, spec) in cfg.hmi.mimics.iter().enumerate() {
        let path = format!("hmi.mimics[{i}].file");
        match load_one(spec, catalog, dir, scoped) {
            Ok(mimic) => mimics.push(mimic),
            Err(message) => issues.push(ConfigIssue { path, message }),
        }
    }
    if issues.is_empty() {
        Ok(mimics)
    } else {
        Err(issues)
    }
}

fn load_one(
    spec: &MimicSpec,
    catalog: &TagCatalogConfig,
    dir: &Path,
    scoped: bool,
) -> Result<LoadedMimic, String> {
    if scoped && !stays_inside(&spec.file, dir) {
        return Err("must be relative and stay inside the config directory".to_owned());
    }
    let file = dir.join(&spec.file);
    let size = fs::metadata(&file)
        .map_err(|e| format!("cannot read '{}': {e}", file.display()))?
        .len();
    if size > u64::try_from(MAX_SVG_BYTES).unwrap_or(u64::MAX) {
        return Err(format!("larger than {MAX_SVG_BYTES} bytes"));
    }
    let raw =
        fs::read_to_string(&file).map_err(|e| format!("cannot read '{}': {e}", file.display()))?;
    let svg = sanitise_svg(&raw).map_err(|e| e.to_string())?;
    validate_svg_bindings(&svg, catalog).map_err(|e| e.to_string())?;
    Ok(LoadedMimic {
        id: spec.id.clone(),
        title: spec.title.clone(),
        svg,
    })
}
