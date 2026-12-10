//! Reading type packs and applying equipment instances to a parsed configuration.

use std::path::Path;

use scadar_core::TagCatalogConfig;
use scadar_worm::sha256_hex;

use super::equipment::EquipmentTypePack;
use super::equipment_check::{LoadedPack, check_types, type_paths};
use super::equipment_expand::expand;
use super::equipment_merge::{Origins, merge};
use super::error::ConfigIssue;
use super::load::{MAX_CONFIG_FILE_BYTES, read_text_capped, stays_inside};
use super::model::ServerConfig;
use super::validate::Issues;

/// Packs of `equipment_types` and the digest of their bytes.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Packs {
    /// Parsed packs, in configuration order.
    pub(super) packs: Vec<LoadedPack>,
    /// SHA-256 over the per-file SHA-256 digests; `None` without packs.
    pub(super) sha: Option<String>,
}

/// Read and parse every pack. A relative path resolves against `dir`; when `scoped`, it
/// must also stay inside `dir`. Returns every finding together.
pub(super) fn read_packs(
    cfg: &ServerConfig,
    dir: &Path,
    scoped: bool,
) -> Result<Packs, Vec<ConfigIssue>> {
    read_packs_capped(cfg, dir, scoped, MAX_CONFIG_FILE_BYTES)
}

/// [`read_packs`] refusing a file larger than `cap` bytes.
pub(super) fn read_packs_capped(
    cfg: &ServerConfig,
    dir: &Path,
    scoped: bool,
    cap: u64,
) -> Result<Packs, Vec<ConfigIssue>> {
    let mut out = Issues::default();
    let mut packs = Vec::with_capacity(cfg.equipment_types.len());
    let mut digests = String::new();
    for (index, rel) in cfg.equipment_types.iter().enumerate() {
        let path = format!("equipment_types[{index}]");
        if rel.as_os_str().is_empty() {
            out.add(path, "must not be empty");
            continue;
        }
        if scoped && !stays_inside(rel, dir) {
            out.add(
                path,
                "must be relative and stay inside the config directory",
            );
            continue;
        }
        let file = dir.join(rel);
        let text = match read_text_capped(&file, cap) {
            Ok(text) => text,
            Err(e) => {
                out.add(path, format!("cannot read '{}': {e}", file.display()));
                continue;
            }
        };
        digests.push_str(&sha256_hex(text.as_bytes()));
        digests.push('\n');
        match serde_saphyr::from_str::<EquipmentTypePack>(&text) {
            Ok(pack) => packs.push(LoadedPack { index, pack }),
            Err(e) => out.add(path, format!("invalid type pack: {e}")),
        }
    }
    let issues = out.into_vec();
    if !issues.is_empty() {
        return Err(issues);
    }
    let sha = (!packs.is_empty()).then(|| sha256_hex(digests.as_bytes()));
    Ok(Packs { packs, sha })
}

/// Check the packs, expand `cfg.equipment`, and append the result to `cfg` and
/// `catalog`. Returns the labels of the merged entries and every equipment finding.
pub(super) fn apply_equipment(
    cfg: &mut ServerConfig,
    catalog: &mut TagCatalogConfig,
    packs: &[LoadedPack],
) -> (Origins, Vec<ConfigIssue>) {
    let mut out = Issues::default();
    let paths = type_paths(packs);
    let types = check_types(packs, &paths, &mut out);
    let expanded = expand(&cfg.equipment, &types, &cfg.drivers, &mut out);
    let origins = merge(expanded, cfg, catalog, &mut out);
    (origins, out.into_vec())
}
