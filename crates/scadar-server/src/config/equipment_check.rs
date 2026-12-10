//! Checks of equipment type packs that need no instance.

use std::collections::{BTreeMap, BTreeSet};

use scadar_core::{TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig};

use super::equipment::{
    EQUIPMENT_SCHEMA_VERSION, EquipmentType, EquipmentTypePack, TemplateValue,
    equipment_id_is_valid, relative_tag_is_valid,
};
use super::equipment_expr::{numeric_ref, parse_word_order, text_ref};
use super::validate::Issues;

/// A type pack read from `equipment_types[index]`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct LoadedPack {
    /// Position in `equipment_types`.
    pub(super) index: usize,
    /// Parsed pack.
    pub(super) pack: EquipmentTypePack,
}

/// A type found in a pack.
#[derive(Debug, Clone, Copy)]
pub(super) struct TypeRef<'a> {
    /// Finding path prefix, `equipment_types[j]: types[k]`.
    pub(super) path: &'a str,
    /// The type.
    pub(super) ty: &'a EquipmentType,
    /// False when the type has findings; its instances are not expanded.
    pub(super) valid: bool,
}

/// Paths of every type, in pack order; owned so [`TypeRef::path`] can borrow them.
pub(super) fn type_paths(packs: &[LoadedPack]) -> Vec<Vec<String>> {
    packs
        .iter()
        .map(|p| {
            (0..p.pack.types.len())
                .map(|k| format!("equipment_types[{}]: types[{k}]", p.index))
                .collect()
        })
        .collect()
}

/// Check every pack and return its types by id; the first of a duplicated id wins.
pub(super) fn check_types<'a>(
    packs: &'a [LoadedPack],
    paths: &'a [Vec<String>],
    out: &mut Issues,
) -> BTreeMap<&'a str, TypeRef<'a>> {
    let mut types: BTreeMap<&str, TypeRef<'a>> = BTreeMap::new();
    for (pack, pack_paths) in packs.iter().zip(paths) {
        if pack.pack.schema_version != EQUIPMENT_SCHEMA_VERSION {
            out.add(
                format!("equipment_types[{}]: schema_version", pack.index),
                format!(
                    "unsupported {}; expected {EQUIPMENT_SCHEMA_VERSION}",
                    pack.pack.schema_version
                ),
            );
        }
        for (ty, path) in pack.pack.types.iter().zip(pack_paths) {
            let before = out.len();
            check_type(ty, path, out);
            if !equipment_id_is_valid(&ty.id) {
                out.add(
                    format!("{path}.id"),
                    "must be 1..=64 ASCII letters, digits, '_' or '-'",
                );
            }
            if let Some(first) = types.get(ty.id.as_str()) {
                out.add(
                    format!("{path}.id"),
                    format!("duplicate of {} ('{}')", first.path, ty.id),
                );
                continue;
            }
            let valid = out.len() == before;
            types.insert(ty.id.as_str(), TypeRef { path, ty, valid });
        }
    }
    types
}

fn check_type(ty: &EquipmentType, p: &str, out: &mut Issues) {
    out.blank(&format!("{p}.description"), &ty.description);
    if ty.faceplate.as_deref().is_some_and(|f| f.trim().is_empty()) {
        out.add(format!("{p}.faceplate"), "must not be empty when set");
    }
    for name in ty.params.keys() {
        let ok = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !ok {
            out.add(
                format!("{p}.params.{name}"),
                "must be ASCII letters, digits, or '_'",
            );
        }
    }
    if ty.tags.is_empty() {
        out.add(format!("{p}.tags"), "must list at least one tag");
    }
    for (m, tag) in ty.tags.iter().enumerate() {
        if !relative_tag_is_valid(&tag.name) {
            out.add(
                format!("{p}.tags[{m}].name"),
                "must be ASCII letters, digits, '_', '-', or inner '.'",
            );
        }
    }
    let relative = TagCatalogConfig {
        schema_version: TAG_CATALOG_SCHEMA_VERSION,
        tags: ty.tags.clone(),
    };
    if let Err(e) = relative.validate() {
        out.add(format!("{p}.tags"), e.to_string());
    }
    let tags: BTreeSet<&str> = ty.tags.iter().map(|t| t.name.as_str()).collect();
    let refs = Refs { ty, tags: &tags };
    let mut alarm_tags: BTreeMap<&str, usize> = BTreeMap::new();
    for (m, a) in ty.alarms.iter().enumerate() {
        let ap = format!("{p}.alarms[{m}]");
        refs.tag(&ap, &a.tag, out);
        if let Some(first) = alarm_tags.insert(a.tag.as_str(), m) {
            out.add(
                format!("{ap}.tag"),
                format!("duplicate of alarms[{first}] ('{}')", a.tag),
            );
        }
        if a.hi.is_none() && a.lo.is_none() {
            out.add(&ap, "needs at least one of hi or lo");
        }
        refs.number(&format!("{ap}.hi"), a.hi.as_ref(), out);
        refs.number(&format!("{ap}.lo"), a.lo.as_ref(), out);
        refs.number(&format!("{ap}.deadband"), Some(&a.deadband), out);
        if let Some(group) = &a.flood_group {
            match text_ref(group) {
                Ok(Some(name)) => refs.declared(&format!("{ap}.flood_group"), name, out),
                Ok(None) => out.blank(&format!("{ap}.flood_group"), group),
                Err(e) => out.add(format!("{ap}.flood_group"), e),
            }
        }
    }
    let mut point_tags: BTreeMap<&str, usize> = BTreeMap::new();
    for (m, pt) in ty.points.iter().enumerate() {
        let pp = format!("{p}.points[{m}]");
        refs.tag(&pp, &pt.tag, out);
        if let Some(first) = point_tags.insert(pt.tag.as_str(), m) {
            out.add(
                format!("{pp}.tag"),
                format!("duplicate of points[{first}] ('{}')", pt.tag),
            );
        }
        refs.number(&format!("{pp}.address"), Some(&pt.address), out);
        refs.number(&format!("{pp}.scale"), pt.scale.as_ref(), out);
        refs.number(&format!("{pp}.offset"), pt.offset.as_ref(), out);
        if let Some(order) = &pt.word_order {
            match text_ref(order) {
                Ok(Some(name)) => refs.declared(&format!("{pp}.word_order"), name, out),
                Ok(None) if parse_word_order(order).is_none() => {
                    out.add(
                        format!("{pp}.word_order"),
                        "must be big, little, or ${name}",
                    );
                }
                Ok(None) => {}
                Err(e) => out.add(format!("{pp}.word_order"), e),
            }
        }
    }
}

/// Reference checks against one type's tags and parameters.
struct Refs<'a> {
    ty: &'a EquipmentType,
    tags: &'a BTreeSet<&'a str>,
}

impl Refs<'_> {
    fn tag(&self, path: &str, tag: &str, out: &mut Issues) {
        if !self.tags.contains(tag) {
            out.add(
                format!("{path}.tag"),
                format!("'{tag}' is not one of the type's tags"),
            );
        }
    }

    fn declared(&self, path: &str, name: &str, out: &mut Issues) {
        if !self.ty.params.contains_key(name) {
            out.add(path, format!("unknown param '{name}'"));
        }
    }

    fn number(&self, path: &str, value: Option<&TemplateValue>, out: &mut Issues) {
        match value.map(numeric_ref) {
            Some(Ok(Some(r))) => self.declared(path, r.name, out),
            Some(Err(e)) => out.add(path, e),
            Some(Ok(None)) | None => {}
        }
    }
}
