//! Expansion of equipment instances into tags, alarms, and driver points.

use std::collections::BTreeMap;

use scadar_core::TagDefinition;
use scadar_drivers::spec::{DriverKind, DriverSpec, PointSpec, WordOrder};

use super::equipment::{EquipmentSpec, EquipmentType, TemplateValue, equipment_id_is_valid};
use super::equipment_check::TypeRef;
use super::equipment_expr::{EvalError, eval_f64, eval_text, eval_u16, eval_word_order};
use super::model::AlarmSpec;
use super::validate::Issues;

/// A tag produced by `equipment[instance]`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ExpandedTag {
    /// Index in `equipment`.
    pub(super) instance: usize,
    /// Catalog entry.
    pub(super) tag: TagDefinition,
}

/// An alarm produced by an instance, with its label `equipment[i].alarms[m]`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ExpandedAlarm {
    /// Label used in findings.
    pub(super) label: String,
    /// Alarm entry.
    pub(super) alarm: AlarmSpec,
}

/// A point produced by an instance, with its label `equipment[i].points[m]`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ExpandedPoint {
    /// Label used in findings.
    pub(super) label: String,
    /// Index in `drivers`.
    pub(super) driver: usize,
    /// Point entry.
    pub(super) point: PointSpec,
}

/// Everything the instances expand to, in instance order.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Expanded {
    /// Catalog tags.
    pub(super) tags: Vec<ExpandedTag>,
    /// Alarm entries.
    pub(super) alarms: Vec<ExpandedAlarm>,
    /// Driver points.
    pub(super) points: Vec<ExpandedPoint>,
}

/// Expand every instance; an instance with findings contributes nothing.
pub(super) fn expand(
    instances: &[EquipmentSpec],
    types: &BTreeMap<&str, TypeRef<'_>>,
    drivers: &[DriverSpec],
    out: &mut Issues,
) -> Expanded {
    let mut done = Expanded::default();
    let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, inst) in instances.iter().enumerate() {
        let p = format!("equipment[{i}]");
        let before = out.len();
        if !equipment_id_is_valid(&inst.id) {
            out.add(
                format!("{p}.id"),
                "must be 1..=64 ASCII letters, digits, '_' or '-'",
            );
        } else if let Some(first) = ids.insert(inst.id.as_str(), i) {
            out.add(
                format!("{p}.id"),
                format!("duplicate of equipment[{first}]"),
            );
        }
        let Some(tr) = types.get(inst.type_id.as_str()) else {
            out.add(
                format!("{p}.type"),
                format!("unknown type '{}'", inst.type_id),
            );
            continue;
        };
        let params = resolve_params(inst, tr.ty, &p, out);
        let driver = driver_index(inst, tr.ty, drivers, &p, out);
        if out.len() != before || !tr.valid {
            continue;
        }
        let one = One {
            i,
            inst,
            tr,
            params: &params,
            p: &p,
        };
        one.expand(driver, &mut done, out);
    }
    done
}

/// Instance values merged with the type's defaults.
fn resolve_params(
    inst: &EquipmentSpec,
    ty: &EquipmentType,
    p: &str,
    out: &mut Issues,
) -> BTreeMap<String, TemplateValue> {
    for name in inst.params.keys() {
        if !ty.params.contains_key(name) {
            out.add(
                format!("{p}.params.{name}"),
                format!("unknown param '{name}' for type '{}'", ty.id),
            );
        }
    }
    let mut values = BTreeMap::new();
    for (name, spec) in &ty.params {
        match inst.params.get(name).or(spec.default.as_ref()) {
            Some(v) => {
                values.insert(name.clone(), v.clone());
            }
            None => out.add(
                format!("{p}.params.{name}"),
                format!("required by type '{}'", ty.id),
            ),
        }
    }
    values
}

fn driver_index(
    inst: &EquipmentSpec,
    ty: &EquipmentType,
    drivers: &[DriverSpec],
    p: &str,
    out: &mut Issues,
) -> Option<usize> {
    let path = format!("{p}.driver");
    let Some(id) = inst.driver.as_deref() else {
        if !ty.points.is_empty() {
            out.add(
                path,
                format!("required: type '{}' has driver points", ty.id),
            );
        }
        return None;
    };
    if ty.points.is_empty() {
        out.add(path, format!("type '{}' has no driver points", ty.id));
        return None;
    }
    let Some(d) = drivers.iter().position(|d| d.id == id) else {
        out.add(path, format!("unknown driver '{id}'"));
        return None;
    };
    if drivers.get(d).is_some_and(|d| d.kind == DriverKind::Opcua) {
        out.add(
            path,
            format!("driver '{id}' is opcua; equipment points are Modbus"),
        );
    }
    Some(d)
}

/// One instance being expanded.
struct One<'a> {
    i: usize,
    inst: &'a EquipmentSpec,
    tr: &'a TypeRef<'a>,
    params: &'a BTreeMap<String, TemplateValue>,
    p: &'a str,
}

impl One<'_> {
    /// Report `err` at the instance parameter it came from, or at the type field `field`.
    fn report(&self, field: &str, err: EvalError, out: &mut Issues) {
        match err {
            EvalError::Param { name, message } => out.add(
                format!("{}.params.{name}", self.p),
                format!("{message} (used by {}.{field})", self.tr.path),
            ),
            EvalError::Field(message) => out.add(format!("{}.{field}", self.tr.path), message),
        }
    }

    fn f64(&self, field: &str, v: &TemplateValue, out: &mut Issues) -> Option<f64> {
        eval_f64(v, self.params)
            .map_err(|e| self.report(field, e, out))
            .ok()
    }

    fn opt_f64(
        &self,
        field: &str,
        v: Option<&TemplateValue>,
        out: &mut Issues,
    ) -> Option<Option<f64>> {
        match v {
            None => Some(None),
            Some(v) => self.f64(field, v, out).map(Some),
        }
    }

    fn name(&self, rel: &str) -> String {
        format!("{}.{rel}", self.inst.id)
    }

    fn expand(&self, driver: Option<usize>, done: &mut Expanded, out: &mut Issues) {
        let before = out.len();
        let ty = self.tr.ty;
        let mut tags = Vec::with_capacity(ty.tags.len());
        for t in &ty.tags {
            let Some(id) = self.inst.tag_base.checked_add(t.id) else {
                out.add(
                    format!("{}.tag_base", self.p),
                    format!("tag id {} + {} overflows", self.inst.tag_base, t.id),
                );
                continue;
            };
            let mut tag = t.clone();
            tag.id = id;
            tag.name = self.name(&t.name);
            tag.faceplate = t.faceplate.clone().or_else(|| ty.faceplate.clone());
            tags.push(ExpandedTag {
                instance: self.i,
                tag,
            });
        }
        let mut alarms = Vec::with_capacity(ty.alarms.len());
        for (m, a) in ty.alarms.iter().enumerate() {
            let f = |name: &str| format!("alarms[{m}].{name}");
            let hi = self.opt_f64(&f("hi"), a.hi.as_ref(), out);
            let lo = self.opt_f64(&f("lo"), a.lo.as_ref(), out);
            let deadband = self.f64(&f("deadband"), &a.deadband, out);
            let flood_group = match &a.flood_group {
                None => Some(None),
                Some(g) => eval_text(g, self.params)
                    .map(Some)
                    .map_err(|e| self.report(&f("flood_group"), e, out))
                    .ok(),
            };
            if let (Some(hi), Some(lo), Some(deadband), Some(flood_group)) =
                (hi, lo, deadband, flood_group)
            {
                alarms.push(ExpandedAlarm {
                    label: format!("{}.alarms[{m}]", self.p),
                    alarm: AlarmSpec {
                        tag: self.name(&a.tag),
                        hi,
                        lo,
                        deadband,
                        priority: a.priority,
                        flood_group,
                    },
                });
            }
        }
        let mut points = Vec::with_capacity(ty.points.len());
        for (m, pt) in ty.points.iter().enumerate() {
            let f = |name: &str| format!("points[{m}].{name}");
            let address = eval_u16(&pt.address, self.params)
                .map_err(|e| self.report(&f("address"), e, out))
                .ok();
            let scale = self.opt_f64(&f("scale"), pt.scale.as_ref(), out);
            let offset = self.opt_f64(&f("offset"), pt.offset.as_ref(), out);
            let word_order = match &pt.word_order {
                None => Some(WordOrder::default()),
                Some(w) => eval_word_order(w, self.params)
                    .map_err(|e| self.report(&f("word_order"), e, out))
                    .ok(),
            };
            if let (Some(driver), Some(address), Some(scale), Some(offset), Some(word_order)) =
                (driver, address, scale, offset, word_order)
            {
                points.push(ExpandedPoint {
                    label: format!("{}.points[{m}]", self.p),
                    driver,
                    point: PointSpec {
                        tag: self.name(&pt.tag),
                        area: pt.area,
                        address,
                        scale: scale.unwrap_or(1.0),
                        offset: offset.unwrap_or(0.0),
                        word_order,
                        data: pt.data,
                    },
                });
            }
        }
        if out.len() == before {
            done.tags.extend(tags);
            done.alarms.extend(alarms);
            done.points.extend(points);
        }
    }
}
