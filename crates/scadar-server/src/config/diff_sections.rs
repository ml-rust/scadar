//! Per-section comparers behind [`super::diff::ConfigDiff::between`].

use std::collections::BTreeMap;

use scadar_core::TagCatalogConfig;

use super::diff::{ApplyMode, ChangeClass, ChangeGroup, ChangeKind, Collector, Rule};
use super::model::{AlarmSpec, ServerConfig};
use scadar_drivers::spec::{DriverSpec, PointSpec};
use scadar_drivers::spec::{OpcUaPointSpec, OpcUaSpec};

use ApplyMode::{DriverRestart, Hot, NodeRestart};
use ChangeClass::{Safe, Sensitive};
use ChangeGroup::{Alarm, Driver, Other, Tag, WritePolicy};

/// Entries of `old` and `new` by key; a repeated key gets a `#n` suffix so none is lost.
fn keyed<T>(items: &[T], key: impl Fn(&T) -> &str) -> BTreeMap<String, &T> {
    let mut map = BTreeMap::new();
    for item in items {
        let base = key(item).to_owned();
        let mut name = base.clone();
        let mut n = 1_u32;
        while map.contains_key(&name) {
            n = n.saturating_add(1);
            name = format!("{base}#{n}");
        }
        map.insert(name, item);
    }
    map
}

/// Every key of `old` and `new` with the entry on each side; at least one side is set.
fn walk<'a, T>(
    old: &BTreeMap<String, &'a T>,
    new: &BTreeMap<String, &'a T>,
) -> Vec<(String, Option<&'a T>, Option<&'a T>)> {
    let mut out: Vec<_> = old
        .iter()
        .map(|(k, o)| (k.clone(), Some(*o), new.get(k).copied()))
        .collect();
    out.extend(
        new.iter()
            .filter(|(k, _)| !old.contains_key(*k))
            .map(|(k, n)| (k.clone(), None, Some(*n))),
    );
    out
}

/// Record `entry` added or removed when only one side is set; `None` when both are.
fn one_sided<'a, T>(
    c: &mut Collector,
    rule: Rule,
    subject: &str,
    field: Option<&str>,
    pair: (Option<&'a T>, Option<&'a T>),
) -> Option<(&'a T, &'a T)> {
    match pair {
        (Some(o), Some(n)) => return Some((o, n)),
        (Some(_), None) => c.entry(rule, subject, field, ChangeKind::Removed),
        (None, Some(_)) => c.entry(rule, subject, field, ChangeKind::Added),
        (None, None) => {}
    }
    None
}

/// Catalog tags, matched by id.
pub(super) fn tags(c: &mut Collector, old: &TagCatalogConfig, new: &TagCatalogConfig) {
    let restart = Rule::new(Tag, Sensitive, NodeRestart);
    let o: BTreeMap<_, _> = old.tags.iter().map(|t| (t.id, t)).collect();
    let n: BTreeMap<_, _> = new.tags.iter().map(|t| (t.id, t)).collect();
    for (id, ot) in &o {
        let Some(nt) = n.get(id) else {
            c.entry(restart, &ot.name, None, ChangeKind::Removed);
            continue;
        };
        let s = nt.name.as_str();
        c.field(restart, s, "name", &ot.name, &nt.name);
        c.field(restart, s, "data_type", &ot.data_type, &nt.data_type);
        c.field(restart, s, "class", &ot.class, &nt.class);
        let historian = Rule::new(Tag, Safe, NodeRestart);
        c.field(historian, s, "historian", &ot.historian, &nt.historian);
        let hot = Rule::new(Tag, Safe, Hot);
        c.field(hot, s, "unit", &ot.unit, &nt.unit);
        c.field(hot, s, "faceplate", &ot.faceplate, &nt.faceplate);
        c.field(hot, s, "max_age_ms", &ot.max_age_ms, &nt.max_age_ms);
        let policy = Rule::new(WritePolicy, Sensitive, Hot);
        c.field(
            policy,
            s,
            "write_policy",
            &ot.write_policy,
            &nt.write_policy,
        );
    }
    for (id, nt) in &n {
        if !o.contains_key(id) {
            c.entry(restart, &nt.name, None, ChangeKind::Added);
        }
    }
}

/// Alarm entries, matched by tag name.
pub(super) fn alarms(c: &mut Collector, old: &[AlarmSpec], new: &[AlarmSpec]) {
    let sensitive = Rule::new(Alarm, Sensitive, Hot);
    let safe = Rule::new(Alarm, Safe, Hot);
    let (o, n) = (keyed(old, |a| &a.tag), keyed(new, |a| &a.tag));
    for (k, oa, na) in walk(&o, &n) {
        let k = k.as_str();
        let Some((oa, na)) = one_sided(c, sensitive, k, None, (oa, na)) else {
            continue;
        };
        c.field(sensitive, k, "hi", &oa.hi, &na.hi);
        c.field(sensitive, k, "lo", &oa.lo, &na.lo);
        c.field(sensitive, k, "deadband", &oa.deadband, &na.deadband);
        c.field(sensitive, k, "priority", &oa.priority, &na.priority);
        c.field(safe, k, "flood_group", &oa.flood_group, &na.flood_group);
    }
}

fn modbus_points(c: &mut Collector, id: &str, old: &[PointSpec], new: &[PointSpec]) {
    let rule = Rule::new(Driver, Sensitive, DriverRestart);
    let (o, n) = (keyed(old, |p| &p.tag), keyed(new, |p| &p.tag));
    for (k, op, np) in walk(&o, &n) {
        let key = format!("points[{k}]");
        let Some((op, np)) = one_sided(c, rule, id, Some(&key), (op, np)) else {
            continue;
        };
        let f = |name: &str| format!("{key}.{name}");
        c.field(rule, id, &f("area"), &op.area, &np.area);
        c.field(rule, id, &f("address"), &op.address, &np.address);
        c.field(rule, id, &f("scale"), &op.scale, &np.scale);
        c.field(rule, id, &f("offset"), &op.offset, &np.offset);
        c.field(rule, id, &f("word_order"), &op.word_order, &np.word_order);
        c.field(rule, id, &f("data"), &op.data, &np.data);
    }
}

fn opcua_points(c: &mut Collector, id: &str, old: &[OpcUaPointSpec], new: &[OpcUaPointSpec]) {
    let rule = Rule::new(Driver, Sensitive, DriverRestart);
    let safe = Rule::new(Driver, Safe, DriverRestart);
    let (o, n) = (keyed(old, |p| &p.tag), keyed(new, |p| &p.tag));
    for (k, op, np) in walk(&o, &n) {
        let key = format!("opcua.points[{k}]");
        let Some((op, np)) = one_sided(c, rule, id, Some(&key), (op, np)) else {
            continue;
        };
        let f = |name: &str| format!("{key}.{name}");
        c.field(rule, id, &f("node"), &op.node, &np.node);
        c.field(rule, id, &f("writable"), &op.writable, &np.writable);
        c.field(
            safe,
            id,
            &f("sampling_ms"),
            &op.sampling_ms,
            &np.sampling_ms,
        );
    }
}

fn opcua(c: &mut Collector, id: &str, old: Option<&OpcUaSpec>, new: Option<&OpcUaSpec>) {
    let rule = Rule::new(Driver, Sensitive, DriverRestart);
    let without_points = |s: Option<&OpcUaSpec>| {
        s.map(|s| OpcUaSpec {
            points: Vec::new(),
            ..s.clone()
        })
    };
    let (o, n) = (without_points(old), without_points(new));
    if o != n {
        c.entry(rule, id, Some("opcua"), ChangeKind::Changed);
    }
    let points = |s: Option<&OpcUaSpec>| s.map(|s| s.points.clone()).unwrap_or_default();
    opcua_points(c, id, &points(old), &points(new));
}

fn driver(c: &mut Collector, o: &DriverSpec, n: &DriverSpec) {
    let rule = Rule::new(Driver, Sensitive, DriverRestart);
    let safe = Rule::new(Driver, Safe, DriverRestart);
    let id = o.id.as_str();
    c.field(rule, id, "kind", &o.kind, &n.kind);
    c.field(rule, id, "endpoint", &o.endpoint, &n.endpoint);
    c.field(rule, id, "unit_id", &o.unit_id, &n.unit_id);
    c.field(
        rule,
        id,
        "fence_register",
        &o.fence_register,
        &n.fence_register,
    );
    c.field(safe, id, "poll_ms", &o.poll_ms, &n.poll_ms);
    c.field(safe, id, "timeout_ms", &o.timeout_ms, &n.timeout_ms);
    let (ow, nw) = (o.watchdog_timeout_ms, n.watchdog_timeout_ms);
    c.field(safe, id, "watchdog_timeout_ms", &ow, &nw);
    modbus_points(c, id, &o.points, &n.points);
    opcua(c, id, o.opcua.as_ref(), n.opcua.as_ref());
}

/// Field drivers, matched by id. Adding or removing a driver needs a node restart.
pub(super) fn drivers(c: &mut Collector, old: &[DriverSpec], new: &[DriverSpec]) {
    let restart = Rule::new(Driver, Sensitive, NodeRestart);
    let (o, n) = (keyed(old, |d| &d.id), keyed(new, |d| &d.id));
    for (k, od, nd) in walk(&o, &n) {
        if let Some((od, nd)) = one_sided(c, restart, &k, None, (od, nd)) {
            driver(c, od, nd);
        }
    }
}

/// Every other section; all of them need a node restart except the catalog and type pack
/// paths. Equipment instances and types show as the tags, alarms, and points they expand
/// to, not here.
pub(super) fn other(c: &mut Collector, o: &ServerConfig, n: &ServerConfig) {
    let sensitive = Rule::new(Other, Sensitive, NodeRestart);
    let safe = Rule::new(Other, Safe, NodeRestart);
    c.section(sensitive, "node", &o.node, &n.node);
    c.section(sensitive, "mode", &o.mode, &n.mode);
    c.section(sensitive, "http", &o.http, &n.http);
    c.section(safe, "storage", &o.storage, &n.storage);
    c.section(sensitive, "audit", &o.audit, &n.audit);
    c.section(sensitive, "ha", &o.ha, &n.ha);
    c.section(sensitive, "auth", &o.auth, &n.auth);
    c.section(sensitive, "security", &o.security, &n.security);
    c.section(safe, "siem", &o.siem, &n.siem);
    c.section(safe, "hmi", &o.hmi, &n.hmi);
    c.section(sensitive, "opcua_server", &o.opcua_server, &n.opcua_server);
    c.section(sensitive, "sparkplug", &o.sparkplug, &n.sparkplug);
    let sbo = Rule::new(WritePolicy, Sensitive, NodeRestart);
    c.section(sbo, "sbo", &o.sbo, &n.sbo);
    let path = Rule::new(Other, Safe, Hot);
    c.field(path, "catalog", "path", &o.catalog, &n.catalog);
    let (ot, nt) = (&o.equipment_types, &n.equipment_types);
    c.field(path, "equipment_types", "paths", ot, nt);
}
