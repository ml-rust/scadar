use std::collections::{BTreeMap, BTreeSet};

use super::model::{RunMode, ServerConfig};
use super::validate::Issues;
use super::validate_opcua::validate_opcua;
use scadar_drivers::spec::{DriverArea, DriverKind, DriverSpec, PointDataKind};

pub(super) fn validate_drivers(cfg: &ServerConfig, tags: &BTreeSet<&str>, out: &mut Issues) {
    let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, d) in cfg.drivers.iter().enumerate() {
        let p = format!("drivers[{i}]");
        if d.id.trim().is_empty() {
            out.add(format!("{p}.id"), "must not be empty");
        } else if let Some(first) = ids.insert(d.id.as_str(), i) {
            out.add(format!("{p}.id"), format!("duplicate of drivers[{first}]"));
        }
        validate_driver(cfg, d, &p, tags, out);
    }
}

fn validate_driver(
    cfg: &ServerConfig,
    d: &DriverSpec,
    p: &str,
    tags: &BTreeSet<&str>,
    out: &mut Issues,
) {
    out.blank(&format!("{p}.endpoint"), &d.endpoint);
    for (name, v) in [
        ("poll_ms", d.poll_ms),
        ("timeout_ms", d.timeout_ms),
        ("watchdog_timeout_ms", d.watchdog_timeout_ms),
    ] {
        if v == 0 {
            out.add(format!("{p}.{name}"), "must be greater than zero");
        }
    }
    if d.watchdog_timeout_ms != 0 && d.watchdog_timeout_ms <= d.poll_ms {
        out.add(
            format!("{p}.watchdog_timeout_ms"),
            "must be greater than poll_ms",
        );
    }
    match (d.kind, &d.opcua) {
        (DriverKind::Opcua, Some(ua)) => validate_opcua(cfg, d, ua, p, tags, out),
        (DriverKind::Opcua, None) => out.add(format!("{p}.opcua"), "required for kind opcua"),
        (_, Some(_)) => out.add(format!("{p}.opcua"), "only allowed for kind opcua"),
        (_, None) => {}
    }
    if d.kind == DriverKind::ModbusTcp && d.unit_id.is_none() {
        out.add(format!("{p}.unit_id"), "required for kind modbus_tcp");
    }

    // Occupied ranges as (area, start, exclusive end, point index).
    let mut spans: Vec<(DriverArea, u32, u32, usize)> = Vec::new();
    for (j, pt) in d.points.iter().enumerate() {
        let pp = format!("{p}.points[{j}]");
        if !tags.contains(pt.tag.as_str()) {
            out.add(format!("{pp}.tag"), format!("unknown tag '{}'", pt.tag));
        }
        if !pt.scale.is_finite() || pt.scale == 0.0 {
            out.add(format!("{pp}.scale"), "must be finite and non-zero");
        }
        if !pt.offset.is_finite() {
            out.add(format!("{pp}.offset"), "must be finite");
        }
        let width = if pt.area.is_bit() {
            if pt.data != PointDataKind::U16 {
                out.add(format!("{pp}.data"), "coil and discrete points use u16");
            }
            1
        } else {
            pt.data.registers()
        };
        let start = u32::from(pt.address);
        let end = start.saturating_add(width);
        if end > 65_536 {
            out.add(format!("{pp}.address"), "range extends past address 65535");
        }
        if let Some((_, s, _, k)) = spans
            .iter()
            .find(|(a, s, e, _)| *a == pt.area && start < *e && *s < end)
        {
            let what = if *s == start { "duplicate" } else { "overlaps" };
            out.add(
                format!("{pp}.address"),
                format!("{what} points[{k}] in the same area"),
            );
        }
        spans.push((pt.area, start, end, j));
    }

    if let Some(f) = d.fence_register {
        if cfg.mode == RunMode::Shadow {
            out.add(
                format!("{p}.fence_register"),
                "not allowed when mode is shadow",
            );
        }
        // The u64 fencing term spans four holding registers.
        let f = u32::from(f);
        let f_end = f.saturating_add(4);
        if f_end > 65_536 {
            out.add(
                format!("{p}.fence_register"),
                "four-register fencing term extends past address 65535",
            );
        }
        if let Some((_, _, _, k)) = spans
            .iter()
            .find(|(a, s, e, _)| *a == DriverArea::Holding && *s < f_end && f < *e)
        {
            out.add(
                format!("{p}.fence_register"),
                format!("collides with points[{k}]"),
            );
        }
    }
}
