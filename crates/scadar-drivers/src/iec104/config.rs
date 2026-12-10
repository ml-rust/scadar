//! Driver settings resolved against the tag catalog.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use scadar_core::{TagCatalogConfig, TagDataType, TagId};

use super::link::Timers;
use super::tls::client_config;
use crate::error::DriverError;
use crate::spec::{DriverSpec, Iec104Command, Iec104PointType, iec104_endpoint};

/// One configured point.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Point {
    /// Catalog tag id.
    pub tag_id: TagId,
    /// Catalog tag name.
    pub tag: String,
    /// Catalog value type.
    pub tag_type: TagDataType,
    /// Monitor information type.
    pub kind: Iec104PointType,
    /// Engineering scale, float tags only.
    pub scale: f64,
    /// Engineering offset, float tags only.
    pub offset: f64,
    /// Command type and IOA for control writes.
    pub command: Option<(Iec104Command, u32)>,
    /// Tag write policy needs Select-Before-Operate: send select, then execute.
    pub select: bool,
}

/// Settings of the link thread.
pub(super) struct Settings {
    /// Driver id.
    pub driver_id: String,
    /// Station host.
    pub host: String,
    /// Station port.
    pub port: u16,
    /// TLS client config and server name; `None` for plain TCP.
    pub tls: Option<(Arc<ClientConfig>, String)>,
    /// Common address of ASDU.
    pub ca: u16,
    /// Originator address.
    pub originator: u8,
    /// Windows and timers.
    pub timers: Timers,
    /// General interrogation period.
    pub gi_period: Option<u64>,
    /// Counter interrogation period.
    pub ci_period: Option<u64>,
    /// Send clock synchronization at link start.
    pub clock_sync: bool,
    /// Wait for activation termination of commands.
    pub await_term: bool,
    /// Wait for each command confirmation or termination.
    pub command_timeout: Duration,
    /// Point index of each monitor IOA.
    pub by_ioa: BTreeMap<u32, usize>,
}

fn config_err(msg: impl Into<String>) -> DriverError {
    DriverError::Config(msg.into())
}

/// Resolve `spec` against `catalog` and load TLS files.
///
/// # Errors
///
/// [`DriverError::Config`] for a missing `iec104` section, a broken rule, Modbus-only keys,
/// or an unusable TLS file.
pub(super) fn resolve(
    spec: &DriverSpec,
    catalog: &TagCatalogConfig,
) -> Result<(Settings, Vec<Point>), DriverError> {
    let s = spec
        .iec104
        .as_ref()
        .ok_or_else(|| config_err("kind iec104 needs an iec104 section"))?;
    if spec.unit_id.is_some() || spec.fence_register.is_some() || !spec.points.is_empty() {
        return Err(config_err(
            "kind iec104 refuses unit_id, fence_register, and points; use iec104.points",
        ));
    }
    let tag_type = |name: &str| catalog.find_by_name(name).map(|t| t.data_type);
    if let Some((path, msg)) = s.problems(tag_type).into_iter().next() {
        return Err(config_err(format!("iec104.{path}: {msg}")));
    }
    let (host, port) = iec104_endpoint(&spec.endpoint)
        .ok_or_else(|| config_err("endpoint must be host or host:port"))?;
    let tls = match &s.tls {
        Some(t) => Some((
            client_config(t)?,
            t.server_name.clone().unwrap_or_else(|| host.clone()),
        )),
        None => None,
    };
    let mut points = Vec::with_capacity(s.points.len());
    let mut by_ioa = BTreeMap::new();
    for p in &s.points {
        let def = catalog
            .find_by_name(&p.tag)
            .ok_or_else(|| config_err(format!("unknown tag '{}'", p.tag)))?;
        by_ioa.insert(p.ioa, points.len());
        points.push(Point {
            tag_id: TagId(def.id),
            tag: p.tag.clone(),
            tag_type: def.data_type,
            kind: p.kind,
            scale: p.scale,
            offset: p.offset,
            command: p.command.map(|c| (c, p.command_ioa.unwrap_or(p.ioa))),
            select: def.write_policy.requires_sbo(),
        });
    }
    let settings = Settings {
        driver_id: spec.id.clone(),
        host,
        port,
        tls,
        ca: s.common_address,
        originator: s.originator,
        timers: Timers {
            k: s.k,
            w: s.w,
            t0: s.t0_ms,
            t1: s.t1_ms,
            t2: s.t2_ms,
            t3: s.t3_ms,
        },
        gi_period: s.interrogation_ms,
        ci_period: s.counter_interrogation_ms,
        clock_sync: s.clock_sync,
        await_term: s.await_termination,
        command_timeout: Duration::from_millis(spec.timeout_ms.max(1)),
        by_ioa,
    };
    Ok((settings, points))
}
