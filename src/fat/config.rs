//! Generated tag catalog and node configurations for the FAT bench.
//!
//! The bench polls the `wastewater` simulator scenario through two Modbus drivers: `plc-1`
//! reads the process registers and `plc-2` the blower speed setpoint, so neither read
//! block spans the undefined register between them.

use std::fmt::Write as _;

/// Driver reading the process registers.
pub(super) const DRIVER_PROCESS: &str = "plc-1";
/// Driver reading and writing the setpoint.
pub(super) const DRIVER_SETPOINT: &str = "plc-2";
/// Both drivers.
pub(super) const DRIVERS: [&str; 2] = [DRIVER_PROCESS, DRIVER_SETPOINT];

/// Holding register of the wet well level (x100 m).
pub(super) const HR_LEVEL: u16 = 4;
/// Holding register of the clarifier TSS (x10 mg/L).
pub(super) const HR_TSS: u16 = 5;
/// Holding register of the manual blower speed setpoint (x10 %).
pub(super) const HR_VSD_SP: u16 = 8;
/// First of the four holding registers carrying the fencing term.
pub(super) const FENCE_REGISTER: u16 = 100;

/// Catalog id and name of the inflow tag.
pub(super) const TAG_INFLOW: (u32, &str) = (1, "WW.INFLOW");
/// Catalog id and name of the alarmed wet well level.
pub(super) const TAG_LEVEL: (u32, &str) = (2, "WW.LEVEL");
/// Catalog id and name of the compliance-class TSS tag.
pub(super) const TAG_TSS: (u32, &str) = (3, "WW.TSS");
/// Catalog id and name of the SBO setpoint.
pub(super) const TAG_VSD_SP: (u32, &str) = (4, "WW.VSD_SP");
/// High alarm limit of [`TAG_LEVEL`], in metres.
pub(super) const LEVEL_HI: f64 = 4.5;

/// Environment variable carrying the audit signing seed into each node.
pub(super) const SEED_ENV: &str = "SCADAR_FAT_SIGNING_SEED";
/// Environment variable carrying the pair secret into each node.
pub(super) const PAIR_ENV: &str = "SCADAR_FAT_PAIR_SECRET";

/// Operator login created on every node.
pub(super) const OPERATOR: &str = "fat-operator";
/// Auditor login created on every node.
pub(super) const AUDITOR: &str = "fat-auditor";

/// Pair lease, in milliseconds.
const LEASE_MS: u64 = 1_500;
/// Pair clock-skew margin, in milliseconds.
const SKEW_MS: u64 = 300;
/// Pair poll period, in milliseconds.
const POLL_MS: u64 = 200;

/// Tag catalog shared by every node.
pub(super) fn catalog_yaml() -> String {
    format!(
        "schema_version: 1
tags:
  - {{ id: {}, name: {}, data_type: float, unit: m3/h }}
  - {{ id: {}, name: {}, data_type: float, unit: m }}
  - {{ id: {}, name: {}, data_type: float, unit: mg/L, class: compliance }}
  - {{ id: {}, name: {}, data_type: float, unit: '%', write_policy: sbo }}
",
        TAG_INFLOW.0,
        TAG_INFLOW.1,
        TAG_LEVEL.0,
        TAG_LEVEL.1,
        TAG_TSS.0,
        TAG_TSS.1,
        TAG_VSD_SP.0,
        TAG_VSD_SP.1
    )
}

/// The other node of a pair.
#[derive(Debug, Clone)]
pub(super) struct PeerSpec {
    /// Peer `node.id`.
    pub(super) id: String,
    /// Peer HTTP port on loopback.
    pub(super) http_port: u16,
    /// Election priority of this node.
    pub(super) priority: u32,
}

/// One node's generated configuration.
#[derive(Debug, Clone)]
pub(super) struct NodeSpec {
    /// `node.id`, also the audit key id suffix.
    pub(super) id: String,
    /// HTTP port on loopback.
    pub(super) http_port: u16,
    /// Simulator Modbus port on loopback.
    pub(super) sim_port: u16,
    /// Pair peer; `None` for a standalone node.
    pub(super) peer: Option<PeerSpec>,
}

impl NodeSpec {
    /// Audit signer key id of this node.
    pub(super) fn kid(&self) -> String {
        format!("fat-audit-{}", self.id)
    }
}

fn driver(out: &mut String, id: &str, sim_port: u16, fenced: bool, points: &[String]) {
    let _ = writeln!(
        out,
        "  - id: {id}
    kind: modbus_tcp
    endpoint: '127.0.0.1:{sim_port}'
    unit_id: 1
    poll_ms: 50
    timeout_ms: 300
    watchdog_timeout_ms: 1000"
    );
    if fenced {
        let _ = writeln!(out, "    fence_register: {FENCE_REGISTER}");
    }
    let _ = writeln!(out, "    points:");
    for p in points {
        let _ = writeln!(out, "      - {p}");
    }
}

fn point(tag: (u32, &str), address: u16, scale: f64) -> String {
    format!(
        "{{ tag: {}, area: holding, address: {address}, scale: {scale}, data: u16 }}",
        tag.1
    )
}

/// `scadar.yaml` for `spec`. Paths are relative to the config directory; secrets come
/// from [`SEED_ENV`] and [`PAIR_ENV`].
pub(super) fn node_yaml(spec: &NodeSpec) -> String {
    let fenced = spec.peer.is_some();
    let mut out = format!(
        "schema_version: 1
node: {{ id: {id}, site: fat }}
http: {{ bind: '127.0.0.1:{port}', max_clients: 32, tick_ms: 250 }}
catalog: catalog.yaml
alarms:
  - {{ tag: {level}, hi: {LEVEL_HI}, deadband: 0.1, priority: high }}
drivers:
",
        id = spec.id,
        port = spec.http_port,
        level = TAG_LEVEL.1,
    );
    driver(
        &mut out,
        DRIVER_PROCESS,
        spec.sim_port,
        fenced,
        &[
            point(TAG_INFLOW, 0, 0.1),
            point(TAG_LEVEL, HR_LEVEL, 0.01),
            point(TAG_TSS, HR_TSS, 0.1),
        ],
    );
    driver(
        &mut out,
        DRIVER_SETPOINT,
        spec.sim_port,
        fenced,
        &[point(TAG_VSD_SP, HR_VSD_SP, 0.1)],
    );
    let _ = write!(
        out,
        "storage:
  db_path: data/historian.db
  spill: {{ path: data/critical.spill, max_bytes: 16777216, sync: every_append }}
  memory_capacity: 8
  sdt_defaults: {{ deviation: 0.0, max_interval_ms: 1000 }}
audit:
  signer: {{ kid: {kid}, seed: 'env:{SEED_ENV}' }}
auth: {{ store_path: data/users.json }}
sbo: {{ ttl_ms: 5000, require_second_approver: false }}
siem: {{ sink: stderr }}
",
        kid = spec.kid()
    );
    if let Some(peer) = &spec.peer {
        let _ = write!(
            out,
            "ha:
  mode: pair
  peer_url: 'http://127.0.0.1:{peer_port}'
  peer_id: {peer_id}
  peer_secret: 'env:{PAIR_ENV}'
  poll_ms: {POLL_MS}
  priority: {priority}
  config: {{ node_id: {id}, lease_duration_ms: {LEASE_MS}, clock_skew_margin_ms: {SKEW_MS}, min_plc_reachability_pct: 50, require_witness: false }}
",
            peer_port = peer.http_port,
            peer_id = peer.id,
            priority = peer.priority,
            id = spec.id,
        );
    }
    out
}
