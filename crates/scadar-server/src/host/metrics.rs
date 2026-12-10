//! Prometheus text exposition (format 0.0.4) of host health.

use std::fmt::Write;

use scadar_core::HaRole;

use super::ha_state::{LinkState, PeerState};
use super::health::{CommState, HealthReport};

/// Extra counts the health report does not carry.
pub(super) struct ApiCounts {
    /// Sessions held.
    pub(super) sessions: usize,
    /// WebSocket subscribers registered.
    pub(super) subscribers: usize,
    /// Subscribers dropped for falling behind.
    pub(super) subscribers_dropped: u64,
    /// Failed-login audit inputs dropped because the login queue was full.
    pub(super) auth_events_dropped: u64,
    /// Pair port connections dropped for a disallowed source.
    pub(super) pair_rejected: u64,
}

/// Escape a label value: backslash, double quote, and line feed.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn head(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

fn single(out: &mut String, name: &str, kind: &str, help: &str, value: impl std::fmt::Display) {
    head(out, name, kind, help);
    let _ = writeln!(out, "{name} {value}");
}

const fn comm_value(comm: CommState) -> u8 {
    match comm {
        CommState::Unknown => 0,
        CommState::Up => 1,
        CommState::Down => 2,
    }
}

/// Render the exposition for `report` and `api`.
pub(super) fn render(report: &HealthReport, api: &ApiCounts) -> String {
    let s = &report.storage;
    let mut out = String::with_capacity(4_096);
    single(
        &mut out,
        "scadar_up",
        "gauge",
        "1 while the node serves.",
        1,
    );
    single(
        &mut out,
        "scadar_ready",
        "gauge",
        "1 when the node is ready.",
        u8::from(report.ready),
    );
    single(
        &mut out,
        "scadar_engine_steps_total",
        "counter",
        "Engine steps run.",
        report.ticks,
    );
    single(
        &mut out,
        "scadar_engine_faults_total",
        "counter",
        "Engine errors not tied to an operator request.",
        report.engine_faults,
    );
    single(
        &mut out,
        "scadar_audit_next_sequence",
        "gauge",
        "Sequence the next sealed audit record receives.",
        report.audit_next_sequence,
    );
    single(
        &mut out,
        "scadar_queue_critical",
        "gauge",
        "Critical items held in memory.",
        s.queue_critical,
    );
    single(
        &mut out,
        "scadar_queue_telemetry",
        "gauge",
        "Telemetry tags pending storage.",
        s.queue_telemetry,
    );
    single(
        &mut out,
        "scadar_spill_items",
        "gauge",
        "Critical items held in the spill file.",
        s.spill_items,
    );
    single(
        &mut out,
        "scadar_spill_bytes",
        "gauge",
        "Spill file length in bytes.",
        s.spill_bytes,
    );
    single(
        &mut out,
        "scadar_storage_degraded",
        "gauge",
        "1 while the storage-degraded condition is active.",
        u8::from(s.degraded),
    );
    single(
        &mut out,
        "scadar_storage_failures_total",
        "counter",
        "Failed store deliveries.",
        s.store_failures,
    );
    single(
        &mut out,
        "scadar_writes_dispatched_total",
        "counter",
        "Driver writes handed to a driver.",
        report.writes_dispatched,
    );
    single(
        &mut out,
        "scadar_writes_refused_total",
        "counter",
        "Driver writes refused by a full or stopped driver queue.",
        report.writes_refused,
    );
    head(
        &mut out,
        "scadar_driver_comm_state",
        "gauge",
        "Driver communications: 0 unknown, 1 up, 2 down.",
    );
    for d in &report.drivers {
        let _ = writeln!(
            out,
            "scadar_driver_comm_state{{driver=\"{}\"}} {}",
            escape(&d.id),
            comm_value(d.comm)
        );
    }
    head(
        &mut out,
        "scadar_driver_watchdog_expired",
        "gauge",
        "1 when a driver had no good poll within its watchdog timeout.",
    );
    for d in &report.drivers {
        let _ = writeln!(
            out,
            "scadar_driver_watchdog_expired{{driver=\"{}\"}} {}",
            escape(&d.id),
            u8::from(d.watchdog_expired)
        );
    }
    let ha = &report.ha;
    single(
        &mut out,
        "scadar_ha_leader",
        "gauge",
        "1 while this node is the active HA leader.",
        u8::from(ha.role == HaRole::Active),
    );
    single(
        &mut out,
        "scadar_ha_term",
        "gauge",
        "HA leadership term of this node.",
        ha.term,
    );
    single(
        &mut out,
        "scadar_ha_peer_up",
        "gauge",
        "1 while the last HA peer lease poll was verified; 0 otherwise or standalone.",
        u8::from(ha.peer.as_ref().is_some_and(|p| p.state == PeerState::Up)),
    );
    single(
        &mut out,
        "scadar_ha_peer_auth_failed",
        "gauge",
        "1 while the HA peer fails authentication (certificate, name, or lease MAC).",
        u8::from(
            ha.peer
                .as_ref()
                .is_some_and(|p| p.link == LinkState::AuthFailed),
        ),
    );
    single(
        &mut out,
        "scadar_ha_replication_lag_ms",
        "gauge",
        "Delay of the last alarm state change received from the HA leader, in ms; 0 if none.",
        ha.replication.map_or(0, |r| r.lag_ms),
    );
    single(
        &mut out,
        "scadar_opcua_server_up",
        "gauge",
        "1 while the OPC UA server accepts connections.",
        u8::from(report.opcua_server.up),
    );
    single(
        &mut out,
        "scadar_opcua_server_sessions",
        "gauge",
        "Open OPC UA client sessions.",
        report.opcua_server.sessions,
    );
    let sp = &report.sparkplug;
    single(
        &mut out,
        "scadar_sparkplug_connected",
        "gauge",
        "1 while the Sparkplug edge node session to the MQTT broker is up.",
        u8::from(sp.connected),
    );
    single(
        &mut out,
        "scadar_sparkplug_published_total",
        "counter",
        "Sparkplug messages published: births, data, and deaths.",
        sp.published,
    );
    single(
        &mut out,
        "scadar_sparkplug_births_total",
        "counter",
        "Sparkplug node birth certificates published, rebirths included.",
        sp.births,
    );
    single(
        &mut out,
        "scadar_sparkplug_commands_ignored_total",
        "counter",
        "Sparkplug node commands ignored; tag writes over Sparkplug are not supported.",
        sp.commands_ignored,
    );
    single(
        &mut out,
        "scadar_sparkplug_connect_failures_total",
        "counter",
        "Failed Sparkplug broker connection attempts and lost sessions.",
        sp.connect_failures,
    );
    let cfg = &report.config;
    head(
        &mut out,
        "scadar_config_info",
        "gauge",
        "SHA-256 of the running configuration, tag catalog, and equipment type pack bytes.",
    );
    let _ = writeln!(
        out,
        "scadar_config_info{{sha=\"{}\",catalog_sha=\"{}\",equipment_sha=\"{}\"}} 1",
        escape(&cfg.sha),
        escape(&cfg.catalog_sha),
        escape(cfg.equipment_sha.as_deref().unwrap_or_default())
    );
    single(
        &mut out,
        "scadar_config_reloads_total",
        "counter",
        "Configuration reloads and rollbacks applied since start.",
        cfg.reloads,
    );
    single(
        &mut out,
        "scadar_config_last_reload_timestamp_ms",
        "gauge",
        "Time of the last applied reload or rollback, Unix ms; 0 before the first.",
        cfg.last_reload_ms.unwrap_or(0),
    );
    single(
        &mut out,
        "scadar_sessions_active",
        "gauge",
        "HTTP sessions held.",
        api.sessions,
    );
    single(
        &mut out,
        "scadar_ws_subscribers",
        "gauge",
        "WebSocket delta subscribers.",
        api.subscribers,
    );
    single(
        &mut out,
        "scadar_ws_dropped_total",
        "counter",
        "WebSocket subscribers dropped for falling behind.",
        api.subscribers_dropped,
    );
    single(
        &mut out,
        "scadar_auth_events_dropped_total",
        "counter",
        "Failed-login audit events dropped during a login flood.",
        api.auth_events_dropped,
    );
    single(
        &mut out,
        "scadar_ha_pair_rejected_total",
        "counter",
        "Pair port connections dropped for a disallowed source address.",
        api.pair_rejected,
    );
    out
}
