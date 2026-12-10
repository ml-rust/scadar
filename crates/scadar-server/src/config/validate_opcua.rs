use std::collections::{BTreeMap, BTreeSet};

use super::ha::HaMode;
use super::model::ServerConfig;
use super::validate::Issues;
use scadar_drivers::spec::DriverSpec;
use scadar_drivers::spec::{
    OpcUaAuth, OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaSpec, node_id_is_valid,
};

/// Longest accepted interval or timeout, in milliseconds (one day).
const MAX_INTERVAL_MS: u64 = 86_400_000;

pub(super) fn validate_opcua(
    cfg: &ServerConfig,
    d: &DriverSpec,
    ua: &OpcUaSpec,
    p: &str,
    tags: &BTreeSet<&str>,
    out: &mut Issues,
) {
    let q = format!("{p}.opcua");
    match d.endpoint.strip_prefix("opc.tcp://") {
        Some(rest) if !rest.trim().is_empty() => {}
        _ => out.add(
            format!("{p}.endpoint"),
            "must be opc.tcp://host:port[/path]",
        ),
    }
    if d.unit_id.is_some() {
        out.add(format!("{p}.unit_id"), "not used by kind opcua");
    }
    if d.fence_register.is_some() {
        out.add(
            format!("{p}.fence_register"),
            "OPC UA has no fence register; see opcua.unfenced_writes",
        );
    }
    if !d.points.is_empty() {
        out.add(
            format!("{p}.points"),
            "kind opcua lists points under opcua.points",
        );
    }

    let none_policy = ua.security_policy == OpcUaSecurityPolicy::None;
    let none_mode = ua.security_mode == OpcUaSecurityMode::None;
    if none_policy != none_mode {
        out.add(
            format!("{q}.security_mode"),
            "must be none exactly when security_policy is none",
        );
    }
    if none_policy && !ua.allow_insecure {
        out.add(
            format!("{q}.security_policy"),
            "none sends data unsigned and unencrypted; set allow_insecure: true to accept",
        );
    }
    if let OpcUaAuth::User(user) = &ua.auth {
        out.blank(&format!("{q}.auth.username"), &user.username);
        if none_policy {
            out.add(
                format!("{q}.auth"),
                "a password needs a security policy other than none",
            );
        }
    }
    out.blank_path(&format!("{q}.pki_dir"), &ua.pki_dir);
    for (name, v) in [
        ("session_timeout_ms", ua.session_timeout_ms),
        ("publish_interval_ms", ua.publish_interval_ms),
    ] {
        if v == 0 || v > MAX_INTERVAL_MS {
            out.add(format!("{q}.{name}"), "must be between 1 and 86400000");
        }
    }

    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for (j, pt) in ua.points.iter().enumerate() {
        let pp = format!("{q}.points[{j}]");
        if !tags.contains(pt.tag.as_str()) {
            out.add(format!("{pp}.tag"), format!("unknown tag '{}'", pt.tag));
        } else if let Some(k) = seen.insert(pt.tag.as_str(), j) {
            out.add(format!("{pp}.tag"), format!("duplicate of points[{k}]"));
        }
        if !node_id_is_valid(&pt.node) {
            out.add(
                format!("{pp}.node"),
                "expected ns=<n>;i=<n>, s=<text>, g=<guid>, or b=<base64>",
            );
        }
        if pt
            .sampling_ms
            .is_some_and(|v| v == 0 || v > MAX_INTERVAL_MS)
        {
            out.add(
                format!("{pp}.sampling_ms"),
                "must be between 1 and 86400000",
            );
        }
    }

    let writes = ua.points.iter().any(|pt| pt.writable);
    if writes && cfg.ha.mode == HaMode::Pair && !ua.unfenced_writes {
        out.add(
            format!("{q}.unfenced_writes"),
            "OPC UA cannot fence a deposed node; set unfenced_writes: true to accept writes in a pair",
        );
    }
}
