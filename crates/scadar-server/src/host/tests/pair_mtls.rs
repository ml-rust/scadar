//! Two real hosts on loopback forming an HA pair over the `mtls` pair port.

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use scadar_core::{HaRole, Role};

use super::client::request;
use super::pair::{CATALOG, LEASE_MS, POLL_MS, SKEW_MS, control, login, start};
use super::support::{DRIVER, KID, TempDir, TestResult, stored_chain, wait_for, write_seed};
use crate::config::{LoadedConfig, load};
use crate::engine::{AlarmStateRecord, HA_STATE_ADOPTED};
use crate::host::{LinkState, PeerOverride, PeerState, add_user, generate_pair_certs};
use scadar_drivers::SimDriver;

pub(super) fn mtls_config(
    dir: &TempDir,
    pki: &Path,
    id: &str,
    peer: &str,
    priority: u32,
) -> Result<LoadedConfig, Box<dyn Error>> {
    let seed = dir.0.join("seed.hex");
    write_seed(&seed)?;
    fs::write(dir.0.join("catalog.yaml"), CATALOG)?;
    let pki = pki.display();
    let config = format!(
        "\
schema_version: 1
node: {{ id: {id}, site: s }}
http: {{ bind: '127.0.0.1:8080', max_clients: 8, tick_ms: 250 }}
catalog: catalog.yaml
alarms:
  - {{ tag: FLOW, lo: 1.0, deadband: 0.1, priority: high }}
drivers:
  - id: {DRIVER}
    kind: sim
    endpoint: x
    unit_id: 1
    poll_ms: 20
    timeout_ms: 100
    watchdog_timeout_ms: 1000
    fence_register: 100
    points:
      - {{ tag: LEVEL, area: holding, address: 0, data: u16 }}
      - {{ tag: FLOW, area: holding, address: 1, data: u16 }}
storage:
  db_path: data/historian.db
  spill: {{ path: data/critical.spill, max_bytes: 1048576, sync: every_append }}
  memory_capacity: 1000
  sdt_defaults: {{ deviation: 0.0, max_interval_ms: 1000 }}
audit:
  signer: {{ kid: {KID}, seed: 'file:{seed}' }}
ha:
  mode: pair
  transport: mtls
  pair_bind: '127.0.0.1:0'
  peer_addr: '127.0.0.1:1' # replaced once the peer has bound its pair port
  peer_id: {peer}
  tls: {{ cert: '{pki}/{id}.pem', key: '{pki}/{id}.key', peer_ca: '{pki}/ca.pem' }}
  poll_ms: {POLL_MS}
  priority: {priority}
  config: {{ node_id: {id}, lease_duration_ms: {LEASE_MS}, clock_skew_margin_ms: {SKEW_MS}, min_plc_reachability_pct: 50, require_witness: false }}
auth: {{ store_path: users }}
security: {{ mfa_required_roles: [] }}
",
        seed = seed.display(),
    );
    let path = dir.0.join("scadar.yaml");
    fs::write(&path, config)?;
    let loaded = load(&path)?;
    add_user(
        &loaded,
        Some(dir.0.as_path()),
        "op",
        Role::Operator,
        "op-pass-1",
    )?;
    add_user(
        &loaded,
        Some(dir.0.as_path()),
        "eng",
        Role::Engineer,
        "eng-pass-1",
    )?;
    Ok(loaded)
}

#[test]
fn mtls_pair_elects_one_leader_and_fails_over() -> TestResult {
    let (dir_a, dir_b) = (TempDir::new("mtls-a")?, TempDir::new("mtls-b")?);
    let pki = TempDir::new("mtls-pki")?;
    let nodes = ["node-a".to_owned(), "node-b".to_owned()];
    generate_pair_certs(&pki.0.join("pki"), &nodes)?;
    let pki = pki.0.join("pki");
    let loaded_a = mtls_config(&dir_a, &pki, "node-a", "node-b", 10)?;
    let loaded_b = mtls_config(&dir_b, &pki, "node-b", "node-a", 0)?;
    let spec = loaded_a.config.drivers.first().ok_or("no driver")?;
    let plc = Arc::new(Mutex::new(SimDriver::new(spec, &loaded_a.catalog)?));
    let (peer_of_a, peer_of_b): (PeerOverride, PeerOverride) = Default::default();
    let (host_a, addr_a) = start(&dir_a, &loaded_a, &peer_of_a, &plc)?;
    let (host_b, addr_b) = start(&dir_b, &loaded_b, &peer_of_b, &plc)?;
    let pair_a = host_a.pair_addr().ok_or("A has no pair port")?;
    let pair_b = host_b.pair_addr().ok_or("B has no pair port")?;
    *peer_of_a.write().unwrap_or_else(PoisonError::into_inner) = Some(pair_b.to_string());
    *peer_of_b.write().unwrap_or_else(PoisonError::into_inner) = Some(pair_a.to_string());

    wait_for(&host_a, "A leads", |r| r.ha.role == HaRole::Active)?;
    let b = wait_for(&host_b, "B follows A", |r| {
        r.ha.term == 2 && r.ha.peer.as_ref().is_some_and(|p| p.link == LinkState::Up)
    })?;
    assert_eq!(b.ha.role, HaRole::Standby);
    // With mtls the lease is not served on the public web API.
    let lease = request(
        addr_a,
        "GET",
        "/api/ha/lease?nonce=00112233445566778899aabbccddeeff",
        None,
        None,
    )?;
    assert_eq!(lease.status, 404, "{}", lease.body);
    let token_b = login(addr_b)?;
    assert_eq!(control(addr_b, &token_b, "select", "b0")?.status, 409);

    let stopped = Instant::now();
    assert!(host_a.shutdown().clean());
    let report = wait_for(&host_b, "B takes over", |r| r.ha.role == HaRole::Active)?;
    let took = stopped.elapsed();
    let bound = Duration::from_millis(LEASE_MS + SKEW_MS + 2 * POLL_MS + 1_000);
    assert!(took <= bound, "takeover took {took:?}");
    assert_eq!(report.ha.term, 3);
    let report = wait_for(&host_b, "peer down", |r| {
        r.ha.peer
            .as_ref()
            .is_some_and(|p| p.state == PeerState::Down && p.link == LinkState::Down)
    })?;
    assert!(report.ha.peer.is_some_and(|p| p.last_error.is_some()));
    assert!(host_b.shutdown().clean());
    Ok(())
}

fn login_as(addr: SocketAddr, user: &str, password: &str) -> Result<String, Box<dyn Error>> {
    let body = serde_json::json!({ "user": user, "password": password }).to_string();
    let reply = request(addr, "POST", "/api/login", None, Some(&body))?;
    let json: serde_json::Value = serde_json::from_str(&reply.body)?;
    Ok(json
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or("no token")?
        .to_owned())
}

fn alarm_call(addr: SocketAddr, token: &str, body: &serde_json::Value) -> TestResult {
    let reply = request(
        addr,
        "POST",
        "/api/control",
        Some(token),
        Some(&body.to_string()),
    )?;
    assert_eq!(reply.status, 200, "{}", reply.body);
    Ok(())
}

/// FLOW's record as `host` holds it.
fn flow(host: &crate::host::Host) -> Option<AlarmStateRecord> {
    let (_, records) = host.probe().state.replica.snapshot();
    records.into_iter().find(|r| r.tag == "FLOW")
}

#[test]
fn failover_keeps_alarm_acknowledgement_and_shelve() -> TestResult {
    let (dir_a, dir_b) = (TempDir::new("repl-a")?, TempDir::new("repl-b")?);
    let pki = TempDir::new("repl-pki")?;
    let nodes = ["node-a".to_owned(), "node-b".to_owned()];
    generate_pair_certs(&pki.0.join("pki"), &nodes)?;
    let pki = pki.0.join("pki");
    let loaded_a = mtls_config(&dir_a, &pki, "node-a", "node-b", 10)?;
    let loaded_b = mtls_config(&dir_b, &pki, "node-b", "node-a", 0)?;
    let spec = loaded_a.config.drivers.first().ok_or("no driver")?;
    let plc = Arc::new(Mutex::new(SimDriver::new(spec, &loaded_a.catalog)?));
    let (peer_of_a, peer_of_b): (PeerOverride, PeerOverride) = Default::default();
    let (host_a, addr_a) = start(&dir_a, &loaded_a, &peer_of_a, &plc)?;
    let (host_b, _) = start(&dir_b, &loaded_b, &peer_of_b, &plc)?;
    let pair_a = host_a.pair_addr().ok_or("A has no pair port")?;
    let pair_b = host_b.pair_addr().ok_or("B has no pair port")?;
    *peer_of_a.write().unwrap_or_else(PoisonError::into_inner) = Some(pair_b.to_string());
    *peer_of_b.write().unwrap_or_else(PoisonError::into_inner) = Some(pair_a.to_string());
    wait_for(&host_a, "A leads", |r| r.ha.role == HaRole::Active)?;
    wait_for(&host_b, "B follows A", |r| {
        r.ha.term == 2 && r.ha.peer.as_ref().is_some_and(|p| p.link == LinkState::Up)
    })?;

    let op = login_as(addr_a, "op", "op-pass-1")?;
    let eng = login_as(addr_a, "eng", "eng-pass-1")?;
    alarm_call(
        addr_a,
        &op,
        &serde_json::json!({ "action": "ack", "tag": "FLOW" }),
    )?;
    let shelve = serde_json::json!({
        "action": "shelve", "tag": "FLOW", "duration_ms": 600_000, "reason": "maintenance"
    });
    alarm_call(addr_a, &eng, &shelve)?;
    let a = wait_for(&host_a, "A published", |r| {
        r.ha.replication.is_some_and(|x| x.seq >= 3)
    })?;
    let seq = a.ha.replication.ok_or("no replication health")?.seq;
    wait_for(&host_b, "B caught up", |r| {
        r.ha.replication.is_some_and(|x| x.seq == seq)
    })?;
    let mirrored = flow(&host_b).ok_or("B has no FLOW record")?;
    assert!(mirrored.acked && mirrored.shelve.is_some(), "{mirrored:?}");
    assert_eq!(mirrored.ack_by.as_deref(), Some("op"));

    assert!(host_a.shutdown().clean());
    wait_for(&host_b, "B takes over", |r| r.ha.role == HaRole::Active)?;
    let kept = flow(&host_b).ok_or("B lost FLOW")?;
    assert!(kept.acked, "{kept:?}");
    assert_eq!(kept.shelve.as_ref().map(|s| s.by.as_str()), Some("eng"));
    assert!(host_b.shutdown().clean());
    let chain = stored_chain(&dir_b.db())?;
    let types: Vec<&str> = chain.iter().map(|r| r.event_type.as_str()).collect();
    assert_eq!(types.iter().filter(|t| **t == HA_STATE_ADOPTED).count(), 1);
    assert!(!types.contains(&"alarm.acknowledge"));
    assert!(!types.contains(&"alarm.shelve"));
    let adopted = chain
        .iter()
        .find(|r| r.event_type == HA_STATE_ADOPTED)
        .ok_or("no adoption record")?;
    assert!(
        adopted.payload.contains(&format!("\"seq\":{seq}")),
        "{}",
        adopted.payload
    );
    Ok(())
}
