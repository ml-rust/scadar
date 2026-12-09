//! Incident bundle export: offline from a stopped node's store, and over the HTTP API.

use std::error::Error;
use std::fs;
use std::net::TcpListener;

use scadar_core::CriticalSpill;
use scadar_store::{AuditStore, FileSpill, IngestItem, SpillConfig, SqliteStore};
use scadar_worm::{
    ChainHead, Ed25519SoftwareSigner, IncidentBundle, TrustRoot, WormError, sha256_hex,
    verify_incident_bundle,
};

use super::api::{eventually, login, start, token_of};
use super::client::request;
use super::support::{KID, SEED, TempDir, TestResult, loaded, stored_chain};
use crate::config::LoadedConfig;
use crate::engine::INCIDENT_EXPORT;
use crate::host::export_incident_offline;
use crate::incident::IncidentError;

fn pinned() -> TrustRoot {
    TrustRoot::from_signer(&Ed25519SoftwareSigner::from_seed(KID, SEED))
}

/// Config on a free loopback port, with ten stored records at 1000..=1009 ms.
fn stopped_node(dir: &TempDir) -> Result<LoadedConfig, Box<dyn Error>> {
    let mut loaded = loaded(dir, 64)?;
    let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    loaded.config.http.bind = format!("127.0.0.1:{port}");
    fs::create_dir_all(dir.0.join("data"))?;
    let mut store = SqliteStore::open(dir.db())?;
    let signer = Ed25519SoftwareSigner::from_seed(KID, SEED);
    let mut head = ChainHead::genesis(1);
    for i in 0..10_i64 {
        let kind = if i % 2 == 0 {
            "security.auth"
        } else {
            "alarm.raise"
        };
        store.append_audit(&head.seal(&signer, 1_000 + i, kind, "{}")?)?;
    }
    Ok(loaded)
}

#[test]
fn offline_export_verifies_and_is_audited() -> TestResult {
    let dir = TempDir::new("incident-offline")?;
    let loaded = stopped_node(&dir)?;
    let out = dir.0.join("bundle.json");
    let exported =
        export_incident_offline(&loaded, Some(&dir.0), (1_003, 1_006), "ir", 5_000, &out)?;
    assert_eq!(fs::read(&out)?, exported.json);
    assert!(matches!(
        export_incident_offline(&loaded, Some(&dir.0), (1_003, 1_006), "ir", 5_001, &out),
        Err(IncidentError::OutExists(_))
    ));
    assert_eq!(stored_chain(&dir.db())?.len(), 11);
    let bundle: IncidentBundle = serde_json::from_slice(&exported.json)?;
    let report = verify_incident_bundle(&bundle, &pinned())?;
    assert_eq!(report.verified_records, 4);
    assert_eq!(report.first_sequence, 3);
    assert!(!String::from_utf8_lossy(&exported.json).contains(&"07".repeat(32)));

    let chain = stored_chain(&dir.db())?;
    let last = chain.last().ok_or("empty chain")?;
    assert_eq!(chain.len(), 11);
    assert_eq!(last.event_type, INCIDENT_EXPORT);
    assert!(last.payload.contains(&sha256_hex(&exported.json)));
    assert!(last.payload.contains("\"actor\":\"ir\""));

    let mut tampered = bundle.clone();
    if let Some(s) = tampered.snapshots.iter_mut().find(|s| s.name == "assets") {
        s.content = s.content.replace("sim-1", "sim-9");
    }
    assert!(matches!(
        verify_incident_bundle(&tampered, &pinned()),
        Err(WormError::SnapshotDigestMismatch { .. })
    ));
    Ok(())
}

#[test]
fn offline_export_refuses_large_window_running_node_and_pending_spill() -> TestResult {
    let dir = TempDir::new("incident-refuse")?;
    let mut loaded = stopped_node(&dir)?;
    loaded.config.incident.max_records = 3;
    let out = dir.0.join("never.json");
    let big = export_incident_offline(&loaded, Some(&dir.0), (0, 5_000), "ir", 6_000, &out);
    assert!(matches!(
        big,
        Err(IncidentError::TooManyRecords { found: 10, max: 3 })
    ));

    let listener = TcpListener::bind(&loaded.config.http.bind)?;
    let running = export_incident_offline(&loaded, Some(&dir.0), (1_000, 1_001), "ir", 6_000, &out);
    assert!(matches!(running, Err(IncidentError::NodeRunning(_))));
    drop(listener);

    {
        let mut spill = FileSpill::<IngestItem>::open(SpillConfig::new(dir.spill(), 1 << 20))?;
        let last = SqliteStore::open(dir.db())?
            .latest_audit()?
            .ok_or("no head")?;
        let mut head = ChainHead::after(last.sequence, &last.record_hash, 1)?;
        let signer = Ed25519SoftwareSigner::from_seed(KID, SEED);
        spill.append(&IngestItem::Audit(head.seal(&signer, 2_000, "late", "{}")?))?;
    }
    let pending = export_incident_offline(&loaded, Some(&dir.0), (1_000, 1_001), "ir", 6_000, &out);
    assert!(matches!(pending, Err(IncidentError::SpillPending)));
    assert_eq!(stored_chain(&dir.db())?.len(), 10);

    loaded.config.http.bind = "no such host/at all".to_owned();
    let unresolved =
        export_incident_offline(&loaded, Some(&dir.0), (1_000, 1_001), "ir", 6_000, &out);
    assert!(matches!(unresolved, Err(IncidentError::BindUnresolved(_))));
    assert!(!out.exists());
    Ok(())
}

#[test]
fn api_export_needs_export_audit_and_seals_record() -> TestResult {
    let dir = TempDir::new("incident-api")?;
    let (host, addr) = start(&dir)?;
    let body = serde_json::json!({ "from": 0, "to": "2100-01-01T00:00:00Z" }).to_string();
    let op = token_of(&login(addr, "op", "op-pass-1")?)?;
    let refused = request(addr, "POST", "/api/incident/export", Some(&op), Some(&body))?;
    assert_eq!(refused.status, 403);

    let aud = token_of(&login(addr, "aud", "aud-pass-1")?)?;
    let reply = request(
        addr,
        "POST",
        "/api/incident/export",
        Some(&aud),
        Some(&body),
    )?;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let bundle: IncidentBundle = serde_json::from_str(&reply.body)?;
    verify_incident_bundle(&bundle, &pinned())?;
    let health = bundle
        .snapshots
        .iter()
        .find(|s| s.name == "health")
        .ok_or("no health snapshot")?;
    assert!(health.content.contains("audit_next_sequence"));
    let digest = sha256_hex(reply.body.as_bytes());
    eventually("incident.export stored", || {
        Ok(stored_chain(&dir.db())?
            .iter()
            .any(|r| r.event_type == INCIDENT_EXPORT && r.payload.contains(&digest))
            .then_some(()))
    })?;
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    Ok(())
}
