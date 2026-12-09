use super::*;
use crate::incident_verify::verify_incident_bundle;
use crate::test_support::{record_mut, seeded};
use crate::trust::TrustRoot;

struct Fixture {
    root: TrustRoot,
    bundle: IncidentBundle,
}

fn snapshots() -> Vec<IncidentSnapshot> {
    vec![
        IncidentSnapshot {
            name: "assets".to_owned(),
            content: r#"[{"id":"plc1","endpoint":"10.0.0.5:502"}]"#.to_owned(),
        },
        IncidentSnapshot {
            name: "health".to_owned(),
            content: r#"{"ready":true}"#.to_owned(),
        },
    ]
}

/// Five-record chain; the bundle slices records 2..=3 anchored on record 1.
fn fixture() -> WormResult<Fixture> {
    let key = seeded("node-key", 5);
    let mut chain = HashChain::with_epoch(1);
    for i in 0..5_i64 {
        chain.append(
            &key,
            1_000 + i * 100,
            "security.auth",
            format!("{{\"n\":{i}}}"),
        )?;
    }
    let all = chain.records();
    let slice = all.get(2..4).ok_or(WormError::EmptyRecordSet)?.to_vec();
    let anchor = all
        .get(1)
        .ok_or(WormError::EmptyRecordSet)?
        .record_hash
        .clone();
    let mut trust_store = KeyTrustStore::new(TrustRoot::from_signer(&key));
    trust_store.admit_key(&key, key.trusted_key(0))?;
    let snaps = snapshots();
    let manifest = IncidentManifest::seal(
        IncidentScope {
            incident_id: "inc-1".to_owned(),
            node_id: "node-a".to_owned(),
            window_from_ms: 1_200,
            window_to_ms: 1_300,
            first_sequence: 2,
            anchor_hash: anchor,
        },
        &slice,
        &snaps,
        &key,
        5_000,
    )?;
    Ok(Fixture {
        root: TrustRoot::from_signer(&key),
        bundle: IncidentBundle {
            kind: INCIDENT_BUNDLE_KIND.to_owned(),
            manifest,
            trust_store,
            records: slice,
            snapshots: snaps,
        },
    })
}

#[test]
fn intact_bundle_verifies_and_survives_json() -> WormResult<()> {
    let f = fixture()?;
    let json =
        serde_json::to_string(&f.bundle).map_err(|e| WormError::Serialization(e.to_string()))?;
    let parsed: IncidentBundle =
        serde_json::from_str(&json).map_err(|e| WormError::Serialization(e.to_string()))?;
    let report = verify_incident_bundle(&parsed, &f.root)?;
    assert_eq!(report.verified_records, 2);
    assert_eq!(report.first_sequence, 2);
    assert_eq!(report.snapshots, vec!["assets", "health"]);
    Ok(())
}

#[test]
fn tampered_record_is_rejected() -> WormResult<()> {
    let f = fixture()?;
    let mut b = f.bundle.clone();
    record_mut(&mut b.records, 1)?.payload = r#"{"n":99}"#.to_owned();
    assert!(matches!(
        verify_incident_bundle(&b, &f.root),
        Err(WormError::HashMismatch { sequence: 3, .. })
    ));
    Ok(())
}

#[test]
fn wrong_anchor_is_rejected() -> WormResult<()> {
    let f = fixture()?;
    let mut b = f.bundle.clone();
    b.manifest.anchor_hash = "1".repeat(64);
    assert!(matches!(
        verify_incident_bundle(&b, &f.root),
        Err(WormError::BrokenLink { sequence: 2, .. })
    ));
    let mut genesis = f.bundle.clone();
    genesis.manifest.anchor_hash = crate::GENESIS_PREV_HASH.to_owned();
    assert!(matches!(
        verify_incident_bundle(&genesis, &f.root),
        Err(WormError::AnchorMismatch { .. })
    ));
    Ok(())
}

#[test]
fn tampered_snapshot_is_rejected() -> WormResult<()> {
    let f = fixture()?;
    let mut b = f.bundle.clone();
    if let Some(s) = b.snapshots.get_mut(0) {
        s.content = r#"[{"id":"plc1","endpoint":"10.0.0.9:502"}]"#.to_owned();
    }
    assert!(matches!(
        verify_incident_bundle(&b, &f.root),
        Err(WormError::SnapshotDigestMismatch { ref name, .. }) if name == "assets"
    ));
    let mut dropped = f.bundle.clone();
    dropped.snapshots.pop();
    assert!(matches!(
        verify_incident_bundle(&dropped, &f.root),
        Err(WormError::SnapshotSetMismatch { .. })
    ));
    Ok(())
}

#[test]
fn tampered_manifest_signature_is_rejected() -> WormResult<()> {
    let f = fixture()?;
    let mut b = f.bundle.clone();
    let mut chars: Vec<char> = b.manifest.signature.chars().collect();
    if let Some(c) = chars.first_mut() {
        *c = if *c == '0' { '1' } else { '0' };
    }
    b.manifest.signature = chars.into_iter().collect();
    assert!(matches!(
        verify_incident_bundle(&b, &f.root),
        Err(WormError::InvalidSignature { sequence: None, .. })
    ));
    let mut window = f.bundle.clone();
    window.manifest.window_to_ms = 9_999;
    assert!(matches!(
        verify_incident_bundle(&window, &f.root),
        Err(WormError::InvalidSignature { sequence: None, .. })
    ));
    Ok(())
}

#[test]
fn untrusted_root_and_wrong_kind_are_rejected() -> WormResult<()> {
    let f = fixture()?;
    let rogue = TrustRoot::from_signer(&seeded("rogue", 9));
    assert!(matches!(
        verify_incident_bundle(&f.bundle, &rogue),
        Err(WormError::UntrustedRoot)
    ));
    let mut b = f.bundle.clone();
    b.kind = "archive".to_owned();
    assert!(matches!(
        verify_incident_bundle(&b, &f.root),
        Err(WormError::UnsupportedBundleKind { .. })
    ));
    Ok(())
}

#[test]
fn empty_window_seals_and_verifies() -> WormResult<()> {
    let key = seeded("node-key", 5);
    let mut store = KeyTrustStore::new(TrustRoot::from_signer(&key));
    store.admit_key(&key, key.trusted_key(0))?;
    let manifest = IncidentManifest::seal(
        IncidentScope {
            incident_id: "inc-0".to_owned(),
            node_id: "node-a".to_owned(),
            window_from_ms: 0,
            window_to_ms: 10,
            first_sequence: 0,
            anchor_hash: crate::GENESIS_PREV_HASH.to_owned(),
        },
        &[],
        &[],
        &key,
        20,
    )?;
    assert_eq!(manifest.merkle_root, None);
    let bundle = IncidentBundle {
        kind: INCIDENT_BUNDLE_KIND.to_owned(),
        manifest,
        trust_store: store,
        records: Vec::new(),
        snapshots: Vec::new(),
    };
    let report = verify_incident_bundle(&bundle, &TrustRoot::from_signer(&key))?;
    assert_eq!(report.verified_records, 0);
    Ok(())
}
