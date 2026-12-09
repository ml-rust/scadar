use super::*;
use crate::signer::Ed25519SoftwareSigner;
use crate::test_support::{record, record_mut, seeded};
use crate::trust::KeyContinuityRecord;

struct Fixture {
    root: Ed25519SoftwareSigner,
    bundle: ArchiveBundle,
}

/// Two-record chain spanning a planned rotation from `tpm-a` to `tpm-b`, sealed by `tpm-b`.
fn fixture() -> WormResult<Fixture> {
    let root = seeded("root", 1);
    let key_a = seeded("tpm-a", 7);
    let key_b = seeded("tpm-b", 8);

    let mut trust_store = KeyTrustStore::new(TrustRoot::from_signer(&root));
    trust_store.admit_key(&root, key_a.trusted_key(1_000))?;

    let mut chain = HashChain::with_epoch(1);
    chain.append(&key_a, 1_500, "boot", "{}")?;
    let head = chain.head_hash().unwrap_or_default().to_owned();

    trust_store.rotate_key(
        &root,
        Some(&key_a),
        KeyContinuityRecord {
            old_kid: "tpm-a".to_owned(),
            new_kid: "tpm-b".to_owned(),
            new_sig_alg: SigAlg::Ed25519,
            new_public_key_hex: key_b.public_key_hex(),
            new_tpm_attestation_digest: Some("att-b".to_owned()),
            last_chain_head_hash: head,
            rotated_at_ms: 2_000,
            reason: "tpm-replacement".to_owned(),
            root_signature: String::new(),
            old_key_signature: None,
        },
    )?;

    chain.set_epoch(2)?;
    chain.append(&key_b, 2_500, "valve.open", r#"{"tag":7}"#)?;
    let manifest = ArchiveManifest::seal("seg-0001", chain.records(), &key_b, 3_000)?;
    Ok(Fixture {
        root,
        bundle: ArchiveBundle {
            manifest,
            trust_store,
            records: chain.records().to_vec(),
        },
    })
}

#[test]
fn verify_bundle_succeeds_across_rotation_with_retired_key_history() -> WormResult<()> {
    let f = fixture()?;
    let pinned = TrustRoot::from_signer(&f.root);
    let report = verify_bundle(&f.bundle, &pinned)?;
    assert_eq!(report.verified_records, 2);
    assert_eq!(report.epoch, 2);
    assert_eq!(f.bundle.manifest.schema_version, MANIFEST_SCHEMA_VERSION);
    Ok(())
}

#[test]
fn bundle_json_roundtrip_verifies() -> WormResult<()> {
    let f = fixture()?;
    let json =
        serde_json::to_string(&f.bundle).map_err(|e| WormError::Serialization(e.to_string()))?;
    let parsed: ArchiveBundle =
        serde_json::from_str(&json).map_err(|e| WormError::Serialization(e.to_string()))?;
    verify_bundle(&parsed, &TrustRoot::from_signer(&f.root))?;
    Ok(())
}

#[test]
fn tampered_manifest_fields_are_rejected() -> WormResult<()> {
    let f = fixture()?;
    let pinned = TrustRoot::from_signer(&f.root);

    let mut merkle = f.bundle.clone();
    merkle.manifest.merkle_root = "0".repeat(64);
    assert!(matches!(
        verify_bundle(&merkle, &pinned),
        Err(WormError::MerkleRootMismatch { .. })
    ));

    let mut archive_id = f.bundle.clone();
    archive_id.manifest.archive_id = "seg-9999".to_owned();
    assert!(matches!(
        verify_bundle(&archive_id, &pinned),
        Err(WormError::InvalidSignature { sequence: None, .. })
    ));

    let mut epoch = f.bundle.clone();
    epoch.manifest.epoch = 1;
    epoch.manifest.signature = String::new();
    assert!(verify_bundle(&epoch, &pinned).is_err());
    Ok(())
}

#[test]
fn tampered_payload_and_signature_are_rejected() -> WormResult<()> {
    let f = fixture()?;
    let pinned = TrustRoot::from_signer(&f.root);

    let mut payload = f.bundle.clone();
    record_mut(&mut payload.records, 1)?.payload = r#"{"tag":8}"#.to_owned();
    assert!(matches!(
        verify_bundle(&payload, &pinned),
        Err(WormError::HashMismatch { sequence: 1, .. })
    ));

    let mut sig = f.bundle.clone();
    let mut chars: Vec<char> = record(&sig.records, 0)?.signature.chars().collect();
    if let Some(c) = chars.first_mut() {
        *c = if *c == '0' { '1' } else { '0' };
    }
    record_mut(&mut sig.records, 0)?.signature = chars.into_iter().collect();
    assert!(matches!(
        verify_bundle(&sig, &pinned),
        Err(WormError::InvalidSignature {
            sequence: Some(0),
            ..
        })
    ));
    Ok(())
}

#[test]
fn record_signed_by_wrong_key_is_rejected() -> WormResult<()> {
    let f = fixture()?;
    let pinned = TrustRoot::from_signer(&f.root);
    let rogue = seeded("tpm-b", 9);

    let mut forged = f.bundle.clone();
    let msg = record_signature_message(&record(&forged.records, 1)?.record_hash)?;
    record_mut(&mut forged.records, 1)?.signature = encode_hex(&rogue.sign(&msg)?);
    assert!(matches!(
        verify_bundle(&forged, &pinned),
        Err(WormError::InvalidSignature {
            sequence: Some(1),
            ..
        })
    ));
    Ok(())
}

#[test]
fn untrusted_root_and_forged_trust_store_are_rejected() -> WormResult<()> {
    let f = fixture()?;
    let pinned = TrustRoot::from_signer(&f.root);

    // An attacker builds a fresh store under their own root, admits their own key under
    // the legitimate kid, rewrites the record signature, and reseals the manifest.
    let rogue_root = seeded("rogue-root", 42);
    assert!(matches!(
        verify_bundle(&f.bundle, &TrustRoot::from_signer(&rogue_root)),
        Err(WormError::UntrustedRoot)
    ));

    let rogue_key = seeded("tpm-a", 43);
    let mut rogue_store = KeyTrustStore::new(TrustRoot::from_signer(&rogue_root));
    rogue_store.admit_key(&rogue_root, rogue_key.trusted_key(1_000))?;
    let mut chain = HashChain::with_epoch(1);
    chain.append(&rogue_key, 1_500, "boot", r#"{"forged":true}"#)?;
    let manifest = ArchiveManifest::seal("seg-0001", chain.records(), &rogue_key, 3_000)?;
    let forged = ArchiveBundle {
        manifest,
        trust_store: rogue_store,
        records: chain.records().to_vec(),
    };
    assert!(matches!(
        verify_bundle(&forged, &pinned),
        Err(WormError::UntrustedRoot)
    ));
    Ok(())
}

#[test]
fn schema_v1_manifest_is_rejected() -> WormResult<()> {
    let f = fixture()?;
    let mut v1 = f.bundle.clone();
    v1.manifest.schema_version = 1;
    assert!(matches!(
        verify_bundle(&v1, &TrustRoot::from_signer(&f.root)),
        Err(WormError::UnsupportedSchema { found: 1 })
    ));
    Ok(())
}

#[test]
fn manifest_epoch_must_match_head_epoch() -> WormResult<()> {
    let f = fixture()?;
    let key_b = seeded("tpm-b", 8);
    let mut bundle = f.bundle.clone();
    bundle.manifest.epoch = 7;
    bundle.manifest.signature = encode_hex(&key_b.sign(&bundle.manifest.signing_bytes())?);
    assert!(matches!(
        verify_bundle(&bundle, &TrustRoot::from_signer(&f.root)),
        Err(WormError::ManifestEpochMismatch {
            expected: 2,
            found: 7
        })
    ));
    Ok(())
}

#[test]
fn seal_is_deterministic_for_fixed_seed() -> WormResult<()> {
    let a = fixture()?;
    let b = fixture()?;
    assert_eq!(a.bundle.manifest, b.bundle.manifest);
    assert_eq!(a.bundle.records, b.bundle.records);
    Ok(())
}
