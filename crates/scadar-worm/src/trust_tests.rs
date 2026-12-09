use super::*;
use crate::signer::{Ed25519SoftwareSigner, SigAlg};
use crate::test_support::seeded;

fn root() -> Ed25519SoftwareSigner {
    seeded("root", 1)
}

fn store_with(
    root: &Ed25519SoftwareSigner,
    key: &Ed25519SoftwareSigner,
) -> WormResult<KeyTrustStore> {
    let mut store = KeyTrustStore::new(TrustRoot::from_signer(root));
    store.admit_key(root, key.trusted_key(1_000))?;
    Ok(store)
}

fn continuity(old_kid: &str, new: &Ed25519SoftwareSigner, at: i64) -> KeyContinuityRecord {
    KeyContinuityRecord {
        old_kid: old_kid.to_owned(),
        new_kid: new.kid().to_owned(),
        new_sig_alg: SigAlg::Ed25519,
        new_public_key_hex: new.public_key_hex(),
        new_tpm_attestation_digest: Some("ek-new-02".to_owned()),
        last_chain_head_hash: "0".repeat(64),
        rotated_at_ms: at,
        reason: "tpm-module-replacement".to_owned(),
        root_signature: String::new(),
        old_key_signature: None,
    }
}

#[test]
fn rotation_preserves_historical_validity_and_signatures() -> WormResult<()> {
    let root = root();
    let old = seeded("tpm-slot-0", 7);
    let new = seeded("tpm-slot-1", 8);
    let mut store = store_with(&root, &old)?;
    store.rotate_key(&root, Some(&old), continuity("tpm-slot-0", &new, 5_000))?;

    let sig = encode_hex(&old.sign(b"historic")?);
    store.verify_signature_at("tpm-slot-0", 4_500, b"historic", &sig)?;
    assert!(matches!(
        store.verify_signature_at("tpm-slot-0", 5_001, b"historic", &sig),
        Err(WormError::KeyNotValidAtTimestamp { .. })
    ));
    assert!(matches!(
        store.verify_signer_at("tpm-slot-1", 4_999),
        Err(WormError::KeyNotValidAtTimestamp { .. })
    ));
    let new_sig = encode_hex(&new.sign(b"later")?);
    store.verify_signature_at("tpm-slot-1", 9_000, b"later", &new_sig)?;
    assert_eq!(store.continuity_log().len(), 1);
    assert_eq!(
        store.get("tpm-slot-0").map(|k| k.status),
        Some(KeyStatus::Retired)
    );
    Ok(())
}

#[test]
fn continuity_without_root_signature_is_rejected() -> WormResult<()> {
    let root = root();
    let old = seeded("tpm-slot-0", 7);
    let new = seeded("tpm-slot-1", 8);
    let mut store = store_with(&root, &old)?;
    let unsigned = continuity("tpm-slot-0", &new, 5_000);
    assert!(matches!(
        store.apply_continuity(unsigned.clone()),
        Err(WormError::InvalidContinuityRecord { .. })
    ));

    // Signed only by the outgoing key (not the root): still rejected.
    let fp = store
        .get("tpm-slot-0")
        .map(|k| k.public_key_fingerprint.clone())
        .unwrap_or_default();
    let mut old_only = unsigned;
    let msg = old_only.signing_bytes(&fp)?;
    old_only.old_key_signature = Some(encode_hex(&old.sign(&msg)?));
    old_only.root_signature = encode_hex(&old.sign(&msg)?);
    assert!(matches!(
        store.apply_continuity(old_only),
        Err(WormError::InvalidContinuityRecord { .. })
    ));
    assert!(store.get("tpm-slot-1").is_none());
    Ok(())
}

#[test]
fn continuity_with_bad_old_key_signature_is_rejected() -> WormResult<()> {
    let root = root();
    let old = seeded("tpm-slot-0", 7);
    let new = seeded("tpm-slot-1", 8);
    let mut store = store_with(&root, &old)?;
    // `new` impersonates the outgoing key's co-signature.
    let result = store.rotate_key(&root, Some(&new), continuity("tpm-slot-0", &new, 5_000));
    assert!(matches!(
        result,
        Err(WormError::InvalidContinuityRecord { .. })
    ));
    Ok(())
}

#[test]
fn fingerprint_mismatch_is_rejected() -> WormResult<()> {
    let root = root();
    let key = seeded("k1", 7);
    let mut store = KeyTrustStore::new(TrustRoot::from_signer(&root));
    let mut entry = key.trusted_key(1_000);
    entry.public_key_fingerprint = format!("sha256:{}", "ab".repeat(32));
    assert!(matches!(
        store.admit_key(&root, entry),
        Err(WormError::FingerprintMismatch { .. })
    ));
    Ok(())
}

#[test]
fn admission_signed_by_other_root_is_rejected() -> WormResult<()> {
    let root = root();
    let rogue = seeded("rogue", 9);
    let key = seeded("k1", 7);
    let mut store = KeyTrustStore::new(TrustRoot::from_signer(&root));
    assert!(matches!(
        store.admit_key(&rogue, key.trusted_key(1_000)),
        Err(WormError::InvalidSignature { .. })
    ));
    Ok(())
}

#[test]
fn revoked_key_fails_verification() -> WormResult<()> {
    let root = root();
    let key = seeded("k1", 7);
    let mut store = store_with(&root, &key)?;
    let sig = encode_hex(&key.sign(b"m")?);
    store.verify_signature_at("k1", 2_000, b"m", &sig)?;
    store.revoke_key(&root, "k1", 3_000, "key-compromise")?;
    assert!(matches!(
        store.verify_signature_at("k1", 2_000, b"m", &sig),
        Err(WormError::KeyNotValidAtTimestamp { .. })
    ));
    Ok(())
}

#[test]
fn serialized_store_replays_and_rejects_tampered_status() -> WormResult<()> {
    let root = root();
    let key = seeded("k1", 7);
    let mut store = store_with(&root, &key)?;
    store.revoke_key(&root, "k1", 3_000, "key-compromise")?;

    let json =
        serde_json::to_string(&store).map_err(|e| WormError::Serialization(e.to_string()))?;
    let restored: KeyTrustStore =
        serde_json::from_str(&json).map_err(|e| WormError::Serialization(e.to_string()))?;
    assert_eq!(restored, store);
    assert_eq!(
        restored.get("k1").map(|k| k.status),
        Some(KeyStatus::Revoked)
    );

    // Dropping the revocation's signature makes the whole store unloadable.
    let forged = json.replace(
        &store
            .revocations()
            .first()
            .ok_or(WormError::EmptyRecordSet)?
            .root_signature,
        &"00".repeat(64),
    );
    assert!(serde_json::from_str::<KeyTrustStore>(&forged).is_err());
    Ok(())
}
