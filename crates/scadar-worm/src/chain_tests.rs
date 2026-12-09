use super::*;
use crate::hex::decode_hex;
use crate::signer::{Ed25519SoftwareSigner, verify_signature};
use crate::test_support::{record, record_mut, seeded};

fn signer() -> Ed25519SoftwareSigner {
    seeded("tpm-k1", 7)
}

#[test]
fn hash_chain_validates_and_detects_payload_tamper() -> WormResult<()> {
    let k = signer();
    let mut chain = HashChain::with_epoch(1);
    chain.append(&k, 1_000, "system.start", r#"{"node":"rtu-01"}"#)?;
    chain.append(&k, 2_000, "setpoint.write", r#"{"tag":101,"val":42.5}"#)?;
    chain.append(&k, 3_000, "alarm.ack", r#"{"tag":101,"op":"alice"}"#)?;

    HashChain::verify_slice(chain.records())?;

    let mut tampered = chain.records().to_vec();
    record_mut(&mut tampered, 1)?.payload = r#"{"tag":101,"val":99.9}"#.to_owned();
    assert!(matches!(
        HashChain::verify_slice(&tampered),
        Err(WormError::HashMismatch { sequence: 1, .. })
    ));

    let recomputed = record(&tampered, 1)?.recompute_hash()?;
    record_mut(&mut tampered, 1)?.record_hash = recomputed;
    assert!(matches!(
        HashChain::verify_slice(&tampered),
        Err(WormError::BrokenLink { sequence: 2, .. })
    ));
    Ok(())
}

#[test]
fn hash_chain_detects_deleted_record() -> WormResult<()> {
    let k = signer();
    let mut chain = HashChain::new();
    chain.append(&k, 1_000, "a", "{}")?;
    chain.append(&k, 2_000, "b", "{}")?;
    let mut truncated = chain.records().to_vec();
    truncated.remove(0);

    assert!(matches!(
        HashChain::verify_slice(&truncated),
        Err(WormError::SequenceGap {
            index: 0,
            expected: 0,
            found: 1
        })
    ));
    Ok(())
}

#[test]
fn record_signature_verifies_and_is_deterministic() -> WormResult<()> {
    let k = signer();
    let mut a = HashChain::with_epoch(3);
    let mut b = HashChain::with_epoch(3);
    let ra = a.append(&k, 1_000, "boot", "{}")?.clone();
    let rb = b.append(&k, 1_000, "boot", "{}")?.clone();
    assert_eq!(ra, rb);
    assert_eq!(ra.epoch, 3);
    assert_eq!(ra.sig_alg, SigAlg::Ed25519);

    let msg = record_signature_message(&ra.record_hash)?;
    let sig = decode_hex(&ra.signature, 64)?;
    verify_signature(SigAlg::Ed25519, &k.public_key(), &msg, &sig)?;
    Ok(())
}

#[test]
fn set_epoch_rejects_regression_and_epoch_is_hashed() -> WormResult<()> {
    let k = signer();
    let mut chain = HashChain::with_epoch(5);
    chain.append(&k, 1_000, "boot", "{}")?;
    assert!(matches!(
        chain.set_epoch(4),
        Err(WormError::EpochRegression {
            sequence: 1,
            previous: 5,
            found: 4
        })
    ));
    chain.set_epoch(6)?;
    chain.append(&k, 2_000, "failover", "{}")?;
    assert_eq!(record(chain.records(), 1)?.epoch, 6);

    let mut tampered = chain.records().to_vec();
    record_mut(&mut tampered, 1)?.epoch = 7;
    assert!(matches!(
        HashChain::verify_slice(&tampered),
        Err(WormError::HashMismatch { sequence: 1, .. })
    ));
    Ok(())
}

#[test]
fn verify_slice_rejects_epoch_regression() -> WormResult<()> {
    let k = signer();
    let mut chain = HashChain::with_epoch(5);
    chain.append(&k, 1_000, "boot", "{}")?;
    let first = record(chain.records(), 0)?.clone();

    let record_hash = compute_record_hash(4, 1, 2_000, "tpm-k1", "late", "{}", &first.record_hash)?;
    let signature = encode_hex(&k.sign(&record_signature_message(&record_hash)?)?);
    let stale = WormRecord {
        sequence: 1,
        epoch: 4,
        timestamp_ms: 2_000,
        signer_kid: "tpm-k1".to_owned(),
        event_type: "late".to_owned(),
        payload: "{}".to_owned(),
        prev_hash: first.record_hash.clone(),
        record_hash,
        sig_alg: SigAlg::Ed25519,
        signature,
    };
    assert!(matches!(
        HashChain::verify_slice(&[first, stale]),
        Err(WormError::EpochRegression {
            sequence: 1,
            previous: 5,
            found: 4
        })
    ));
    Ok(())
}

#[test]
fn from_records_restores_epoch() -> WormResult<()> {
    let k = signer();
    let mut chain = HashChain::with_epoch(9);
    chain.append(&k, 1_000, "boot", "{}")?;
    let restored = HashChain::from_records(chain.records().to_vec())?;
    assert_eq!(restored.epoch(), 9);
    Ok(())
}
