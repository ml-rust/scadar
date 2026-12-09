//! Signed WORM hash chain and tamper-detection check (`FAT-03`).

use scadar_worm::{
    Ed25519SoftwareSigner, HashChain, WormError, WormSigner, decode_hex, record_signature_message,
    verify_signature,
};

/// Fixed seed for the throwaway FAT signing key; FAT-03 exercises the chain, not key custody.
const FAT_SIGNER_SEED: [u8; 32] = [0x5a; 32];

/// Build a signed chain, verify it, then confirm each tamper class is rejected.
pub(super) fn run_fat_03_worm_chain_tamper() -> Result<String, String> {
    let signer = Ed25519SoftwareSigner::from_seed("fat-signer-01", FAT_SIGNER_SEED);
    let mut chain = HashChain::with_epoch(1);
    let events = [
        (1_000, "fat.start", r#"{"suite":"fat"}"#),
        (2_000, "ha.promote", r#"{"node":"fat-node-a","term":1}"#),
        (
            3_000,
            "alarm.ack",
            r#"{"tag_id":101,"operator":"op.amina"}"#,
        ),
    ];
    for (ts, event_type, payload) in events {
        chain
            .append(&signer, ts, event_type, payload)
            .map_err(|e| format!("WORM append failed: {e}"))?;
    }

    HashChain::verify_slice(chain.records())
        .map_err(|e| format!("intact WORM hash chain verification failed: {e}"))?;
    let public_key = signer.public_key();
    for rec in chain.records() {
        let msg = record_signature_message(&rec.record_hash).map_err(|e| e.to_string())?;
        let sig =
            decode_hex(&rec.signature, rec.sig_alg.signature_len()).map_err(|e| e.to_string())?;
        verify_signature(rec.sig_alg, &public_key, &msg, &sig)
            .map_err(|e| format!("record {} signature failed: {e}", rec.sequence))?;
    }

    // Tamper middle record payload and check HashMismatch detection.
    let mut tampered = chain.records().to_vec();
    {
        let middle = tampered
            .get_mut(1)
            .ok_or_else(|| "expected at least 2 WORM records for tamper check".to_owned())?;
        middle.payload = r#"{"node":"fat-node-a","term":999}"#.to_owned();
    }
    let hash_err = HashChain::verify_slice(&tampered);
    if !matches!(hash_err, Err(WormError::HashMismatch { sequence: 1, .. })) {
        return Err(format!(
            "expected WormError::HashMismatch at sequence 1, got {hash_err:?}"
        ));
    }

    // Recompute middle record hash and check BrokenLink on successor record 2.
    {
        let middle = tampered
            .get_mut(1)
            .ok_or_else(|| "expected at least 2 WORM records for link check".to_owned())?;
        middle.record_hash = middle.recompute_hash().map_err(|e| e.to_string())?;
    }
    let link_err = HashChain::verify_slice(&tampered);
    if !matches!(link_err, Err(WormError::BrokenLink { sequence: 2, .. })) {
        return Err(format!(
            "expected WormError::BrokenLink at sequence 2, got {link_err:?}"
        ));
    }

    // Slice past first record and check SequenceGap detection.
    let truncated = chain
        .records()
        .get(1..)
        .ok_or_else(|| "expected at least 1 WORM record for sequence gap check".to_owned())?;
    let gap_err = HashChain::verify_slice(truncated);
    if !matches!(
        gap_err,
        Err(WormError::SequenceGap {
            index: 0,
            expected: 0,
            found: 1,
        })
    ) {
        return Err(format!(
            "expected WormError::SequenceGap on deleted record, got {gap_err:?}"
        ));
    }

    let head = chain
        .head_hash()
        .ok_or_else(|| "missing WORM chain head hash".to_owned())?;
    Ok(format!(
        "verified {} signed WORM records and HashMismatch/BrokenLink/SequenceGap tamper rejection (head={head})",
        chain.len()
    ))
}
