//! FAT-03 (audit export, offline verification, tamper detection) and FAT-07 (storage
//! outage, spill, and replay with an unbroken chain).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rusqlite::Connection;
use scadar_core::TagId;
use scadar_store::{HistorianStore, HistoryQuery, SqliteStore};
use scadar_worm::{
    ArchiveBundle, ArchiveManifest, Ed25519SoftwareSigner, HashChain, KeyTrustStore, SigAlg,
    TrustRoot, WormRecord, WormSigner, decode_hex, record_signature_message, verify_bundle,
    verify_signature,
};
use serde_json::Value;

use super::bench::NodeProc;
use super::checks_alarms::{next_sequence, tag_event};
use super::config::{HR_LEVEL, HR_TSS, TAG_LEVEL, TAG_TSS};
use super::node_api::{conditions, storage_u64};
use super::process::{
    Deadline, ensure_dir, now_ms, random_hex, run_with_input, wait_for, write_file,
};
use super::report::parse_seed_hex;
use super::sim_link::SimLink;

/// Longest `scadar-verify` run.
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);

/// Check every record signature against the node's audit key.
pub(crate) fn verify_record_signatures(
    records: &[WormRecord],
    signer: &dyn WormSigner,
) -> Result<(), String> {
    let key = signer.public_key();
    for r in records {
        let msg = record_signature_message(&r.record_hash).map_err(|e| e.to_string())?;
        let sig = decode_hex(&r.signature, r.sig_alg.signature_len()).map_err(|e| e.to_string())?;
        verify_signature(r.sig_alg, &key, &msg, &sig)
            .map_err(|e| format!("record {} signature: {e}", r.sequence))?;
    }
    Ok(())
}

/// Export the whole chain and check it starts at genesis, links, and is signed by `signer`.
fn export_verified(node: &NodeProc, signer: &dyn WormSigner) -> Result<Vec<WormRecord>, String> {
    let records = node.api.audit_all(&node.auditor, 0)?;
    if records.first().map(|r| r.sequence) != Some(0) {
        return Err("export does not start at sequence 0".to_owned());
    }
    HashChain::verify_slice(&records).map_err(|e| format!("chain: {e}"))?;
    verify_record_signatures(&records, signer)?;
    Ok(records)
}

/// Flip the low bit of one alphanumeric byte inside the `nth` record payload of a compact
/// bundle, keeping the JSON valid. Returns the tampered bytes and the offset.
pub(crate) fn flip_payload_byte(json: &[u8], nth: usize) -> Option<(Vec<u8>, usize)> {
    const KEY: &[u8] = b"\"payload\":\"";
    let start = json
        .windows(KEY.len())
        .enumerate()
        .filter(|(_, w)| *w == KEY)
        .map(|(i, _)| i.saturating_add(KEY.len()))
        .nth(nth)?;
    let mut escaped = false;
    for (offset, &b) in json.iter().enumerate().skip(start) {
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return None;
        } else if b.is_ascii_alphanumeric() {
            let mut out = json.to_vec();
            if let Some(slot) = out.get_mut(offset) {
                *slot ^= 0x01;
            }
            return Some((out, offset));
        }
    }
    None
}

fn read_and_verify(path: &Path, root: &TrustRoot) -> Result<usize, String> {
    let raw = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let bundle: ArchiveBundle =
        serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    verify_bundle(&bundle, root)
        .map(|r| r.verified_records)
        .map_err(|e| e.to_string())
}

/// Run the `scadar-verify` program; `Ok(true)` when it accepted the bundle.
fn run_verifier(verify: &Path, root_hex: &str, bundle: &Path, log: &Path) -> Result<bool, String> {
    let mut cmd = Command::new(verify);
    cmd.args(["--trust-root", root_hex]).arg(bundle);
    run_with_input(cmd, b"", log, VERIFY_TIMEOUT)
        .map(|s| s.success())
        .map_err(|e| e.to_string())
}

/// FAT-03: export the audit chain over `/api/audit`, seal it into an archive bundle under a
/// fresh trust root, verify it offline, then flip one byte and confirm verification fails.
pub(crate) fn fat_03_audit_export(
    node: &NodeProc,
    seed: [u8; 32],
    dir: &Path,
    verifier: Option<&Path>,
) -> Result<String, String> {
    let signer = Ed25519SoftwareSigner::from_seed(node.spec.kid(), seed);
    let records = export_verified(node, &signer)?;
    let count = records.len();
    let root = Ed25519SoftwareSigner::from_seed(
        "fat-trust-root",
        random_hex(32)
            .and_then(|hex| parse_seed_hex(&hex))
            .map_err(|e| e.to_string())?,
    );
    let mut store = KeyTrustStore::new(TrustRoot::from_signer(&root));
    store
        .admit_key(&root, signer.trusted_key(0))
        .map_err(|e| format!("admit audit key: {e}"))?;
    let manifest = ArchiveManifest::seal(format!("fat-{}", now_ms()), &records, &signer, now_ms())
        .map_err(|e| format!("seal manifest: {e}"))?;
    let bundle = ArchiveBundle {
        manifest,
        trust_store: store,
        records,
    };
    let json = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
    ensure_dir(dir).map_err(|e| e.to_string())?;
    let good = dir.join("audit-bundle.json");
    write_file(&good, &json).map_err(|e| e.to_string())?;
    let root_hex = root.public_key_hex();
    let pinned =
        TrustRoot::from_public_key_hex(SigAlg::Ed25519, &root_hex).map_err(|e| e.to_string())?;
    let verified =
        read_and_verify(&good, &pinned).map_err(|e| format!("intact bundle rejected: {e}"))?;
    let (tampered, offset) = flip_payload_byte(&json, count / 2)
        .or_else(|| (0..count).find_map(|i| flip_payload_byte(&json, i)))
        .ok_or("no payload byte to flip")?;
    let bad = dir.join("audit-bundle-tampered.json");
    write_file(&bad, &tampered).map_err(|e| e.to_string())?;
    let tamper_error = match read_and_verify(&bad, &pinned) {
        Ok(n) => return Err(format!("tampered bundle verified ({n} records)")),
        Err(e) => e,
    };
    let program = match verifier {
        Some(verify) => {
            let ok = run_verifier(verify, &root_hex, &good, &dir.join("verify-intact.log"))?;
            let tampered_ok =
                run_verifier(verify, &root_hex, &bad, &dir.join("verify-tampered.log"))?;
            if !ok || tampered_ok {
                return Err(format!(
                    "scadar-verify accepted intact={ok} tampered={tampered_ok}"
                ));
            }
            "; scadar-verify program: intact accepted, tampered refused"
        }
        None => "; scadar-verify program not found, library check only",
    };
    Ok(format!(
        "exported {count} records from sequence 0, hash links and signatures verified; bundle {} verified offline ({verified} records); byte {offset} flipped: {tamper_error}{program}",
        good.display()
    ))
}

/// Holds an SQLite write lock on the node's database, so every store write fails busy.
pub(crate) struct DbLock(Option<Connection>);

impl DbLock {
    pub(crate) fn acquire(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(10))
            .and_then(|()| conn.execute_batch("BEGIN IMMEDIATE"))
            .map_err(|e| format!("lock {}: {e}", path.display()))?;
        Ok(Self(Some(conn)))
    }

    pub(crate) fn release(&mut self) -> Result<(), String> {
        match self.0.take() {
            Some(conn) => conn
                .execute_batch("ROLLBACK")
                .map_err(|e| format!("unlock: {e}")),
            None => Ok(()),
        }
    }
}

impl Drop for DbLock {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

fn storage(node: &NodeProc) -> Result<Value, String> {
    node.api.health()
}

/// FAT-07: hold a write lock on the node's SQLite database from outside, so deliveries fail
/// while process and alarm changes keep coming; records spill to disk. After the lock is
/// released the spill drains and the stored chain is contiguous and signed.
pub(crate) fn fat_07_spill_replay(
    sim: &SimLink,
    node: &NodeProc,
    seed: [u8; 32],
    deadline: Deadline,
) -> Result<String, String> {
    let signer = Ed25519SoftwareSigner::from_seed(node.spec.kid(), seed);
    let before = storage(node)?;
    let failures0 = storage_u64(&before, "store_failures").unwrap_or(0);
    let from = next_sequence(node)?;
    let db = node.db_path();
    let mut lock = DbLock::acquire(&db)?;
    let locked_at = now_ms();
    let mut i = 0_u16;
    let mut peak = 0_u64;
    let outage = wait_for(
        deadline,
        Duration::from_millis(60),
        "spilled records and a failed store delivery",
        || {
            i = i.saturating_add(1);
            sim.step(HR_TSS, 200_u16.saturating_add((i % 50).saturating_mul(3)))?;
            match i {
                5 => sim.step(HR_LEVEL, 500)?,
                15 => sim.step(HR_LEVEL, 200)?,
                _ => {}
            }
            let detail = storage(node)?;
            let spill = storage_u64(&detail, "spill_items").unwrap_or(0);
            peak = peak.max(spill);
            let failures = storage_u64(&detail, "store_failures").unwrap_or(0);
            Ok((spill > 0 && failures > failures0 && i >= 20).then_some(detail))
        },
    );
    let held_to = next_sequence(node);
    let released_at = now_ms();
    let unlocked = lock.release();
    let outage = outage?;
    let held_to = held_to?;
    unlocked?;
    let degraded = conditions(&outage)
        .into_iter()
        .filter(|c| c.starts_with("SCADA_STORAGE"))
        .collect::<Vec<_>>();
    let failures = storage_u64(&outage, "store_failures").unwrap_or(0);
    wait_for(
        deadline,
        Duration::from_millis(200),
        "the spill and memory queue to drain",
        || {
            let d = storage(node)?;
            let drained = storage_u64(&d, "spill_items") == Some(0)
                && storage_u64(&d, "queue_critical") == Some(0)
                && d.get("storage")
                    .and_then(|s| s.get("store_ok"))
                    .and_then(Value::as_bool)
                    == Some(true);
            Ok(drained.then_some(()))
        },
    )?;
    let records = export_verified(node, &signer)?;
    let last = records.last().map_or(0, |r| r.sequence);
    if last.saturating_add(1) < held_to {
        return Err(format!(
            "stored chain ends at #{last}, records up to #{} were sealed during the outage",
            held_to.saturating_sub(1)
        ));
    }
    let tag = TAG_LEVEL.1;
    // The verified export is ascending by sequence, so the outage records are a suffix.
    let owned = records
        .get(records.partition_point(|r| r.sequence < from)..)
        .unwrap_or_default();
    let (Some(act), Some(clr)) = (
        tag_event(owned, "alarm.activate", tag),
        tag_event(owned, "alarm.clear", tag),
    ) else {
        return Err("alarm records raised during the outage are missing".to_owned());
    };
    let rows = SqliteStore::open(&db)
        .and_then(|s| {
            s.query_range(HistoryQuery {
                tag_id: TagId(TAG_TSS.0),
                start_ms: locked_at,
                end_ms: released_at,
                limit: None,
            })
        })
        .map_err(|e| format!("historian read: {e}"))?;
    if rows.is_empty() {
        return Err(format!(
            "no {} rows stored for the outage window",
            TAG_TSS.1
        ));
    }
    Ok(format!(
        "external SQLite write lock held {} ms: store_failures {failures0}->{failures}, spill peaked at {peak} items, conditions {degraded:?}; after release the spill drained, chain #0..#{last} is contiguous and signed, outage records alarm.activate #{} and alarm.clear #{} stored, {} {} rows from the outage window stored",
        released_at.saturating_sub(locked_at),
        act.sequence,
        clr.sequence,
        rows.len(),
        TAG_TSS.1
    ))
}

/// Directory for FAT-03 bundles inside the run directory.
pub(crate) fn bundle_dir(run_dir: &Path) -> PathBuf {
    run_dir.join("fat-03")
}
