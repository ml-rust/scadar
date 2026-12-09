use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use scadar_core::CriticalSpill;
use scadar_store::{FileSpill, IngestItem, SpillConfig};
use scadar_worm::{ChainHead, Ed25519SoftwareSigner};

use super::support::{
    KID, SEED, TempDir, TestResult, loaded, options, sim_host, stored_chain, wait_for,
};
use crate::engine::{SERVER_START, SERVER_STOP};
use crate::host::Host;

#[test]
fn restart_continues_chain_from_store() -> TestResult {
    let dir = TempDir::new("restart")?;
    let loaded = loaded(&dir, 64)?;
    let ok = Arc::new(AtomicBool::new(false));
    let first = sim_host(&dir, &loaded, &ok)?;
    wait_for(&first, "first run audit records", |h| {
        h.audit_next_sequence >= 2 && h.storage.queue_critical == 0
    })?;
    let report = first.shutdown();
    assert!(report.clean(), "{report:?}");
    let first_next = report
        .engine
        .ok_or("engine did not stop")?
        .audit_next_sequence;
    assert_eq!(u64::try_from(stored_chain(&dir.db())?.len())?, first_next);

    let second = sim_host(&dir, &loaded, &ok)?;
    assert!(second.health().audit_next_sequence >= first_next);
    let target = first_next.saturating_add(2);
    wait_for(&second, "second run audit records", |h| {
        h.audit_next_sequence >= target && h.storage.queue_critical == 0
    })?;
    let report = second.shutdown();
    assert!(report.clean(), "{report:?}");
    let next = report
        .engine
        .ok_or("engine did not stop")?
        .audit_next_sequence;
    assert_eq!(u64::try_from(stored_chain(&dir.db())?.len())?, next);
    Ok(())
}

#[test]
fn restart_recovers_head_from_spill() -> TestResult {
    let dir = TempDir::new("spill")?;
    let loaded = loaded(&dir, 64)?;
    fs::create_dir_all(dir.0.join("data"))?;
    {
        let mut spill = FileSpill::<IngestItem>::open(SpillConfig::new(dir.spill(), 1 << 20))?;
        let signer = Ed25519SoftwareSigner::from_seed(KID, SEED);
        let mut head = ChainHead::genesis(1);
        for ts in [1_000_i64, 1_001, 1_002] {
            let record = head.seal(&signer, ts, "test.spilled", "{}")?;
            spill.append(&IngestItem::Audit(record))?;
        }
    }
    let host = Host::build(loaded, options(&dir))?;
    assert!(host.health().audit_next_sequence >= 3);
    wait_for(&host, "spill replayed", |h| {
        h.storage.spill_items == 0 && h.storage.delivered_critical >= 3
    })?;
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let next = report
        .engine
        .ok_or("engine did not stop")?
        .audit_next_sequence;
    let chain = stored_chain(&dir.db())?;
    assert_eq!(u64::try_from(chain.len())?, next);
    assert!(chain.iter().take(3).all(|r| r.event_type == "test.spilled"));
    Ok(())
}

#[test]
fn store_down_through_shutdown_loses_nothing_and_keeps_order() -> TestResult {
    let dir = TempDir::new("down-at-stop")?;
    let loaded = loaded(&dir, 4)?;
    let fail = Arc::new(AtomicBool::new(false));
    let first = sim_host(&dir, &loaded, &fail)?;
    // Fail the store after startup recovery, and keep it down through shutdown.
    fail.store(true, Ordering::Release);
    wait_for(&first, "memory full and spill in use", |h| {
        h.storage.queue_critical >= 1 && h.storage.spill_items >= 1
    })?;
    let report = first.shutdown();
    assert!(!report.clean(), "{report:?}");
    let first_next = report
        .engine
        .ok_or("engine did not stop")?
        .audit_next_sequence;
    let storage = report.storage.ok_or("storage did not stop")?;
    assert!(storage.spilled_at_stop >= 1, "{storage:?}");
    assert_eq!(storage.undelivered_memory, 0);
    assert!(storage.undelivered_spill >= storage.spilled_at_stop);

    fail.store(false, Ordering::Release);
    let second = sim_host(&dir, &loaded, &fail)?;
    assert!(second.health().audit_next_sequence >= first_next);
    let target = first_next.saturating_add(2);
    wait_for(&second, "spill replayed after restart", |h| {
        h.audit_next_sequence >= target
            && h.storage.spill_items == 0
            && h.storage.queue_critical == 0
    })?;
    let report = second.shutdown();
    assert!(report.clean(), "{report:?}");
    let next = report
        .engine
        .ok_or("engine did not stop")?
        .audit_next_sequence;
    let chain = stored_chain(&dir.db())?;
    assert_eq!(u64::try_from(chain.len())?, next);
    let lifecycle: Vec<&str> = chain
        .iter()
        .map(|r| r.event_type.as_str())
        .filter(|t| *t == SERVER_START || *t == SERVER_STOP)
        .collect();
    assert_eq!(
        lifecycle,
        vec![SERVER_START, SERVER_STOP, SERVER_START, SERVER_STOP]
    );
    assert_eq!(
        chain.first().map(|r| r.event_type.as_str()),
        Some(SERVER_START)
    );
    assert_eq!(
        chain.last().map(|r| r.event_type.as_str()),
        Some(SERVER_STOP)
    );
    let first_stop = chain
        .iter()
        .position(|r| r.event_type == SERVER_STOP)
        .ok_or("no stop record")?;
    assert_eq!(u64::try_from(first_stop)?.saturating_add(1), first_next);
    Ok(())
}
