use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::support::{
    DRIVER, FLOW, LEVEL, TempDir, TestResult, loaded, options, rows, sim_host, stored_chain,
    wait_for,
};
use crate::engine::{SERVER_START, SERVER_STOP};
use crate::host::{CommState, Host};

#[test]
fn readings_reach_cvt_and_storage_and_shutdown_drains() -> TestResult {
    let dir = TempDir::new("flow")?;
    let host = Host::build(loaded(&dir, 64)?, options(&dir))?;
    let health = wait_for(&host, "ready with stored samples", |h| {
        h.ready && h.ticks >= 3 && h.storage.delivered_critical >= 1
    })?;
    let driver = health.drivers.first().ok_or("no driver health")?;
    assert_eq!(driver.id, DRIVER);
    assert_eq!(driver.comm, CommState::Up);
    {
        let cvt = host.cvt();
        let map = cvt.read().map_err(|_| "cvt lock poisoned")?;
        assert!(map.contains_key(&LEVEL) && map.contains_key(&FLOW));
    }
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let engine = report.engine.ok_or("engine did not stop")?;
    let storage = report.storage.ok_or("storage did not stop")?;
    assert_eq!(storage.undelivered_spill, 0);
    let chain = stored_chain(&dir.db())?;
    assert_eq!(u64::try_from(chain.len())?, engine.audit_next_sequence);
    assert_eq!(
        chain.first().map(|r| r.event_type.as_str()),
        Some(SERVER_START)
    );
    assert_eq!(
        chain.last().map(|r| r.event_type.as_str()),
        Some(SERVER_STOP)
    );
    assert!(!rows(&dir.db(), FLOW)?.is_empty());
    assert!(!rows(&dir.db(), LEVEL)?.is_empty());
    Ok(())
}

#[test]
fn comm_loss_is_audited_in_one_chain() -> TestResult {
    let dir = TempDir::new("comm")?;
    let loaded = loaded(&dir, 64)?;
    let host = sim_host(&dir, &loaded, &Arc::new(AtomicBool::new(false)))?;
    // Wait for the stored chain itself: drivers report Up before the scripted loss too.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let stored = stored_chain(&dir.db()).unwrap_or_default();
        if stored.iter().any(|r| r.event_type == "comm.restored") {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("comm.restored not stored: {:?}", host.health()).into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    // FLOW is critical and changes every poll, so the queue is rarely empty while running;
    // shutdown drains it, and the stored chain must then hold every sealed record.
    wait_for(&host, "comm restored", |h| {
        h.drivers.iter().all(|d| d.comm == CommState::Up)
    })?;
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let storage = report.storage.as_ref().ok_or("storage did not stop")?;
    assert_eq!(storage.undelivered_spill, 0, "{storage:?}");
    let next = report
        .engine
        .ok_or("engine did not stop")?
        .audit_next_sequence;
    let chain = stored_chain(&dir.db())?;
    assert_eq!(u64::try_from(chain.len())?, next);
    assert!(chain.iter().any(|r| r.event_type == "comm.lost"));
    assert!(chain.iter().any(|r| r.event_type == "comm.restored"));
    Ok(())
}

#[test]
fn storage_failure_does_not_stall_engine() -> TestResult {
    let dir = TempDir::new("flaky")?;
    let loaded = loaded(&dir, 64)?;
    let fail = Arc::new(AtomicBool::new(false));
    let host = sim_host(&dir, &loaded, &fail)?;
    fail.store(true, Ordering::Release);
    let start = host.health().ticks;
    let failing = wait_for(&host, "ticks and a held backlog while storage fails", |h| {
        h.ticks >= start.saturating_add(10)
            && h.storage.store_failures > 0
            && !h.storage.store_ok
            && h.storage
                .queue_critical
                .saturating_add(h.storage.spill_items)
                > 0
    })?;
    let held = failing
        .storage
        .queue_critical
        .saturating_add(failing.storage.spill_items);
    let target = failing
        .storage
        .delivered_critical
        .saturating_add(u64::try_from(held)?);
    fail.store(false, Ordering::Release);
    // New critical items keep arriving every poll, so wait for the held backlog to be
    // delivered (FIFO) rather than for an empty queue; shutdown then drains the rest.
    wait_for(&host, "held backlog delivered after recovery", |h| {
        h.storage.store_ok && h.storage.delivered_critical >= target
    })?;
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let storage = report.storage.as_ref().ok_or("storage did not stop")?;
    assert_eq!(storage.undelivered_spill, 0, "{storage:?}");
    let next = report
        .engine
        .ok_or("engine did not stop")?
        .audit_next_sequence;
    assert_eq!(u64::try_from(stored_chain(&dir.db())?.len())?, next);
    Ok(())
}
