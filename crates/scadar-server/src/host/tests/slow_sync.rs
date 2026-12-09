//! Engine pace while the store is down and every critical item goes through the spill.
//!
//! The spill syncs once per engine step, outside the queue lock, so the engine keeps its
//! tick even when each sync is slow. Run the binary with a sync-delaying `LD_PRELOAD` shim
//! to see it against a 40–80 ms sync disk; on a normal disk it guards the same pace.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::support::{TempDir, TestResult, loaded, options, sim_host_with, wait_for};

/// Engine period of this test; production ticks are 250 ms or longer.
const TICK_MS: u64 = 100;
/// Window the tick count is measured over.
const WINDOW: Duration = Duration::from_secs(3);

#[test]
fn engine_keeps_pace_while_spilling_to_a_slow_disk() -> TestResult {
    let dir = TempDir::new("slow-sync")?;
    let loaded = loaded(&dir, 4)?;
    let fail = Arc::new(AtomicBool::new(false));
    let mut opts = options(&dir);
    opts.tick_ms = Some(TICK_MS);
    let host = sim_host_with(&dir, &loaded, &fail, opts)?;
    fail.store(true, Ordering::Release);
    wait_for(&host, "spill in use", |h| h.storage.spill_items >= 1)?;

    let start = Instant::now();
    let before = host.health();
    thread::sleep(WINDOW);
    let after = host.health();
    let elapsed = u64::try_from(start.elapsed().as_millis())?;
    let ticks = after.ticks.saturating_sub(before.ticks);
    let nominal = elapsed / TICK_MS;
    assert!(
        ticks.saturating_mul(10) >= nominal.saturating_mul(6),
        "{ticks} ticks in {elapsed} ms, nominal {nominal}"
    );
    assert!(
        after.storage.spill_items > before.storage.spill_items,
        "{after:?}"
    );
    assert_eq!(after.storage.critical_rejected, 0, "{after:?}");

    fail.store(false, Ordering::Release);
    wait_for(&host, "spill drained", |h| h.storage.spill_items == 0)?;
    let stop = Instant::now();
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let storage = report.storage.as_ref().ok_or("storage did not stop")?;
    assert_eq!(storage.undelivered_spill, 0, "{storage:?}");
    assert!(
        stop.elapsed() < Duration::from_secs(5),
        "{:?}",
        stop.elapsed()
    );
    Ok(())
}
