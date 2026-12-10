use std::fs;

use scadar_core::TagValue;
use scadar_store::SqliteStore;

use super::support::{LEVEL, TempDir, TestResult, loaded, options, rows, wait_for};
use crate::config::DriverArea;
use crate::host::Host;
use scadar_drivers::SimDriver;

/// Last register value of the scripted ramp.
const RAMP_TOP: u16 = 40;

#[test]
fn shutdown_stores_the_last_compressed_point_of_a_ramp() -> TestResult {
    let dir = TempDir::new("sdt-flush")?;
    let mut loaded = loaded(&dir, 64)?;
    // A band wider than the whole ramp and an interval longer than the run: SDT keeps the
    // first point and holds the newest one until it is flushed.
    loaded.config.storage.sdt_defaults.deviation = 1_000.0;
    loaded.config.storage.sdt_defaults.max_interval_ms = 600_000;
    let spec = loaded
        .config
        .drivers
        .first()
        .ok_or("no driver configured")?;
    let mut sim = SimDriver::new(spec, &loaded.catalog)?;
    for poll in 1..=u64::from(RAMP_TOP) {
        sim.script(poll, DriverArea::Holding, 0, u16::try_from(poll)?);
    }
    fs::create_dir_all(dir.0.join("data"))?;
    let host = Host::assemble(
        &loaded,
        options(&dir),
        SqliteStore::open(dir.db())?,
        SqliteStore::open(dir.db())?,
        vec![Box::new(sim)],
    )?;
    let cvt = host.cvt();
    wait_for(&host, "ramp reaches its top", |_| {
        cvt.read().is_ok_and(|m| {
            m.get(&LEVEL)
                .is_some_and(|s| s.value == TagValue::Float(f64::from(RAMP_TOP)))
        })
    })?;
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let flushed = report.storage.ok_or("storage did not stop")?.sdt_flushed;
    assert!(flushed >= 1, "no SDT tail flushed");
    let seen = cvt
        .read()
        .map_err(|_| "cvt lock poisoned")?
        .get(&LEVEL)
        .map(|s| s.value.clone())
        .ok_or("LEVEL never seen")?;
    let stored = rows(&dir.db(), LEVEL)?;
    let last = stored.last().ok_or("no LEVEL rows stored")?;
    assert_eq!(TagValue::Float(last.value), seen);
    assert!(
        stored.len() < usize::from(RAMP_TOP),
        "ramp was not compressed: {}",
        stored.len()
    );
    Ok(())
}
