//! Fixtures for host tests: a temp directory with a sim-driver config, and a store wrapper
//! with switchable failures.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use scadar_store::{
    AuditStore, HistorianSample, HistorianStore, HistoryQuery, SqliteStore, StoreError, StoreResult,
};
use scadar_worm::{GENESIS_PREV_HASH, WormRecord};

use crate::config::{LoadedConfig, load};
use crate::driver::{SimDriver, SystemClock};
use crate::host::{HealthReport, Host, HostOptions};

pub(super) type TestResult = Result<(), Box<dyn Error>>;

/// Seed shared by every host test, so records sealed in a fixture verify alike.
pub(super) const SEED: [u8; 32] = [7; 32];
pub(super) const KID: &str = "k";
pub(super) const LEVEL: u32 = 1;
pub(super) const FLOW: u32 = 2;
pub(super) const DRIVER: &str = "sim-1";

const CATALOG: &str = "\
schema_version: 1
tags:
  - { id: 1, name: LEVEL, data_type: float }
  - { id: 2, name: FLOW, data_type: float, class: compliance }
";

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Unique directory under the system temp dir, removed on drop.
pub(super) struct TempDir(pub(super) PathBuf);

impl TempDir {
    pub(super) fn new(name: &str) -> Result<Self, Box<dyn Error>> {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("scadar-host-{}-{name}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    pub(super) fn db(&self) -> PathBuf {
        self.0.join("data/historian.db")
    }

    pub(super) fn spill(&self) -> PathBuf {
        self.0.join("data/critical.spill")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn write_seed(path: &Path) -> Result<(), Box<dyn Error>> {
    fs::write(path, "07".repeat(32))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Write the catalog, seed, and config into `dir` and load them. FLOW reads 0 against a
/// low limit of 1, so every fresh engine raises (and seals) one alarm.
///
/// FLOW is a compliance tag, so every poll queues one critical item, and while the spill
/// holds items each costs an fsync; a 50 ms poll keeps that within slow CI disks.
pub(super) fn loaded(
    dir: &TempDir,
    memory_capacity: usize,
) -> Result<LoadedConfig, Box<dyn Error>> {
    let seed = dir.0.join("seed.hex");
    write_seed(&seed)?;
    fs::write(dir.0.join("catalog.yaml"), CATALOG)?;
    let config = format!(
        "\
schema_version: 1
node: {{ id: node-a, site: s }}
http: {{ bind: '127.0.0.1:8080', max_clients: 4, tick_ms: 250 }}
catalog: catalog.yaml
alarms:
  - {{ tag: FLOW, lo: 1.0, deadband: 0.1, priority: high }}
drivers:
  - id: {DRIVER}
    kind: sim
    endpoint: x
    unit_id: 1
    poll_ms: 50
    timeout_ms: 100
    watchdog_timeout_ms: 1000
    points:
      - {{ tag: LEVEL, area: holding, address: 0, data: u16 }}
      - {{ tag: FLOW, area: holding, address: 1, data: u16 }}
storage:
  db_path: data/historian.db
  spill: {{ path: data/critical.spill, max_bytes: 1048576, sync: every_append }}
  memory_capacity: {memory_capacity}
  sdt_defaults: {{ deviation: 0.0, max_interval_ms: 1000 }}
audit:
  signer: {{ kid: {KID}, seed: 'file:{}' }}
auth: {{ store_path: users }}
",
        seed.display()
    );
    let path = dir.0.join("scadar.yaml");
    fs::write(&path, config)?;
    Ok(load(&path)?)
}

/// System clock, 20 ms engine tick, 20 s shutdown phases, paths relative to `dir`, no HTTP.
///
/// The shutdown bound is generous: with a non-empty spill every critical item costs the
/// engine one fsync, so on slow CI disks the final step can take seconds.
pub(super) fn options(dir: &TempDir) -> HostOptions {
    let mut options = HostOptions::new(Arc::new(SystemClock));
    options.base_dir = Some(dir.0.clone());
    options.tick_ms = Some(20);
    options.shutdown_timeout_ms = 20_000;
    options.serve_http = false;
    options
}

/// Poll host health until `pred` holds; fails after 20 s, so slow-fsync CI disks get time.
pub(super) fn wait_for(
    host: &Host,
    what: &str,
    pred: impl Fn(&HealthReport) -> bool,
) -> Result<HealthReport, Box<dyn Error>> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(20))
        .ok_or("deadline overflow")?;
    loop {
        let report = host.health();
        if pred(&report) {
            return Ok(report);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}: {report:?}").into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Every stored audit record, checked to form one chain from genesis with no gap.
pub(super) fn stored_chain(db: &Path) -> Result<Vec<WormRecord>, Box<dyn Error>> {
    let records = SqliteStore::open(db)?.load_all_audit()?;
    let mut prev = GENESIS_PREV_HASH.to_owned();
    for (expected, record) in (0_u64..).zip(&records) {
        if record.sequence != expected {
            return Err(format!("sequence {} where {expected} expected", record.sequence).into());
        }
        if record.prev_hash != prev {
            return Err(format!("record {expected} does not link to its predecessor").into());
        }
        prev.clone_from(&record.record_hash);
    }
    Ok(records)
}

/// Stored historian rows of `tag`.
pub(super) fn rows(db: &Path, tag: u32) -> Result<Vec<HistorianSample>, Box<dyn Error>> {
    Ok(SqliteStore::open(db)?.query_range(HistoryQuery {
        tag_id: scadar_core::TagId(tag),
        start_ms: 0,
        end_ms: i64::MAX,
        limit: None,
    })?)
}

/// SQLite store whose writes and reads fail while `fail` is set.
pub(super) struct FlakyStore {
    pub(super) inner: SqliteStore,
    pub(super) fail: Arc<AtomicBool>,
}

impl FlakyStore {
    fn check(&self) -> StoreResult<()> {
        if self.fail.load(Ordering::Acquire) {
            return Err(StoreError::Serialization(
                "injected store failure".to_owned(),
            ));
        }
        Ok(())
    }
}

impl HistorianStore for FlakyStore {
    fn write_samples(&mut self, samples: &[HistorianSample]) -> StoreResult<usize> {
        self.check()?;
        self.inner.write_samples(samples)
    }

    fn query_range(&self, query: HistoryQuery) -> StoreResult<Vec<HistorianSample>> {
        self.check()?;
        self.inner.query_range(query)
    }
}

impl AuditStore for FlakyStore {
    fn append_audit(&mut self, record: &WormRecord) -> StoreResult<()> {
        self.check()?;
        self.inner.append_audit(record)
    }

    fn load_all_audit(&self) -> StoreResult<Vec<WormRecord>> {
        self.check()?;
        self.inner.load_all_audit()
    }

    fn latest_audit(&self) -> StoreResult<Option<WormRecord>> {
        self.check()?;
        self.inner.latest_audit()
    }

    fn audit_by_sequence(&self, sequence: u64) -> StoreResult<Option<WormRecord>> {
        self.check()?;
        self.inner.audit_by_sequence(sequence)
    }
}

/// Host over [`FlakyStore`]s with a sim driver whose polls 2..=4 fail, so every run seals
/// a `comm.lost` and a `comm.restored` record.
pub(super) fn sim_host(
    dir: &TempDir,
    loaded: &LoadedConfig,
    fail: &Arc<AtomicBool>,
) -> Result<Host, Box<dyn Error>> {
    sim_host_with(dir, loaded, fail, options(dir))
}

/// [`sim_host`] with caller-chosen options.
pub(super) fn sim_host_with(
    dir: &TempDir,
    loaded: &LoadedConfig,
    fail: &Arc<AtomicBool>,
    options: HostOptions,
) -> Result<Host, Box<dyn Error>> {
    let spec = loaded
        .config
        .drivers
        .first()
        .ok_or("no driver configured")?;
    let mut sim = SimDriver::new(spec, &loaded.catalog)?;
    sim.script_fault(2, 3);
    fs::create_dir_all(dir.0.join("data"))?;
    let store = || -> Result<FlakyStore, Box<dyn Error>> {
        Ok(FlakyStore {
            inner: SqliteStore::open(dir.db())?,
            fail: Arc::clone(fail),
        })
    };
    Ok(Host::assemble(
        loaded,
        options,
        store()?,
        store()?,
        vec![Box::new(sim)],
    )?)
}
