//! Driver runner restart for a configuration reload: new runners start beside the old
//! ones, and the engine thread retires the old ones only after it has switched to the new
//! ones.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::reload_error::ReloadError;
use crate::config::LoadedConfig;
use scadar_drivers::{Clock, DriverEvent, DriverRunner, RunnerConfig, WriteCommand, build_driver};

/// Driver runners of a host, shared by its main thread and the reload path.
pub(super) type SharedRunners = Arc<Mutex<Vec<DriverRunner>>>;

/// Lock the runner list; a poisoned lock still yields the list.
pub(super) fn lock_runners(runners: &SharedRunners) -> MutexGuard<'_, Vec<DriverRunner>> {
    runners.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Build and start one runner per id in `ids` from `loaded`; on any failure the runners
/// already started are stopped and nothing is returned.
pub(super) fn spawn_drivers(
    ids: &BTreeSet<String>,
    loaded: &LoadedConfig,
    clock: &Arc<dyn Clock>,
    events: &SyncSender<DriverEvent>,
) -> Result<Vec<DriverRunner>, ReloadError> {
    let mut started = Vec::new();
    for id in ids {
        let result = loaded
            .config
            .drivers
            .iter()
            .find(|s| &s.id == id)
            .ok_or_else(|| "not in the new configuration".to_owned())
            .and_then(|spec| {
                let driver = build_driver(spec, &loaded.catalog).map_err(|e| e.to_string())?;
                DriverRunner::spawn(
                    driver,
                    RunnerConfig::from_spec(spec),
                    Arc::clone(clock),
                    events.clone(),
                )
                .map_err(|e| e.to_string())
            });
        match result {
            Ok(runner) => started.push(runner),
            Err(reason) => {
                stop_all(started);
                return Err(ReloadError::Driver {
                    id: id.clone(),
                    reason,
                });
            }
        }
    }
    Ok(started)
}

/// Write command senders of `runners`, by driver id.
pub(super) fn commands(runners: &[DriverRunner]) -> BTreeMap<String, SyncSender<WriteCommand>> {
    runners
        .iter()
        .map(|r| (r.driver_id().to_owned(), r.commands()))
        .collect()
}

/// Put `fresh` in place of the runners with the same ids; returns the replaced ones.
pub(super) fn replace(shared: &SharedRunners, fresh: Vec<DriverRunner>) -> Vec<DriverRunner> {
    let ids: BTreeSet<String> = fresh.iter().map(|r| r.driver_id().to_owned()).collect();
    let mut list = lock_runners(shared);
    let (old, kept): (Vec<_>, Vec<_>) = list.drain(..).partition(|r| ids.contains(r.driver_id()));
    *list = kept;
    list.extend(fresh);
    old
}

/// Stop every runner, then wait for each.
pub(super) fn stop_all(runners: Vec<DriverRunner>) {
    for r in &runners {
        r.stop();
    }
    for r in runners {
        // A runner that ended abnormally has stopped all the same.
        let _ = r.join();
    }
}
