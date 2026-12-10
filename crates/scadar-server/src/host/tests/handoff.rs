//! Swap runner hand-off on the engine thread: the outcome alone decides which runners
//! serve a driver, whether or not the HTTP caller still waits.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use scadar_core::{TagId, TagValue};

use super::support::{DRIVER, TempDir, TestResult, loaded};
use crate::engine::{EngineError, ReloadOutcome, ReloadSummary};
use crate::host::bridge::ReloadSlot;
use crate::host::reload_drivers::{SharedRunners, commands, lock_runners, spawn_drivers};
use crate::host::reload_handoff::SwapHandoff;
use scadar_drivers::{Clock, DriverEvent, SystemClock, WriteCommand};

type Commands = BTreeMap<String, SyncSender<WriteCommand>>;

/// Host runner list with one old runner, its command map, and a held swap whose new runner
/// replaces it; the caller has already given up.
struct Fixture {
    _dir: TempDir,
    _events: Receiver<DriverEvent>,
    shared: SharedRunners,
    commands: Commands,
    old_tx: SyncSender<WriteCommand>,
    new_tx: SyncSender<WriteCommand>,
    handoff: SwapHandoff,
}

fn fixture() -> Result<Fixture, Box<dyn Error>> {
    let dir = TempDir::new("handoff")?;
    let config = loaded(&dir, 1_000)?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let (events_tx, events) = sync_channel(4_096);
    let ids = BTreeSet::from([DRIVER.to_owned()]);
    let old = spawn_drivers(&ids, &config, &clock, &events_tx)?;
    let fresh = spawn_drivers(&ids, &config, &clock, &events_tx)?;
    let cmds = commands(&old);
    let old_tx = cmds.get(DRIVER).cloned().ok_or("no old sender")?;
    let new_tx = commands(&fresh)
        .get(DRIVER)
        .cloned()
        .ok_or("no new sender")?;
    let shared: SharedRunners = Arc::new(Mutex::new(old));
    let mut handoff = SwapHandoff::new(Arc::clone(&shared));
    let (reply, caller) = sync_channel(1);
    handoff.hold(
        7,
        ReloadSlot {
            reply,
            runners: fresh,
        },
    );
    // The caller gives up before the engine answers.
    drop(caller);
    Ok(Fixture {
        _dir: dir,
        _events: events,
        shared,
        commands: cmds,
        old_tx,
        new_tx,
        handoff,
    })
}

fn write(request_id: u64) -> WriteCommand {
    WriteCommand {
        request_id,
        tag_id: TagId(1),
        value: TagValue::Int(3),
        fencing_term: None,
    }
}

/// Reap until every stopping runner has ended.
fn reap_all(handoff: &mut SwapHandoff) -> TestResult {
    let start = Instant::now();
    while handoff.reap() > 0 {
        if start.elapsed() > Duration::from_secs(5) {
            return Err("stopping runners did not end".into());
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn gone(tx: &SyncSender<WriteCommand>) -> bool {
    matches!(tx.try_send(write(1)), Err(TrySendError::Disconnected(_)))
}

#[test]
fn held_swap_completes_after_the_caller_gave_up() -> TestResult {
    let mut f = fixture()?;
    f.handoff.finish(
        ReloadOutcome {
            correlation_id: 7,
            result: Ok(ReloadSummary::default()),
        },
        &mut f.commands,
    );
    reap_all(&mut f.handoff)?;
    // The old runner retired and its thread ended; the map and list hold the new one.
    assert!(gone(&f.old_tx));
    let routed = f.commands.get(DRIVER).ok_or("driver left the map")?;
    assert!(routed.try_send(write(2)).is_ok());
    assert!(!gone(&f.new_tx));
    let listed = lock_runners(&f.shared)
        .iter()
        .map(|r| r.commands().try_send(write(3)).is_ok())
        .collect::<Vec<_>>();
    assert_eq!(listed, vec![true]);
    f.handoff.close();
    assert!(gone(&f.new_tx));
    Ok(())
}

#[test]
fn refused_swap_stops_its_runners_after_the_caller_gave_up() -> TestResult {
    let mut f = fixture()?;
    f.handoff.finish(
        ReloadOutcome {
            correlation_id: 7,
            result: Err(EngineError::SwapExpired { deadline_ms: 0 }),
        },
        &mut f.commands,
    );
    reap_all(&mut f.handoff)?;
    assert!(gone(&f.new_tx));
    let routed = f.commands.get(DRIVER).ok_or("driver left the map")?;
    assert!(routed.try_send(write(2)).is_ok());
    assert!(!gone(&f.old_tx));
    assert_eq!(lock_runners(&f.shared).len(), 1);
    f.handoff.close();
    assert!(gone(&f.old_tx));
    Ok(())
}
