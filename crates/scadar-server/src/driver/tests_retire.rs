//! A runner retired by a configuration reload answers its queued writes at once.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use scadar_core::{TagId, TagValue};

use super::tests::{TestResult, catalog, point, spec};
use super::*;
use crate::config::{DriverArea, DriverKind, PointDataKind};

/// Sim driver whose poll reports entry, then waits for the test to release it.
struct GatedDriver {
    inner: SimDriver,
    entered: SyncSender<()>,
    release: Receiver<()>,
}

impl FieldDriver for GatedDriver {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn plan(&self) -> &PollPlan {
        self.inner.plan()
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<PointReading>, DriverError> {
        let _ = self.entered.try_send(());
        let _ = self.release.recv_timeout(Duration::from_secs(5));
        self.inner.poll(now_ms)
    }

    fn write(&mut self, command: WriteCommand) -> Result<WriteAck, DriverError> {
        self.inner.write(command)
    }
}

fn command(request_id: u64) -> WriteCommand {
    WriteCommand {
        request_id,
        tag_id: TagId(2),
        value: TagValue::Int(7),
        fencing_term: Some(1),
    }
}

#[test]
fn retired_runner_answers_queued_writes_with_reconfigured() -> TestResult {
    let s = spec(
        DriverKind::Sim,
        "sim",
        vec![point("I", DriverArea::Holding, 0, PointDataKind::U16)],
    );
    let (entered_tx, entered) = sync_channel(1);
    let (release, release_rx) = sync_channel(1);
    let driver = GatedDriver {
        inner: SimDriver::new(&s, &catalog()?)?,
        entered: entered_tx,
        release: release_rx,
    };
    let (tx, rx) = sync_channel(16);
    let runner = DriverRunner::spawn(
        Box::new(driver),
        RunnerConfig {
            poll_ms: 100,
            watchdog_timeout_ms: 1_000,
            command_capacity: 4,
        },
        Arc::new(VirtualClock::new(0)),
        tx,
    )?;
    // Inside the first poll: commands sent now stay queued until the poll ends.
    entered.recv_timeout(Duration::from_secs(5))?;
    let commands = runner.commands();
    commands.send(command(11))?;
    commands.send(command(12))?;
    runner.retire();
    release.send(())?;
    runner.join()?;
    let refused: Vec<u64> = rx
        .try_iter()
        .filter_map(|e| match e {
            DriverEvent::WriteResult {
                request_id,
                result: Err(DriverError::Reconfigured),
                ..
            } => Some(request_id),
            _ => None,
        })
        .collect();
    assert_eq!(refused, vec![11, 12]);
    assert_eq!(DriverError::Reconfigured.to_string(), "driver reconfigured");
    Ok(())
}
