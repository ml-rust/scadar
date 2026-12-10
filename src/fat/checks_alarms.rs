//! FAT-02 (alarm raise, acknowledge, clear) and FAT-06 (communications loss and recovery),
//! plus the audit polling both use.

use std::time::{Duration, Instant};

use scadar_core::Quality;
use scadar_worm::WormRecord;
use serde_json::{Value, json};

use super::bench::NodeProc;
use super::checks_control::wait_role;
use super::config::{DRIVERS, HR_LEVEL, LEVEL_HI, OPERATOR, TAG_LEVEL};
use super::node_api::{conditions, payload_field};
use super::process::{Deadline, elapsed_ms, wait_for};
use super::sim_link::SimLink;

/// Condition code raised for a lost driver.
const COMM_LOSS: &str = "SCADA_COMM_LOSS";

/// Sequence the next sealed audit record of `node` will get.
pub(crate) fn next_sequence(node: &NodeProc) -> Result<u64, String> {
    node.api
        .health()?
        .get("audit_next_sequence")
        .and_then(Value::as_u64)
        .ok_or_else(|| "health has no audit_next_sequence".to_owned())
}

/// Poll the audit export from `from` until `find` accepts the stored records.
pub(crate) fn wait_audit<T>(
    node: &NodeProc,
    from: u64,
    deadline: Deadline,
    what: &str,
    find: impl Fn(&[WormRecord]) -> Option<T>,
) -> Result<T, String> {
    wait_for(deadline, Duration::from_millis(250), what, || {
        Ok(find(&node.api.audit_all(&node.auditor, from)?))
    })
}

/// First record of `event_type` whose payload `tag` is `tag`.
pub(crate) fn tag_event<'a>(
    records: &'a [WormRecord],
    event_type: &str,
    tag: &str,
) -> Option<&'a WormRecord> {
    records.iter().find(|r| {
        r.event_type == event_type
            && payload_field(r, &["tag"]).as_ref().and_then(Value::as_str) == Some(tag)
    })
}

fn alarm_cycle(sim: &SimLink, node: &NodeProc, deadline: Deadline) -> Result<String, String> {
    let tag = TAG_LEVEL.1;
    wait_role(node, "active", 0, deadline)?;
    let from = next_sequence(node)?;
    sim.step(HR_LEVEL, 500)?;
    let activate = wait_audit(node, from, deadline, "alarm.activate", |r| {
        tag_event(r, "alarm.activate", tag).map(|r| r.sequence)
    })?;
    node.api
        .control(&node.operator, &json!({ "action": "ack", "tag": tag }))?;
    let (ack, actor) = wait_audit(node, from, deadline, "alarm.acknowledge", |r| {
        tag_event(r, "alarm.acknowledge", tag).map(|r| (r.sequence, payload_field(r, &["actor"])))
    })?;
    if actor.as_ref().and_then(Value::as_str) != Some(OPERATOR) {
        return Err(format!(
            "acknowledge recorded actor {actor:?}, expected {OPERATOR}"
        ));
    }
    sim.step(HR_LEVEL, 200)?;
    let clear = wait_audit(node, from, deadline, "alarm.clear", |r| {
        tag_event(r, "alarm.clear", tag).map(|r| r.sequence)
    })?;
    if !(activate < ack && ack < clear) {
        return Err(format!(
            "audit order activate={activate} acknowledge={ack} clear={clear} is not ascending"
        ));
    }
    Ok(format!(
        "sim level forced 5.00 m (> {LEVEL_HI} m): alarm.activate #{activate}; POST /api/control ack by {OPERATOR}: alarm.acknowledge #{ack}; level forced 2.00 m: alarm.clear #{clear}"
    ))
}

/// FAT-02: a simulator setpoint raises a high alarm, an operator acknowledges it over the
/// API, and restoring the value clears it; each step is a sealed audit record.
pub(crate) fn fat_02_alarm_cycle(
    sim: &SimLink,
    node: &NodeProc,
    deadline: Deadline,
) -> Result<String, String> {
    let result = alarm_cycle(sim, node, deadline);
    let _ = sim.step(HR_LEVEL, 200);
    result
}

/// Sends `pause 0` on drop so the simulator never stays paused.
struct Resume<'a>(&'a SimLink);

impl Drop for Resume<'_> {
    fn drop(&mut self) {
        let _ = self.0.command("pause 0");
    }
}

fn comm_state(node: &NodeProc) -> Result<(Vec<Quality>, Vec<String>), String> {
    let qualities = node
        .api
        .cvt(&node.auditor)?
        .into_iter()
        .map(|s| s.quality)
        .collect();
    let lost = conditions(&node.api.health()?)
        .into_iter()
        .filter(|c| c.starts_with(COMM_LOSS))
        .collect();
    Ok((qualities, lost))
}

fn driver_events(records: &[WormRecord], event_type: &str) -> Option<Vec<u64>> {
    DRIVERS
        .iter()
        .map(|d| {
            records
                .iter()
                .find(|r| {
                    r.event_type == event_type
                        && payload_field(r, &["driver_id"])
                            .as_ref()
                            .and_then(Value::as_str)
                            == Some(*d)
                })
                .map(|r| r.sequence)
        })
        .collect()
}

/// FAT-06: pausing the simulator marks every tag `BadCommFailure` and raises
/// `SCADA_COMM_LOSS` per driver; resuming restores good quality and clears it.
pub(crate) fn fat_06_comm_loss(
    sim: &SimLink,
    node: &NodeProc,
    deadline: Deadline,
) -> Result<String, String> {
    let from = next_sequence(node)?;
    let resume = Resume(sim);
    sim.command("pause 30000")?;
    let start = Instant::now();
    let expected: Vec<String> = DRIVERS.iter().map(|d| format!("{COMM_LOSS}:{d}")).collect();
    let tags = wait_for(
        deadline,
        Duration::from_millis(100),
        "BadCommFailure on every tag and SCADA_COMM_LOSS on every driver",
        || {
            let (q, lost) = comm_state(node)?;
            let all_bad = !q.is_empty() && q.iter().all(|q| *q == Quality::BadCommFailure);
            let all_lost = expected.iter().all(|c| lost.contains(c));
            Ok((all_bad && all_lost).then_some(q.len()))
        },
    )?;
    let lost_ms = elapsed_ms(start);
    let lost = wait_audit(node, from, deadline, "comm.lost per driver", |r| {
        driver_events(r, "comm.lost")
    })?;
    drop(resume);
    let start = Instant::now();
    wait_for(
        deadline,
        Duration::from_millis(100),
        "good quality and no SCADA_COMM_LOSS after resume",
        || {
            let (q, lost) = comm_state(node)?;
            Ok(
                (!q.is_empty() && q.iter().all(|q| *q == Quality::Good) && lost.is_empty())
                    .then_some(()),
            )
        },
    )?;
    let restored_ms = elapsed_ms(start);
    let restored = wait_audit(node, from, deadline, "comm.restored per driver", |r| {
        driver_events(r, "comm.restored")
    })?;
    Ok(format!(
        "sim paused: all {tags} tags BadCommFailure and {} active after {lost_ms} ms (comm.lost #{lost:?}); sim resumed: all Good and condition cleared after {restored_ms} ms (comm.restored #{restored:?})",
        expected.join(", ")
    ))
}
