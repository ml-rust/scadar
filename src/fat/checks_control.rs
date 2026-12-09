//! FAT-05 (select-before-operate setpoint with readback) and FAT-04 (pair failover with the
//! PLC fence refusing a stale term).

use std::time::{Duration, Instant};

use scadar_core::Quality;
use scadar_worm::WormRecord;
use serde_json::Value;

use super::bench::{NodeProc, Secrets, start_nodes, start_sim};
use super::checks_alarms::{next_sequence, wait_audit};
use super::checks_values::close;
use super::config::{FENCE_REGISTER, HR_VSD_SP, NodeSpec, PeerSpec, TAG_VSD_SP};
use super::node_api::{ha_role_term, payload_field};
use super::process::{Deadline, elapsed_ms, now_ms, wait_for};
use super::sim_link::{SimLink, WriteOutcome, term_words};
use super::suite::FatOptions;
use crate::sim::FENCE_WIDTH;

/// Modbus exception code of a fence refusal (server device failure).
const FENCE_REFUSED: u8 = 0x04;

/// Wait until `node` reports `role` (and, for `active`, a term above `above`).
pub(super) fn wait_role(
    node: &NodeProc,
    role: &str,
    above: u64,
    deadline: Deadline,
) -> Result<u64, String> {
    wait_for(
        deadline,
        Duration::from_millis(100),
        &format!("{} to become {role}", node.spec.id),
        || {
            let detail = node.api.health()?;
            let (r, term) = ha_role_term(&detail).ok_or("health has no ha role")?;
            Ok((r == role && (role != "active" || term > above)).then_some(term))
        },
    )
}

/// Setpoint in engineering units to its raw register value (scale 0.1).
fn raw_setpoint(value: f64) -> Result<u16, String> {
    let raw = (value * 10.0).round();
    format!("{raw:.0}")
        .parse::<u16>()
        .map_err(|_| format!("setpoint {value} out of register range"))
}

/// Select and operate `value` on `node`, then wait for the simulator register.
fn operate_and_confirm(
    sim: &SimLink,
    node: &NodeProc,
    command_id: &str,
    value: f64,
    deadline: Deadline,
) -> Result<u16, String> {
    let raw = raw_setpoint(value)?;
    node.api
        .select_operate(&node.operator, TAG_VSD_SP.1, command_id, value)?;
    wait_for(
        deadline,
        Duration::from_millis(50),
        &format!("sim HR{HR_VSD_SP} = {raw}"),
        || Ok((sim.read_holding(HR_VSD_SP, 1)? == [raw]).then_some(raw)),
    )
}

fn sbo_records(records: &[WormRecord], command_id: &str) -> Option<[u64; 4]> {
    let find = |event: &str, extra: &dyn Fn(&WormRecord) -> bool| {
        records
            .iter()
            .find(|r| r.event_type == event && r.payload.contains(command_id) && extra(r))
            .map(|r| r.sequence)
    };
    let any = |_: &WormRecord| true;
    let ok = |r: &WormRecord| payload_field(r, &["ok"]) == Some(Value::Bool(true));
    let confirmed = |r: &WormRecord| payload_field(r, &["confirmed", "command_id"]).is_some();
    Some([
        find("sbo.select", &any)?,
        find("sbo.operate", &any)?,
        find("control.result", &ok)?,
        find("control.readback", &confirmed)?,
    ])
}

/// FAT-05: select then operate a setpoint over `/api/control`; the simulator register
/// changes, the CVT reads it back, and the audit chain holds select, operate, result, and a
/// confirmed readback.
pub(super) fn fat_05_sbo_setpoint(
    sim: &SimLink,
    node: &NodeProc,
    deadline: Deadline,
) -> Result<String, String> {
    let term = wait_role(node, "active", 0, deadline)?;
    let from = next_sequence(node)?;
    let command_id = format!("fat-05-{}", now_ms());
    let value = 42.5;
    let start = Instant::now();
    let raw = operate_and_confirm(sim, node, &command_id, value, deadline)?;
    let write_ms = elapsed_ms(start);
    wait_for(
        deadline,
        Duration::from_millis(50),
        "the setpoint in /api/cvt",
        || {
            Ok(node
                .api
                .cvt_tag(&node.operator, TAG_VSD_SP.0)?
                .filter(|(v, q)| close(*v, value) && *q == Quality::Good))
        },
    )?;
    let [select, operate, result, readback] =
        wait_audit(node, from, deadline, "SBO audit records", |r| {
            sbo_records(r, &command_id)
        })?;
    Ok(format!(
        "leader term {term}: select+operate {} = {value} wrote sim HR{HR_VSD_SP} = {raw} in {write_ms} ms; CVT reads {value} Good; audit sbo.select #{select}, sbo.operate #{operate}, control.result ok #{result}, control.readback confirmed #{readback}",
        TAG_VSD_SP.1
    ))
}

/// Operate on `node`, retrying with fresh command ids while a new leader settles.
fn operate_with_retry(
    sim: &SimLink,
    node: &NodeProc,
    label: &str,
    value: f64,
    deadline: Deadline,
) -> Result<u16, String> {
    let mut attempt = 0_u32;
    wait_for(
        deadline,
        Duration::from_millis(200),
        &format!("{label} setpoint write"),
        || {
            attempt = attempt.saturating_add(1);
            let id = format!("{label}-{attempt}");
            let step = Deadline::after(deadline.cap(Duration::from_secs(5)));
            operate_and_confirm(sim, node, &id, value, step).map(Some)
        },
    )
}

fn pair_specs(ports: &[u16], sim_port: u16) -> Vec<NodeSpec> {
    let [a, b] = ports else {
        return Vec::new();
    };
    let spec = |id: &str, port: u16, peer: &str, peer_port: u16, priority: u32| NodeSpec {
        id: id.to_owned(),
        http_port: port,
        sim_port,
        peer: Some(PeerSpec {
            id: peer.to_owned(),
            http_port: peer_port,
            priority,
        }),
    };
    vec![
        spec("fat-node-a", *a, "fat-node-b", *b, 20),
        spec("fat-node-b", *b, "fat-node-a", *a, 10),
    ]
}

/// FAT-04: two `scadar run` nodes pair against one fenced simulator. The leader writes,
/// is killed, the standby leads at a higher term and writes, and a write carrying the old
/// term is refused by the simulator's fence register.
pub(super) fn fat_04_failover(
    opts: &FatOptions,
    secrets: &Secrets,
    deadline: Deadline,
) -> Result<String, String> {
    let sim = start_sim(opts, "sim-pair", true).map_err(|e| e.to_string())?;
    let link = sim.link;
    let sim_port = link.modbus.port();
    let mut nodes = start_nodes(opts, secrets, &["fat-node-a", "fat-node-b"], |p| {
        pair_specs(p, sim_port)
    })
    .map_err(|e| e.to_string())?;
    let [a, b] = nodes.as_mut_slice() else {
        return Err("pair did not start two nodes".to_owned());
    };
    let term_a = wait_role(a, "active", 0, deadline)?;
    wait_role(b, "standby", 0, deadline)?;
    let raw_a = operate_with_retry(&link, a, "fat-04-a", 55.5, deadline)?;
    let fenced_a = link.stat("highest_term")?;
    if fenced_a != term_a {
        return Err(format!(
            "sim fence holds term {fenced_a} after {}'s write at term {term_a}",
            a.spec.id
        ));
    }
    let killed = Instant::now();
    a.proc.kill();
    let term_b = wait_role(b, "active", term_a, deadline)?;
    let failover_ms = elapsed_ms(killed);
    let raw_b = operate_with_retry(&link, b, "fat-04-b", 66.5, deadline)?;
    let fenced_b = link.stat("highest_term")?;
    if fenced_b != term_b {
        return Err(format!(
            "sim fence holds term {fenced_b} after {}'s write at term {term_b}",
            b.spec.id
        ));
    }
    let rejected = link.stat("fence_rejected")?;
    let outcome = link.write_holding(FENCE_REGISTER, &term_words(term_a))?;
    if outcome != WriteOutcome::Exception(FENCE_REFUSED) {
        return Err(format!(
            "stale term {term_a} write answered {outcome:?}, expected exception {FENCE_REFUSED}"
        ));
    }
    let rejected_after = link.stat("fence_rejected")?;
    let block = link.read_holding(FENCE_REGISTER, FENCE_WIDTH)?;
    let setpoint = link.read_holding(HR_VSD_SP, 1)?;
    if rejected_after != rejected.saturating_add(1)
        || block != term_words(term_b)
        || setpoint != [raw_b]
    {
        return Err(format!(
            "after the refused write: fence_rejected {rejected}->{rejected_after}, fence block {block:?}, setpoint {setpoint:?}"
        ));
    }
    Ok(format!(
        "{} led at term {term_a} and wrote HR{HR_VSD_SP} = {raw_a}; {} killed; {} led at term {term_b} after {failover_ms} ms and wrote HR{HR_VSD_SP} = {raw_b}; a write at stale term {term_a} got exception 0x04 from the sim fence, fence_rejected {rejected}->{rejected_after}, fence block and setpoint unchanged",
        a.spec.id, a.spec.id, b.spec.id
    ))
}
