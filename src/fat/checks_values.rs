//! FAT-01 (value end to end) and FAT-08 (WebSocket deltas equal the CVT after a burst).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use scadar_core::Quality;
use scadar_server::{WsClient, WsMessage, decode_deltas};

use super::bench::NodeProc;
use super::config::{HR_LEVEL, HR_TSS, TAG_TSS};
use super::process::{Deadline, elapsed_ms, wait_for};
use super::sim_link::SimLink;

/// Latest `(value, quality)` per tag id.
type TagMap = BTreeMap<u32, (f64, Quality)>;

/// True when `a` equals `b` within a relative 1e-9 (scaling rounds in the last bit).
pub(super) fn close(a: f64, b: f64) -> bool {
    (a - b).abs() <= 1e-9 * b.abs().max(1.0)
}

/// Counters of what a WebSocket reader received.
#[derive(Debug, Default)]
struct Received {
    frames: usize,
    entries: usize,
}

/// Read messages for `window` (bounded by `deadline`) into `map`; a close is an error.
fn drain(
    ws: &mut WsClient,
    map: &mut TagMap,
    seen: &mut Received,
    window: Duration,
    deadline: Deadline,
) -> Result<(), String> {
    let until = Deadline::after(deadline.cap(window));
    loop {
        let left = until.remaining();
        if left.is_zero() {
            return Ok(());
        }
        match ws
            .next_message(left)
            .map_err(|e| format!("websocket: {e}"))?
        {
            None => return Ok(()),
            Some(WsMessage::Binary(payload)) => {
                let deltas = decode_deltas(&payload).map_err(|e| format!("deltas: {e}"))?;
                seen.frames = seen.frames.saturating_add(1);
                seen.entries = seen.entries.saturating_add(deltas.len());
                for d in deltas {
                    map.insert(d.tag_id, (d.value, d.quality));
                }
            }
            Some(WsMessage::Text(_)) => {}
            Some(WsMessage::Close(code)) => {
                return Err(format!("websocket closed by the server ({code:?})"));
            }
        }
    }
}

/// FAT-01: a forced simulator register reaches `/api/cvt` and the WebSocket feed with the
/// same value and good quality.
pub(super) fn fat_01_value_end_to_end(
    sim: &SimLink,
    node: &NodeProc,
    deadline: Deadline,
) -> Result<String, String> {
    let raw: u16 = 1_234;
    let expected = f64::from(raw) * 0.1;
    let mut ws = node.api.ws(&node.operator)?;
    let mut map = TagMap::new();
    let mut seen = Received::default();
    drain(
        &mut ws,
        &mut map,
        &mut seen,
        Duration::from_millis(300),
        deadline,
    )?;
    let start = Instant::now();
    sim.step(HR_TSS, raw)?;
    let regs = sim.read_holding(HR_TSS, 1)?;
    if regs != [raw] {
        return Err(format!("simulator HR{HR_TSS} reads {regs:?}, forced {raw}"));
    }
    let (cvt_value, cvt_quality) = wait_for(
        deadline,
        Duration::from_millis(50),
        "the forced value in /api/cvt",
        || {
            Ok(node
                .api
                .cvt_tag(&node.operator, TAG_TSS.0)?
                .filter(|(v, q)| close(*v, expected) && *q == Quality::Good))
        },
    )?;
    let cvt_ms = elapsed_ms(start);
    let (ws_value, ws_quality) = loop {
        if let Some(&(v, q)) = map.get(&TAG_TSS.0)
            && close(v, expected)
            && q == Quality::Good
        {
            break (v, q);
        }
        if deadline.passed() {
            return Err(format!(
                "no WebSocket delta for {} = {expected} (last {:?})",
                TAG_TSS.1,
                map.get(&TAG_TSS.0)
            ));
        }
        drain(
            &mut ws,
            &mut map,
            &mut seen,
            Duration::from_millis(200),
            deadline,
        )?;
    };
    let ws_ms = elapsed_ms(start);
    ws.close();
    if ws_value.to_bits() != cvt_value.to_bits() || ws_quality != cvt_quality {
        return Err(format!(
            "WebSocket {ws_value}/{ws_quality:?} differs from CVT {cvt_value}/{cvt_quality:?}"
        ));
    }
    Ok(format!(
        "sim HR{HR_TSS} forced to {raw} and read back over Modbus; {} = {cvt_value} {cvt_quality:?} in /api/cvt after {cvt_ms} ms and in a WebSocket delta after {ws_ms} ms ({} frames, {} entries)",
        TAG_TSS.1, seen.frames, seen.entries
    ))
}

fn cvt_map(node: &NodeProc) -> Result<TagMap, String> {
    Ok(node
        .api
        .cvt(&node.auditor)?
        .into_iter()
        .map(|s| (s.tag_id.0, (s.value.as_f64(), s.quality)))
        .collect())
}

fn differences(ws: &TagMap, cvt: &TagMap) -> Vec<String> {
    let mut out = Vec::new();
    for (id, (v, q)) in cvt {
        match ws.get(id) {
            Some((wv, wq)) if wv.to_bits() == v.to_bits() && wq == q => {}
            other => out.push(format!("tag {id}: cvt {v}/{q:?} ws {other:?}")),
        }
    }
    for id in ws.keys().filter(|id| !cvt.contains_key(*id)) {
        out.push(format!("tag {id} only on the WebSocket"));
    }
    out
}

/// Sends `thaw` on drop so the simulator never stays frozen.
struct Thaw<'a>(&'a SimLink);

impl Drop for Thaw<'_> {
    fn drop(&mut self) {
        let _ = self.0.command("thaw");
    }
}

/// FAT-08: after a burst of register changes, the state built from the WebSocket snapshot
/// and deltas equals `/api/cvt` for every tag.
pub(super) fn fat_08_ws_equals_cvt(
    sim: &SimLink,
    node: &NodeProc,
    deadline: Deadline,
) -> Result<String, String> {
    let mut ws = node.api.ws(&node.auditor)?;
    let mut map = TagMap::new();
    let mut seen = Received::default();
    drain(
        &mut ws,
        &mut map,
        &mut seen,
        Duration::from_millis(300),
        deadline,
    )?;
    let burst: u16 = 40;
    for i in 0..burst {
        sim.step(HR_TSS, 100_u16.saturating_add(i.saturating_mul(7)))?;
        sim.step(
            HR_LEVEL,
            150_u16.saturating_add((i % 10).saturating_mul(10)),
        )?;
        drain(
            &mut ws,
            &mut map,
            &mut seen,
            Duration::from_millis(15),
            deadline,
        )?;
    }
    sim.command("freeze")?;
    let _thaw = Thaw(sim);
    let mut last = Vec::new();
    while !deadline.passed() {
        drain(
            &mut ws,
            &mut map,
            &mut seen,
            Duration::from_millis(700),
            deadline,
        )?;
        let cvt = cvt_map(node)?;
        last = differences(&map, &cvt);
        if last.is_empty() && !cvt.is_empty() {
            ws.close();
            return Ok(format!(
                "{} register writes in a burst, then the simulator frozen; {} WebSocket frames with {} delta entries rebuild all {} CVT tags exactly (value bits and quality)",
                burst.saturating_mul(2),
                seen.frames,
                seen.entries,
                cvt.len()
            ));
        }
    }
    Err(format!(
        "WebSocket state never matched the CVT: {}",
        last.join("; ")
    ))
}
