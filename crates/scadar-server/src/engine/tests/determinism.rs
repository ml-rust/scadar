use std::error::Error;
use std::hash::{DefaultHasher, Hasher};

use scadar_core::{SourceState, TagValue, TimeSample};
use scadar_worm::{HashChain, WormRecord};

use super::support::{
    DRIVER, FLOW, LEVEL, TestResult, VALVE, engine, op, readings, records, sample, session,
};
use crate::engine::{EngineInput, OperatorAction};

const STEPS: u64 = 10_000;

fn scripted_inputs(
    i: u64,
    t: i64,
    walk: &mut u64,
    pending: &[u64],
) -> Result<Vec<EngineInput>, Box<dyn Error>> {
    *walk = walk
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    let level = f64::from(u32::try_from(*walk >> 40)? % 600) / 100.0;
    let mut inputs = vec![readings(vec![
        sample(LEVEL, TagValue::Float(level), t),
        sample(FLOW, TagValue::Float(f64::from(u32::try_from(i % 7)?)), t),
    ])];
    inputs.extend(pending.iter().map(|&request_id| EngineInput::WriteResult {
        request_id,
        ok: request_id % 3 != 0,
        detail: String::new(),
    }));
    if i % 97 == 21 {
        let value = f64::from(u32::try_from(i % 10)?);
        inputs.push(readings(vec![sample(VALVE, TagValue::Float(value), t)]));
    }
    match i % 500 {
        250 => inputs.push(EngineInput::CommLost {
            driver_id: DRIVER.to_owned(),
        }),
        260 => inputs.push(EngineInput::CommRestored {
            driver_id: DRIVER.to_owned(),
        }),
        _ => {}
    }
    if i.is_multiple_of(333) {
        inputs.push(EngineInput::AuthFailure {
            actor: "mallory".to_owned(),
            peer: None,
            reason: None,
        });
    }
    if i.is_multiple_of(200) {
        let offset = i64::try_from((i / 200) % 4)? * 30_000_000;
        inputs.push(EngineInput::TimeSample(TimeSample {
            at_ms: t,
            offset_ns: offset,
            source: SourceState::Locked,
            stratum: Some(1),
            wall_minus_mono_ns: None,
        }));
    }
    if i.is_multiple_of(10) {
        inputs.push(EngineInput::Tick);
    }
    Ok(inputs)
}

/// Run the script; return a hash of each step's debug rendering and every sealed record.
fn run() -> Result<(Vec<u64>, Vec<WormRecord>), Box<dyn Error>> {
    let mut e = engine("full")?;
    let mut operator = session("op.amina")?;
    let mut walk: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut pending: Vec<u64> = Vec::new();
    let mut rendered = Vec::new();
    let mut chain = Vec::new();
    for i in 0..STEPS {
        let t = 1_000 + i64::try_from(i)? * 100;
        let mut inputs = scripted_inputs(i, t, &mut walk, &pending)?;
        if i % 50 == 10 {
            inputs.push(op(&operator, i, OperatorAction::Ack { tag_id: LEVEL }));
        }
        if i % 97 == 20 {
            let action = OperatorAction::Operate {
                tag_id: VALVE,
                command_id: format!("c{i}"),
                value: TagValue::Float(f64::from(u32::try_from(i % 10)?)),
                reason: "SCRIPT".to_owned(),
            };
            inputs.push(op(&operator, i, action));
        }
        let out = e.step(u64::try_from(t)?, inputs);
        if let Some(reply) = out.replies.last() {
            operator = reply.session.clone();
        }
        pending = out.driver_writes.iter().map(|w| w.request_id).collect();
        chain.extend(records(&out).into_iter().cloned());
        let mut hasher = DefaultHasher::new();
        hasher.write(format!("{out:?}").as_bytes());
        rendered.push(hasher.finish());
    }
    Ok((rendered, chain))
}

#[test]
fn same_inputs_give_byte_identical_outputs_over_ten_thousand_steps() -> TestResult {
    let (first, chain) = run()?;
    let (second, _) = run()?;
    assert_eq!(first.len(), second.len());
    for (step, (a, b)) in first.iter().zip(&second).enumerate() {
        assert_eq!(a, b, "step {step} diverged");
    }
    assert!(chain.len() > 100, "script exercises sealing");
    assert!(chain.iter().any(|r| r.event_type == "sbo.direct_write"));
    assert!(chain.iter().any(|r| r.event_type == "comm.lost"));
    assert!(chain.iter().any(|r| r.event_type.starts_with("alarm.")));
    HashChain::verify_slice(&chain)?;
    Ok(())
}
