use super::event;
use crate::error::{CoreError, CoreResult};
use crate::security::{AggregateOutcome, AggregatorConfig, SecurityAggregator};
use crate::siem::SecurityEventKind;

const K: SecurityEventKind = SecurityEventKind::WriteDenied;

fn agg(max: u32, keys: usize) -> CoreResult<SecurityAggregator> {
    SecurityAggregator::new(AggregatorConfig {
        window_ms: 1_000,
        max_per_window: max,
        max_keys: keys,
    })
}

#[test]
fn first_n_pass_then_suppressed() -> CoreResult<()> {
    let mut a = agg(3, 8)?;
    for i in 0..3 {
        assert!(matches!(
            a.offer(event(K, "u", "p", i)),
            AggregateOutcome::Emit(_)
        ));
    }
    assert_eq!(
        a.offer(event(K, "u", "p", 10)),
        AggregateOutcome::Suppressed
    );
    assert!(matches!(
        a.offer(event(K, "u", "q", 10)),
        AggregateOutcome::Emit(_)
    ));
    Ok(())
}

#[test]
fn summary_counts_on_rollover() -> CoreResult<()> {
    let mut a = agg(1, 8)?;
    a.offer(event(K, "u", "p", 0));
    for t in 1..=4 {
        a.offer(event(K, "u", "p", t));
    }
    let out = a.offer(event(K, "u", "p", 1_000));
    let AggregateOutcome::EmitSummary { event, suppressed } = out else {
        return Err(CoreError::InvalidSecurityConfig {
            reason: "expected summary".to_owned(),
        });
    };
    assert_eq!(suppressed, 4);
    assert_eq!(
        event.details.get("suppressed").map(String::as_str),
        Some("4")
    );
    // Next rollover without suppression is a plain emit.
    assert!(matches!(
        a.offer(event_at(2_000)),
        AggregateOutcome::Emit(_)
    ));
    Ok(())
}

fn event_at(ts: i64) -> crate::siem::SecurityEvent {
    event(K, "u", "p", ts)
}

#[test]
fn flush_emits_pending_sorted_and_resets() -> CoreResult<()> {
    let mut a = agg(1, 8)?;
    for peer in ["b", "a"] {
        a.offer(event(K, "u", peer, 0));
        a.offer(event(K, "u", peer, 1));
        a.offer(event(K, "u", peer, 2));
    }
    let out = a.flush(500);
    let peers: Vec<_> = out
        .iter()
        .filter_map(|e| e.details.get("peer").cloned())
        .collect();
    assert_eq!(peers, ["a", "b"]);
    assert!(out.iter().all(|e| e.timestamp_ms == 500));
    assert!(
        out.iter()
            .all(|e| e.details.get("suppressed").map(String::as_str) == Some("2"))
    );
    assert!(a.flush(600).is_empty());
    Ok(())
}

#[test]
fn unsuppressible_kinds_always_pass() -> CoreResult<()> {
    let mut a = agg(1, 1)?;
    for i in 0..10 {
        let out = a.offer(event(SecurityEventKind::BreakGlassUse, "u", "p", i));
        assert!(matches!(out, AggregateOutcome::Emit(_)));
    }
    assert_eq!(a.tracked_keys(), 0);
    assert!(a.flush(0).is_empty());
    Ok(())
}

#[test]
fn eviction_drops_oldest_window_key() -> CoreResult<()> {
    let mut a = agg(1, 2)?;
    a.offer(event(K, "u", "p1", 0));
    a.offer(event(K, "u", "p2", 10));
    a.offer(event(K, "u", "p3", 20));
    assert_eq!(a.tracked_keys(), 2);
    assert_eq!(a.overflow(), 1);
    // p1 was evicted, so it passes again as new.
    assert!(matches!(
        a.offer(event(K, "u", "p1", 30)),
        AggregateOutcome::Emit(_)
    ));
    assert!(matches!(
        a.offer(event(SecurityEventKind::ClockStep, "u", "x", 31)),
        AggregateOutcome::Emit(_)
    ));
    assert_eq!(a.tracked_keys(), 2);
    Ok(())
}

#[test]
fn identical_input_is_deterministic() -> CoreResult<()> {
    let run = || -> CoreResult<Vec<AggregateOutcome>> {
        let mut a = agg(2, 3)?;
        let mut out = Vec::new();
        for i in 0..40_i64 {
            let peer = format!("p{}", i % 5);
            out.push(a.offer(event(K, "u", &peer, i * 90)));
        }
        Ok(out)
    };
    assert_eq!(run()?, run()?);
    Ok(())
}

#[test]
fn invalid_config_rejected() {
    let ok = AggregatorConfig::default();
    assert!(ok.validate().is_ok());
    for bad in [
        AggregatorConfig { window_ms: 0, ..ok },
        AggregatorConfig {
            max_per_window: 0,
            ..ok
        },
        AggregatorConfig { max_keys: 0, ..ok },
    ] {
        assert!(matches!(
            SecurityAggregator::new(bad),
            Err(CoreError::InvalidSecurityConfig { .. })
        ));
    }
}
