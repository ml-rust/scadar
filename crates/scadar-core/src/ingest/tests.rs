use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use super::*;
use crate::alarm::AlarmPriority;
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

pub(super) struct VecSpill {
    items: VecDeque<u32>,
    limit: usize,
    fail_peek: Rc<Cell<bool>>,
}

impl VecSpill {
    pub(super) fn new(limit: usize) -> (Self, Rc<Cell<bool>>) {
        let flag = Rc::new(Cell::new(false));
        let spill = Self {
            items: VecDeque::new(),
            limit,
            fail_peek: Rc::clone(&flag),
        };
        (spill, flag)
    }
}

impl CriticalSpill<u32> for VecSpill {
    fn append(&mut self, item: &u32) -> CoreResult<()> {
        if self.items.len() >= self.limit {
            return Err(CoreError::CriticalSpillFailed {
                reason: "spill full".to_owned(),
            });
        }
        self.items.push_back(*item);
        Ok(())
    }

    fn peek_front(&mut self) -> CoreResult<Option<u32>> {
        if self.fail_peek.get() {
            return Err(CoreError::CriticalSpillFailed {
                reason: "peek failed".to_owned(),
            });
        }
        Ok(self.items.front().copied())
    }

    fn peek_front_n(&mut self, max: usize) -> CoreResult<Vec<u32>> {
        if self.fail_peek.get() {
            return Err(CoreError::CriticalSpillFailed {
                reason: "peek failed".to_owned(),
            });
        }
        Ok(self.items.iter().take(max).copied().collect())
    }

    fn prepend_batch(&mut self, items: &[u32]) -> CoreResult<()> {
        if self.items.len().saturating_add(items.len()) > self.limit {
            return Err(CoreError::CriticalSpillFailed {
                reason: "spill full".to_owned(),
            });
        }
        for item in items.iter().rev() {
            self.items.push_front(*item);
        }
        Ok(())
    }

    fn ack_front(&mut self) -> CoreResult<()> {
        self.items.pop_front();
        Ok(())
    }

    fn len(&self) -> usize {
        self.items.len()
    }
}

pub(super) fn push<S: CriticalSpill<u32>>(
    policy: &mut TwoTierIngestPolicy<u32, S>,
    item: u32,
) -> CoreResult<IngestAction> {
    policy.push_critical(item).map_err(|r| r.error)
}

pub(super) fn drain(policy: &mut TwoTierIngestPolicy<u32, VecSpill>) -> CoreResult<Vec<u32>> {
    let mut out = Vec::new();
    while let Some((_, item)) = policy.pop_next()? {
        out.push(item);
    }
    Ok(out)
}

#[test]
fn overflow_spills_and_preserves_order() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    assert_eq!(push(&mut policy, 1)?, IngestAction::Enqueued);
    assert_eq!(push(&mut policy, 2)?, IngestAction::Enqueued);
    for n in 3..=5 {
        assert_eq!(push(&mut policy, n)?, IngestAction::Spilled);
    }
    let stats = policy.stats();
    assert_eq!((stats.critical_len, stats.spill_len), (2, 3));
    assert_eq!(stats.critical_spilled, 3);
    assert_eq!(drain(&mut policy)?, vec![1, 2, 3, 4, 5]);
    Ok(())
}

#[test]
fn interleaved_push_pop_keeps_global_fifo() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    let mut out = Vec::new();
    for n in 1..=5 {
        push(&mut policy, n)?;
    }
    for _ in 0..2 {
        if let Some((_, item)) = policy.pop_next()? {
            out.push(item);
        }
    }
    for n in 6..=8 {
        push(&mut policy, n)?;
    }
    if let Some((_, item)) = policy.pop_next()? {
        out.push(item);
    }
    push(&mut policy, 9)?;
    out.extend(drain(&mut policy)?);
    assert_eq!(out, (1..=9).collect::<Vec<u32>>());
    Ok(())
}

#[test]
fn new_critical_never_jumps_the_spill() -> CoreResult<()> {
    let (spill, fail_peek) = VecSpill::new(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 1, spill)?;
    push(&mut policy, 1)?;
    push(&mut policy, 2)?;
    fail_peek.set(true);
    assert_eq!(policy.pop_next()?, Some((IngestTier::Critical, 1)));
    assert_eq!(policy.stats().critical_len, 0);
    assert_eq!(push(&mut policy, 3)?, IngestAction::Spilled);
    assert_eq!(policy.stats().spill_len, 2);
    assert!(policy.stats().critical_spill_failed >= 1);
    fail_peek.set(false);
    assert_eq!(drain(&mut policy)?, vec![2, 3]);
    Ok(())
}

#[test]
fn critical_is_served_before_telemetry() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(10);
    let mut policy = TwoTierIngestPolicy::with_spill(4, 1, spill)?;
    policy.push_telemetry(TagId(1), 100);
    push(&mut policy, 1)?;
    push(&mut policy, 2)?;
    assert_eq!(policy.pop_next()?, Some((IngestTier::Critical, 1)));
    assert_eq!(policy.pop_next()?, Some((IngestTier::Critical, 2)));
    assert_eq!(policy.pop_next()?, Some((IngestTier::Telemetry, 100)));
    assert_eq!(policy.pop_next()?, None);
    Ok(())
}

#[test]
fn telemetry_coalesces_to_latest_in_first_arrival_order() -> CoreResult<()> {
    let mut policy = TwoTierIngestPolicy::<u32>::new(4, 2)?;
    assert_eq!(policy.push_telemetry(TagId(1), 10), IngestAction::Enqueued);
    assert_eq!(policy.push_telemetry(TagId(2), 20), IngestAction::Enqueued);
    assert_eq!(policy.push_telemetry(TagId(1), 11), IngestAction::Coalesced);
    assert_eq!(policy.push_telemetry(TagId(1), 12), IngestAction::Coalesced);
    assert_eq!(policy.stats().telemetry_coalesced, 2);
    assert_eq!(policy.stats().telemetry_len, 2);
    assert_eq!(policy.pop_next()?, Some((IngestTier::Telemetry, 12)));
    assert_eq!(policy.pop_next()?, Some((IngestTier::Telemetry, 20)));
    assert_eq!(policy.pop_next()?, None);
    Ok(())
}

#[test]
fn telemetry_evicts_oldest_tag_at_capacity() -> CoreResult<()> {
    let mut policy = TwoTierIngestPolicy::<u32>::new(2, 2)?;
    policy.push_telemetry(TagId(1), 1);
    policy.push_telemetry(TagId(2), 2);
    assert_eq!(
        policy.push_telemetry(TagId(3), 3),
        IngestAction::EvictedOldest
    );
    assert_eq!(policy.stats().telemetry_evicted, 1);
    assert_eq!(policy.pop_next()?, Some((IngestTier::Telemetry, 2)));
    assert_eq!(policy.pop_next()?, Some((IngestTier::Telemetry, 3)));
    Ok(())
}

#[test]
fn monitor_hysteresis_at_default_thresholds() -> CoreResult<()> {
    let mut m = DegradedMonitor::default();
    assert!(!m.evaluate(9, 100));
    assert!(m.evaluate(10, 100));
    for held in [9, 8, 7, 6, 5] {
        assert!(m.evaluate(held, 100), "held at {held}%");
    }
    assert!(!m.evaluate(4, 100));
    assert!(!m.evaluate(9, 100));
    assert!(m.evaluate(10, 100));
    assert!(!m.evaluate(0, 100));
    let c = m.condition();
    assert_eq!(c.code, SCADA_STORAGE_DEGRADED);
    assert_eq!(c.priority, AlarmPriority::Critical);
    Ok(())
}

#[test]
fn monitor_small_capacities() {
    for cap in [1, 10] {
        let mut m = DegradedMonitor::default();
        assert!(!m.evaluate(0, cap));
        assert!(m.evaluate(1, cap), "cap {cap}");
        assert!(!m.evaluate(0, cap), "cap {cap}");
    }
}

#[test]
fn monitor_rejects_invalid_thresholds() {
    for (raise, clear) in [(10, 0), (5, 5), (5, 10), (101, 5)] {
        assert!(matches!(
            DegradedMonitor::new(raise, clear),
            Err(CoreError::InvalidDegradedThresholds { .. })
        ));
    }
    assert!(DegradedMonitor::new(100, 99).is_ok());
}

#[test]
fn no_spill_refuses_loudly_and_degrades() -> CoreResult<()> {
    let mut policy = TwoTierIngestPolicy::<u32>::new(2, 2)?;
    push(&mut policy, 1)?;
    push(&mut policy, 2)?;
    let Err(rejected) = policy.push_critical(3) else {
        return Err(CoreError::ZeroCapacity);
    };
    assert!(matches!(
        rejected.error,
        CoreError::CriticalSpillFailed { .. }
    ));
    assert_eq!(rejected.into_parts().1, 3);
    let stats = policy.stats();
    assert!(stats.degraded);
    assert_eq!(stats.critical_spill_failed, 1);
    assert_eq!(stats.critical_len, 2);

    let raised = policy.take_condition_change();
    assert_eq!(raised.map(|c| c.active), Some(true));
    assert_eq!(policy.take_condition_change(), None);

    assert_eq!(policy.pop_next()?, Some((IngestTier::Critical, 1)));
    assert_eq!(policy.pop_next()?, Some((IngestTier::Critical, 2)));
    let cleared = policy.take_condition_change();
    assert_eq!(cleared.map(|c| c.active), Some(false));
    assert_eq!(policy.take_condition_change(), None);
    Ok(())
}

#[test]
fn spill_failure_is_counted() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(1);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 1, spill)?;
    push(&mut policy, 1)?;
    push(&mut policy, 2)?;
    assert_eq!(policy.push_critical(3).map_err(|r| r.item), Err(3));
    assert_eq!(policy.push_critical(4).map_err(|r| r.item), Err(4));
    let stats = policy.stats();
    assert_eq!(stats.critical_spill_failed, 2);
    assert_eq!(stats.critical_spilled, 1);
    assert!(stats.degraded);
    Ok(())
}

#[test]
fn zero_capacity_rejected() {
    assert!(matches!(
        TwoTierIngestPolicy::<u32>::new(0, 1),
        Err(CoreError::ZeroCapacity)
    ));
}

fn claim(policy: &mut TwoTierIngestPolicy<u32, VecSpill>) -> CoreResult<Claim<u32>> {
    policy.claim_next()?.ok_or(CoreError::ZeroCapacity)
}

#[test]
fn spill_claim_is_acked_only_on_commit() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(10);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 1, spill)?;
    push(&mut policy, 1)?;
    push(&mut policy, 2)?;
    let first = claim(&mut policy)?;
    assert_eq!((first.tier, first.item), (IngestTier::Critical, 1));
    policy.commit_claim(first)?;
    let second = claim(&mut policy)?;
    assert_eq!(second.item, 2);
    assert_eq!(policy.stats().spill_len, 1);
    policy.requeue_claim(second);
    assert_eq!(policy.stats().spill_len, 1);
    let again = claim(&mut policy)?;
    assert_eq!(again.item, 2);
    policy.commit_claim(again)?;
    assert_eq!(policy.stats().spill_len, 0);
    assert!(policy.claim_next()?.is_none());
    Ok(())
}

#[test]
fn memory_requeue_keeps_order_beyond_capacity() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(10);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    push(&mut policy, 1)?;
    push(&mut policy, 2)?;
    let first = claim(&mut policy)?;
    assert_eq!(push(&mut policy, 3)?, IngestAction::Enqueued);
    policy.requeue_claim(first);
    assert_eq!(policy.stats().critical_len, 3);
    let mut out = Vec::new();
    while let Some(next) = policy.claim_next()? {
        out.push(next.item);
        policy.commit_claim(next)?;
    }
    assert_eq!(out, vec![1, 2, 3]);
    Ok(())
}

#[test]
fn open_claim_blocks_claim_and_pop() -> CoreResult<()> {
    let mut policy = TwoTierIngestPolicy::<u32>::new(2, 2)?;
    push(&mut policy, 1)?;
    let open = policy.claim_next()?.ok_or(CoreError::ZeroCapacity)?;
    assert!(matches!(
        policy.claim_next(),
        Err(CoreError::IngestClaimOpen)
    ));
    assert!(matches!(policy.pop_next(), Err(CoreError::IngestClaimOpen)));
    policy.commit_claim(open)?;
    assert!(policy.claim_next()?.is_none());
    Ok(())
}
