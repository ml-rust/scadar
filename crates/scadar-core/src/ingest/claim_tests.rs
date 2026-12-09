use super::tests::VecSpill;
use super::*;
use crate::error::{CoreError, CoreResult};
use crate::vtq::TagId;

type Policy = TwoTierIngestPolicy<u32, VecSpill>;

fn policy(critical_cap: usize, items: impl IntoIterator<Item = u32>) -> CoreResult<Policy> {
    let (spill, _) = VecSpill::new(100);
    let mut policy = TwoTierIngestPolicy::with_spill(4, critical_cap, spill)?;
    for item in items {
        policy.push_critical(item).map_err(|r| r.error)?;
    }
    Ok(policy)
}

fn items(claims: &[Claim<u32>]) -> Vec<u32> {
    claims.iter().map(|c| c.item).collect()
}

fn drain(policy: &mut Policy) -> CoreResult<Vec<u32>> {
    let mut out = Vec::new();
    loop {
        let batch = policy.claim_batch(3)?;
        if batch.is_empty() {
            return Ok(out);
        }
        out.extend(items(&batch));
        policy.commit_batch(batch)?;
    }
}

#[test]
fn batch_spans_memory_then_spill_in_order() -> CoreResult<()> {
    let mut policy = policy(2, 1..=6)?;
    let batch = policy.claim_batch(4)?;
    assert_eq!(items(&batch), vec![1, 2, 3, 4]);
    assert!(batch.iter().all(|c| c.tier == IngestTier::Critical));
    assert_eq!(policy.stats().spill_len, 4);
    policy.commit_batch(batch)?;
    assert_eq!(policy.stats().spill_len, 2);
    assert_eq!(drain(&mut policy)?, vec![5, 6]);
    Ok(())
}

#[test]
fn telemetry_follows_only_when_critical_is_exhausted() -> CoreResult<()> {
    let mut policy = policy(1, 1..=3)?;
    policy.push_telemetry(TagId(9), 90);
    let first = policy.claim_batch(2)?;
    assert_eq!(items(&first), vec![1, 2]);
    policy.commit_batch(first)?;
    let second = policy.claim_batch(5)?;
    assert_eq!(items(&second), vec![3, 90]);
    assert_eq!(second.last().map(|c| c.tier), Some(IngestTier::Telemetry));
    policy.commit_batch(second)?;
    assert!(policy.claim_batch(5)?.is_empty());
    Ok(())
}

#[test]
fn prefix_commit_and_requeue_keep_order() -> CoreResult<()> {
    let mut policy = policy(2, 1..=6)?;
    let mut batch = policy.claim_batch(5)?;
    let rest = batch.split_off(batch.len().min(3));
    policy.commit_batch(batch)?;
    policy.requeue_batch(rest);
    let stats = policy.stats();
    assert_eq!((stats.critical_len, stats.spill_len), (0, 3));
    assert_eq!(drain(&mut policy)?, vec![4, 5, 6]);
    Ok(())
}

#[test]
fn memory_requeue_restores_order_with_new_pushes() -> CoreResult<()> {
    let mut policy = policy(3, 1..=3)?;
    let batch = policy.claim_batch(3)?;
    for n in 4..=7 {
        policy.push_critical(n).map_err(|r| r.error)?;
    }
    assert!(matches!(
        policy.claim_batch(1),
        Err(CoreError::IngestClaimOpen)
    ));
    let mut claims = batch.into_iter();
    let (a, b, c) = match (claims.next(), claims.next(), claims.next()) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return Err(CoreError::ZeroCapacity),
    };
    policy.requeue_claim(b);
    policy.requeue_claim(c);
    policy.requeue_claim(a);
    assert_eq!(drain(&mut policy)?, (1..=7).collect::<Vec<u32>>());
    Ok(())
}

#[test]
fn spill_commit_out_of_order_keeps_items() -> CoreResult<()> {
    let mut policy = policy(1, 1..=4)?;
    let first = policy.claim_batch(1)?;
    policy.commit_batch(first)?;
    let batch = policy.claim_batch(3)?;
    let mut claims = batch.into_iter();
    let (a, b, c) = match (claims.next(), claims.next(), claims.next()) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return Err(CoreError::ZeroCapacity),
    };
    assert!(matches!(
        policy.commit_claim(b),
        Err(CoreError::IngestClaimOutOfOrder)
    ));
    policy.commit_claim(a)?;
    assert!(matches!(
        policy.commit_claim(c),
        Err(CoreError::IngestClaimOutOfOrder)
    ));
    assert_eq!(policy.stats().spill_len, 2);
    assert_eq!(drain(&mut policy)?, vec![3, 4]);
    Ok(())
}

#[test]
fn stale_claim_never_acks_the_spill() -> CoreResult<()> {
    let mut policy = policy(1, 1..=3)?;
    let first = policy.claim_batch(1)?;
    policy.commit_batch(first)?;
    let stale = policy.claim_batch(1)?;
    let copy = stale.clone();
    policy.commit_batch(stale)?;
    assert!(matches!(
        policy.commit_batch(copy),
        Err(CoreError::IngestClaimOutOfOrder)
    ));
    assert_eq!(drain(&mut policy)?, vec![3]);
    Ok(())
}

#[test]
fn requeued_telemetry_yields_to_newer_value() -> CoreResult<()> {
    let mut policy = policy(1, [])?;
    policy.push_telemetry(TagId(1), 10);
    policy.push_telemetry(TagId(2), 20);
    let batch = policy.claim_batch(2)?;
    policy.push_telemetry(TagId(1), 11);
    policy.requeue_batch(batch);
    assert_eq!(drain(&mut policy)?, vec![20, 11]);
    assert_eq!(policy.stats().telemetry_coalesced, 1);
    Ok(())
}

#[test]
fn spill_peek_failure_returns_memory_claims() -> CoreResult<()> {
    let (spill, fail_peek) = VecSpill::new(10);
    let mut policy = TwoTierIngestPolicy::with_spill(4, 1, spill)?;
    for n in 1..=3 {
        policy.push_critical(n).map_err(|r| r.error)?;
    }
    fail_peek.set(true);
    let batch = policy.claim_batch(3)?;
    assert_eq!(items(&batch), vec![1]);
    policy.commit_batch(batch)?;
    assert!(policy.claim_batch(3).is_err());
    fail_peek.set(false);
    assert_eq!(drain(&mut policy)?, vec![2, 3]);
    Ok(())
}

#[test]
fn batch_is_clamped_to_max_claim_batch() -> CoreResult<()> {
    let total = MAX_CLAIM_BATCH.saturating_add(5);
    let (spill, _) = VecSpill::new(total);
    let mut policy = TwoTierIngestPolicy::with_spill(4, 8, spill)?;
    for n in 0..u32::try_from(total).map_err(|_| CoreError::ZeroCapacity)? {
        policy.push_critical(n).map_err(|r| r.error)?;
    }
    let batch = policy.claim_batch(usize::MAX)?;
    assert_eq!(batch.len(), MAX_CLAIM_BATCH);
    policy.commit_batch(batch)?;
    assert_eq!(drain(&mut policy)?.len(), 5);
    Ok(())
}
