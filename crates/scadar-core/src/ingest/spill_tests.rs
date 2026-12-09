use super::tests::{VecSpill, drain, push};
use super::*;
use crate::error::{CoreError, CoreResult};

#[test]
fn spill_memory_puts_memory_items_ahead_of_the_spill() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    for n in 1..=5 {
        push(&mut policy, n)?;
    }
    assert_eq!(policy.spill_memory()?, 2);
    let stats = policy.stats();
    assert_eq!((stats.critical_len, stats.spill_len), (0, 5));
    push(&mut policy, 6)?;
    assert_eq!(drain(&mut policy)?, (1..=6).collect::<Vec<u32>>());
    Ok(())
}

#[test]
fn spill_memory_with_empty_memory_moves_nothing() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    assert_eq!(policy.spill_memory()?, 0);
    assert_eq!(policy.stats().spill_len, 0);
    Ok(())
}

#[test]
fn spill_memory_failure_keeps_items_in_memory() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(3);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    for n in 1..=4 {
        push(&mut policy, n)?;
    }
    assert!(matches!(
        policy.spill_memory(),
        Err(CoreError::CriticalSpillFailed { .. })
    ));
    let stats = policy.stats();
    assert_eq!((stats.critical_len, stats.spill_len), (2, 2));
    assert!(stats.critical_spill_failed >= 1);
    assert_eq!(drain(&mut policy)?, vec![1, 2, 3, 4]);
    Ok(())
}

#[test]
fn spill_memory_refused_while_a_claim_is_open() -> CoreResult<()> {
    let (spill, _) = VecSpill::new(100);
    let mut policy = TwoTierIngestPolicy::with_spill(2, 2, spill)?;
    push(&mut policy, 1)?;
    push(&mut policy, 2)?;
    let claims = policy.claim_batch(1)?;
    assert_eq!(policy.spill_memory(), Err(CoreError::IngestClaimOpen));
    policy.requeue_batch(claims);
    assert_eq!(policy.spill_memory()?, 2);
    assert_eq!(drain(&mut policy)?, vec![1, 2]);
    Ok(())
}

#[test]
fn no_spill_refuses_spill_memory() -> CoreResult<()> {
    let mut policy = TwoTierIngestPolicy::<u32>::new(2, 2)?;
    policy.push_critical(1).map_err(|r| r.error)?;
    assert!(policy.spill_memory().is_err());
    assert_eq!(policy.stats().critical_len, 1);
    Ok(())
}
