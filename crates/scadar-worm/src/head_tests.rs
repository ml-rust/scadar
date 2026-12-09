use super::*;
use crate::chain::HashChain;
use crate::test_support::seeded;

#[test]
fn head_seals_the_same_records_as_hash_chain() -> WormResult<()> {
    let k = seeded("k1", 7);
    let mut chain = HashChain::with_epoch(2);
    let mut head = ChainHead::genesis(2);
    let mut sealed = Vec::new();
    for (ts, ev) in [(1_000, "a"), (2_000, "b"), (3_000, "c")] {
        chain.append(&k, ts, ev, "{}")?;
        sealed.push(head.seal(&k, ts, ev, "{}")?);
    }
    assert_eq!(chain.records(), sealed.as_slice());
    assert_eq!(head.next_sequence(), 3);
    assert_eq!(Some(head.prev_hash()), chain.head_hash());
    HashChain::verify_slice(&sealed)
}

#[test]
fn head_resumes_after_stored_record() -> WormResult<()> {
    let k = seeded("k1", 7);
    let mut first = ChainHead::genesis(1);
    let r0 = first.seal(&k, 1_000, "a", "{}")?;
    let mut resumed = ChainHead::after(r0.sequence, &r0.record_hash, 1)?;
    let r1 = resumed.seal(&k, 2_000, "b", "{}")?;
    HashChain::verify_slice(&[r0, r1])
}

#[test]
fn head_rejects_bad_hash_exhaustion_and_epoch_regression() -> WormResult<()> {
    assert!(matches!(
        ChainHead::after(0, "zz", 1),
        Err(WormError::MalformedHex { .. })
    ));
    assert!(matches!(
        ChainHead::after(u64::MAX, GENESIS_PREV_HASH, 1),
        Err(WormError::SequenceExhausted)
    ));
    let mut head = ChainHead::after(u64::MAX - 1, GENESIS_PREV_HASH, 3)?;
    let k = seeded("k1", 7);
    let before = head.clone();
    assert!(matches!(
        head.seal(&k, 1, "a", "{}"),
        Err(WormError::SequenceExhausted)
    ));
    assert_eq!(head, before);
    assert!(matches!(
        head.set_epoch(2),
        Err(WormError::EpochRegression { .. })
    ));
    head.set_epoch(4)?;
    assert_eq!(head.epoch(), 4);
    Ok(())
}
