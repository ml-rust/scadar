use super::*;
use crate::error::{CoreError, CoreResult};

/// Standby controller in `slot` of 2 that has seen a peer lease at `term`, ready to promote.
fn node(id: &str, slot: Option<u64>, term: u64) -> CoreResult<HaController> {
    let mut c = HaController::new(HaConfig {
        node_id: id.to_owned(),
        require_witness: false,
        ..HaConfig::default()
    })?;
    if let Some(slot) = slot {
        c = c.with_term_slot(TermSlot::new(slot, 2)?);
    }
    c.observe_peer_lease("peer", term, 1_000, 1_000)?;
    c.update_connectivity(1, 1, true, 20_000)?;
    Ok(c)
}

#[test]
fn slot_rules_reject_bad_slots_and_pick_the_next_term_in_class() -> CoreResult<()> {
    assert!(TermSlot::new(0, 0).is_err());
    assert!(TermSlot::new(2, 2).is_err());
    let even = TermSlot::new(0, 2)?;
    let odd = TermSlot::new(1, 2)?;
    assert_eq!(even.next_after(0), Some(2));
    assert_eq!(even.next_after(1), Some(2));
    assert_eq!(odd.next_after(0), Some(1));
    assert_eq!(odd.next_after(1), Some(3));
    assert_eq!(TermSlot::new(0, 1)?.next_after(7), Some(8));
    assert_eq!(even.next_after(u64::MAX - 1), None);
    assert_eq!(odd.next_after(u64::MAX - 2), Some(u64::MAX));
    assert_eq!(odd.next_after(u64::MAX), None);
    Ok(())
}

#[test]
fn concurrent_promotions_from_one_term_get_distinct_terms_and_the_fence_keeps_one() -> CoreResult<()>
{
    let mut a = node("node-a", Some(0), 4)?;
    let mut b = node("node-b", Some(1), 4)?;
    let term_a = a.promote(20_000)?.term;
    let term_b = b.promote(20_000)?.term;
    assert_eq!((term_a, term_b), (6, 5));
    assert_ne!(term_a, term_b);

    // Whichever order the PLC sees them in, the lower term is refused once the higher wrote.
    let mut plc = FencingGuard::new();
    plc.validate_write(term_b)?;
    plc.validate_write(term_a)?;
    assert!(matches!(
        plc.validate_write(term_b),
        Err(CoreError::StaleFencingToken { .. })
    ));
    let mut plc = FencingGuard::new();
    plc.validate_write(term_a)?;
    assert!(plc.validate_write(term_b).is_err());
    Ok(())
}

#[test]
fn slotted_terms_stay_monotonic_and_in_class_across_failovers() -> CoreResult<()> {
    let mut a = node("node-a", Some(1), 0)?;
    let mut last = 0;
    let mut now = 20_000;
    for peer_term in [0_u64, 2, 7, 8] {
        a.observe_peer_lease("peer", peer_term, now, now)?;
        now += 30_000;
        a.update_connectivity(1, 1, true, now)?;
        a.tick(now)?;
        if a.role() == HaRole::Fenced {
            a.clear_fence(now, "test")?;
        }
        if a.role() == HaRole::Standby {
            let term = a.promote(now)?.term;
            assert!(
                term > last && term > peer_term,
                "{term} after {last}/{peer_term}"
            );
            assert_eq!(term % 2, 1);
            last = term;
        }
    }
    Ok(())
}

#[test]
fn unslotted_promotion_adds_one_and_exhaustion_fails_without_state_change() -> CoreResult<()> {
    let mut plain = node("solo", None, 4)?;
    assert_eq!(plain.promote(20_000)?.term, 5);

    let mut full = node("node-a", None, u64::MAX)?;
    assert!(matches!(
        full.promote(20_000),
        Err(CoreError::InvalidHaConfig { .. })
    ));
    assert_eq!(full.role(), HaRole::Standby);
    assert_eq!(full.term(), u64::MAX);
    let mut slotted = node("node-b", Some(0), u64::MAX - 1)?;
    assert!(slotted.promote(20_000).is_err());
    assert_eq!(slotted.term(), u64::MAX - 1);
    Ok(())
}
