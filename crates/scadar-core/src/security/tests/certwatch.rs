use super::some;
use crate::error::CoreResult;
use crate::security::{CertEntry, CertTier, CertWatcher};
use crate::siem::{SecurityEventKind, SecuritySeverity};

const DAY: i64 = 86_400_000;

fn cert(id: &str, not_after_ms: i64) -> CertEntry {
    CertEntry {
        id: id.to_owned(),
        not_after_ms,
    }
}

#[test]
fn exact_boundaries() {
    assert_eq!(CertTier::from_remaining_ms(90 * DAY + 1), None);
    assert_eq!(
        CertTier::from_remaining_ms(90 * DAY),
        Some(CertTier::Days90)
    );
    assert_eq!(
        CertTier::from_remaining_ms(60 * DAY + 1),
        Some(CertTier::Days90)
    );
    assert_eq!(
        CertTier::from_remaining_ms(60 * DAY),
        Some(CertTier::Days60)
    );
    assert_eq!(
        CertTier::from_remaining_ms(30 * DAY + 1),
        Some(CertTier::Days60)
    );
    assert_eq!(
        CertTier::from_remaining_ms(30 * DAY),
        Some(CertTier::Days30)
    );
    assert_eq!(CertTier::from_remaining_ms(1), Some(CertTier::Days30));
    assert_eq!(CertTier::from_remaining_ms(0), Some(CertTier::Expired));
    assert_eq!(CertTier::from_remaining_ms(-1), Some(CertTier::Expired));
}

#[test]
fn emitted_once_across_repeated_evaluations() -> CoreResult<()> {
    let mut w = CertWatcher::new();
    let certs = [cert("a", 80 * DAY)];
    let first = w.evaluate(&certs, 0);
    assert_eq!(first.len(), 1);
    assert_eq!(some(first.first())?.tier, Some(CertTier::Days90));
    assert!(w.evaluate(&certs, 1_000).is_empty());
    assert!(w.evaluate(&certs, 2_000).is_empty());
    let next = w.evaluate(&certs, 25 * DAY);
    assert_eq!(some(next.first())?.tier, Some(CertTier::Days60));
    Ok(())
}

#[test]
fn skip_ahead_reports_worst_only() -> CoreResult<()> {
    let mut w = CertWatcher::new();
    let ev = w.evaluate(&[cert("a", 20 * DAY)], 0);
    assert_eq!(ev.len(), 1);
    assert_eq!(some(ev.first())?.tier, Some(CertTier::Days30));
    assert!(w.evaluate(&[cert("a", 20 * DAY)], 10 * DAY).is_empty());
    let ev = w.evaluate(&[cert("a", 20 * DAY)], 21 * DAY);
    let expired = some(ev.first())?;
    assert_eq!(expired.tier, Some(CertTier::Expired));
    assert!(expired.remaining_ms < 0);
    Ok(())
}

#[test]
fn renewal_clears_once_and_resets() -> CoreResult<()> {
    let mut w = CertWatcher::new();
    w.evaluate(&[cert("a", 10 * DAY)], 0);
    let ev = w.evaluate(&[cert("a", 400 * DAY)], 0);
    assert_eq!(ev.len(), 1);
    let cleared = some(ev.first())?;
    assert_eq!(cleared.tier, None);
    assert!(w.evaluate(&[cert("a", 400 * DAY)], 1).is_empty());
    let sec = cleared.to_security_event("h", "app", 5);
    assert_eq!(sec.kind, SecurityEventKind::CertExpiry);
    assert_eq!(sec.severity, SecuritySeverity::Informational);
    assert_eq!(sec.details.get("tier").map(String::as_str), Some("cleared"));
    // A later approach alerts again from scratch.
    let again = w.evaluate(&[cert("a", 400 * DAY)], 320 * DAY);
    assert_eq!(some(again.first())?.tier, Some(CertTier::Days90));
    Ok(())
}

#[test]
fn severities_by_tier() {
    assert_eq!(CertTier::Days90.severity(), SecuritySeverity::Notice);
    assert_eq!(CertTier::Days60.severity(), SecuritySeverity::Warning);
    assert_eq!(CertTier::Days30.severity(), SecuritySeverity::Error);
    assert_eq!(CertTier::Expired.severity(), SecuritySeverity::Critical);
}

#[test]
fn pruned_ids_forget_state() -> CoreResult<()> {
    let mut w = CertWatcher::new();
    assert_eq!(w.evaluate(&[cert("a", 10 * DAY)], 0).len(), 1);
    assert!(w.evaluate(&[], 0).is_empty());
    // Re-listed: treated as first sight.
    assert_eq!(w.evaluate(&[cert("a", 10 * DAY)], 0).len(), 1);
    Ok(())
}

#[test]
fn i64_extremes_do_not_overflow() -> CoreResult<()> {
    let mut w = CertWatcher::new();
    let ev = w.evaluate(&[cert("min", i64::MIN), cert("max", i64::MAX)], 0);
    assert_eq!(ev.len(), 1);
    let min = some(ev.first())?;
    assert_eq!(min.id, "min");
    assert_eq!(min.tier, Some(CertTier::Expired));
    let ev = w.evaluate(&[cert("max", i64::MAX)], i64::MIN);
    assert!(ev.is_empty());
    Ok(())
}

#[test]
fn output_sorted_by_id() -> CoreResult<()> {
    let mut w = CertWatcher::new();
    let ev = w.evaluate(
        &[
            cert("z", DAY),
            cert("a", DAY),
            cert("m", DAY),
            cert("a", 2 * DAY),
        ],
        0,
    );
    let ids: Vec<_> = ev.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, ["a", "m", "z"]);
    Ok(())
}
