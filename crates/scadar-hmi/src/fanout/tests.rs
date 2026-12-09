use super::*;
use crate::delta::decode_batch;
use scadar_core::Quality;

fn must<T>(value: Option<T>) -> HmiResult<T> {
    value.ok_or_else(|| HmiError::InvalidMimicSpec("expected Some".to_owned()))
}

fn vp(tags: &[u32]) -> BTreeSet<TagId> {
    tags.iter().map(|t| TagId(*t)).collect()
}

fn samples(items: &[(u32, f64)]) -> BTreeMap<TagId, BinaryDelta> {
    items
        .iter()
        .map(|(t, v)| (TagId(*t), BinaryDelta::new(*t, *v, Quality::Good)))
        .collect()
}

fn decode(frame: &[u8]) -> HmiResult<Vec<(u32, f64)>> {
    Ok(decode_batch(frame)?
        .iter()
        .map(|d| (d.tag_id, d.value))
        .collect())
}

fn fanout() -> HmiResult<DeltaFanout> {
    DeltaFanout::new(250)
}

#[test]
fn tick_bounds() {
    for bad in [249, 501, 0] {
        assert!(matches!(
            DeltaFanout::new(bad),
            Err(HmiError::InvalidTickInterval {
                min: 250,
                max: 500,
                ..
            })
        ));
    }
    assert!(matches!(DeltaFanout::new(250), Ok(f) if f.tick_ms() == 250));
    assert!(matches!(DeltaFanout::new(500), Ok(f) if f.tick_ms() == 500));
}

#[test]
fn identical_viewports_share_one_arc() -> HmiResult<()> {
    let mut f = fanout()?;
    let a = f.register(vp(&[1, 2]))?;
    let b = f.register(vp(&[1, 2]))?;
    let report = f.tick(&samples(&[(1, 1.0), (2, 2.0)]));
    assert_eq!(report.frames_encoded, 1);
    assert_eq!(report.frames_delivered, 2);
    assert_eq!(report.distinct_viewports, 1);
    let da = must(f.take(a)?)?;
    let db = must(f.take(b)?)?;
    assert!(Arc::ptr_eq(&da.frame, &db.frame));
    Ok(())
}

#[test]
fn filtering_order_and_roundtrip() -> HmiResult<()> {
    let mut f = fanout()?;
    let a = f.register(vp(&[3, 1]))?;
    f.tick(&samples(&[(5, 5.0), (3, 3.5), (1, -1.0), (2, 2.0)]));
    let d = must(f.take(a)?)?;
    assert_eq!(d.frame.len() % 13, 0);
    assert_eq!(decode(&d.frame)?, vec![(1, -1.0), (3, 3.5)]);
    Ok(())
}

#[test]
fn new_client_gets_full_snapshot() -> HmiResult<()> {
    let mut f = fanout()?;
    f.tick(&samples(&[(1, 1.0), (2, 2.0), (3, 3.0)]));
    let a = f.register(vp(&[1, 3, 9]))?;
    assert!(f.take(a)?.is_none());
    f.tick(&samples(&[(1, 1.0), (2, 2.0), (3, 3.0)]));
    let d = must(f.take(a)?)?;
    assert_eq!(decode(&d.frame)?, vec![(1, 1.0), (3, 3.0)]);
    assert_eq!(d.coalesced, 0);
    Ok(())
}

#[test]
fn unchanged_tick_publishes_nothing() -> HmiResult<()> {
    let mut f = fanout()?;
    let a = f.register(vp(&[1]))?;
    f.tick(&samples(&[(1, 1.0)]));
    f.take(a)?;
    let report = f.tick(&samples(&[(1, 1.0)]));
    assert_eq!(report.frames_encoded, 0);
    assert_eq!(report.frames_delivered, 0);
    assert!(f.take(a)?.is_none());
    Ok(())
}

#[test]
fn slow_client_merges_into_one_frame() -> HmiResult<()> {
    let mut f = fanout()?;
    let a = f.register(vp(&[1, 2]))?;
    f.tick(&samples(&[(1, 1.0), (2, 2.0)]));
    f.take(a)?;
    f.tick(&samples(&[(1, 10.0), (2, 2.0)]));
    let report = f.tick(&samples(&[(1, 10.0), (2, 20.0)]));
    assert_eq!(report.frames_coalesced, 1);
    let d = must(f.take(a)?)?;
    assert_eq!(d.coalesced, 1);
    assert_eq!(decode(&d.frame)?, vec![(1, 10.0), (2, 20.0)]);
    assert_eq!(f.stats(a)?.total_coalesced, 1);
    Ok(())
}

#[test]
fn same_tag_twice_keeps_last_without_duplicate() -> HmiResult<()> {
    let mut f = fanout()?;
    let a = f.register(vp(&[1]))?;
    f.tick(&samples(&[(1, 1.0)]));
    f.tick(&samples(&[(1, 2.0)]));
    f.tick(&samples(&[(1, 3.0)]));
    let d = must(f.take(a)?)?;
    assert_eq!(decode(&d.frame)?, vec![(1, 3.0)]);
    assert_eq!(d.coalesced, 2);
    Ok(())
}

#[test]
fn set_viewport_resends_snapshot() -> HmiResult<()> {
    let mut f = fanout()?;
    let a = f.register(vp(&[1]))?;
    f.tick(&samples(&[(1, 1.0), (2, 2.0)]));
    f.set_viewport(a, vp(&[2]))?;
    f.tick(&samples(&[(1, 1.0), (2, 2.0)]));
    let d = must(f.take(a)?)?;
    assert_eq!(decode(&d.frame)?, vec![(2, 2.0)]);
    Ok(())
}

#[test]
fn unregister_then_unknown_client() -> HmiResult<()> {
    let mut f = fanout()?;
    let a = f.register(vp(&[1]))?;
    f.unregister(a)?;
    assert_eq!(f.client_count(), 0);
    let expected = HmiError::UnknownClient { client_id: a.0 };
    assert_eq!(f.take(a), Err(expected.clone()));
    assert_eq!(f.stats(a), Err(expected.clone()));
    assert_eq!(f.set_viewport(a, vp(&[])), Err(expected.clone()));
    assert_eq!(f.unregister(a), Err(expected));
    Ok(())
}

#[test]
fn empty_viewport_and_absent_tag() -> HmiResult<()> {
    let mut f = fanout()?;
    let empty = f.register(vp(&[]))?;
    let a = f.register(vp(&[1, 2]))?;
    f.tick(&samples(&[(1, 1.0)]));
    assert!(f.take(empty)?.is_none());
    let d = must(f.take(a)?)?;
    assert_eq!(decode(&d.frame)?, vec![(1, 1.0)]);
    Ok(())
}

#[test]
fn counters() -> HmiResult<()> {
    let mut f = fanout()?;
    let a = f.register(vp(&[1]))?;
    let b = f.register(vp(&[2]))?;
    let r1 = f.tick(&samples(&[(1, 1.0), (2, 2.0)]));
    assert_eq!((r1.seq, r1.clients, r1.distinct_viewports), (1, 2, 2));
    assert_eq!((r1.frames_encoded, r1.frames_delivered), (2, 2));
    let r2 = f.tick(&samples(&[(1, 5.0), (2, 2.0)]));
    assert_eq!((r2.seq, r2.frames_coalesced), (2, 1));
    let d = must(f.take(a)?)?;
    assert_eq!(d.seq, 2);
    let s = f.stats(a)?;
    assert_eq!((s.total_delivered, s.last_taken_seq), (1, 2));
    assert_eq!(f.stats(b)?.total_delivered, 0);
    Ok(())
}

fn run_script() -> HmiResult<Vec<Vec<u8>>> {
    let mut f = fanout()?;
    let a = f.register(vp(&[1, 2, 3]))?;
    let b = f.register(vp(&[2, 3]))?;
    let mut out = Vec::new();
    for step in 0..6u32 {
        f.tick(&samples(&[
            (1, f64::from(step)),
            (2, 2.0),
            (3, f64::from(step / 2)),
        ]));
        if step % 2 == 1 {
            for id in [a, b] {
                if let Some(d) = f.take(id)? {
                    out.push(d.frame.to_vec());
                }
            }
        }
    }
    Ok(out)
}

#[test]
fn deterministic_across_runs() -> HmiResult<()> {
    let first = run_script()?;
    assert!(!first.is_empty());
    assert_eq!(first, run_script()?);
    Ok(())
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

type View = BTreeMap<u32, f64>;

fn expected_view(model: &View, viewport: &BTreeSet<TagId>) -> View {
    model
        .iter()
        .filter(|(t, _)| viewport.contains(&TagId(**t)))
        .map(|(t, v)| (*t, *v))
        .collect()
}

#[test]
fn model_equivalence_with_random_take_schedule() -> HmiResult<()> {
    const TAGS: u32 = 8;
    let mut rng = Lcg(0x5EED);
    let mut f = fanout()?;
    let mut clients = Vec::new();
    for _ in 0..4 {
        let viewport: BTreeSet<TagId> = (0..TAGS)
            .filter(|_| rng.next().is_multiple_of(2))
            .map(TagId)
            .collect();
        let id = f.register(viewport.clone())?;
        clients.push((id, viewport, View::new()));
    }
    let mut model = View::new();
    for _ in 0..500 {
        let mut batch = BTreeMap::new();
        for tag in 0..TAGS {
            if rng.next().is_multiple_of(3) {
                let value = f64::from(u32::try_from(rng.next() % 4).unwrap_or(0));
                batch.insert(TagId(tag), BinaryDelta::new(tag, value, Quality::Good));
                model.insert(tag, value);
            }
        }
        f.tick(&batch);
        for (id, viewport, view) in &mut clients {
            if !rng.next().is_multiple_of(3) {
                continue;
            }
            if let Some(d) = f.take(*id)? {
                for (tag, value) in decode(&d.frame)? {
                    view.insert(tag, value);
                }
                assert_eq!(*view, expected_view(&model, viewport));
            }
        }
    }
    f.tick(&BTreeMap::new());
    for (id, viewport, view) in &mut clients {
        if let Some(d) = f.take(*id)? {
            for (tag, value) in decode(&d.frame)? {
                view.insert(tag, value);
            }
        }
        assert_eq!(*view, expected_view(&model, viewport));
    }
    Ok(())
}
