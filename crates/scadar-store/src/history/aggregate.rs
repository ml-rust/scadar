//! Pure fixed-interval aggregation over stored samples (no SQLite).
//!
//! The stored samples are the vertices of the signal: between two samples the value is
//! reconstructed linearly or stepped (see [`Interpolation`]). A segment starting at an
//! unusable sample counts as bad; time after the last sample, or before the first, is
//! not covered.

use scadar_core::Quality;

use super::types::{
    AggregateSpec, InterpolatedValue, Interpolation, IntervalAggregate, IntervalQuality,
};
use crate::error::{StoreError, StoreResult};
use crate::traits::HistorianSample;

/// Milliseconds as `f64`; exact below 2^53 ms (about 285,000 years).
#[allow(clippy::cast_precision_loss)]
const fn ms_f64(ms: i64) -> f64 {
    ms as f64
}

/// Sample whose value may be used in calculations.
fn usable(s: &HistorianSample) -> bool {
    s.quality.allows_process_evaluation() && s.value.is_finite()
}

/// Linear value between `p` and `q` at `t`.
fn lerp(p: &HistorianSample, q: &HistorianSample, t: i64) -> f64 {
    let span = q.timestamp_ms.saturating_sub(p.timestamp_ms);
    if span <= 0 {
        return p.value;
    }
    let frac = ms_f64(t.saturating_sub(p.timestamp_ms)) / ms_f64(span);
    (q.value - p.value).mul_add(frac, p.value)
}

#[derive(Debug, Clone, Copy)]
struct Acc {
    start_ms: i64,
    end_ms: i64,
    good_ms: i64,
    integral: f64,
    min: Option<f64>,
    max: Option<f64>,
    count: u64,
    first: Option<f64>,
    last: Option<f64>,
    all_good: bool,
}

impl Acc {
    const fn new(start_ms: i64, end_ms: i64) -> Self {
        Self {
            start_ms,
            end_ms,
            good_ms: 0,
            integral: 0.0,
            min: None,
            max: None,
            count: 0,
            first: None,
            last: None,
            all_good: true,
        }
    }

    fn extend(&mut self, v: f64) {
        self.min = Some(self.min.map_or(v, |m| m.min(v)));
        self.max = Some(self.max.map_or(v, |m| m.max(v)));
    }

    /// Add the part `[x, y)` of the segment from `p` to `q`.
    fn add_segment(
        &mut self,
        p: &HistorianSample,
        q: &HistorianSample,
        x: i64,
        y: i64,
        interpolation: Interpolation,
    ) {
        if !usable(p) {
            return;
        }
        let dur = y.saturating_sub(x);
        self.good_ms = self.good_ms.saturating_add(dur);
        let linear = interpolation == Interpolation::Linear && usable(q);
        if p.quality != Quality::Good || (linear && q.quality != Quality::Good) {
            self.all_good = false;
        }
        let (vx, vy) = if linear {
            (lerp(p, q, x), lerp(p, q, y))
        } else {
            (p.value, p.value)
        };
        self.integral += (vx + vy) * 0.5 * ms_f64(dur);
        self.extend(vx);
        self.extend(vy);
    }

    /// Add a stored sample lying inside the interval.
    fn add_point(&mut self, s: &HistorianSample) {
        if !usable(s) {
            self.all_good = false;
            return;
        }
        if s.quality != Quality::Good {
            self.all_good = false;
        }
        self.count = self.count.saturating_add(1);
        self.first.get_or_insert(s.value);
        self.last = Some(s.value);
        self.extend(s.value);
    }

    fn finish(&self, total_unit_ms: i64) -> IntervalAggregate {
        let span = self.end_ms.saturating_sub(self.start_ms);
        let quality = if self.good_ms == 0 {
            IntervalQuality::Bad
        } else if self.good_ms == span && self.all_good {
            IntervalQuality::Good
        } else {
            IntervalQuality::Uncertain
        };
        let good = self.good_ms > 0;
        IntervalAggregate {
            start_ms: self.start_ms,
            end_ms: self.end_ms,
            quality,
            average: good.then(|| self.integral / ms_f64(self.good_ms)),
            minimum: self.min,
            maximum: self.max,
            count: self.count,
            first: self.first,
            last: self.last,
            delta: self.first.zip(self.last).map(|(f, l)| l - f),
            total: good.then(|| self.integral / ms_f64(total_unit_ms)),
            percent_good: ms_f64(self.good_ms) / ms_f64(span) * 100.0,
            duration_bad_ms: span.saturating_sub(self.good_ms),
        }
    }
}

/// Streaming fixed-interval aggregator.
///
/// Push the last sample before the window, every sample inside it, and the first sample
/// at or after its end, in ascending time; memory is bounded by the interval count.
#[derive(Debug)]
pub struct Aggregator {
    spec: AggregateSpec,
    accs: Vec<Acc>,
    prev: Option<HistorianSample>,
}

impl Aggregator {
    /// Aggregator for `spec`; refuses invalid or oversized windows.
    pub fn new(spec: AggregateSpec) -> StoreResult<Self> {
        let count = spec.interval_count()?;
        let mut accs = Vec::with_capacity(count);
        let mut start = spec.start_ms;
        while start < spec.end_ms {
            let end = start.saturating_add(spec.step_ms).min(spec.end_ms);
            accs.push(Acc::new(start, end));
            start = end;
        }
        Ok(Self {
            spec,
            accs,
            prev: None,
        })
    }

    fn index_of(&self, t: i64) -> Option<usize> {
        let offset = t.checked_sub(self.spec.start_ms)?;
        usize::try_from(offset.checked_div(self.spec.step_ms)?).ok()
    }

    /// Feed the next sample; timestamps must strictly increase.
    pub fn push(&mut self, sample: HistorianSample) -> StoreResult<()> {
        if let Some(prev) = self.prev {
            if sample.timestamp_ms <= prev.timestamp_ms {
                return Err(StoreError::InvalidSample(format!(
                    "history timestamps must increase: {} after {}",
                    sample.timestamp_ms, prev.timestamp_ms
                )));
            }
            self.segment(&prev, &sample);
        }
        let inside = (self.spec.start_ms..self.spec.end_ms).contains(&sample.timestamp_ms);
        if let Some(acc) = inside
            .then(|| self.index_of(sample.timestamp_ms))
            .flatten()
            .and_then(|i| self.accs.get_mut(i))
        {
            acc.add_point(&sample);
        }
        self.prev = Some(sample);
        Ok(())
    }

    fn segment(&mut self, p: &HistorianSample, q: &HistorianSample) {
        let x0 = p.timestamp_ms.max(self.spec.start_ms);
        let y0 = q.timestamp_ms.min(self.spec.end_ms);
        if x0 >= y0 {
            return;
        }
        let interpolation = self.spec.interpolation;
        let Some(mut i) = self.index_of(x0) else {
            return;
        };
        while let Some(acc) = self.accs.get_mut(i) {
            let x = x0.max(acc.start_ms);
            let y = y0.min(acc.end_ms);
            if x < y {
                acc.add_segment(p, q, x, y, interpolation);
            }
            if acc.end_ms >= y0 {
                break;
            }
            i = i.saturating_add(1);
        }
    }

    /// One result per interval, in time order.
    #[must_use]
    pub fn finish(self) -> Vec<IntervalAggregate> {
        self.accs
            .iter()
            .map(|a| a.finish(self.spec.total_unit_ms))
            .collect()
    }
}

/// Value at `at_ms` from the last sample at or before it and the first sample after it.
///
/// `None` without a sample at or before `at_ms`. Past the last sample the value is held
/// and marked `Uncertain`.
#[must_use]
pub fn interpolate_at(
    before: Option<&HistorianSample>,
    after: Option<&HistorianSample>,
    at_ms: i64,
    interpolation: Interpolation,
) -> Option<InterpolatedValue> {
    let p = before.filter(|p| p.timestamp_ms <= at_ms)?;
    let held = |quality| InterpolatedValue {
        timestamp_ms: at_ms,
        value: p.value,
        quality,
    };
    if p.timestamp_ms == at_ms || !usable(p) {
        return Some(held(p.quality));
    }
    let Some(q) = after.filter(|q| q.timestamp_ms > at_ms) else {
        return Some(held(Quality::Uncertain));
    };
    let linear = interpolation == Interpolation::Linear && usable(q);
    let good = p.quality == Quality::Good && (!linear || q.quality == Quality::Good);
    let quality = if good {
        Quality::Good
    } else {
        Quality::Uncertain
    };
    if linear {
        Some(InterpolatedValue {
            timestamp_ms: at_ms,
            value: lerp(p, q, at_ms),
            quality,
        })
    } else {
        Some(held(quality))
    }
}
