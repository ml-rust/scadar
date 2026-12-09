use scadar_core::{Quality, TagDataType, TagId};
use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};

/// Largest number of intervals one aggregate query may return.
pub const MAX_INTERVALS: u64 = 10_000;
/// Largest number of samples one raw query may return.
pub const MAX_RAW_LIMIT: usize = 100_000;

/// How the value between two stored samples is reconstructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Interpolation {
    /// Straight line between neighbouring samples (analog values and SDT vertices).
    Linear,
    /// Each value holds until the next sample (booleans, integers, counters).
    Step,
}

impl Interpolation {
    /// Linear for `Float` tags, stepped for `Int` and `Bool` tags.
    #[must_use]
    pub const fn for_data_type(data_type: TagDataType) -> Self {
        match data_type {
            TagDataType::Float => Self::Linear,
            TagDataType::Int | TagDataType::Bool => Self::Step,
        }
    }
}

/// Aggregate computed per interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Aggregate {
    /// Time-weighted average over the good part of the interval.
    Average,
    /// Smallest reconstructed value.
    Minimum,
    /// Largest reconstructed value.
    Maximum,
    /// Number of usable stored samples in the interval.
    Count,
    /// First usable stored sample in the interval.
    First,
    /// Last usable stored sample in the interval.
    Last,
    /// `Last - First`.
    Delta,
    /// Time integral of the value divided by the totalizer unit.
    Total,
    /// Percentage of the interval covered by usable data.
    PercentGood,
    /// Milliseconds of the interval with bad quality or no data.
    DurationBad,
}

impl Aggregate {
    /// Every aggregate, in display order.
    pub const ALL: [Self; 10] = [
        Self::Average,
        Self::Minimum,
        Self::Maximum,
        Self::Count,
        Self::First,
        Self::Last,
        Self::Delta,
        Self::Total,
        Self::PercentGood,
        Self::DurationBad,
    ];

    /// Short name used by the web API.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Average => "avg",
            Self::Minimum => "min",
            Self::Maximum => "max",
            Self::Count => "count",
            Self::First => "first",
            Self::Last => "last",
            Self::Delta => "delta",
            Self::Total => "total",
            Self::PercentGood => "percent_good",
            Self::DurationBad => "duration_bad",
        }
    }

    /// Parse a short name produced by [`Aggregate::name`].
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }
}

/// Fixed-interval aggregate window `[start_ms, end_ms)` split into `step_ms` intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggregateSpec {
    /// Inclusive window start in Unix milliseconds.
    pub start_ms: i64,
    /// Exclusive window end in Unix milliseconds.
    pub end_ms: i64,
    /// Interval length in milliseconds; the last interval is cut at `end_ms`.
    pub step_ms: i64,
    /// Reconstruction between stored samples.
    pub interpolation: Interpolation,
    /// Totalizer time unit in milliseconds (1000 integrates a per-second rate).
    pub total_unit_ms: i64,
}

impl AggregateSpec {
    /// Number of intervals; refuses empty windows and more than [`MAX_INTERVALS`].
    pub fn interval_count(&self) -> StoreResult<usize> {
        if self.step_ms <= 0 {
            return Err(StoreError::InvalidQuery("step_ms must be positive".into()));
        }
        if self.total_unit_ms <= 0 {
            return Err(StoreError::InvalidQuery(
                "total_unit_ms must be positive".into(),
            ));
        }
        let span = window_span(self.start_ms, self.end_ms)?;
        let step = u64::try_from(self.step_ms)
            .map_err(|_| StoreError::InvalidQuery("step_ms must be positive".into()))?;
        let count = span.div_ceil(step);
        if count > MAX_INTERVALS {
            return Err(StoreError::QueryTooLarge {
                what: "intervals",
                requested: count,
                max: MAX_INTERVALS,
            });
        }
        usize::try_from(count).map_err(|_| StoreError::QueryTooLarge {
            what: "intervals",
            requested: count,
            max: MAX_INTERVALS,
        })
    }
}

/// Length of `[start_ms, end_ms)`; refuses empty, inverted, or overflowing windows.
pub(crate) fn window_span(start_ms: i64, end_ms: i64) -> StoreResult<u64> {
    end_ms
        .checked_sub(start_ms)
        .and_then(|d| u64::try_from(d).ok())
        .filter(|d| *d > 0)
        .ok_or_else(|| StoreError::InvalidQuery("end must be after start".into()))
}

/// Raw range read `[start_ms, end_ms)` of one tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawQuery {
    /// Target tag identifier.
    pub tag_id: TagId,
    /// Inclusive start in Unix milliseconds.
    pub start_ms: i64,
    /// Exclusive end in Unix milliseconds.
    pub end_ms: i64,
    /// Most samples returned, 1 to [`MAX_RAW_LIMIT`].
    pub limit: usize,
}

/// Quality of one aggregate interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntervalQuality {
    /// Full coverage and every contributing sample `Good`.
    Good,
    /// Partial coverage, or a contributing sample was not `Good`.
    Uncertain,
    /// No good data in the interval.
    Bad,
}

/// Aggregates of one interval `[start_ms, end_ms)`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IntervalAggregate {
    /// Inclusive interval start in Unix milliseconds.
    pub start_ms: i64,
    /// Exclusive interval end in Unix milliseconds.
    pub end_ms: i64,
    /// Interval quality.
    pub quality: IntervalQuality,
    /// Time-weighted average over the good part.
    pub average: Option<f64>,
    /// Smallest reconstructed value.
    pub minimum: Option<f64>,
    /// Largest reconstructed value.
    pub maximum: Option<f64>,
    /// Usable stored samples in the interval.
    pub count: u64,
    /// First usable stored sample value.
    pub first: Option<f64>,
    /// Last usable stored sample value.
    pub last: Option<f64>,
    /// `last - first`.
    pub delta: Option<f64>,
    /// Integral over the good part divided by the totalizer unit.
    pub total: Option<f64>,
    /// Percentage of the interval covered by usable data.
    pub percent_good: f64,
    /// Milliseconds of the interval with bad quality or no data.
    pub duration_bad_ms: i64,
}

/// Value reconstructed at one timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct InterpolatedValue {
    /// Requested timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Reconstructed value.
    pub value: f64,
    /// `Good` only when every sample used is `Good` and the time is bracketed.
    pub quality: Quality,
}
