mod aggregate;
#[cfg(test)]
mod aggregate_tests;
mod read;
#[cfg(test)]
mod read_tests;
mod types;

pub use aggregate::{Aggregator, interpolate_at};
pub use types::{
    Aggregate, AggregateSpec, InterpolatedValue, Interpolation, IntervalAggregate, IntervalQuality,
    MAX_INTERVALS, MAX_RAW_LIMIT, RawQuery,
};
