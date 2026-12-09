//! `GET /api/history/raw` and `GET /api/history/agg`: bounded historian queries.

use scadar_core::{Permission, Quality};
use scadar_store::{
    Aggregate, AggregateSpec, Interpolation, IntervalAggregate, MAX_INTERVALS, MAX_RAW_LIMIT,
};
use serde::Serialize;
use serde_json::{Map, Value};

use super::auth::{self, TokenSource};
use super::error::ApiError;
use super::request::Request;
use super::response::Response;
use super::routes::{MAX_TAG_LEN, query_number};
use super::state::ApiBackend;

/// Path of the raw history query.
pub const HISTORY_RAW_PATH: &str = "/api/history/raw";
/// Path of the aggregate history query.
pub const HISTORY_AGG_PATH: &str = "/api/history/agg";
/// Default `limit` of `GET /api/history/raw`.
pub const DEFAULT_HISTORY_LIMIT: usize = 10_000;
/// Default totalizer unit: a per-second rate.
const DEFAULT_TOTAL_UNIT_MS: i64 = 1_000;

fn required<T: std::str::FromStr>(req: &Request, key: &str) -> Result<T, ApiError> {
    req.query_param(key)
        .ok_or_else(|| ApiError::BadRequest(format!("missing '{key}'")))?
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("invalid '{key}'")))
}

fn tag_param(req: &Request) -> Result<&str, ApiError> {
    req.query_param("tag")
        .filter(|t| !t.is_empty() && t.len() <= MAX_TAG_LEN)
        .ok_or_else(|| ApiError::BadRequest(format!("'tag' must be 1..={MAX_TAG_LEN} bytes")))
}

/// `start` and `end` in Unix milliseconds, `end` after `start`.
fn window(req: &Request) -> Result<(i64, i64), ApiError> {
    let start: i64 = required(req, "start")?;
    let end: i64 = required(req, "end")?;
    if end <= start {
        return Err(ApiError::BadRequest("'end' must be after 'start'".into()));
    }
    Ok((start, end))
}

/// Comma-separated aggregate names; `avg` when absent.
fn functions(req: &Request) -> Result<Vec<Aggregate>, ApiError> {
    let Some(raw) = req.query_param("fn") else {
        return Ok(vec![Aggregate::Average]);
    };
    let mut out = Vec::new();
    let raw = raw.replace("%2C", ",").replace("%2c", ",");
    for name in raw.split(',') {
        let agg = Aggregate::parse(name)
            .ok_or_else(|| ApiError::BadRequest(format!("unknown fn '{name}'")))?;
        if !out.contains(&agg) {
            out.push(agg);
        }
    }
    Ok(out)
}

fn view(backend: &dyn ApiBackend, req: &Request) -> Result<(), ApiError> {
    auth::require(
        backend,
        req,
        TokenSource::HeaderOrCookie,
        Permission::ViewTelemetry,
    )
    .map(|_| ())
}

#[derive(Serialize)]
struct Point {
    timestamp_ms: i64,
    value: f64,
    quality: Quality,
}

#[derive(Serialize)]
struct RawReply<'a> {
    tag: &'a str,
    start_ms: i64,
    end_ms: i64,
    samples: Vec<Point>,
}

/// Stored samples of one tag in `[start, end)`.
pub(super) fn raw(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    view(backend, req)?;
    let tag = tag_param(req)?;
    let (start_ms, end_ms) = window(req)?;
    let limit = query_number(req, "limit", DEFAULT_HISTORY_LIMIT)?;
    if limit == 0 || limit > MAX_RAW_LIMIT {
        return Err(ApiError::BadRequest(format!(
            "limit must be 1..={MAX_RAW_LIMIT}"
        )));
    }
    let samples = backend
        .history_raw(tag, start_ms, end_ms, limit)?
        .into_iter()
        .map(|s| Point {
            timestamp_ms: s.timestamp_ms,
            value: s.value,
            quality: s.quality,
        })
        .collect();
    Ok(Response::json(
        (200, "OK"),
        &RawReply {
            tag,
            start_ms,
            end_ms,
            samples,
        },
    ))
}

fn aggregate_value(r: &IntervalAggregate, agg: Aggregate) -> Value {
    let float = |v: Option<f64>| v.map_or(Value::Null, Value::from);
    match agg {
        Aggregate::Average => float(r.average),
        Aggregate::Minimum => float(r.minimum),
        Aggregate::Maximum => float(r.maximum),
        Aggregate::Count => Value::from(r.count),
        Aggregate::First => float(r.first),
        Aggregate::Last => float(r.last),
        Aggregate::Delta => float(r.delta),
        Aggregate::Total => float(r.total),
        Aggregate::PercentGood => Value::from(r.percent_good),
        Aggregate::DurationBad => Value::from(r.duration_bad_ms),
    }
}

#[derive(Serialize)]
struct AggReply<'a> {
    tag: &'a str,
    start_ms: i64,
    end_ms: i64,
    step_ms: i64,
    #[serde(rename = "fn")]
    functions: Vec<&'static str>,
    intervals: Vec<Map<String, Value>>,
}

/// Fixed-interval aggregates of one tag over `[start, end)` in `step_ms` intervals.
pub(super) fn aggregates(backend: &dyn ApiBackend, req: &Request) -> Result<Response, ApiError> {
    view(backend, req)?;
    let tag = tag_param(req)?;
    let (start_ms, end_ms) = window(req)?;
    let step_ms: i64 = required(req, "step_ms")?;
    let total_unit_ms = query_number(req, "total_unit_ms", DEFAULT_TOTAL_UNIT_MS)?;
    let fns = functions(req)?;
    let spec = AggregateSpec {
        start_ms,
        end_ms,
        step_ms,
        interpolation: Interpolation::Linear,
        total_unit_ms,
    };
    spec.interval_count()
        .map_err(|e| ApiError::BadRequest(format!("{e} (at most {MAX_INTERVALS} intervals)")))?;
    let intervals = backend
        .history_aggregates(tag, spec)?
        .iter()
        .map(|r| {
            let mut row = Map::new();
            row.insert("start_ms".into(), Value::from(r.start_ms));
            row.insert("end_ms".into(), Value::from(r.end_ms));
            row.insert(
                "quality".into(),
                serde_json::to_value(r.quality).unwrap_or(Value::Null),
            );
            for agg in &fns {
                row.insert(agg.name().into(), aggregate_value(r, *agg));
            }
            row
        })
        .collect();
    Ok(Response::json(
        (200, "OK"),
        &AggReply {
            tag,
            start_ms,
            end_ms,
            step_ms,
            functions: fns.iter().map(|a| a.name()).collect(),
            intervals,
        },
    ))
}
