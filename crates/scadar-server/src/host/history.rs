//! Historian queries for the web API, read on the request thread through a read-only
//! SQLite connection so the engine and storage threads are never blocked.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use scadar_core::{TagDataType, TagId};
use scadar_store::{
    AggregateSpec, HistorianSample, Interpolation, IntervalAggregate, RawQuery, SqliteStore,
    StoreError,
};

use crate::http::ApiError;

/// Tag catalog by name, as held by the host API.
pub(super) type TagIndex = BTreeMap<String, (u32, TagDataType)>;

/// Where and how long history queries may read.
pub(super) struct HistoryReader<'a> {
    pub(super) db_path: &'a Path,
    pub(super) tags: &'a TagIndex,
    pub(super) wait: Duration,
}

fn api_error(err: StoreError) -> ApiError {
    match err {
        StoreError::InvalidQuery(_) | StoreError::QueryTooLarge { .. } => {
            ApiError::BadRequest(err.to_string())
        }
        _ => ApiError::Unavailable(err.to_string()),
    }
}

impl HistoryReader<'_> {
    fn tag(&self, name: &str) -> Result<(TagId, TagDataType), ApiError> {
        self.tags
            .get(name)
            .map(|&(id, data_type)| (TagId(id), data_type))
            .ok_or_else(|| ApiError::BadRequest(format!("unknown tag '{name}'")))
    }

    fn open(&self) -> Result<(SqliteStore, Instant), ApiError> {
        let now = Instant::now();
        let deadline = now.checked_add(self.wait).unwrap_or(now);
        let store = SqliteStore::open_read_only(self.db_path).map_err(api_error)?;
        Ok((store, deadline))
    }

    /// Stored samples of `tag` in `[start_ms, end_ms)`.
    pub(super) fn raw(
        &self,
        tag: &str,
        start_ms: i64,
        end_ms: i64,
        limit: usize,
    ) -> Result<Vec<HistorianSample>, ApiError> {
        let (tag_id, _) = self.tag(tag)?;
        let (store, deadline) = self.open()?;
        let query = RawQuery {
            tag_id,
            start_ms,
            end_ms,
            limit,
        };
        store.read_raw(&query, deadline).map_err(api_error)
    }

    /// Aggregates of `tag`, interpolated linearly for floats and stepped otherwise.
    pub(super) fn aggregates(
        &self,
        tag: &str,
        mut spec: AggregateSpec,
    ) -> Result<Vec<IntervalAggregate>, ApiError> {
        let (tag_id, data_type) = self.tag(tag)?;
        spec.interpolation = Interpolation::for_data_type(data_type);
        let (store, deadline) = self.open()?;
        store
            .read_aggregates(tag_id, spec, deadline)
            .map_err(api_error)
    }
}
