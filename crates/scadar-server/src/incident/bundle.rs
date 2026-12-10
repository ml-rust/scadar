//! Assemble and sign an incident bundle from the audit store.

use std::time::{Duration, Instant};

use scadar_store::{AuditStore, SqliteStore};
use scadar_worm::{
    Ed25519SoftwareSigner, GENESIS_PREV_HASH, INCIDENT_BUNDLE_KIND, IncidentBundle,
    IncidentManifest, IncidentScope, IncidentSnapshot, KeyTrustStore, TrustRoot, WormRecord,
    WormSigner, sha256_hex,
};
use serde::Serialize;
use serde_json::json;

use super::context::IncidentContext;
use super::error::IncidentError;
use crate::engine::IncidentExportRecord;

/// Records read per store query, so the deadline is checked between chunks.
const READ_CHUNK: u64 = 1_000;

/// One export request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRequest {
    /// Window start in Unix milliseconds, inclusive.
    pub from_ms: i64,
    /// Window end in Unix milliseconds, inclusive.
    pub to_ms: i64,
    /// Exporting user.
    pub actor: String,
    /// `api` or `offline_cli`.
    pub channel: String,
    /// Export time in Unix milliseconds.
    pub now_ms: i64,
}

/// Live node state captured by an export from a running node.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveView {
    /// Health report at export.
    pub health: serde_json::Value,
    /// Active clock conditions as `code:subject`.
    pub clock_conditions: Vec<String>,
}

/// A signed bundle ready to hand out, with the record its export seals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedBundle {
    /// Bundle JSON bytes.
    pub json: Vec<u8>,
    /// Payload of the `incident.export` record to seal.
    pub record: IncidentExportRecord,
    /// Public key to pin when verifying (`scadar-verify --trust-root`).
    pub public_key_hex: String,
}

/// Sequence, time, and type of an audit record, without its payload.
#[derive(Serialize)]
struct EventRef<'a> {
    sequence: u64,
    timestamp_ms: i64,
    event_type: &'a str,
}

/// References to the records whose event type `keep` accepts.
fn refs<'a>(records: &'a [WormRecord], keep: impl Fn(&str) -> bool) -> Vec<EventRef<'a>> {
    records
        .iter()
        .filter(|r| keep(&r.event_type))
        .map(|r| EventRef {
            sequence: r.sequence,
            timestamp_ms: r.timestamp_ms,
            event_type: &r.event_type,
        })
        .collect()
}

/// Read the slice for the window: `(first_sequence, anchor_hash, records)`.
fn read_slice(
    store: &SqliteStore,
    ctx: &IncidentContext,
    req: &ExportRequest,
) -> Result<(u64, String, Vec<WormRecord>), IncidentError> {
    let deadline = Duration::from_millis(ctx.deadline_ms);
    let started = Instant::now();
    let Some((first, last)) = store.audit_window_span(req.from_ms, req.to_ms)? else {
        // Nothing in the window: anchor the empty slice on the chain head.
        return Ok(match store.latest_audit()? {
            Some(head) => (
                head.sequence.saturating_add(1),
                head.record_hash,
                Vec::new(),
            ),
            None => (0, GENESIS_PREV_HASH.to_owned(), Vec::new()),
        });
    };
    let found = last.saturating_sub(first).saturating_add(1);
    if found > ctx.max_records {
        return Err(IncidentError::TooManyRecords {
            found,
            max: ctx.max_records,
        });
    }
    let anchor = match first.checked_sub(1) {
        None => GENESIS_PREV_HASH.to_owned(),
        Some(prev) => {
            store
                .audit_by_sequence(prev)?
                .ok_or(IncidentError::MissingAnchor(prev))?
                .record_hash
        }
    };
    let mut records = Vec::with_capacity(usize::try_from(found).unwrap_or(0));
    let mut at = first;
    while at <= last {
        if started.elapsed() > deadline {
            return Err(IncidentError::DeadlineExceeded(ctx.deadline_ms));
        }
        let end = at.saturating_add(READ_CHUNK - 1).min(last);
        records.extend(store.audit_range(at, end)?);
        let Some(next) = end.checked_add(1) else {
            break;
        };
        at = next;
    }
    Ok((first, anchor, records))
}

/// Serialize `value` as the named snapshot.
fn snapshot<T: Serialize>(name: &str, value: &T) -> Result<IncidentSnapshot, IncidentError> {
    Ok(IncidentSnapshot {
        name: name.to_owned(),
        content: serde_json::to_string(value)?,
    })
}

/// The fixed snapshot set; holds node facts, config digests, assets, and event refs only.
fn snapshots(
    ctx: &IncidentContext,
    req: &ExportRequest,
    signer: &Ed25519SoftwareSigner,
    records: &[WormRecord],
    live: Option<&LiveView>,
) -> Result<Vec<IncidentSnapshot>, IncidentError> {
    let node = json!({
        "node_id": ctx.node_id,
        "site": ctx.site,
        "mode": ctx.mode,
        "scadar_version": env!("CARGO_PKG_VERSION"),
        "exported_at_ms": req.now_ms,
        "exported_by": req.actor,
        "channel": req.channel,
        "signer_kid": signer.kid(),
        "signer_public_key": signer.public_key_hex(),
    });
    let config = json!({
        "config_sha256": ctx.config_sha256,
        "catalog_sha256": ctx.catalog_sha256,
        "equipment_sha256": ctx.equipment_sha256,
        "tag_count": ctx.tag_count,
    });
    let clock_records = refs(records, |t| {
        t == "security.clock_step" || t == "security.time_sync_degraded"
    });
    let time_sync = json!({
        "observed_live": live.is_some(),
        "active_clock_conditions": live.map(|l| &l.clock_conditions),
        "clock_records_in_window": clock_records,
    });
    let health = live.map_or_else(
        || json!({ "observed_live": false, "reason": "offline export; the node was not running" }),
        |l| l.health.clone(),
    );
    Ok(vec![
        snapshot("node", &node)?,
        snapshot("config", &config)?,
        snapshot("assets", &ctx.assets)?,
        snapshot(
            "security_events",
            &refs(records, |t| t.starts_with("security.")),
        )?,
        snapshot("time_sync", &time_sync)?,
        snapshot("health", &health)?,
    ])
}

/// Read the window, sign the bundle with the node's audit key, and serialize it.
///
/// The bundle's trust store is rooted at the node's audit public key; every record in the
/// slice must be signed by that key.
pub fn build_bundle(
    store: &SqliteStore,
    ctx: &IncidentContext,
    req: &ExportRequest,
    signer: &Ed25519SoftwareSigner,
    live: Option<&LiveView>,
) -> Result<ExportedBundle, IncidentError> {
    if req.to_ms < req.from_ms {
        return Err(IncidentError::BadWindow {
            from_ms: req.from_ms,
            to_ms: req.to_ms,
        });
    }
    let (first_sequence, anchor_hash, records) = read_slice(store, ctx, req)?;
    if let Some(r) = records.iter().find(|r| r.signer_kid != signer.kid()) {
        return Err(IncidentError::ForeignSigner {
            sequence: r.sequence,
            expected: signer.kid().to_owned(),
            found: r.signer_kid.clone(),
        });
    }
    let valid_from = records
        .iter()
        .map(|r| r.timestamp_ms)
        .chain([0, req.now_ms])
        .min()
        .unwrap_or(0);
    let mut trust_store = KeyTrustStore::new(TrustRoot::from_signer(signer));
    trust_store.admit_key(signer, signer.trusted_key(valid_from))?;
    let snaps = snapshots(ctx, req, signer, &records, live)?;
    let incident_id = format!("{}-{}-{first_sequence}", ctx.node_id, req.now_ms);
    let scope = IncidentScope {
        incident_id: incident_id.clone(),
        node_id: ctx.node_id.clone(),
        window_from_ms: req.from_ms,
        window_to_ms: req.to_ms,
        first_sequence,
        anchor_hash,
    };
    let manifest = IncidentManifest::seal(scope, &records, &snaps, signer, req.now_ms)?;
    let count = u64::try_from(records.len()).unwrap_or(u64::MAX);
    let bundle = IncidentBundle {
        kind: INCIDENT_BUNDLE_KIND.to_owned(),
        manifest,
        trust_store,
        records,
        snapshots: snaps,
    };
    let json = serde_json::to_vec_pretty(&bundle)?;
    Ok(ExportedBundle {
        record: IncidentExportRecord {
            actor: req.actor.clone(),
            channel: req.channel.clone(),
            incident_id,
            from_ms: req.from_ms,
            to_ms: req.to_ms,
            records: count,
            bundle_sha256: sha256_hex(&json),
        },
        json,
        public_key_hex: signer.public_key_hex(),
    })
}
