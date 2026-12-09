use std::collections::BTreeMap;

use scadar_core::{CoreError, Quality, TagClass, TagId, TwoTierIngestPolicy};
use scadar_worm::{Ed25519SoftwareSigner, HashChain, WormRecord};

use super::{IngestItem, IngestPipeline};
use crate::error::{StoreError, StoreResult};
use crate::route::HistorianWriter;
use crate::sdt::{SdtConfig, SwingingDoorCompressor};
use crate::spill::{FileSpill, SpillConfig};
use crate::sqlite::SqliteStore;
use crate::test_support::TempPath;
use crate::traits::{AuditStore, HistorianSample, HistorianStore, HistoryQuery};

type Pipeline = IngestPipeline<SqliteStore, SqliteStore, FileSpill<IngestItem>>;

fn pipeline(
    spill: &TempPath,
    critical_cap: usize,
    writer: HistorianWriter,
    stores: (SqliteStore, SqliteStore),
) -> StoreResult<Pipeline> {
    let spill = FileSpill::open(SpillConfig::new(spill.path(), 1 << 24))?;
    let policy = TwoTierIngestPolicy::with_spill(8, critical_cap, spill)?;
    Ok(IngestPipeline::new(policy, writer, stores.0, stores.1))
}

fn stores() -> StoreResult<(SqliteStore, SqliteStore)> {
    Ok((
        SqliteStore::open_in_memory()?,
        SqliteStore::open_in_memory()?,
    ))
}

fn chain(count: u64, payload: &str) -> StoreResult<Vec<WormRecord>> {
    let signer = Ed25519SoftwareSigner::from_seed("k1", [3u8; 32]);
    let mut chain = HashChain::with_epoch(1);
    for n in 0..count {
        let ts = i64::try_from(n).map_err(|e| StoreError::Serialization(e.to_string()))?;
        chain.append(&signer, ts, "event", payload)?;
    }
    Ok(chain.records().to_vec())
}

fn submit(p: &mut Pipeline, item: IngestItem) -> StoreResult<()> {
    p.submit_critical(item)
        .map(|_| ())
        .map_err(|r| StoreError::Core(r.error))
}

fn sample(tag: u32, ts: i64, value: f64) -> HistorianSample {
    HistorianSample {
        tag_id: TagId(tag),
        timestamp_ms: ts,
        value,
        quality: Quality::Good,
    }
}

#[test]
fn crash_replay_delivers_audit_once_in_order() -> StoreResult<()> {
    let spill = TempPath::new("pipe-crash");
    let records = chain(100, "{}")?;
    let mut p = pipeline(&spill, 2, HistorianWriter::default(), stores()?)?;
    for rec in &records {
        submit(&mut p, IngestItem::Audit(rec.clone()))?;
    }
    assert_eq!(p.ingest_stats().spill_len, 98);
    assert_eq!(p.pump(12)?.delivered_critical, 12);

    let stores = p.into_stores();
    let mut p = pipeline(&spill, 2, HistorianWriter::default(), stores)?;
    assert_eq!(p.ingest_stats().spill_len, 88);
    let mut delivered = 0usize;
    loop {
        let report = p.pump(16)?;
        if report.delivered_critical == 0 {
            break;
        }
        delivered = delivered.saturating_add(report.delivered_critical);
    }
    assert_eq!(delivered, 88);
    let loaded = p.audit().load_all_audit()?;
    HashChain::verify_slice(&loaded)?;
    assert_eq!(loaded, records);
    Ok(())
}

#[test]
fn duplicate_audit_replay_is_checked_by_hash() -> StoreResult<()> {
    let spill = TempPath::new("pipe-dup");
    let records = chain(2, "{}")?;
    let forged = chain(2, r#"{"x":1}"#)?;
    let (first, second, other) = match (records.first(), records.get(1), forged.get(1)) {
        (Some(a), Some(b), Some(c)) => (a.clone(), b.clone(), c.clone()),
        _ => return Err(StoreError::Serialization("missing records".to_owned())),
    };
    let (historian, mut audit) = stores()?;
    audit.append_audit(&first)?;
    audit.append_audit(&second)?;
    let mut p = pipeline(&spill, 1, HistorianWriter::default(), (historian, audit))?;

    submit(&mut p, IngestItem::Audit(first))?;
    assert_eq!(p.pump(1)?.delivered_critical, 1);

    submit(&mut p, IngestItem::Audit(other))?;
    for _ in 0..2 {
        assert!(matches!(
            p.pump(1),
            Err(StoreError::AuditConflict { sequence: 1 })
        ));
        assert_eq!(p.ingest_stats().critical_len, 1);
    }
    assert_eq!(p.audit().load_all_audit()?, records);
    Ok(())
}

#[test]
fn compliance_sample_is_stored_raw() -> StoreResult<()> {
    let spill = TempPath::new("pipe-raw");
    let classes = BTreeMap::from([
        (TagId(1), TagClass::Compliance),
        (TagId(2), TagClass::Telemetry),
    ]);
    let mut writer = HistorianWriter::new(classes);
    writer.register_compressor(
        TagId(2),
        SwingingDoorCompressor::new(SdtConfig::new(0.1, 0, None)?),
    )?;
    let mut p = pipeline(&spill, 1, writer, stores()?)?;
    let raw: Vec<HistorianSample> = (0..5_i32)
        .map(|i| sample(1, i64::from(i) * 1000, f64::from(i)))
        .collect();
    for s in &raw {
        submit(&mut p, IngestItem::Sample(*s))?;
    }
    assert_eq!(p.pump(100)?.delivered_critical, 5);
    for i in 0..20_i32 {
        p.submit_telemetry(sample(2, i64::from(i) * 1000, f64::from(i)));
        assert_eq!(p.pump(1)?.delivered_telemetry, 1);
    }
    assert_eq!(p.flush_sdt()?, 1);

    let query = |tag| HistoryQuery {
        tag_id: TagId(tag),
        start_ms: 0,
        end_ms: 100_000,
        limit: None,
    };
    assert_eq!(p.historian().query_range(query(1))?, raw);
    assert!(p.historian().query_range(query(2))?.len() < 20);
    Ok(())
}

#[test]
fn non_finite_critical_sample_is_refused() -> StoreResult<()> {
    let spill = TempPath::new("pipe-nan");
    let mut p = pipeline(&spill, 1, HistorianWriter::default(), stores()?)?;
    let refused = p.submit_critical(IngestItem::Sample(sample(1, 0, f64::NAN)));
    assert!(matches!(
        refused.map_err(|r| r.error),
        Err(CoreError::NonFiniteValue { tag_id: 1 })
    ));
    Ok(())
}
