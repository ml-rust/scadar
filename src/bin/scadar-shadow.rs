//! Shadow Historian and Read-Only Browser Web UI server.
//!
//! Polls a Modbus TCP PLC via `fieldr-modbus`, updates the deterministic [`scadar_core::Cvt`],
//! persists Swinging Door Trending (SDT) compressed samples and WORM [`scadar_worm::HashChain`]
//! records to [`scadar_store::SqliteStore`], and serves a zero-bundler ES2022 + Canvas 2D
//! live trend and compliance dashboard over HTTP/1.1 with JSON, SSE, and 13-byte binary deltas.

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fieldr_modbus::{FunctionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusTcpFrame};
use scadar_core::{
    Cvt, HistorianSettings, Quality, SecurityEvent, SecurityEventKind, SecuritySeverity,
    TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig, TagClass, TagDataType, TagDefinition, TagId,
    TagValue, VtqSample, WritePolicy, format_rfc5424,
};
use scadar_hmi::{
    BinaryDelta, MimicPipe, MimicPlacement, compose_isa101_mimic, encode_batch,
    validate_svg_bindings,
};
use scadar_store::{
    AuditStore, ComplianceReport, ComplianceReportRequest, ContinuousTagBinding, EffluentStandard,
    HistorianSample, HistorianStore, HistorianWriter, HistoryQuery, LabSample, SdtDefaults,
    SqliteStore, StoreError,
};
use scadar_worm::{Ed25519SoftwareSigner, HashChain, WormRecord, decode_hex};
use serde::{Deserialize, Serialize};
use symblr::SymbolRegistry;

const DEFAULT_PLC: &str = "127.0.0.1:5020";
const DEFAULT_UNIT_ID: u8 = 1;
const DEFAULT_POLL_MS: u64 = 1_000;
const DEFAULT_HTTP: &str = "127.0.0.1:8080";
const DEFAULT_DB: &str = ":memory:";
const SIGNER_KID: &str = "shadow-node-01";
const SIGNING_SEED_ENV: &str = "SCADAR_SIGNING_SEED_HEX";
const EPOCH_ENV: &str = "SCADAR_EPOCH";
const DEFAULT_EPOCH: u64 = 1;
const MAX_LAB_BODY_BYTES: usize = 65_536;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_HEADER_LINE_BYTES: usize = 8_192;

/// Static register-to-tag mapping matching `scadar-sim`.
struct RegisterSpec {
    tag_id: u32,
    name: &'static str,
    unit: &'static str,
    scale_div: f64,
    sdt_dev: f64,
}

const REGISTER_SPECS: [RegisterSpec; 7] = [
    RegisterSpec {
        tag_id: 1,
        name: "WWTP.INFLOW",
        unit: "m3/h",
        scale_div: 10.0,
        sdt_dev: 1.5,
    },
    RegisterSpec {
        tag_id: 2,
        name: "WWTP.AERATION_DO",
        unit: "mg/L",
        scale_div: 100.0,
        sdt_dev: 0.05,
    },
    RegisterSpec {
        tag_id: 3,
        name: "WWTP.BLOWER_VSD",
        unit: "%",
        scale_div: 10.0,
        sdt_dev: 0.5,
    },
    RegisterSpec {
        tag_id: 4,
        name: "WWTP.BLOWER_KW",
        unit: "kW",
        scale_div: 10.0,
        sdt_dev: 0.5,
    },
    RegisterSpec {
        tag_id: 5,
        name: "WWTP.WET_WELL_LVL",
        unit: "m",
        scale_div: 100.0,
        sdt_dev: 0.03,
    },
    RegisterSpec {
        tag_id: 6,
        name: "WWTP.CLARIFIER_TSS",
        unit: "mg/L",
        scale_div: 10.0,
        sdt_dev: 0.3,
    },
    RegisterSpec {
        tag_id: 7,
        name: "WWTP.EFFLUENT_PH",
        unit: "pH",
        scale_div: 100.0,
        sdt_dev: 0.02,
    },
];

/// Parsed CLI options for `scadar-shadow`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShadowConfig {
    plc: String,
    unit_id: u8,
    poll_ms: u64,
    http: String,
    db: String,
}

impl Default for ShadowConfig {
    fn default() -> Self {
        Self {
            plc: DEFAULT_PLC.to_owned(),
            unit_id: DEFAULT_UNIT_ID,
            poll_ms: DEFAULT_POLL_MS,
            http: DEFAULT_HTTP.to_owned(),
            db: DEFAULT_DB.to_owned(),
        }
    }
}

/// Shared runtime state accessed by the Modbus poller and HTTP server threads.
struct SharedState {
    cvt: Cvt,
    store: SqliteStore,
    chain: HashChain,
    signer: Ed25519SoftwareSigner,
    historian: HistorianWriter,
    started_at_ms: i64,
    earliest_lab_ms: Option<i64>,
    plc_connected: bool,
    poll_count: u64,
    ingest_errors: u64,
}

#[derive(Debug, Deserialize)]
struct LabSampleRequest {
    parameter: String,
    value: f64,
    unit: String,
    lab_id: String,
    operator_id: String,
    #[serde(default)]
    sample_collected_ts_ms: Option<i64>,
    #[serde(default)]
    sample_collected_ts_ns: Option<i64>,
    #[serde(default)]
    revision: Option<u32>,
}

#[derive(Debug, Serialize)]
struct LabSampleResponseDto {
    status: &'static str,
    audit_sequence: u64,
    sample: LabSample,
}

#[derive(Debug, Serialize)]
struct TagSnapshotDto {
    tag_id: u32,
    name: &'static str,
    unit: &'static str,
    value: f64,
    timestamp_ms: i64,
    quality: Quality,
}

#[derive(Debug, Serialize)]
struct CvtResponseDto {
    plc_connected: bool,
    poll_count: u64,
    ingest_errors: u64,
    worm_records: usize,
    worm_head_hash: Option<String>,
    tags: Vec<TagSnapshotDto>,
}

#[derive(Debug, Serialize)]
struct HistoryRowDto {
    tag_id: u32,
    timestamp_ms: i64,
    value: f64,
    quality: Quality,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Build the record signer from a 64-character lowercase hex Ed25519 seed.
fn signer_from_seed_hex(seed_hex: &str) -> Result<Ed25519SoftwareSigner, String> {
    let bytes = decode_hex(seed_hex.trim(), 32)
        .map_err(|e| format!("{SIGNING_SEED_ENV} must be 64 lowercase hex characters: {e}"))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{SIGNING_SEED_ENV} must decode to exactly 32 bytes"))?;
    Ok(Ed25519SoftwareSigner::from_seed(SIGNER_KID, seed))
}

/// Load the record signer from the environment; refuses to start without a seed.
fn load_signer() -> Result<Ed25519SoftwareSigner, String> {
    let seed_hex = env::var(SIGNING_SEED_ENV).map_err(|_| {
        format!(
            "{SIGNING_SEED_ENV} is not set; provide a 32-byte Ed25519 seed as 64 lowercase hex \
             characters to sign WORM audit records"
        )
    })?;
    signer_from_seed_hex(&seed_hex)
}

/// Parse the HA epoch from the environment, defaulting to 1.
fn load_epoch() -> Result<u64, String> {
    match env::var(EPOCH_ENV) {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .map_err(|e| format!("invalid {EPOCH_ENV} '{raw}': {e}")),
        Err(env::VarError::NotPresent) => Ok(DEFAULT_EPOCH),
        Err(e) => Err(format!("invalid {EPOCH_ENV}: {e}")),
    }
}

/// Append a signed audit record to the in-memory chain and persist it.
fn append_audit_event(
    state: &mut SharedState,
    timestamp_ms: i64,
    event_type: &str,
    payload: String,
) -> Result<WormRecord, String> {
    let rec = state
        .chain
        .append(&state.signer, timestamp_ms, event_type, payload)
        .map_err(|e| format!("WORM append failed: {e}"))?
        .clone();
    state
        .store
        .append_audit(&rec)
        .map_err(|e| format!("audit append error: {e}"))?;
    Ok(rec)
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<ShadowConfig>, String> {
    let mut cfg = ShadowConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--plc" => {
                cfg.plc = iter
                    .next()
                    .ok_or_else(|| "missing value for --plc".to_owned())?;
            }
            "--unit-id" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --unit-id".to_owned())?;
                cfg.unit_id = val
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --unit-id '{val}': {e}"))?;
            }
            "--poll-ms" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --poll-ms".to_owned())?;
                let ms = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --poll-ms '{val}': {e}"))?;
                if ms == 0 {
                    return Err("--poll-ms must be >= 1".to_owned());
                }
                cfg.poll_ms = ms;
            }
            "--http" => {
                cfg.http = iter
                    .next()
                    .ok_or_else(|| "missing value for --http".to_owned())?;
            }
            "--db" => {
                cfg.db = iter
                    .next()
                    .ok_or_else(|| "missing value for --db".to_owned())?;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(Some(cfg))
}

fn usage() -> &'static str {
    "usage: scadar-shadow [--plc ADDR] [--unit-id U8] [--poll-ms MS] [--http ADDR] [--db PATH]\n\
     defaults: --plc 127.0.0.1:5020 --unit-id 1 --poll-ms 1000 --http 127.0.0.1:8080 --db :memory:\n\
     env: SCADAR_SIGNING_SEED_HEX (required, 64 lowercase hex chars), SCADAR_EPOCH (default 1)"
}

fn poll_modbus_holding_registers(
    addr: &str,
    unit_id: u8,
    tx_id: u16,
    quantity: u16,
) -> Result<Vec<u16>, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect '{addr}': {e}"))?;
    let timeout = Duration::from_secs(2);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = ModbusTcpFrame::new(
        tx_id,
        unit_id,
        ModbusPdu::ReadRequest {
            function: FunctionCode::ReadHoldingRegisters,
            start_address: 0,
            quantity,
        },
    );
    let wire = req
        .encode_request()
        .map_err(|e| format!("encode request: {e}"))?;
    stream
        .write_all(&wire)
        .map_err(|e| format!("write request: {e}"))?;

    let mut mbap = [0u8; MBAP_HEADER_LEN - 1];
    stream
        .read_exact(&mut mbap)
        .map_err(|e| format!("read MBAP header: {e}"))?;
    let length = u16::from_be_bytes([mbap[4], mbap[5]]) as usize;
    if !(2..=260).contains(&length) {
        return Err(format!("invalid Modbus response length {length}"));
    }
    let mut resp_bytes = Vec::with_capacity(6 + length);
    resp_bytes.extend_from_slice(&mbap);
    let mut tail = vec![0u8; length];
    stream
        .read_exact(&mut tail)
        .map_err(|e| format!("read response PDU: {e}"))?;
    resp_bytes.extend_from_slice(&tail);

    let resp = ModbusTcpFrame::decode_response(&resp_bytes)
        .map_err(|e| format!("decode response: {e}"))?;
    match resp.pdu {
        ModbusPdu::ReadRegistersResponse { values, .. } => Ok(values),
        other => Err(format!("unexpected Modbus PDU: {other:?}")),
    }
}

/// Heartbeat interval (ms) between archived points for every shadow tag.
const SHADOW_SDT_MAX_INTERVAL_MS: u64 = 60_000;

/// Build a historian with one swinging-door compressor per catalog tag.
///
/// Per-tag deviations come from the catalog built out of [`REGISTER_SPECS`].
fn build_historian() -> Result<HistorianWriter, String> {
    let defaults = SdtDefaults::new(1.0, SHADOW_SDT_MAX_INTERVAL_MS)
        .map_err(|e| format!("invalid SDT defaults: {e}"))?;
    HistorianWriter::from_catalog(&build_tag_catalog(), defaults)
        .map_err(|e| format!("build historian: {e}"))
}

/// Count an ingest failure in shared state and log it to stderr.
fn record_ingest_error(
    state: &mut SharedState,
    ts_ms: i64,
    stage: &str,
    tag_id: TagId,
    err: &dyn std::fmt::Display,
) {
    state.ingest_errors = state.ingest_errors.saturating_add(1);
    eprintln!(
        "ingest error at {ts_ms} ms ({stage}, tag {}): {err}; total={}",
        tag_id.0, state.ingest_errors
    );
}

fn ingest_registers(state: &mut SharedState, regs: &[u16], ts_ms: i64) {
    let mut to_store = Vec::new();
    for (idx, spec) in REGISTER_SPECS.iter().enumerate() {
        let Some(&raw) = regs.get(idx) else {
            continue;
        };
        let eng_value = f64::from(raw) / spec.scale_div;
        let tag_id = TagId(spec.tag_id);
        let sample = VtqSample::new(tag_id, TagValue::Float(eng_value), ts_ms, Quality::Good);
        if let Err(e) = state.cvt.update(sample) {
            record_ingest_error(state, ts_ms, "cvt update", tag_id, &e);
        }

        match state.historian.process(HistorianSample {
            tag_id,
            timestamp_ms: ts_ms,
            value: eng_value,
            quality: Quality::Good,
        }) {
            Ok(Some(out)) => to_store.push(out),
            Ok(None) => {}
            Err(e) => record_ingest_error(state, ts_ms, "historian process", tag_id, &e),
        }
    }
    if !to_store.is_empty()
        && let Err(e) = state.store.write_samples(&to_store)
    {
        record_ingest_error(state, ts_ms, "store write", TagId(0), &e);
    }
    state.poll_count = state.poll_count.saturating_add(1);
    state.plc_connected = true;
}

fn build_cvt_dto(state: &SharedState) -> CvtResponseDto {
    let mut tags = Vec::with_capacity(REGISTER_SPECS.len());
    for spec in &REGISTER_SPECS {
        if let Some(sample) = state.cvt.get(TagId(spec.tag_id)) {
            tags.push(TagSnapshotDto {
                tag_id: spec.tag_id,
                name: spec.name,
                unit: spec.unit,
                value: sample.value.as_f64(),
                timestamp_ms: sample.timestamp_ms,
                quality: sample.quality,
            });
        }
    }
    CvtResponseDto {
        plc_connected: state.plc_connected,
        poll_count: state.poll_count,
        ingest_errors: state.ingest_errors,
        worm_records: state.chain.records().len(),
        worm_head_hash: state.chain.head_hash().map(str::to_owned),
        tags,
    }
}

fn build_binary_deltas(state: &SharedState) -> Vec<u8> {
    let mut deltas = Vec::with_capacity(REGISTER_SPECS.len());
    for spec in &REGISTER_SPECS {
        if let Some(sample) = state.cvt.get(TagId(spec.tag_id))
            && let Ok(delta) = BinaryDelta::from_vtq(sample)
        {
            deltas.push(delta);
        }
    }
    encode_batch(&deltas)
}

fn parse_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    if !head_only {
        let _ = stream.write_all(body);
    }
}

fn parse_request_line(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    Some((method, target))
}

fn faceplate_for_tag(name: &str) -> Option<&'static str> {
    match name {
        "WWTP.INFLOW" => Some("instrument-analog"),
        "WWTP.AERATION_DO" => Some("aeration-basin"),
        "WWTP.BLOWER_VSD" => Some("blower-vsd"),
        "WWTP.BLOWER_KW" => Some("power-meter"),
        "WWTP.WET_WELL_LVL" => Some("tank-level"),
        "WWTP.CLARIFIER_TSS" => Some("clarifier-tss"),
        "WWTP.EFFLUENT_PH" => Some("effluent-valve"),
        _ => None,
    }
}

fn build_tag_catalog() -> TagCatalogConfig {
    let tags = REGISTER_SPECS
        .iter()
        .map(|spec| TagDefinition {
            id: spec.tag_id,
            name: spec.name.to_owned(),
            data_type: TagDataType::Float,
            unit: Some(spec.unit.to_owned()),
            faceplate: faceplate_for_tag(spec.name).map(str::to_owned),
            max_age_ms: None,
            write_policy: WritePolicy::default(),
            class: TagClass::default(),
            historian: Some(HistorianSettings {
                sdt_deviation: Some(spec.sdt_dev),
                max_interval_ms: Some(SHADOW_SDT_MAX_INTERVAL_MS),
            }),
        })
        .collect();
    TagCatalogConfig {
        schema_version: TAG_CATALOG_SCHEMA_VERSION,
        tags,
    }
}

fn build_dashboard_html() -> Result<String, String> {
    let catalog = build_tag_catalog();
    catalog
        .validate()
        .map_err(|e| format!("invalid shadow tag catalog: {e}"))?;

    let registry = SymbolRegistry::with_builtin_symbols();
    let placements = [
        MimicPlacement {
            symbol_id: "pid.instrument.flow_transmitter".to_owned(),
            tag_id: "WWTP.INFLOW".to_owned(),
            x: 40.0,
            y: 80.0,
            width: 56.0,
            height: 56.0,
            label: "Inflow FT-01".to_owned(),
            faceplate: faceplate_for_tag("WWTP.INFLOW").map(str::to_owned),
        },
        MimicPlacement {
            symbol_id: "water.tank.storage".to_owned(),
            tag_id: "WWTP.WET_WELL_LVL".to_owned(),
            x: 180.0,
            y: 76.0,
            width: 64.0,
            height: 64.0,
            label: "Wet Well".to_owned(),
            faceplate: faceplate_for_tag("WWTP.WET_WELL_LVL").map(str::to_owned),
        },
        MimicPlacement {
            symbol_id: "pid.pump.centrifugal".to_owned(),
            tag_id: "WWTP.BLOWER_VSD".to_owned(),
            x: 330.0,
            y: 165.0,
            width: 56.0,
            height: 56.0,
            label: "Blower VSD".to_owned(),
            faceplate: faceplate_for_tag("WWTP.BLOWER_VSD").map(str::to_owned),
        },
        MimicPlacement {
            symbol_id: "iec.passive.resistor".to_owned(),
            tag_id: "WWTP.BLOWER_KW".to_owned(),
            x: 470.0,
            y: 175.0,
            width: 56.0,
            height: 32.0,
            label: "Blower Load".to_owned(),
            faceplate: faceplate_for_tag("WWTP.BLOWER_KW").map(str::to_owned),
        },
        MimicPlacement {
            symbol_id: "water.tank.storage".to_owned(),
            tag_id: "WWTP.AERATION_DO".to_owned(),
            x: 420.0,
            y: 76.0,
            width: 64.0,
            height: 64.0,
            label: "Aeration DO".to_owned(),
            faceplate: faceplate_for_tag("WWTP.AERATION_DO").map(str::to_owned),
        },
        MimicPlacement {
            symbol_id: "water.tank.storage".to_owned(),
            tag_id: "WWTP.CLARIFIER_TSS".to_owned(),
            x: 620.0,
            y: 76.0,
            width: 64.0,
            height: 64.0,
            label: "Clarifier TSS".to_owned(),
            faceplate: faceplate_for_tag("WWTP.CLARIFIER_TSS").map(str::to_owned),
        },
        MimicPlacement {
            symbol_id: "pid.valve.gate".to_owned(),
            tag_id: "WWTP.EFFLUENT_PH".to_owned(),
            x: 800.0,
            y: 80.0,
            width: 56.0,
            height: 56.0,
            label: "Effluent pH".to_owned(),
            faceplate: faceplate_for_tag("WWTP.EFFLUENT_PH").map(str::to_owned),
        },
    ];
    let pipes = [
        MimicPipe {
            points: vec![(10.0, 108.0), (40.0, 108.0)],
            label: Some("Raw Influent".to_owned()),
            primary: true,
        },
        MimicPipe {
            points: vec![(96.0, 108.0), (180.0, 108.0)],
            label: None,
            primary: true,
        },
        MimicPipe {
            points: vec![(244.0, 108.0), (420.0, 108.0)],
            label: None,
            primary: true,
        },
        MimicPipe {
            points: vec![(484.0, 108.0), (620.0, 108.0)],
            label: None,
            primary: true,
        },
        MimicPipe {
            points: vec![(684.0, 108.0), (800.0, 108.0)],
            label: None,
            primary: true,
        },
        MimicPipe {
            points: vec![(856.0, 108.0), (945.0, 108.0)],
            label: Some("Treated Effluent".to_owned()),
            primary: true,
        },
        MimicPipe {
            points: vec![(386.0, 193.0), (452.0, 193.0), (452.0, 140.0)],
            label: Some("Air Header".to_owned()),
            primary: false,
        },
        MimicPipe {
            points: vec![(470.0, 193.0), (386.0, 193.0)],
            label: None,
            primary: false,
        },
    ];

    let mimic_svg = compose_isa101_mimic(
        "WWTP Process Overview (ISA-101)",
        960.0,
        280.0,
        &registry,
        &placements,
        &pipes,
    )
    .map_err(|e| format!("failed to compose ISA-101 mimic: {e}"))?;
    validate_svg_bindings(&mimic_svg, &catalog)
        .map_err(|e| format!("mimic SVG failed catalog validation: {e}"))?;

    Ok(DASHBOARD_HTML.replacen("<!--MIMIC_SVG-->", &mimic_svg, 1))
}

enum LineReadError {
    Io,
    TooLong,
}

fn read_line_bounded(
    reader: &mut BufReader<TcpStream>,
    buf: &mut String,
    max_bytes: usize,
) -> Result<usize, LineReadError> {
    buf.clear();
    let limit = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    let bytes_read = reader
        .by_ref()
        .take(limit)
        .read_line(buf)
        .map_err(|_| LineReadError::Io)?;
    if buf.len() > max_bytes {
        return Err(LineReadError::TooLong);
    }
    Ok(bytes_read)
}

fn read_content_length(
    reader: &mut BufReader<TcpStream>,
) -> Result<Option<usize>, (&'static str, String)> {
    let mut content_length: Option<usize> = None;
    let mut line = String::new();
    for _ in 0..MAX_HTTP_HEADERS {
        let bytes_read = match read_line_bounded(reader, &mut line, MAX_HEADER_LINE_BYTES) {
            Ok(n) => n,
            Err(LineReadError::Io) => {
                return Err(("400 Bad Request", "failed to read HTTP headers".to_owned()));
            }
            Err(LineReadError::TooLong) => {
                return Err(("400 Bad Request", "header line exceeds limit".to_owned()));
            }
        };
        if bytes_read == 0 || line == "\r\n" || line == "\n" {
            return Ok(content_length);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some((name, value)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            if content_length.is_some() {
                return Err((
                    "400 Bad Request",
                    "duplicate Content-Length header".to_owned(),
                ));
            }
            let parsed = value.trim().parse::<usize>().map_err(|_| {
                (
                    "400 Bad Request",
                    "invalid Content-Length header".to_owned(),
                )
            })?;
            content_length = Some(parsed);
        }
    }
    Err(("400 Bad Request", "too many HTTP headers".to_owned()))
}

fn handle_post_lab(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    content_length: Option<usize>,
    state: &Arc<Mutex<SharedState>>,
) {
    let Some(len) = content_length else {
        write_http_response(
            stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"missing Content-Length header",
            false,
        );
        return;
    };
    if len > MAX_LAB_BODY_BYTES {
        write_http_response(
            stream,
            "413 Payload Too Large",
            "text/plain; charset=utf-8",
            b"request body exceeds 65536 bytes",
            false,
        );
        return;
    }
    let mut body = vec![0u8; len];
    if reader.read_exact(&mut body).is_err() {
        write_http_response(
            stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"incomplete request body",
            false,
        );
        return;
    }

    let req: LabSampleRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(err) => {
            let msg = format!("invalid lab sample JSON: {err}");
            write_http_response(
                stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                msg.as_bytes(),
                false,
            );
            return;
        }
    };

    let now = now_ms();
    let (collected_ms, collected_ts_ns) = if let Some(ns) = req.sample_collected_ts_ns {
        (ns.div_euclid(1_000_000), ns)
    } else if let Some(ms) = req.sample_collected_ts_ms {
        let Some(ns) = ms.checked_mul(1_000_000) else {
            write_http_response(
                stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                b"sample_collected_ts_ms overflows nanoseconds",
                false,
            );
            return;
        };
        (ms, ns)
    } else {
        (now, now.saturating_mul(1_000_000))
    };

    let sample = LabSample {
        sample_collected_ts_ns: collected_ts_ns,
        entered_ts_ns: now.saturating_mul(1_000_000),
        parameter: req.parameter,
        value: req.value,
        unit: req.unit,
        lab_id: req.lab_id,
        operator_id: req.operator_id,
        revision: req.revision.unwrap_or(1),
    };

    let Ok(mut guard) = state.lock() else {
        write_http_response(
            stream,
            "500 Internal Server Error",
            "text/plain; charset=utf-8",
            b"state lock error",
            false,
        );
        return;
    };

    if let Err(err) = guard.store.record_lab_sample(&sample) {
        let (status, msg) = match err {
            StoreError::InvalidLabSample(reason) => ("400 Bad Request", reason),
            StoreError::Sqlite(rusqlite::Error::SqliteFailure(sqlite_err, _))
                if sqlite_err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                (
                    "409 Conflict",
                    "duplicate lab sample parameter, collection timestamp, and revision".to_owned(),
                )
            }
            other => (
                "500 Internal Server Error",
                format!("lab store error: {other}"),
            ),
        };
        write_http_response(
            stream,
            status,
            "text/plain; charset=utf-8",
            msg.as_bytes(),
            false,
        );
        return;
    }

    guard.earliest_lab_ms = Some(
        guard
            .earliest_lab_ms
            .map_or(collected_ms, |prev| prev.min(collected_ms)),
    );

    let payload = serde_json::to_string(&sample).unwrap_or_default();
    let rec = match append_audit_event(&mut guard, now, "lab.sample.record", payload) {
        Ok(rec) => rec,
        Err(msg) => {
            write_http_response(
                stream,
                "500 Internal Server Error",
                "text/plain; charset=utf-8",
                msg.as_bytes(),
                false,
            );
            return;
        }
    };

    let resp = LabSampleResponseDto {
        status: "created",
        audit_sequence: rec.sequence,
        sample,
    };
    let resp_body = serde_json::to_vec(&resp).unwrap_or_default();
    write_http_response(stream, "201 Created", "application/json", &resp_body, false);
}

fn handle_http_client(
    mut stream: TcpStream,
    state: Arc<Mutex<SharedState>>,
    poll_ms: u64,
    dashboard_html: Arc<String>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    match read_line_bounded(&mut reader, &mut request_line, MAX_HEADER_LINE_BYTES) {
        Ok(_) => {}
        Err(LineReadError::TooLong) => {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                b"request line exceeds limit",
                false,
            );
            return;
        }
        Err(LineReadError::Io) => return,
    }

    let Some((method, target)) = parse_request_line(&request_line) else {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"bad request",
            false,
        );
        return;
    };

    let content_length = match read_content_length(&mut reader) {
        Ok(len) => len,
        Err((status, msg)) => {
            write_http_response(
                &mut stream,
                status,
                "text/plain; charset=utf-8",
                msg.as_bytes(),
                false,
            );
            return;
        }
    };

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    if method == "POST" {
        if path == "/api/lab" {
            handle_post_lab(&mut stream, &mut reader, content_length, &state);
        } else {
            write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                b"only GET, HEAD, and POST /api/lab are allowed",
                false,
            );
        }
        return;
    }

    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => {
            write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                b"only GET, HEAD, and POST /api/lab are allowed",
                false,
            );
            return;
        }
    };

    match path {
        "/" | "/index.html" => {
            write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                dashboard_html.as_bytes(),
                head_only,
            );
        }
        "/api/lab" => {
            write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                b"POST /api/lab required",
                head_only,
            );
        }
        "/api/cvt" => {
            let body = match state.lock() {
                Ok(guard) => serde_json::to_vec(&build_cvt_dto(&guard)).unwrap_or_default(),
                Err(_) => b"{}".to_vec(),
            };
            write_http_response(&mut stream, "200 OK", "application/json", &body, head_only);
        }
        "/api/deltas" => {
            let body = match state.lock() {
                Ok(guard) => build_binary_deltas(&guard),
                Err(_) => Vec::new(),
            };
            write_http_response(
                &mut stream,
                "200 OK",
                "application/octet-stream",
                &body,
                head_only,
            );
        }
        "/api/history" => {
            let tag_id = parse_query_param(query, "tag_id")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(1);
            let limit = parse_query_param(query, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(200)
                .min(2_000);
            let body = match state.lock() {
                Ok(guard) => {
                    let rows = guard
                        .store
                        .query_range(HistoryQuery {
                            tag_id: TagId(tag_id),
                            start_ms: 0,
                            end_ms: i64::MAX,
                            limit: Some(limit),
                        })
                        .unwrap_or_default();
                    let dto: Vec<HistoryRowDto> = rows
                        .into_iter()
                        .map(|r| HistoryRowDto {
                            tag_id: r.tag_id.0,
                            timestamp_ms: r.timestamp_ms,
                            value: r.value,
                            quality: r.quality,
                        })
                        .collect();
                    serde_json::to_vec(&dto).unwrap_or_default()
                }
                Err(_) => b"[]".to_vec(),
            };
            write_http_response(&mut stream, "200 OK", "application/json", &body, head_only);
        }
        "/api/compliance" => {
            let as_csv = parse_query_param(query, "format") == Some("csv");
            let now = now_ms();
            let result = match state.lock() {
                Ok(guard) => {
                    let period_start_ms = guard
                        .earliest_lab_ms
                        .map_or(guard.started_at_ms, |earliest| {
                            guard.started_at_ms.min(earliest)
                        });
                    let req = ComplianceReportRequest {
                        report_id: format!("SHADOW-{now}"),
                        facility_id: "WWTP-SHADOW-01".to_owned(),
                        period_start_ms,
                        period_end_ms: now.max(period_start_ms),
                        generated_at_ms: now,
                        as_of_entered_ts_ns: None,
                        standard: EffluentStandard::standard_a(),
                        tag_bindings: vec![
                            ContinuousTagBinding {
                                tag_id: TagId(6),
                                parameter: "TSS".to_owned(),
                                unit: "mg/L".to_owned(),
                            },
                            ContinuousTagBinding {
                                tag_id: TagId(7),
                                parameter: "PH".to_owned(),
                                unit: "pH".to_owned(),
                            },
                        ],
                    };
                    ComplianceReport::generate(&req, &guard.store)
                }
                Err(_) => {
                    write_http_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "text/plain; charset=utf-8",
                        b"state lock error",
                        head_only,
                    );
                    return;
                }
            };
            match result {
                Ok(report) => {
                    if as_csv {
                        let csv = report.to_csv();
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "text/csv; charset=utf-8",
                            csv.as_bytes(),
                            head_only,
                        );
                    } else {
                        let json = report
                            .to_canonical_json()
                            .unwrap_or_else(|_| "{}".to_owned());
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            json.as_bytes(),
                            head_only,
                        );
                    }
                }
                Err(e) => {
                    let msg = format!("compliance report error: {e}");
                    write_http_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "text/plain; charset=utf-8",
                        msg.as_bytes(),
                        head_only,
                    );
                }
            }
        }
        "/api/stream" => {
            let header = "HTTP/1.1 200 OK\r\n\
                          Content-Type: text/event-stream\r\n\
                          Cache-Control: no-cache\r\n\
                          Connection: keep-alive\r\n\r\n";
            if stream.write_all(header.as_bytes()).is_err() {
                return;
            }
            if head_only {
                return;
            }
            let sleep_dur = Duration::from_millis(poll_ms.max(250));
            let mut frame = Vec::with_capacity(512);
            loop {
                frame.clear();
                frame.extend_from_slice(b"data: ");
                let serialized = match state.lock() {
                    Ok(guard) => serde_json::to_writer(&mut frame, &build_cvt_dto(&guard)).is_ok(),
                    Err(_) => break,
                };
                if !serialized {
                    frame.truncate(b"data: ".len());
                }
                frame.extend_from_slice(b"\n\n");
                if stream.write_all(&frame).is_err() {
                    break;
                }
                thread::sleep(sleep_dur);
            }
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found",
                head_only,
            );
        }
    }
}

fn run() -> Result<(), String> {
    let Some(cfg) = parse_args(env::args().skip(1))? else {
        println!("{}", usage());
        return Ok(());
    };

    let signer = load_signer()?;
    let epoch = load_epoch()?;

    let store = if cfg.db == ":memory:" {
        SqliteStore::open_in_memory()
    } else {
        SqliteStore::open(&cfg.db)
    }
    .map_err(|e| format!("failed to open SQLite store '{}': {e}", cfg.db))?;
    let existing = store
        .load_all_audit()
        .map_err(|e| format!("failed to load existing audit records: {e}"))?;
    let mut chain = HashChain::from_records(existing)
        .map_err(|e| format!("existing audit chain failed verification: {e}"))?;
    chain
        .set_epoch(epoch)
        .map_err(|e| format!("refusing to start with {EPOCH_ENV}={epoch}: {e}"))?;

    let started_at_ms = now_ms();

    let dashboard_html = Arc::new(build_dashboard_html()?);

    let historian = build_historian()?;

    let mut shared = SharedState {
        cvt: Cvt::new(),
        store,
        chain,
        signer,
        historian,
        started_at_ms,
        earliest_lab_ms: None,
        plc_connected: false,
        poll_count: 0,
        ingest_errors: 0,
    };
    append_audit_event(
        &mut shared,
        started_at_ms,
        "shadow.start",
        serde_json::json!({ "plc": cfg.plc, "unit_id": cfg.unit_id }).to_string(),
    )
    .map_err(|e| format!("failed to persist boot audit record: {e}"))?;
    let state = Arc::new(Mutex::new(shared));

    // Spawn background Modbus TCP polling loop.
    let poller_state = Arc::clone(&state);
    let plc_addr = cfg.plc.clone();
    let unit_id = cfg.unit_id;
    let poll_interval = Duration::from_millis(cfg.poll_ms);
    thread::spawn(move || {
        let mut tx_id: u16 = 1;
        let mut was_connected = true;
        loop {
            let ts = now_ms();
            match poll_modbus_holding_registers(
                &plc_addr,
                unit_id,
                tx_id,
                REGISTER_SPECS.len() as u16,
            ) {
                Ok(regs) => {
                    if let Ok(mut guard) = poller_state.lock() {
                        ingest_registers(&mut guard, &regs, ts);
                    }
                    was_connected = true;
                }
                Err(err) => {
                    if was_connected {
                        let ev = SecurityEvent::new(
                            SecurityEventKind::PlcCommsLoss,
                            SecuritySeverity::Critical,
                            ts,
                            "scadar-shadow",
                            "scadar-shadow",
                            "modbus-poller",
                            format!("Modbus poll failed: {err}"),
                        )
                        .with_detail("plc", &plc_addr);
                        eprintln!("{}", format_rfc5424(&ev));
                        if let Ok(mut guard) = poller_state.lock() {
                            guard.plc_connected = false;
                            let payload =
                                serde_json::json!({ "plc": plc_addr, "error": err }).to_string();
                            if let Err(e) =
                                append_audit_event(&mut guard, ts, "plc.comms_loss", payload)
                            {
                                eprintln!("{e}");
                            }
                        }
                        was_connected = false;
                    }
                }
            }
            tx_id = tx_id.wrapping_add(1).max(1);
            thread::sleep(poll_interval);
        }
    });

    let listener = TcpListener::bind(&cfg.http)
        .map_err(|e| format!("failed to bind HTTP server on '{}': {e}", cfg.http))?;
    eprintln!(
        "scadar-shadow UI listening on http://{} (polling PLC {} unit_id={} every {}ms)",
        cfg.http, cfg.plc, cfg.unit_id, cfg.poll_ms
    );

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let st = Arc::clone(&state);
                let pms = cfg.poll_ms;
                let html = Arc::clone(&dashboard_html);
                thread::spawn(move || handle_http_client(stream, st, pms, html));
            }
            Err(e) => {
                eprintln!("HTTP accept error: {e}");
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

/// Zero-bundler ES2022 + Canvas 2D ISA-101 muted HMI, live P&ID mimic & compliance dashboard.
const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>scadar — Shadow Historian</title>
<style>
  :root { --bg:#16191d; --panel:#20252b; --border:#313842; --fg:#d9e0e7; --muted:#8c98a6; --ok:#3fb950; --warn:#d29922; --bad:#f85149; --accent:#58a6ff; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); padding:16px; }
  header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:12px; margin-bottom:16px; }
  h1 { margin:0; font-size:1.15rem; font-weight:600; letter-spacing:0.02em; }
  .badge { display:inline-block; padding:3px 8px; border-radius:4px; font-size:0.78rem; font-weight:600; background:var(--panel); border:1px solid var(--border); }
  .ok { color:var(--ok); border-color:var(--ok); }
  .bad { color:var(--bad); border-color:var(--bad); }
  .isa101-mimic { width:100%; max-height:280px; background:var(--panel); border:1px solid var(--border); border-radius:6px; display:block; margin-bottom:16px; }
  .isa101-equip { transition:color 120ms ease; }
  .state-normal { color:#8c98a6; }
  .state-warn { color:#d29922; }
  .state-alarm { color:#f85149; }
  .state-bad { color:#6e7681; opacity:0.65; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-bottom:16px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:12px; }
  .tag-name { font-size:0.78rem; color:var(--muted); margin-bottom:4px; }
  .tag-val { font-size:1.45rem; font-weight:600; font-variant-numeric:tabular-nums; }
  .tag-unit { font-size:0.85rem; color:var(--muted); margin-left:4px; }
  canvas { width:100%; height:240px; background:var(--panel); border:1px solid var(--border); border-radius:6px; display:block; }
  .row { display:flex; gap:12px; flex-wrap:wrap; margin-top:16px; align-items:center; }
  a.btn, button.btn { color:var(--accent); text-decoration:none; border:1px solid var(--border); background:var(--panel); padding:6px 12px; border-radius:4px; font-size:0.85rem; cursor:pointer; }
  .lab-panel { background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:12px; margin-top:16px; }
  .lab-panel h2 { margin:0 0 10px 0; font-size:0.95rem; font-weight:600; }
  .lab-form { display:flex; flex-wrap:wrap; gap:10px; align-items:end; }
  .lab-field { display:flex; flex-direction:column; gap:4px; font-size:0.78rem; color:var(--muted); }
  .lab-field input, .lab-field select { background:var(--bg); color:var(--fg); border:1px solid var(--border); border-radius:4px; padding:6px 8px; font-size:0.85rem; }
  pre { background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:12px; overflow:auto; font-size:0.8rem; max-height:220px; }
</style>
</head>
<body>
<header>
  <h1>scadar — Shadow Historian</h1>
  <div>
    <span id="plc-status" class="badge">PLC: connecting...</span>
    <span id="worm-status" class="badge">WORM: 0 records</span>
  </div>
</header>
<section id="mimic"><!--MIMIC_SVG--></section>
<section id="cards" class="grid"></section>
<canvas id="trend" width="960" height="240"></canvas>
<div class="row">
  <a class="btn" href="/api/compliance" target="_blank">Compliance JSON</a>
  <a class="btn" href="/api/compliance?format=csv" target="_blank">Compliance CSV</a>
  <a class="btn" href="/api/cvt" target="_blank">CVT Snapshot</a>
  <span id="delta-info" class="badge">Binary deltas: waiting...</span>
</div>
<section class="lab-panel">
  <h2>Manual Lab Sample Entry</h2>
  <form id="lab-form" class="lab-form">
    <label class="lab-field">Parameter
      <select id="lab-param" name="parameter">
        <option value="BOD5">BOD5</option>
        <option value="COD">COD</option>
        <option value="TSS">TSS</option>
        <option value="AMMONIA_N">AMMONIA_N</option>
        <option value="PH">PH</option>
      </select>
    </label>
    <label class="lab-field">Value
      <input id="lab-value" name="value" type="number" step="any" value="14.5" required>
    </label>
    <label class="lab-field">Unit
      <input id="lab-unit" name="unit" type="text" value="mg/L" required>
    </label>
    <label class="lab-field">Lab ID
      <input id="lab-id" name="lab_id" type="text" value="LAB-CERT-01" required>
    </label>
    <label class="lab-field">Operator
      <input id="lab-operator" name="operator_id" type="text" value="chemist.shadow" required>
    </label>
    <label class="lab-field">Collected At (optional)
      <input id="lab-collected" name="collected_at" type="datetime-local">
    </label>
    <button type="submit" class="btn">Record Lab Sample</button>
    <span id="lab-status" class="badge">Ready</span>
  </form>
</section>
<pre id="compliance-preview">Loading compliance summary...</pre>
<script type="module">
const cardsEl = document.getElementById('cards');
const plcEl = document.getElementById('plc-status');
const wormEl = document.getElementById('worm-status');
const deltaEl = document.getElementById('delta-info');
const compEl = document.getElementById('compliance-preview');
const labForm = document.getElementById('lab-form');
const labStatusEl = document.getElementById('lab-status');
const canvas = document.getElementById('trend');
const ctx = canvas.getContext('2d');
const history = new Map();
const colors = ['#58a6ff','#3fb950','#d29922','#bc8cff','#f778ba','#39c5cf','#ffa657'];
const tagMeta = new Map([
  [1, { name: 'WWTP.INFLOW', unit: 'm3/h' }],
  [2, { name: 'WWTP.AERATION_DO', unit: 'mg/L' }],
  [3, { name: 'WWTP.BLOWER_VSD', unit: '%' }],
  [4, { name: 'WWTP.BLOWER_KW', unit: 'kW' }],
  [5, { name: 'WWTP.WET_WELL_LVL', unit: 'm' }],
  [6, { name: 'WWTP.CLARIFIER_TSS', unit: 'mg/L' }],
  [7, { name: 'WWTP.EFFLUENT_PH', unit: 'pH' }]
]);

function qualityToStateClass(quality, tagName, value) {
  if (quality === 'Bad' || quality === 'ConfigError' || quality === 2 || quality === 4) {
    return 'state-bad';
  }
  if (quality === 'Uncertain' || quality === 1) {
    return 'state-warn';
  }
  if (tagName === 'WWTP.CLARIFIER_TSS') {
    if (value > 50.0) return 'state-alarm';
    if (value > 40.0) return 'state-warn';
  }
  if (tagName === 'WWTP.EFFLUENT_PH' && (value < 6.0 || value > 9.0)) {
    return 'state-alarm';
  }
  if (tagName === 'WWTP.AERATION_DO' && value < 1.0) {
    return 'state-warn';
  }
  return 'state-normal';
}

function updateMimicTag(tagName, value, unit, quality) {
  const stateClass = qualityToStateClass(quality, tagName, value);
  const formatted = Number.isFinite(value)
    ? (unit ? `${value.toFixed(2)} ${unit}` : value.toFixed(2))
    : '--';
  for (const el of document.querySelectorAll('[data-tag]')) {
    if (el.getAttribute('data-tag') !== tagName) continue;
    const mode = el.getAttribute('data-bind');
    if (mode === 'text') {
      el.textContent = formatted;
    } else if (mode === 'state-class') {
      el.classList.remove('state-normal', 'state-warn', 'state-alarm', 'state-bad');
      el.classList.add(stateClass);
    }
  }
}

function renderCvt(snap) {
  plcEl.textContent = snap.plc_connected ? `PLC: ONLINE (polls=${snap.poll_count})` : 'PLC: OFFLINE';
  plcEl.className = 'badge ' + (snap.plc_connected ? 'ok' : 'bad');
  const head = snap.worm_head_hash ? snap.worm_head_hash.slice(0, 12) : 'none';
  wormEl.textContent = `WORM: ${snap.worm_records} rec | head ${head}`;
  cardsEl.innerHTML = '';
  for (const t of snap.tags) {
    tagMeta.set(t.tag_id, { name: t.name, unit: t.unit });
    updateMimicTag(t.name, t.value, t.unit, t.quality);
    const arr = history.get(t.tag_id) ?? [];
    arr.push(t.value);
    if (arr.length > 90) arr.shift();
    history.set(t.tag_id, arr);
    const card = document.createElement('div');
    card.className = 'card';
    card.innerHTML = `<div class="tag-name">${t.name}</div><div class="tag-val">${t.value.toFixed(2)}<span class="tag-unit">${t.unit}</span></div>`;
    cardsEl.appendChild(card);
  }
  drawTrend(snap.tags);
}

function drawTrend(tags) {
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);
  ctx.strokeStyle = '#313842';
  for (let i = 1; i < 4; i++) {
    const y = (h / 4) * i;
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }
  tags.slice(0, 4).forEach((t, idx) => {
    const pts = history.get(t.tag_id) ?? [];
    if (pts.length < 2) return;
    const min = Math.min(...pts), max = Math.max(...pts);
    const span = Math.max(max - min, 1e-6);
    ctx.strokeStyle = colors[idx % colors.length];
    ctx.lineWidth = 2;
    ctx.beginPath();
    pts.forEach((v, i) => {
      const x = (i / (pts.length - 1)) * (w - 20) + 10;
      const y = h - 20 - ((v - min) / span) * (h - 40);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();
  });
}

async function pollDeltas() {
  try {
    const res = await fetch('/api/deltas');
    const buf = await res.arrayBuffer();
    const view = new DataView(buf);
    const count = Math.floor(buf.byteLength / 13);
    deltaEl.textContent = `Binary deltas: ${count} tags (${buf.byteLength} B)`;
    for (let i = 0; i < count; i++) {
      const offset = i * 13;
      const tagId = view.getUint32(offset, true);
      const val = view.getFloat64(offset + 4, true);
      const quality = view.getUint8(offset + 12);
      const meta = tagMeta.get(tagId);
      if (meta) {
        updateMimicTag(meta.name, val, meta.unit, quality);
      }
      if (i === 0) {
        deltaEl.title = `tag ${tagId} = ${val.toFixed(2)}`;
      }
    }
  } catch {}
}

async function pollCompliance() {
  try {
    const res = await fetch('/api/compliance');
    const data = await res.json();
    compEl.textContent = JSON.stringify({
      standard: data.provenance?.standard_name,
      overall_compliant: data.overall_compliant,
      continuous_samples: data.provenance?.continuous_sample_count,
      lab_samples: data.provenance?.lab_sample_count,
      evaluations: data.evaluations
    }, null, 2);
  } catch {}
}

labForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const collectedInput = document.getElementById('lab-collected').value;
  const payload = {
    parameter: document.getElementById('lab-param').value,
    value: Number.parseFloat(document.getElementById('lab-value').value),
    unit: document.getElementById('lab-unit').value,
    lab_id: document.getElementById('lab-id').value,
    operator_id: document.getElementById('lab-operator').value
  };
  if (collectedInput) {
    const ms = Date.parse(collectedInput);
    if (Number.isFinite(ms)) {
      payload.sample_collected_ts_ms = Math.trunc(ms);
    }
  }
  try {
    const res = await fetch('/api/lab', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (res.ok) {
      const body = await res.json();
      labStatusEl.textContent = `Saved (WORM seq ${body.audit_sequence})`;
      labStatusEl.className = 'badge ok';
      await pollCompliance();
    } else {
      const msg = await res.text();
      labStatusEl.textContent = `Error ${res.status}: ${msg}`;
      labStatusEl.className = 'badge bad';
    }
  } catch (err) {
    labStatusEl.textContent = `Request error: ${err}`;
    labStatusEl.className = 'badge bad';
  }
});

const es = new EventSource('/api/stream');
es.onmessage = (ev) => { try { renderCvt(JSON.parse(ev.data)); } catch {} };
setInterval(pollDeltas, 2000);
setInterval(pollCompliance, 5000);
pollDeltas();
pollCompliance();
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(started_at_ms: i64) -> Result<Arc<Mutex<SharedState>>, String> {
        let store =
            SqliteStore::open_in_memory().map_err(|e| format!("open in-memory store: {e}"))?;
        let signer = signer_from_seed_hex(&"07".repeat(32))?;
        let historian = build_historian()?;
        let mut shared = SharedState {
            cvt: Cvt::new(),
            store,
            chain: HashChain::with_epoch(DEFAULT_EPOCH),
            signer,
            historian,
            started_at_ms,
            earliest_lab_ms: None,
            plc_connected: false,
            poll_count: 0,
            ingest_errors: 0,
        };
        append_audit_event(&mut shared, started_at_ms, "shadow.start", "{}".to_owned())?;
        Ok(Arc::new(Mutex::new(shared)))
    }

    fn send_http(addr: std::net::SocketAddr, request: &str) -> Result<String, String> {
        let mut stream = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("write request: {e}"))?;
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .map_err(|e| format!("read response: {e}"))?;
        Ok(response)
    }

    #[test]
    fn parses_shadow_cli_and_request_lines() -> Result<(), String> {
        let cfg = parse_args(
            [
                "--plc",
                "127.0.0.1:1502",
                "--unit-id",
                "3",
                "--poll-ms",
                "500",
                "--http",
                "127.0.0.1:0",
                "--db",
                ":memory:",
            ]
            .into_iter()
            .map(str::to_owned),
        )?
        .ok_or_else(|| "expected config".to_owned())?;
        assert_eq!(cfg.plc, "127.0.0.1:1502");
        assert_eq!(cfg.unit_id, 3);
        assert_eq!(cfg.poll_ms, 500);

        assert_eq!(
            parse_request_line("GET /api/cvt HTTP/1.1\r\n"),
            Some(("GET", "/api/cvt"))
        );
        assert_eq!(parse_query_param("tag_id=6&limit=50", "tag_id"), Some("6"));
        Ok(())
    }

    #[test]
    fn dashboard_html_embeds_validated_isa101_mimic() -> Result<(), String> {
        let html = build_dashboard_html()?;
        assert!(html.contains("class=\"isa101-mimic\""));
        assert!(html.contains("data-tag=\"WWTP.INFLOW\""));
        assert!(html.contains("data-bind=\"state-class\""));
        assert!(html.contains("data-bind=\"text\""));
        assert!(html.contains("href=\"#pid.instrument.flow_transmitter\""));
        assert!(!html.contains("<!--MIMIC_SVG-->"));
        Ok(())
    }

    #[test]
    fn http_post_lab_records_backdated_sample_and_updates_compliance() -> Result<(), String> {
        let now = now_ms();
        let state = test_state(now)?;
        let html = Arc::new(build_dashboard_html()?);
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind listener: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?;

        let server_state = Arc::clone(&state);
        let server_html = Arc::clone(&html);
        let handle = thread::spawn(move || {
            for _ in 0..4 {
                if let Ok((stream, _)) = listener.accept() {
                    handle_http_client(
                        stream,
                        Arc::clone(&server_state),
                        1_000,
                        Arc::clone(&server_html),
                    );
                }
            }
        });

        let root_resp = send_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        assert!(root_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(root_resp.contains("class=\"isa101-mimic\""));

        let too_large_req =
            "POST /api/lab HTTP/1.1\r\nHost: localhost\r\nContent-Length: 70000\r\n\r\n{}";
        let too_large_resp = send_http(addr, too_large_req)?;
        assert!(too_large_resp.starts_with("HTTP/1.1 413 Payload Too Large"));

        let five_days_ago_ms = now - 5 * 86_400_000;
        let lab_json = serde_json::json!({
            "parameter": "BOD5",
            "value": 16.25,
            "unit": "mg/L",
            "lab_id": "LAB-CERT-01",
            "operator_id": "chemist.shadow",
            "sample_collected_ts_ms": five_days_ago_ms
        })
        .to_string();
        let post_req = format!(
            "POST /api/lab HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            lab_json.len(),
            lab_json
        );
        let post_resp = send_http(addr, &post_req)?;
        assert!(post_resp.starts_with("HTTP/1.1 201 Created"));
        assert!(post_resp.contains("\"audit_sequence\":1"));

        let comp_resp = send_http(
            addr,
            "GET /api/compliance HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )?;
        assert!(comp_resp.starts_with("HTTP/1.1 200 OK"));
        let (_, comp_body) = comp_resp
            .split_once("\r\n\r\n")
            .ok_or_else(|| "missing HTTP header separator".to_owned())?;
        let comp_json: serde_json::Value =
            serde_json::from_str(comp_body).map_err(|e| format!("parse compliance JSON: {e}"))?;
        assert_eq!(comp_json["provenance"]["lab_sample_count"], 1);
        assert!(comp_body.contains("BOD5"));
        assert!(comp_body.contains("16.25"));

        let _ = handle.join();
        Ok(())
    }
}
