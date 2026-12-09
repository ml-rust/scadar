//! Phase 0 Shadow Historian and Read-Only Browser Web UI server.
//!
//! Polls a Modbus TCP PLC via `fieldr-modbus`, updates the deterministic [`scadar_core::Cvt`],
//! persists Swinging Door Trending (SDT) compressed samples and WORM [`scadar_worm::HashChain`]
//! records to [`scadar_store::SqliteStore`], and serves a zero-bundler ES2022 + Canvas 2D
//! live trend and compliance dashboard over HTTP/1.1 with JSON, SSE, and 13-byte binary deltas.

use std::collections::BTreeMap;
use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fieldr_modbus::{FunctionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusTcpFrame};
use scadar_core::{
    Cvt, Quality, SecurityEvent, SecurityEventKind, SecuritySeverity, TagId, TagValue, VtqSample,
    format_rfc5424,
};
use scadar_hmi::{BinaryDelta, encode_batch};
use scadar_store::{
    AuditStore, ComplianceReport, ComplianceReportRequest, ContinuousTagBinding, EffluentStandard,
    HistorianSample, HistorianStore, HistoryQuery, SdtConfig, SdtPoint, SqliteStore,
    SwingingDoorCompressor,
};
use scadar_worm::HashChain;
use serde::Serialize;

const DEFAULT_PLC: &str = "127.0.0.1:5020";
const DEFAULT_UNIT_ID: u8 = 1;
const DEFAULT_POLL_MS: u64 = 1_000;
const DEFAULT_HTTP: &str = "127.0.0.1:8080";
const DEFAULT_DB: &str = ":memory:";
const SIGNER_KID: &str = "shadow-node-01";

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
    compressors: BTreeMap<TagId, SwingingDoorCompressor>,
    started_at_ms: i64,
    plc_connected: bool,
    poll_count: u64,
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
     defaults: --plc 127.0.0.1:5020 --unit-id 1 --poll-ms 1000 --http 127.0.0.1:8080 --db :memory:"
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

fn ingest_registers(state: &mut SharedState, regs: &[u16], ts_ms: i64) {
    let mut to_store = Vec::new();
    for (idx, spec) in REGISTER_SPECS.iter().enumerate() {
        let Some(&raw) = regs.get(idx) else {
            continue;
        };
        let eng_value = f64::from(raw) / spec.scale_div;
        let tag_id = TagId(spec.tag_id);
        let sample = VtqSample::new(tag_id, TagValue::Float(eng_value), ts_ms, Quality::Good);
        let _ = state.cvt.update(sample);

        if let Some(comp) = state.compressors.get_mut(&tag_id)
            && let Ok(Some(pt)) = comp.push(SdtPoint {
                timestamp_ms: ts_ms,
                value: eng_value,
                quality: Quality::Good,
            })
        {
            to_store.push(HistorianSample {
                tag_id,
                timestamp_ms: pt.timestamp_ms,
                value: pt.value,
                quality: pt.quality,
            });
        }
    }
    if !to_store.is_empty() {
        let _ = state.store.write_samples(&to_store);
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

fn handle_http_client(mut stream: TcpStream, state: Arc<Mutex<SharedState>>, poll_ms: u64) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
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

    // Strict read-only enforcement for Phase 0 Shadow Historian.
    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => {
            write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                b"read-only shadow historian: only GET and HEAD are allowed",
                false,
            );
            return;
        }
    };

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match path {
        "/" | "/index.html" => {
            write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                DASHBOARD_HTML.as_bytes(),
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
                    let req = ComplianceReportRequest {
                        report_id: format!("SHADOW-{now}"),
                        facility_id: "WWTP-SHADOW-01".to_owned(),
                        period_start_ms: guard.started_at_ms,
                        period_end_ms: now.max(guard.started_at_ms),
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
            loop {
                let payload = match state.lock() {
                    Ok(guard) => serde_json::to_string(&build_cvt_dto(&guard)).unwrap_or_default(),
                    Err(_) => break,
                };
                let frame = format!("data: {payload}\n\n");
                if stream.write_all(frame.as_bytes()).is_err() {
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

    let mut store = if cfg.db == ":memory:" {
        SqliteStore::open_in_memory()
    } else {
        SqliteStore::open(&cfg.db)
    }
    .map_err(|e| format!("failed to open SQLite store '{}': {e}", cfg.db))?;

    let started_at_ms = now_ms();
    let mut chain = HashChain::new();
    let boot_rec = chain
        .append(
            started_at_ms,
            SIGNER_KID,
            "shadow.start",
            serde_json::json!({ "plc": cfg.plc, "unit_id": cfg.unit_id }).to_string(),
        )
        .clone();
    store
        .append_audit(&boot_rec)
        .map_err(|e| format!("failed to persist boot audit record: {e}"))?;

    let mut compressors = BTreeMap::new();
    for spec in &REGISTER_SPECS {
        let sdt_cfg = SdtConfig::new(spec.sdt_dev, 0, Some(60_000))
            .map_err(|e| format!("invalid SDT config: {e}"))?;
        compressors.insert(TagId(spec.tag_id), SwingingDoorCompressor::new(sdt_cfg));
    }

    let state = Arc::new(Mutex::new(SharedState {
        cvt: Cvt::new(),
        store,
        chain,
        compressors,
        started_at_ms,
        plc_connected: false,
        poll_count: 0,
    }));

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
                            let rec = guard
                                .chain
                                .append(
                                    ts,
                                    SIGNER_KID,
                                    "plc.comms_loss",
                                    serde_json::json!({ "plc": plc_addr, "error": err })
                                        .to_string(),
                                )
                                .clone();
                            let _ = guard.store.append_audit(&rec);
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
                thread::spawn(move || handle_http_client(stream, st, pms));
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

/// Zero-bundler ES2022 + Canvas 2D read-only ISA-101 muted HMI & compliance dashboard.
const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>scadar — Phase 0 Shadow Historian</title>
<style>
  :root { --bg:#16191d; --panel:#20252b; --border:#313842; --fg:#d9e0e7; --muted:#8c98a6; --ok:#3fb950; --warn:#d29922; --bad:#f85149; --accent:#58a6ff; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); padding:16px; }
  header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; border-bottom:1px solid var(--border); padding-bottom:12px; margin-bottom:16px; }
  h1 { margin:0; font-size:1.15rem; font-weight:600; letter-spacing:0.02em; }
  .badge { display:inline-block; padding:3px 8px; border-radius:4px; font-size:0.78rem; font-weight:600; background:var(--panel); border:1px solid var(--border); }
  .ok { color:var(--ok); border-color:var(--ok); }
  .bad { color:var(--bad); border-color:var(--bad); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-bottom:16px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:12px; }
  .tag-name { font-size:0.78rem; color:var(--muted); margin-bottom:4px; }
  .tag-val { font-size:1.45rem; font-weight:600; font-variant-numeric:tabular-nums; }
  .tag-unit { font-size:0.85rem; color:var(--muted); margin-left:4px; }
  canvas { width:100%; height:240px; background:var(--panel); border:1px solid var(--border); border-radius:6px; display:block; }
  .row { display:flex; gap:12px; flex-wrap:wrap; margin-top:16px; align-items:center; }
  a.btn { color:var(--accent); text-decoration:none; border:1px solid var(--border); background:var(--panel); padding:6px 12px; border-radius:4px; font-size:0.85rem; }
  pre { background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:12px; overflow:auto; font-size:0.8rem; max-height:220px; }
</style>
</head>
<body>
<header>
  <h1>scadar — Phase 0 Shadow Historian (Read-Only)</h1>
  <div>
    <span id="plc-status" class="badge">PLC: connecting...</span>
    <span id="worm-status" class="badge">WORM: 0 records</span>
  </div>
</header>
<section id="cards" class="grid"></section>
<canvas id="trend" width="960" height="240"></canvas>
<div class="row">
  <a class="btn" href="/api/compliance" target="_blank">Compliance JSON</a>
  <a class="btn" href="/api/compliance?format=csv" target="_blank">Compliance CSV</a>
  <a class="btn" href="/api/cvt" target="_blank">CVT Snapshot</a>
  <span id="delta-info" class="badge">Binary deltas: waiting...</span>
</div>
<pre id="compliance-preview">Loading compliance summary...</pre>
<script type="module">
const cardsEl = document.getElementById('cards');
const plcEl = document.getElementById('plc-status');
const wormEl = document.getElementById('worm-status');
const deltaEl = document.getElementById('delta-info');
const compEl = document.getElementById('compliance-preview');
const canvas = document.getElementById('trend');
const ctx = canvas.getContext('2d');
const history = new Map();
const colors = ['#58a6ff','#3fb950','#d29922','#bc8cff','#f778ba','#39c5cf','#ffa657'];

function renderCvt(snap) {
  plcEl.textContent = snap.plc_connected ? `PLC: ONLINE (polls=${snap.poll_count})` : 'PLC: OFFLINE';
  plcEl.className = 'badge ' + (snap.plc_connected ? 'ok' : 'bad');
  const head = snap.worm_head_hash ? snap.worm_head_hash.slice(0, 12) : 'none';
  wormEl.textContent = `WORM: ${snap.worm_records} rec | head ${head}`;
  cardsEl.innerHTML = '';
  for (const t of snap.tags) {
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
    if (count > 0) {
      const firstId = view.getUint32(0, true);
      const firstVal = view.getFloat64(4, true);
      deltaEl.title = `tag ${firstId} = ${firstVal.toFixed(2)}`;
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
}
