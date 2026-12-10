//! A real host with a sim driver serving the HTTP API and WebSocket feed on loopback.

use std::error::Error;
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use scadar_core::{Role, TagValue};
use scadar_hmi::decode_batch;

use super::client::{Reply, open_ws, read_frame, request};
use super::support::{LEVEL, TempDir, TestResult, loaded, options, stored_chain, wait_for};
use crate::config::LoadedConfig;
use crate::host::{CommState, Host, HostError, add_user};

const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;

pub(super) fn start(dir: &TempDir) -> Result<(Host, SocketAddr), Box<dyn Error>> {
    start_loaded(dir, loaded(dir, 1_000)?)
}

/// [`start`] with a configuration already loaded from `dir`.
pub(super) fn start_loaded(
    dir: &TempDir,
    loaded: LoadedConfig,
) -> Result<(Host, SocketAddr), Box<dyn Error>> {
    add_user(
        &loaded,
        Some(dir.0.as_path()),
        "op",
        Role::Operator,
        "op-pass-1",
    )?;
    add_user(
        &loaded,
        Some(dir.0.as_path()),
        "aud",
        Role::Auditor,
        "aud-pass-1",
    )?;
    let mut options = options(dir);
    options.serve_http = true;
    options.http_bind = Some("127.0.0.1:0".to_owned());
    let host = Host::build(loaded, options)?;
    let addr = host.http_addr().ok_or("http not served")?;
    Ok((host, addr))
}

fn deadline(secs: u64) -> Result<Instant, Box<dyn Error>> {
    Ok(Instant::now()
        .checked_add(Duration::from_secs(secs))
        .ok_or("deadline overflow")?)
}

/// Repeat `f` every 20 ms until it returns `Some`, for at most 20 s.
pub(super) fn eventually<T>(
    what: &str,
    mut f: impl FnMut() -> Result<Option<T>, Box<dyn Error>>,
) -> Result<T, Box<dyn Error>> {
    let end = deadline(20)?;
    loop {
        if let Some(v) = f()? {
            return Ok(v);
        }
        if Instant::now() >= end {
            return Err(format!("timed out waiting for {what}").into());
        }
        thread::sleep(Duration::from_millis(20));
    }
}

pub(super) fn login(addr: SocketAddr, user: &str, password: &str) -> Result<Reply, Box<dyn Error>> {
    let body = serde_json::json!({ "user": user, "password": password }).to_string();
    request(addr, "POST", "/api/login", None, Some(&body))
}

pub(super) fn token_of(reply: &Reply) -> Result<String, Box<dyn Error>> {
    let json: serde_json::Value = serde_json::from_str(&reply.body)?;
    Ok(json
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or("no token in login reply")?
        .to_owned())
}

fn control(addr: SocketAddr, token: &str, action: &str, id: &str) -> Result<Reply, Box<dyn Error>> {
    let body = serde_json::json!({
        "action": action, "tag": "LEVEL", "command_id": id, "value": 7, "reason": "TEST"
    })
    .to_string();
    request(addr, "POST", "/api/control", Some(token), Some(&body))
}

fn level(host: &Host) -> Option<TagValue> {
    host.cvt()
        .read()
        .ok()
        .and_then(|m| m.get(&LEVEL).map(|s| s.value.clone()))
}

/// Read frames until one carries LEVEL = 7.
fn await_level_delta(ws: &mut TcpStream) -> TestResult {
    let end = deadline(10)?;
    while Instant::now() < end {
        let (opcode, payload) = read_frame(ws)?;
        if opcode == OP_BINARY
            && decode_batch(&payload)?
                .iter()
                .any(|d| d.tag_id == LEVEL && (d.value - 7.0).abs() < 1e-9)
        {
            return Ok(());
        }
    }
    Err("no delta with the written LEVEL value".into())
}

/// Read frames until the server's close frame.
fn await_close(ws: &mut TcpStream) -> TestResult {
    loop {
        let (opcode, _) = read_frame(ws)?;
        if opcode == OP_CLOSE {
            return Ok(());
        }
    }
}

#[test]
fn http_api_serves_probes_login_cvt_control_ws_and_audit() -> TestResult {
    let dir = TempDir::new("api")?;
    let (host, addr) = start(&dir)?;
    // Liveness tracks the engine thread, which may not have run yet right after start.
    eventually("healthz 200", || {
        Ok((request(addr, "GET", "/healthz", None, None)?.status == 200).then_some(()))
    })?;
    eventually("readyz 200", || {
        Ok((request(addr, "GET", "/readyz", None, None)?.status == 200).then_some(()))
    })?;
    let metrics = request(addr, "GET", "/metrics", None, None)?;
    assert_eq!(metrics.status, 200);
    assert!(metrics.body.contains("\nscadar_up 1\n"), "{}", metrics.body);
    assert!(
        metrics
            .body
            .contains("# TYPE scadar_driver_comm_state gauge")
    );

    let bad = login(addr, "op", "wrong-pass")?;
    assert_eq!(bad.status, 401);
    let ok = login(addr, "op", "op-pass-1")?;
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert!(ok.head.contains("Set-Cookie: scadar_session="));
    let token = token_of(&ok)?;

    eventually("cvt with samples", || {
        let reply = request(addr, "GET", "/api/cvt", Some(&token), None)?;
        assert_eq!(reply.status, 200, "{}", reply.body);
        let json: serde_json::Value = serde_json::from_str(&reply.body)?;
        let count = json
            .get("samples")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        Ok((count > 0).then_some(()))
    })?;

    let mut ws = open_ws(addr, &token)?;
    let (opcode, snapshot) = read_frame(&mut ws)?;
    assert_eq!(opcode, OP_BINARY);
    assert!(!decode_batch(&snapshot)?.is_empty());

    wait_for(&host, "driver up", |r| {
        r.ticks > 2 && r.drivers.iter().all(|d| d.comm == CommState::Up)
    })?;
    let mut attempt = 0_u32;
    let id = eventually("select accepted", || {
        attempt = attempt.saturating_add(1);
        let id = format!("c{attempt}");
        Ok((control(addr, &token, "select", &id)?.status == 200).then_some(id))
    })?;
    let operated = control(addr, &token, "operate", &id)?;
    assert_eq!(operated.status, 200, "{}", operated.body);
    eventually("LEVEL readback", || {
        Ok((level(&host) == Some(TagValue::Float(7.0))).then_some(()))
    })?;
    await_level_delta(&mut ws)?;

    let viewer = request(addr, "GET", "/api/audit?from=0&limit=5", Some(&token), None)?;
    assert_eq!(viewer.status, 403);
    let auditor = token_of(&login(addr, "aud", "aud-pass-1")?)?;
    // The first records reach the store asynchronously; wait until five are stored. FLOW is
    // critical and changes every poll, so the queue itself is rarely empty while running.
    eventually("five audit records stored", || {
        let stored = stored_chain(&dir.db()).map(|c| c.len()).unwrap_or_default();
        Ok((stored >= 5).then_some(()))
    })?;
    let export = request(
        addr,
        "GET",
        "/api/audit?from=0&limit=5",
        Some(&auditor),
        None,
    )?;
    assert_eq!(export.status, 200, "{}", export.body);
    assert_eq!(export.body.lines().count(), 5);
    assert!(export.body.contains("server.start"));

    let started = Instant::now();
    let report = host.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown took {:?}",
        started.elapsed()
    );
    assert!(report.clean(), "{report:?}");
    await_close(&mut ws)?;

    let chain = stored_chain(&dir.db())?;
    let has = |kind: &str, text: &str| {
        chain
            .iter()
            .any(|r| r.event_type == kind && r.payload.contains(text))
    };
    assert!(has("security.auth", "failure"), "no failed-login record");
    assert!(has("security.auth", "success"));
    assert!(has("sbo.operate", ""));
    assert!(has("audit.export", "\"actor\":\"aud\""));
    Ok(())
}

fn json_of(reply: &Reply) -> Result<serde_json::Value, Box<dyn Error>> {
    assert_eq!(reply.status, 200, "{}", reply.body);
    Ok(serde_json::from_str(&reply.body)?)
}

#[test]
fn history_queries_read_stored_samples() -> TestResult {
    let dir = TempDir::new("api-history")?;
    let (host, addr) = start(&dir)?;
    let token = eventually("login", || {
        let reply = login(addr, "op", "op-pass-1")?;
        (reply.status == 200).then(|| token_of(&reply)).transpose()
    })?;
    // FLOW is a compliance tag, stored raw on every poll. An average needs two
    // stored samples (one segment), so wait for both before aggregating.
    let raw = "/api/history/raw?tag=FLOW&start=0&end=9000000000000&limit=5";
    let samples = eventually("two stored FLOW samples", || {
        let json = json_of(&request(addr, "GET", raw, Some(&token), None)?)?;
        let samples = json
            .get("samples")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok((samples.len() >= 2).then_some(samples))
    })?;
    assert!(samples.len() <= 5);
    let first = samples.first().ok_or("no sample")?;
    let t = first
        .get("timestamp_ms")
        .and_then(serde_json::Value::as_i64)
        .ok_or("no timestamp")?;
    assert_eq!(first.get("quality").and_then(|q| q.as_str()), Some("Good"));

    let agg = format!(
        "/api/history/agg?tag=FLOW&start={}&end={}&step_ms=1000&fn=avg,count,percent_good",
        t.saturating_sub(5_000),
        t.saturating_add(5_000)
    );
    let json = json_of(&request(addr, "GET", &agg, Some(&token), None)?)?;
    let intervals = json
        .get("intervals")
        .and_then(serde_json::Value::as_array)
        .ok_or("no intervals")?;
    assert_eq!(intervals.len(), 10);
    let counted: u64 = intervals
        .iter()
        .filter_map(|i| i.get("count").and_then(serde_json::Value::as_u64))
        .sum();
    assert!(counted > 0, "{}", json);
    // FLOW reads 0 from the sim driver.
    assert!(intervals.iter().any(|i| {
        i.get("avg")
            .and_then(serde_json::Value::as_f64)
            .is_some_and(|v| v.abs() < 1e-9)
    }));

    let too_many = "/api/history/agg?tag=FLOW&start=0&end=20000&step_ms=1";
    assert_eq!(
        request(addr, "GET", too_many, Some(&token), None)?.status,
        400
    );
    let unknown = "/api/history/raw?tag=NOPE&start=0&end=10";
    assert_eq!(
        request(addr, "GET", unknown, Some(&token), None)?.status,
        400
    );
    assert!(host.shutdown().clean());
    Ok(())
}

#[test]
fn bind_failure_fails_the_build() -> TestResult {
    let dir = TempDir::new("api-bind")?;
    let taken = std::net::TcpListener::bind("127.0.0.1:0")?;
    let mut options = options(&dir);
    options.serve_http = true;
    options.http_bind = Some(taken.local_addr()?.to_string());
    let result = Host::build(loaded(&dir, 1_000)?, options);
    assert!(matches!(result, Err(HostError::Http(_))));
    Ok(())
}
