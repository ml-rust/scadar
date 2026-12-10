//! Two real hosts on loopback forming an HA pair over one shared simulated PLC.

use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use scadar_core::{HaRole, Role, TagId, TagValue};
use scadar_store::SqliteStore;

use super::client::{Reply, request};
use super::support::{
    DRIVER, KID, TempDir, TestResult, options, stored_chain, wait_for, write_seed,
};
use crate::config::{LoadedConfig, load};
use crate::engine::{HA_ROLE, PeerView};
use crate::host::ha_wire::{Expect, LEASE_WIRE_VERSION, LeaseMessage, PeerFault, check, sign};
use crate::host::{Host, PeerOverride, PeerState, add_user};
use crate::http::{ClientResponse, HA_LEASE_PATH, get};
use scadar_drivers::{
    DriverError, FieldDriver, PointReading, PollPlan, SimDriver, WriteAck, WriteCommand,
};

const SECRET: &str = "pair-secret-0123456789abcdef";
pub(super) const LEASE_MS: u64 = 1_500;
pub(super) const SKEW_MS: u64 = 300;
pub(super) const POLL_MS: u64 = 200;
const NONCE: &str = "00112233445566778899aabbccddeeff";

pub(super) const CATALOG: &str = "\
schema_version: 1
tags:
  - { id: 1, name: LEVEL, data_type: float }
  - { id: 2, name: FLOW, data_type: float }
";

/// One PLC image shared by both nodes, as two SCADA servers polling one device would.
struct SharedSim {
    id: String,
    plan: PollPlan,
    inner: Arc<Mutex<SimDriver>>,
}

impl FieldDriver for SharedSim {
    fn id(&self) -> &str {
        &self.id
    }

    fn plan(&self) -> &PollPlan {
        &self.plan
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<PointReading>, DriverError> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .poll(now_ms)
    }

    fn write(&mut self, command: WriteCommand) -> Result<WriteAck, DriverError> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(command)
    }
}

fn write_secret(path: &Path) -> TestResult {
    fs::write(path, SECRET)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn pair_config(
    dir: &TempDir,
    id: &str,
    peer: &str,
    priority: u32,
) -> Result<LoadedConfig, Box<dyn Error>> {
    let seed = dir.0.join("seed.hex");
    write_seed(&seed)?;
    let secret = dir.0.join("pair.secret");
    write_secret(&secret)?;
    fs::write(dir.0.join("catalog.yaml"), CATALOG)?;
    let config = format!(
        "\
schema_version: 1
node: {{ id: {id}, site: s }}
http: {{ bind: '127.0.0.1:8080', max_clients: 8, tick_ms: 250 }}
catalog: catalog.yaml
drivers:
  - id: {DRIVER}
    kind: sim
    endpoint: x
    unit_id: 1
    poll_ms: 20
    timeout_ms: 100
    watchdog_timeout_ms: 1000
    fence_register: 100
    points:
      - {{ tag: LEVEL, area: holding, address: 0, data: u16 }}
      - {{ tag: FLOW, area: holding, address: 1, data: u16 }}
storage:
  db_path: data/historian.db
  spill: {{ path: data/critical.spill, max_bytes: 1048576, sync: every_append }}
  memory_capacity: 1000
  sdt_defaults: {{ deviation: 0.0, max_interval_ms: 1000 }}
audit:
  signer: {{ kid: {KID}, seed: 'file:{seed}' }}
ha:
  mode: pair
  peer_url: 'http://127.0.0.1:1' # replaced once the peer has bound its port
  peer_id: {peer}
  peer_secret: 'file:{secret}'
  poll_ms: {POLL_MS}
  priority: {priority}
  config: {{ node_id: {id}, lease_duration_ms: {LEASE_MS}, clock_skew_margin_ms: {SKEW_MS}, min_plc_reachability_pct: 50, require_witness: false }}
auth: {{ store_path: users }}
",
        seed = seed.display(),
        secret = secret.display(),
    );
    let path = dir.0.join("scadar.yaml");
    fs::write(&path, config)?;
    let loaded = load(&path)?;
    add_user(
        &loaded,
        Some(dir.0.as_path()),
        "op",
        Role::Operator,
        "op-pass-1",
    )?;
    Ok(loaded)
}

pub(super) fn start(
    dir: &TempDir,
    loaded: &LoadedConfig,
    peer: &PeerOverride,
    plc: &Arc<Mutex<SimDriver>>,
) -> Result<(Host, SocketAddr), Box<dyn Error>> {
    let plan = plc
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .plan()
        .clone();
    let shared = SharedSim {
        id: DRIVER.to_owned(),
        plan,
        inner: Arc::clone(plc),
    };
    fs::create_dir_all(dir.0.join("data"))?;
    let mut opts = options(dir);
    opts.serve_http = true;
    opts.http_bind = Some("127.0.0.1:0".to_owned());
    opts.ha_peer_override = Some(Arc::clone(peer));
    let host = Host::assemble(
        loaded,
        opts,
        SqliteStore::open(dir.db())?,
        SqliteStore::open(dir.db())?,
        vec![Box::new(shared)],
    )?;
    let addr = host.http_addr().ok_or("http not served")?;
    Ok((host, addr))
}

pub(super) fn login(addr: SocketAddr) -> Result<String, Box<dyn Error>> {
    let body = serde_json::json!({ "user": "op", "password": "op-pass-1" }).to_string();
    let reply = request(addr, "POST", "/api/login", None, Some(&body))?;
    let json: serde_json::Value = serde_json::from_str(&reply.body)?;
    Ok(json
        .get("token")
        .and_then(serde_json::Value::as_str)
        .ok_or("no token")?
        .to_owned())
}

pub(super) fn control(
    addr: SocketAddr,
    token: &str,
    action: &str,
    id: &str,
) -> Result<Reply, Box<dyn Error>> {
    let body = serde_json::json!({
        "action": action, "tag": "LEVEL", "command_id": id, "value": 9, "reason": "TEST"
    })
    .to_string();
    request(addr, "POST", "/api/control", Some(token), Some(&body))
}

fn fetch_lease(addr: SocketAddr) -> Result<ClientResponse, Box<dyn Error>> {
    let path = format!("{HA_LEASE_PATH}?nonce={NONCE}");
    Ok(get(
        &addr.to_string(),
        &path,
        Duration::from_secs(2),
        8_192,
    )?)
}

fn expect<'a>(secret: &'a [u8], peer: &'a str, now: i64) -> Expect<'a> {
    Expect {
        secret,
        peer_id: peer,
        nonce: NONCE,
        local_now_ms: now,
        max_skew_ms: 1_000,
    }
}

fn now_ms() -> Result<i64, Box<dyn Error>> {
    Ok(i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?)
}

#[test]
fn pair_elects_one_leader_fails_over_and_rejects_forged_leases() -> TestResult {
    let (dir_a, dir_b) = (TempDir::new("pair-a")?, TempDir::new("pair-b")?);
    let loaded_a = pair_config(&dir_a, "node-a", "node-b", 10)?;
    let loaded_b = pair_config(&dir_b, "node-b", "node-a", 0)?;
    let spec = loaded_a.config.drivers.first().ok_or("no driver")?;
    let plc = Arc::new(Mutex::new(SimDriver::new(spec, &loaded_a.catalog)?));
    // Both bind port 0; each learns the other's address through its peer override.
    let (peer_of_a, peer_of_b): (PeerOverride, PeerOverride) = Default::default();
    let (host_a, addr_a) = start(&dir_a, &loaded_a, &peer_of_a, &plc)?;
    let (host_b, addr_b) = start(&dir_b, &loaded_b, &peer_of_b, &plc)?;
    *peer_of_a.write().unwrap_or_else(PoisonError::into_inner) = Some(addr_b.to_string());
    *peer_of_b.write().unwrap_or_else(PoisonError::into_inner) = Some(addr_a.to_string());

    wait_for(&host_a, "A leads", |r| r.ha.role == HaRole::Active)?;
    let b = wait_for(&host_b, "B follows A", |r| {
        r.ha.term == 2 && r.ha.peer.as_ref().is_some_and(|p| p.state == PeerState::Up)
    })?;
    assert_eq!(b.ha.role, HaRole::Standby);
    assert_eq!(host_a.health().ha.term, 2);

    // The lease endpoint verifies only under the pair secret and for the expected peer.
    let lease = fetch_lease(addr_a)?;
    let view = check(&expect(SECRET.as_bytes(), "node-a", now_ms()?), &lease)?;
    assert_eq!(view.role, HaRole::Active);
    let forged = check(
        &expect(b"wrong-secret-0123456789", "node-a", now_ms()?),
        &lease,
    );
    assert_eq!(forged, Err(PeerFault::BadMac));
    let mut tampered = lease.clone();
    tampered.body = String::from_utf8(tampered.body)?
        .replace("\"term\":2", "\"term\":9")
        .into_bytes();
    let tampered = check(&expect(SECRET.as_bytes(), "node-a", now_ms()?), &tampered);
    assert_eq!(tampered, Err(PeerFault::BadMac));
    let wrong_peer = check(&expect(SECRET.as_bytes(), "node-b", now_ms()?), &lease);
    assert!(matches!(wrong_peer, Err(PeerFault::WrongPeer { .. })));
    let skewed = check(
        &expect(
            SECRET.as_bytes(),
            "node-a",
            now_ms()?.saturating_add(60_000),
        ),
        &lease,
    );
    assert!(matches!(skewed, Err(PeerFault::Skew { .. })));

    // The follower refuses control.
    let token_b = login(addr_b)?;
    let refused = control(addr_b, &token_b, "select", "b0")?;
    assert_eq!(refused.status, 409, "{}", refused.body);

    let stopped = Instant::now();
    assert!(host_a.shutdown().clean());
    let report = wait_for(&host_b, "B takes over", |r| r.ha.role == HaRole::Active)?;
    let took = stopped.elapsed();
    let bound = Duration::from_millis(LEASE_MS + SKEW_MS + 2 * POLL_MS + 1_000);
    assert!(took <= bound, "takeover took {took:?}");
    assert_eq!(report.ha.term, 3);
    let report = wait_for(&host_b, "peer down", |r| {
        r.ha.peer
            .as_ref()
            .is_some_and(|p| p.state == PeerState::Down)
    })?;
    assert!(report.ha.peer.is_some_and(|p| p.last_error.is_some()));

    let deadline = Instant::now()
        .checked_add(Duration::from_secs(10))
        .ok_or("deadline overflow")?;
    let mut attempt = 0_u32;
    let id = loop {
        attempt = attempt.saturating_add(1);
        let id = format!("b{attempt}");
        let selected = control(addr_b, &token_b, "select", &id)?;
        if selected.status == 200 {
            break id;
        }
        if Instant::now() >= deadline {
            return Err(format!("select on the new leader refused: {}", selected.body).into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let operated = control(addr_b, &token_b, "operate", &id)?;
    assert_eq!(operated.status, 200, "{}", operated.body);
    loop {
        let term = plc
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .highest_term();
        if term == 3 {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("PLC fence register at term {term}").into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // A deposed leader's write at term 2 is refused by the PLC fence register.
    let stale = plc
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .write(WriteCommand {
            request_id: 99,
            tag_id: TagId(1),
            value: TagValue::Float(1.0),
            fencing_term: Some(2),
        });
    assert!(matches!(
        stale,
        Err(DriverError::Fenced {
            term: 2,
            highest: 3
        })
    ));

    let metrics = request(addr_b, "GET", "/metrics", None, None)?;
    assert!(
        metrics.body.contains("\nscadar_ha_leader 1\n"),
        "{}",
        metrics.body
    );
    assert!(metrics.body.contains("\nscadar_ha_term 3\n"));
    assert!(metrics.body.contains("\nscadar_ha_peer_up 0\n"));
    assert_eq!(request(addr_b, "GET", "/readyz", None, None)?.status, 200);

    assert!(host_b.shutdown().clean());
    let chain = stored_chain(&dir_b.db())?;
    let promoted = chain.iter().any(|r| {
        r.event_type == HA_ROLE
            && r.payload.contains("\"kind\":\"promote\"")
            && r.payload.contains("\"term\":3")
    });
    assert!(promoted, "no ha.role promote record at term 3 on B");
    Ok(())
}

#[test]
fn signed_lease_round_trips() -> TestResult {
    let message = LeaseMessage {
        version: LEASE_WIRE_VERSION,
        nonce: NONCE.to_owned(),
        now_ms: 5_000,
        view: PeerView {
            node_id: "node-a".to_owned(),
            role: HaRole::Standby,
            term: 3,
            lease_expires_at_ms: None,
            eligible: true,
            priority: 1,
        },
    };
    let signed = sign(SECRET.as_bytes(), &message)?;
    let response = ClientResponse {
        status: 200,
        headers: vec![("x-scadar-ha-mac".to_owned(), signed.mac.clone())],
        body: signed.body.clone(),
    };
    let view = check(&expect(SECRET.as_bytes(), "node-a", 5_500), &response)?;
    assert_eq!(view, message.view);
    let replay = Expect {
        nonce: "ffeeddccbbaa99887766554433221100",
        ..expect(SECRET.as_bytes(), "node-a", 5_500)
    };
    assert_eq!(check(&replay, &response), Err(PeerFault::Nonce));
    let missing = ClientResponse {
        headers: Vec::new(),
        ..response.clone()
    };
    assert_eq!(
        check(&expect(SECRET.as_bytes(), "node-a", 5_500), &missing),
        Err(PeerFault::BadMac)
    );
    let status = ClientResponse {
        status: 404,
        ..response
    };
    assert!(
        !check(&expect(SECRET.as_bytes(), "node-a", 5_500), &status)
            .is_err_and(|f| f.is_rejection())
    );
    Ok(())
}
