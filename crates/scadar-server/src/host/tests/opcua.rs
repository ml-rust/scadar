//! OPC UA server against the async-opcua client: browse, read, subscribe, and logins.

use std::fs;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use opcua::client::{ClientBuilder, DataChangeCallback, IdentityToken, MonitoredItem, Session};
use opcua::types::{
    BrowseDescription, BrowseDirection, BrowseResultMask, DataValue, MessageSecurityMode,
    MonitoredItemCreateRequest, NodeId, ObjectId, ReadValueId, ReferenceTypeId, StatusCode,
    TimestampsToReturn, UserTokenPolicy, Variant,
};
use scadar_core::Role;
use scadar_store::SqliteStore;
use tokio::runtime::Runtime;
use tokio::time::timeout;

use super::support::{TempDir, TestResult, loaded, options, stored_chain};
use crate::config::{
    DriverArea, LoadedConfig, OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaServerSecurity,
};
use crate::host::{Host, add_user};
use scadar_drivers::SimDriver;

const USER: &str = "viewer1";
const PASS: &str = "view-pass-1";
const WAIT: Duration = Duration::from_secs(20);

type Boxed = Box<dyn std::error::Error>;

/// Host with a ramping LEVEL tag, HTTP and OPC UA on ephemeral ports, one viewer account.
fn start(dir: &TempDir) -> Result<(Host, LoadedConfig), Boxed> {
    let mut loaded = loaded(dir, 10_000)?;
    add_user(&loaded, Some(dir.0.as_path()), USER, Role::Viewer, PASS)?;
    let ua = &mut loaded.config.opcua_server;
    ua.enabled = true;
    ua.allow_insecure = true;
    ua.security = vec![OpcUaServerSecurity {
        policy: OpcUaSecurityPolicy::None,
        mode: OpcUaSecurityMode::None,
    }];
    let spec = loaded.config.drivers.first().ok_or("no driver")?;
    let mut sim = SimDriver::new(spec, &loaded.catalog)?;
    for poll in 1..=3_000_u16 {
        sim.script(u64::from(poll), DriverArea::Holding, 0, poll);
    }
    fs::create_dir_all(dir.0.join("data"))?;
    let mut opts = options(dir);
    opts.serve_http = true;
    opts.http_bind = Some("127.0.0.1:0".to_owned());
    opts.opcua_bind = Some("127.0.0.1:0".to_owned());
    let host = Host::assemble(
        &loaded,
        opts,
        SqliteStore::open(dir.db())?,
        SqliteStore::open(dir.db())?,
        vec![Box::new(sim)],
    )?;
    Ok((host, loaded))
}

/// Connect as `identity`; `None` when the session does not activate.
fn connect(
    rt: &Runtime,
    dir: &TempDir,
    url: &str,
    identity: IdentityToken,
) -> Result<Option<Arc<Session>>, Boxed> {
    let mut client = ClientBuilder::new()
        .application_name("scadar test client")
        .application_uri("urn:scadar-test-client")
        .pki_dir(dir.0.join("client-pki"))
        .create_sample_keypair(true)
        .trust_server_certs(true)
        .session_retry_limit(0)
        .request_timeout(Duration::from_secs(5))
        .client()
        .map_err(|e| e.join("; "))?;
    rt.block_on(async {
        let endpoint = (
            url,
            "None",
            MessageSecurityMode::None,
            UserTokenPolicy::anonymous(),
        );
        let (session, event_loop) = client
            .connect_to_matching_endpoint(endpoint, identity)
            .await?;
        tokio::spawn(event_loop.run());
        let up = timeout(Duration::from_secs(10), session.wait_for_connection()).await;
        Ok::<_, Boxed>(matches!(up, Ok(true)).then_some(session))
    })
}

fn browse(rt: &Runtime, session: &Session, node: NodeId) -> Result<Vec<(String, NodeId)>, Boxed> {
    let desc = BrowseDescription {
        node_id: node,
        browse_direction: BrowseDirection::Forward,
        reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
        include_subtypes: true,
        node_class_mask: 0,
        result_mask: BrowseResultMask::All as u32,
    };
    let results = rt.block_on(session.browse(&[desc], 1_000, None))?;
    let refs = results
        .into_iter()
        .next()
        .and_then(|r| r.references)
        .unwrap_or_default();
    Ok(refs
        .into_iter()
        .map(|r| (r.browse_name.name.to_string(), r.node_id.node_id))
        .collect())
}

fn find(refs: &[(String, NodeId)], name: &str) -> Result<NodeId, Boxed> {
    refs.iter()
        .find(|(n, _)| n == name)
        .map(|(_, id)| id.clone())
        .ok_or_else(|| format!("{name} not found in {refs:?}").into())
}

fn level(v: &DataValue) -> Option<f64> {
    match v.value {
        Some(Variant::Double(x)) => Some(x),
        _ => None,
    }
}

/// Wait for two different LEVEL values pushed through the subscription.
fn changes(rx: &Receiver<DataValue>) -> TestResult {
    let deadline = Instant::now() + WAIT;
    let mut seen: Option<f64> = None;
    while Instant::now() < deadline {
        let Ok(v) = rx.recv_timeout(Duration::from_millis(200)) else {
            continue;
        };
        assert!(v.status.is_some_and(|s| s.is_good()), "{v:?}");
        match (seen, level(&v)) {
            (Some(a), Some(b)) if (a - b).abs() > f64::EPSILON => return Ok(()),
            (_, Some(b)) => seen = Some(b),
            _ => {}
        }
    }
    Err("no change pushed by the subscription".into())
}

#[test]
fn clients_browse_read_and_subscribe_after_login() -> TestResult {
    let dir = TempDir::new("opcua-server")?;
    let (host, _loaded) = start(&dir)?;
    let addr = host.opcua_addr().ok_or("no opcua server")?;
    let url = format!("opc.tcp://{addr}/");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let anonymous = connect(&rt, &dir, &url, IdentityToken::Anonymous);
    assert!(!matches!(anonymous, Ok(Some(_))), "anonymous admitted");

    let session = connect(&rt, &dir, &url, IdentityToken::new_user_name(USER, PASS))?
        .ok_or("login refused")?;
    let objects = browse(&rt, &session, ObjectId::ObjectsFolder.into())?;
    let folder = find(&objects, "Tags")?;
    let tags = browse(&rt, &session, folder)?;
    let node = find(&tags, "LEVEL")?;
    find(&tags, "FLOW")?;

    let deadline = Instant::now() + WAIT;
    loop {
        let read = rt.block_on(session.read(
            &[ReadValueId::from(node.clone())],
            TimestampsToReturn::Both,
            0.0,
        ))?;
        let v = read.into_iter().next().ok_or("empty read")?;
        if v.status == Some(StatusCode::Good) && level(&v).is_some() {
            assert!(v.source_timestamp.is_some() && v.server_timestamp.is_some());
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("LEVEL never read Good: {v:?}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let (tx, rx) = channel();
    let callback = DataChangeCallback::new(move |v: DataValue, _: &MonitoredItem| {
        let _ = tx.send(v);
    });
    let sub = rt.block_on(session.create_subscription(
        Duration::from_millis(50),
        30,
        10,
        0,
        0,
        true,
        callback,
    ))?;
    rt.block_on(session.create_monitored_items(
        sub,
        TimestampsToReturn::Both,
        vec![MonitoredItemCreateRequest::from(node)],
    ))?;
    changes(&rx)?;
    let sessions = host.health().opcua_server;
    assert!(sessions.enabled && sessions.up, "{sessions:?}");

    let _ = rt.block_on(session.disconnect());

    // Last, as a failure delays the account's next login.
    let wrong = connect(
        &rt,
        &dir,
        &url,
        IdentityToken::new_user_name(USER, "wrong-pass"),
    );
    assert!(!matches!(wrong, Ok(Some(_))), "wrong password admitted");
    let report = host.shutdown();
    assert!(report.clean(), "{report:?}");
    let refused = stored_chain(&dir.db())?.into_iter().any(|r| {
        r.payload
            .contains(&format!("authentication failed for {USER}"))
            && r.payload.contains("opcua")
    });
    assert!(refused, "wrong password not audited");
    Ok(())
}
