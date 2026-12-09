//! Round trip against an in-process async-opcua server: subscribe, see a change, write.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use opcua::crypto::SecurityPolicy;
use opcua::nodes::{AccessLevel, Variable};
use opcua::server::node_manager::memory::{SimpleNodeManager, simple_node_manager};
use opcua::server::{ANONYMOUS_USER_TOKEN_ID, ServerBuilder, ServerHandle};
use opcua::types::{DataValue, MessageSecurityMode, NodeId, ObjectId};
use scadar_core::{Quality, TagCatalogConfig, TagId, TagValue};

use super::OpcUaDriver;
use crate::config::{
    DriverKind, DriverSpec, OpcUaAuth, OpcUaPointSpec, OpcUaSecurityMode, OpcUaSecurityPolicy,
    OpcUaSpec,
};
use crate::driver::traits::{FieldDriver, PointReading, WriteCommand};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NS_URI: &str = "urn:scadar-test";
const CATALOG: &str = "schema_version: 1\ntags:\n  - { id: 1, name: LEVEL, data_type: float }\n  - { id: 2, name: SP, data_type: int }\n";

struct TestServer {
    handle: ServerHandle,
    manager: Arc<SimpleNodeManager>,
    level: NodeId,
    port: u16,
}

fn temp_dir(name: &str) -> Result<PathBuf, std::io::Error> {
    let dir = std::env::temp_dir().join(format!("scadar-opcua-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn start_server(rt: &tokio::runtime::Runtime) -> Result<TestServer, Box<dyn std::error::Error>> {
    let _ctx = rt.enter();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let port = listener.local_addr()?.port();
    let (server, handle) = ServerBuilder::new()
        .application_name("scadar test server")
        .application_uri("urn:scadar-test-server")
        .pki_dir(temp_dir("server-pki")?)
        .create_sample_keypair(false)
        .host("127.0.0.1")
        .port(port)
        .discovery_urls(vec![format!("opc.tcp://127.0.0.1:{port}/")])
        .add_endpoint(
            "none",
            (
                "/",
                SecurityPolicy::None,
                MessageSecurityMode::None,
                &[ANONYMOUS_USER_TOKEN_ID] as &[&str],
            ),
        )
        .with_node_manager(simple_node_manager(
            opcua::server::diagnostics::NamespaceMetadata {
                namespace_uri: NS_URI.to_owned(),
                ..Default::default()
            },
            "simple",
        ))
        .build()?;
    let manager = handle
        .node_managers()
        .get_of_type::<SimpleNodeManager>()
        .ok_or("no simple node manager")?;
    let ns = handle.get_namespace_index(NS_URI).ok_or("no namespace")?;
    let level = NodeId::new(ns, "Level");
    let setpoint = NodeId::new(ns, "Setpoint");
    let mut sp = Variable::new(&setpoint, "Setpoint", "Setpoint", 0i32);
    sp.set_writable(true);
    sp.set_user_access_level(AccessLevel::CURRENT_READ | AccessLevel::CURRENT_WRITE);
    let added = manager.address_space().write().add_variables(
        vec![Variable::new(&level, "Level", "Level", 1.5f64), sp],
        &ObjectId::ObjectsFolder.into(),
    );
    if added.iter().any(|ok| !ok) {
        return Err("variables not added".into());
    }
    rt.spawn(server.run_with(listener));
    Ok(TestServer {
        handle,
        manager,
        level,
        port,
    })
}

fn spec(port: u16) -> Result<DriverSpec, std::io::Error> {
    Ok(DriverSpec {
        id: "ua".to_owned(),
        kind: DriverKind::Opcua,
        endpoint: format!("opc.tcp://127.0.0.1:{port}/"),
        unit_id: None,
        poll_ms: 50,
        timeout_ms: 3_000,
        watchdog_timeout_ms: 10_000,
        fence_register: None,
        points: Vec::new(),
        opcua: Some(OpcUaSpec {
            security_policy: OpcUaSecurityPolicy::None,
            security_mode: OpcUaSecurityMode::None,
            allow_insecure: true,
            auth: OpcUaAuth::default(),
            pki_dir: temp_dir("client-pki")?,
            session_timeout_ms: 30_000,
            publish_interval_ms: 50,
            unfenced_writes: false,
            points: vec![
                OpcUaPointSpec {
                    tag: "LEVEL".to_owned(),
                    node: "ns=2;s=Level".to_owned(),
                    sampling_ms: Some(50),
                    writable: false,
                },
                OpcUaPointSpec {
                    tag: "SP".to_owned(),
                    node: "ns=2;s=Setpoint".to_owned(),
                    sampling_ms: Some(50),
                    writable: true,
                },
            ],
        }),
    })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Poll until a Good reading of `tag` equals `want`.
fn wait_for(driver: &mut OpcUaDriver, tag: TagId, want: &TagValue) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let readings: Vec<PointReading> = driver.poll(now_ms()).unwrap_or_default();
        if readings
            .iter()
            .any(|r| r.tag_id == tag && &r.vtq.value == want && r.vtq.quality == Quality::Good)
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("no reading {want:?} for {tag:?}").into())
}

#[test]
fn subscribes_sees_changes_and_writes() -> TestResult {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let server = start_server(&rt)?;
    if server.level.namespace != 2 {
        return Err(format!("namespace is {}", server.level.namespace).into());
    }
    let catalog = TagCatalogConfig::from_yaml_str(CATALOG)?;
    let mut driver = OpcUaDriver::new(&spec(server.port)?, &catalog)?;

    wait_for(&mut driver, TagId(1), &TagValue::Float(1.5))?;

    server.manager.set_value(
        server.handle.subscriptions(),
        &server.level,
        None,
        DataValue::new_now(2.5f64),
    )?;
    wait_for(&mut driver, TagId(1), &TagValue::Float(2.5))?;

    let ack = driver.write(WriteCommand {
        request_id: 7,
        tag_id: TagId(2),
        value: TagValue::Int(42),
        fencing_term: Some(3),
    })?;
    assert_eq!(ack.request_id, 7);
    assert_eq!(ack.fencing_term, None);
    wait_for(&mut driver, TagId(2), &TagValue::Int(42))?;

    let refused = driver.write(WriteCommand {
        request_id: 8,
        tag_id: TagId(1),
        value: TagValue::Float(1.0),
        fencing_term: None,
    });
    assert!(refused.is_err());

    server.handle.cancel();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut lost = false;
    while Instant::now() < deadline && !lost {
        lost = driver.poll(now_ms()).is_err();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(lost, "server stop was not reported as comm loss");
    drop(driver);
    Ok(())
}
