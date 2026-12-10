//! Sparkplug edge node against an in-process MQTT broker: will, birth, data, rebirth,
//! ignored commands, reconnect with the next `bdSeq`, and death on stop; over TLS, birth
//! with the right CA and a refused connection with a wrong CA or host name.

use std::fs;
use std::time::Duration;

use prost::Message;
use scadar_store::SqliteStore;

use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;

use super::mqtt_broker::{Broker, Event};
use super::oidc_idp::localhost_cert;
use super::support::{TempDir, TestResult, loaded, options, wait_for};
use crate::config::{DriverArea, SparkplugConfig, SparkplugTls};
use crate::host::sparkplug::{Payload, Value};
use crate::host::{Host, web_tls_config};
use scadar_drivers::SimDriver;

const WAIT: Duration = Duration::from_secs(20);
const BIRTH: &str = "spBv1.0/plant/NBIRTH/edge";
const DATA: &str = "spBv1.0/plant/NDATA/edge";
const DEATH: &str = "spBv1.0/plant/NDEATH/edge";
const COMMAND: &str = "spBv1.0/plant/NCMD/edge";

type Boxed = Box<dyn std::error::Error>;

/// Host with a ramping LEVEL tag publishing to the plain `broker`.
fn start(dir: &TempDir, broker: &Broker) -> Result<Host, Boxed> {
    start_at(dir, &format!("mqtt://{}", broker.addr), None)
}

/// Host with a ramping LEVEL tag publishing to `url` with `tls`.
fn start_at(dir: &TempDir, url: &str, tls: Option<SparkplugTls>) -> Result<Host, Boxed> {
    let mut loaded = loaded(dir, 10_000)?;
    loaded.config.sparkplug = Some(SparkplugConfig {
        broker: url.to_owned(),
        group_id: "plant".to_owned(),
        edge_node_id: "edge".to_owned(),
        client_id: None,
        username: None,
        password: None,
        tls,
        publish_ms: 50,
        tags: Some(vec!["LEVEL".to_owned()]),
    });
    let spec = loaded.config.drivers.first().ok_or("no driver")?;
    let mut sim = SimDriver::new(spec, &loaded.catalog)?;
    for poll in 1..=3_000_u16 {
        sim.script(u64::from(poll), DriverArea::Holding, 0, poll);
    }
    fs::create_dir_all(dir.0.join("data"))?;
    Ok(Host::assemble(
        &loaded,
        options(dir),
        SqliteStore::open(dir.db())?,
        SqliteStore::open(dir.db())?,
        vec![Box::new(sim)],
    )?)
}

fn bd_seq(p: &Payload) -> Option<u64> {
    p.metrics
        .iter()
        .find(|m| m.name.as_deref() == Some("bdSeq"))
        .and_then(|m| match m.value {
            Some(Value::Long(v)) => Some(v),
            _ => None,
        })
}

/// The next PUBLISH on `topic`, decoded.
fn next_on(broker: &Broker, topic: &str) -> Result<(Payload, u8), Boxed> {
    let (bytes, qos) = broker.next(WAIT, topic, |e| match e {
        Event::Publish {
            topic: t,
            payload,
            qos,
        } if t == topic => Some((payload.clone(), *qos)),
        _ => None,
    })?;
    Ok((Payload::decode(bytes.as_slice())?, qos))
}

/// The next CONNECT: its flags and the decoded will.
fn next_connect(broker: &Broker) -> Result<(u8, Payload), Boxed> {
    let (flags, will) = broker.next(WAIT, "CONNECT", |e| match e {
        Event::Connect {
            flags,
            will_topic,
            will_payload,
            ..
        } if will_topic == DEATH => Some((*flags, will_payload.clone())),
        _ => None,
    })?;
    Ok((flags, Payload::decode(will.as_slice())?))
}

fn rebirth_command(control: &str) -> Vec<u8> {
    Payload {
        timestamp: Some(1),
        metrics: vec![crate::host::sparkplug::Metric {
            name: Some(control.to_owned()),
            value: Some(Value::Boolean(true)),
            ..Default::default()
        }],
        seq: None,
    }
    .encode_to_vec()
}

#[test]
fn edge_node_births_publishes_rebirths_reconnects_and_dies() -> TestResult {
    let dir = TempDir::new("sparkplug")?;
    let broker = Broker::start()?;
    let host = start(&dir, &broker)?;

    // Clean session, will flag, will QoS 1, will not retained; the will is NDEATH bdSeq 0.
    let (flags, will) = next_connect(&broker)?;
    assert_eq!(flags & 0b0011_1110, 0b0000_1110);
    assert_eq!(bd_seq(&will), Some(0));
    broker.next(WAIT, "SUBSCRIBE", |e| {
        matches!(e, Event::Subscribe(f) if f == COMMAND).then_some(())
    })?;

    let (birth, qos) = next_on(&broker, BIRTH)?;
    assert_eq!((birth.seq, bd_seq(&birth), qos), (Some(0), Some(0), 0));
    let level = birth
        .metrics
        .iter()
        .find(|m| m.name.as_deref() == Some("LEVEL"))
        .ok_or("no LEVEL in NBIRTH")?;
    assert_eq!(level.alias, Some(1));
    assert!(
        birth
            .metrics
            .iter()
            .all(|m| m.name.as_deref() != Some("FLOW"))
    );

    let (data, _) = next_on(&broker, DATA)?;
    assert_eq!(data.seq, Some(1));
    assert!(
        data.metrics
            .iter()
            .all(|m| m.alias == Some(1) && m.name.is_none())
    );
    let (data, _) = next_on(&broker, DATA)?;
    assert_eq!(data.seq, Some(2));

    // A rebirth request restarts the sequence with the same bdSeq.
    broker.send(COMMAND, &rebirth_command("Node Control/Rebirth"))?;
    let (rebirth, _) = next_on(&broker, BIRTH)?;
    assert_eq!((rebirth.seq, bd_seq(&rebirth)), (Some(0), Some(0)));
    let (data, _) = next_on(&broker, DATA)?;
    assert_eq!(data.seq, Some(1));

    // A tag write over NCMD is ignored and counted.
    broker.send(COMMAND, &rebirth_command("LEVEL"))?;
    wait_for(&host, "ignored command", |r| {
        r.sparkplug.commands_ignored == 1
    })?;
    assert!(host.health().sparkplug.connected);

    // A dropped connection reconnects with the next bdSeq.
    broker.kick();
    let (_, will) = next_connect(&broker)?;
    assert_eq!(bd_seq(&will), Some(1));
    let (birth, _) = next_on(&broker, BIRTH)?;
    assert_eq!((birth.seq, bd_seq(&birth)), (Some(0), Some(1)));
    let report = wait_for(&host, "reconnect", |r| r.sparkplug.connected)?;
    assert_eq!(report.sparkplug.births, 3);
    assert!(report.sparkplug.connect_failures >= 1);

    // Stop publishes NDEATH with the session's bdSeq at QoS 1, then disconnects.
    let _ = host.shutdown();
    let (death, qos) = next_on(&broker, DEATH)?;
    assert_eq!((bd_seq(&death), death.seq, qos), (Some(1), None, 1));
    broker.next(WAIT, "DISCONNECT", |e| {
        matches!(e, Event::Disconnect).then_some(())
    })?;
    Ok(())
}

/// TLS trust of `ca` only.
fn trust(ca: std::path::PathBuf) -> Option<SparkplugTls> {
    Some(SparkplugTls {
        ca: Some(ca),
        cert: None,
        key: None,
    })
}

#[test]
fn edge_node_births_over_tls_and_refuses_an_untrusted_broker() -> TestResult {
    let dir = TempDir::new("sparkplug-tls")?;
    let (ca, key, der) = localhost_cert(&dir.0, "broker")?;
    let (other_ca, _, _) = localhost_cert(&dir.0, "other")?;
    let broker = Broker::start_tls(web_tls_config(
        vec![der],
        PrivateKeyDer::from_pem_file(&key)?,
    )?)?;
    let port = broker.addr.port();

    // Trusted CA and matching name: CONNECT and NBIRTH arrive through TLS.
    let host = start_at(
        &dir,
        &format!("mqtts://localhost:{port}"),
        trust(ca.clone()),
    )?;
    let (_, will) = next_connect(&broker)?;
    assert_eq!(bd_seq(&will), Some(0));
    let (birth, _) = next_on(&broker, BIRTH)?;
    assert_eq!((birth.seq, bd_seq(&birth)), (Some(0), Some(0)));
    wait_for(&host, "TLS session", |r| r.sparkplug.connected)?;
    let _ = host.shutdown();
    next_on(&broker, DEATH)?;

    // A broker certificate from another CA, or one not naming the host dialled, is refused
    // in the handshake: no session, and every attempt counts as a connect failure.
    for (case, url, tls) in [
        (
            "wrong CA",
            format!("mqtts://localhost:{port}"),
            trust(other_ca),
        ),
        ("wrong name", format!("mqtts://127.0.0.1:{port}"), trust(ca)),
    ] {
        let dir = TempDir::new("sparkplug-tls-refused")?;
        let host = start_at(&dir, &url, tls)?;
        let report = wait_for(&host, case, |r| r.sparkplug.connect_failures >= 1)?;
        assert!(!report.sparkplug.connected, "{case}");
        assert_eq!(
            (report.sparkplug.births, report.sparkplug.published),
            (0, 0),
            "{case}"
        );
        let _ = host.shutdown();
        let connected = broker.next(Duration::from_millis(200), "CONNECT", |e| {
            matches!(e, Event::Connect { .. }).then_some(())
        });
        assert!(connected.is_err(), "{case}: CONNECT reached the broker");
    }
    Ok(())
}

#[test]
fn bd_seq_advances_only_when_a_connect_is_sent() -> TestResult {
    // A port with nothing listening: every attempt fails before CONNECT.
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
        probe.local_addr()?.port()
    };
    let dir = TempDir::new("sparkplug-bdseq")?;
    let host = start_at(&dir, &format!("mqtt://127.0.0.1:{port}"), None)?;
    wait_for(&host, "failed attempts", |r| {
        r.sparkplug.connect_failures >= 2
    })?;
    // The first CONNECT ever sent still carries bdSeq 0, in the will and in NBIRTH.
    let broker = Broker::start_on(port)?;
    let (_, will) = next_connect(&broker)?;
    assert_eq!(bd_seq(&will), Some(0));
    let (birth, _) = next_on(&broker, BIRTH)?;
    assert_eq!(bd_seq(&birth), Some(0));
    let _ = host.shutdown();
    Ok(())
}
