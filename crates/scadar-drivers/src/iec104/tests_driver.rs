use std::time::{Duration, Instant};

use fieldr_iec104::{Cp56Time2a, UFunction};
use scadar_core::{Quality, TagCatalogConfig, TagId, TagValue};

use super::asdu::{C_CI_NA_1, C_CS_NA_1, C_IC_NA_1, Command, CommandValue};
use super::driver::Iec104Driver;
use super::monitor::{Flags, Info, Object};
use super::station::{CommandMode, Inject, Script, Seen, Station};
use crate::error::DriverError;
use crate::spec::{
    DriverKind, DriverSpec, Iec104Command, Iec104PointSpec, Iec104PointType, Iec104Spec,
};
use crate::traits::{FieldDriver, PointReading, WriteCommand};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CATALOG: &str = "schema_version: 1\ntags:\n\
  - { id: 1, name: SP, data_type: bool }\n\
  - { id: 2, name: DP, data_type: int }\n\
  - { id: 3, name: NA, data_type: float }\n\
  - { id: 4, name: NC, data_type: float }\n\
  - { id: 5, name: IT, data_type: int }\n\
  - { id: 6, name: CMD, data_type: bool, write_policy: single }\n\
  - { id: 7, name: SET, data_type: float }\n";

const WAIT: Duration = Duration::from_secs(8);

fn pt(
    tag: &str,
    ioa: u32,
    kind: Iec104PointType,
    command: Option<Iec104Command>,
) -> Iec104PointSpec {
    Iec104PointSpec {
        tag: tag.to_owned(),
        ioa,
        kind,
        command,
        command_ioa: None,
        scale: 1.0,
        offset: 0.0,
    }
}

fn settings() -> Iec104Spec {
    use Iec104PointType as P;
    Iec104Spec {
        common_address: 1,
        originator: 0,
        k: 12,
        w: 8,
        t0_ms: 2_000,
        t1_ms: 1_000,
        t2_ms: 200,
        t3_ms: 20_000,
        interrogation_ms: None,
        counter_interrogation_ms: None,
        clock_sync: false,
        await_termination: true,
        unfenced_writes: false,
        tls: None,
        points: vec![
            pt("SP", 100, P::Single, None),
            pt("DP", 101, P::Double, None),
            pt("NA", 200, P::Normalized, None),
            pt("NC", 201, P::Float, None),
            pt("IT", 300, P::Counter, None),
            pt("CMD", 400, P::Single, Some(Iec104Command::Single)),
            pt("SET", 500, P::Float, Some(Iec104Command::SetpointFloat)),
        ],
    }
}

fn spec(station: &Station, s: Iec104Spec) -> DriverSpec {
    DriverSpec {
        id: "rtu".to_owned(),
        kind: DriverKind::Iec104,
        endpoint: station.addr.to_string(),
        unit_id: None,
        poll_ms: 50,
        timeout_ms: 1_000,
        watchdog_timeout_ms: 5_000,
        fence_register: None,
        points: Vec::new(),
        opcua: None,
        iec104: Some(s),
    }
}

fn script(commands: CommandMode) -> Script {
    let flags = Flags::default();
    let o = |ioa, info| Object {
        ioa,
        info,
        flags,
        time: None,
    };
    Script {
        ca: 1,
        gi: vec![o(100, Info::Single(true)), o(101, Info::Double(2))],
        commands,
        respond: true,
    }
}

fn now_ms() -> u64 {
    crate::clock::Clock::now_ms(&crate::clock::SystemClock)
}

/// Poll until `want` holds for the readings gathered so far.
fn poll_until(
    d: &mut Iec104Driver,
    want: impl Fn(&[PointReading]) -> bool,
) -> Result<Vec<PointReading>, Box<dyn std::error::Error>> {
    let start = Instant::now();
    let mut all = Vec::new();
    while start.elapsed() < WAIT {
        if let Ok(r) = d.poll(now_ms()) {
            all.extend(r);
        }
        if want(&all) {
            return Ok(all);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("timed out; readings {all:?}").into())
}

fn wait_for(station: &Station, f: impl Fn(&Seen) -> bool + Copy, n: usize) -> TestResult {
    let start = Instant::now();
    while start.elapsed() < WAIT {
        if station.count(f) >= n {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(format!("station saw {:?}", station.seen()).into())
}

fn value(r: &[PointReading], id: u32) -> Option<(TagValue, Quality)> {
    r.iter()
        .rev()
        .find(|x| x.tag_id == TagId(id))
        .map(|x| (x.vtq.value.clone(), x.vtq.quality))
}

#[test]
fn interrogation_and_spontaneous_data_fill_points() -> TestResult {
    let station = Station::start(script(CommandMode::Positive))?;
    let mut s = settings();
    s.clock_sync = true;
    s.counter_interrogation_ms = Some(60_000);
    let mut d = Iec104Driver::new(
        &spec(&station, s),
        &TagCatalogConfig::from_yaml_str(CATALOG)?,
    )?;
    let r = poll_until(&mut d, |r| value(r, 2).is_some())?;
    assert_eq!(value(&r, 1), Some((TagValue::Bool(true), Quality::Good)));
    assert_eq!(value(&r, 2), Some((TagValue::Int(2), Quality::Good)));
    for ty in [C_CS_NA_1, C_IC_NA_1, C_CI_NA_1] {
        wait_for(&station, move |s| *s == Seen::System(ty), 1)?;
    }
    let t = Cp56Time2a::from_utc_millis(1_767_225_600_000)?;
    let sub = Flags {
        sb: true,
        ..Flags::default()
    };
    let objs = vec![
        Object {
            ioa: 201,
            info: Info::Float(12.5),
            flags: sub,
            time: Some(t),
        },
        Object {
            ioa: 999,
            info: Info::Float(1.0),
            flags: Flags::default(),
            time: Some(t),
        },
    ];
    assert!(station.inject(Inject::Objects(objs)));
    let r = poll_until(&mut d, |r| value(r, 4).is_some())?;
    let nc = r.iter().find(|x| x.tag_id == TagId(4)).ok_or("no NC")?;
    assert_eq!(nc.vtq.value, TagValue::Float(12.5));
    assert_eq!(nc.vtq.quality, Quality::Substituted);
    assert_eq!(nc.vtq.timestamp_ms, 1_767_225_600_000);
    // Data is acknowledged within t2.
    wait_for(&station, |s| *s == Seen::S, 1)?;
    Ok(())
}

fn write(d: &mut Iec104Driver, tag: u32, value: TagValue) -> Result<(), DriverError> {
    d.write(WriteCommand {
        request_id: 1,
        tag_id: TagId(tag),
        value,
        fencing_term: Some(3),
    })
    .map(|ack| assert_eq!(ack.fencing_term, None))
}

#[test]
fn select_before_operate_and_direct_execute() -> TestResult {
    let station = Station::start(script(CommandMode::Positive))?;
    let mut d = Iec104Driver::new(
        &spec(&station, settings()),
        &TagCatalogConfig::from_yaml_str(CATALOG)?,
    )?;
    poll_until(&mut d, |r| value(r, 1).is_some())?;
    write(&mut d, 7, TagValue::Float(2.5))?;
    write(&mut d, 6, TagValue::Bool(true))?;
    let cmds: Vec<Command> = station
        .seen()
        .into_iter()
        .filter_map(|s| match s {
            Seen::Command(c) => Some(c),
            _ => None,
        })
        .collect();
    let set = CommandValue::SetpointFloat(2.5);
    let on = CommandValue::Single(true);
    assert_eq!(
        cmds,
        vec![
            Command {
                ioa: 500,
                value: set,
                select: true
            },
            Command {
                ioa: 500,
                value: set,
                select: false
            },
            Command {
                ioa: 400,
                value: on,
                select: false
            },
        ]
    );
    // Read-only and unbound tags are refused before anything is sent.
    assert!(write(&mut d, 1, TagValue::Bool(true)).is_err());
    assert!(write(&mut d, 99, TagValue::Bool(true)).is_err());
    assert!(write(&mut d, 6, TagValue::Float(1.0)).is_err());
    Ok(())
}

#[test]
fn negative_confirm_and_silence_fail_the_write() -> TestResult {
    let catalog = TagCatalogConfig::from_yaml_str(CATALOG)?;
    let station = Station::start(script(CommandMode::Negative))?;
    let mut d = Iec104Driver::new(&spec(&station, settings()), &catalog)?;
    poll_until(&mut d, |r| value(r, 1).is_some())?;
    let err = write(&mut d, 7, TagValue::Float(1.0))
        .err()
        .ok_or("accepted")?;
    assert!(
        err.to_string()
            .contains("select of ioa 500 refused: negative confirmation"),
        "{err}"
    );
    assert_eq!(
        station.count(|s| matches!(s, Seen::Command(_))),
        1,
        "no execute after refusal"
    );

    let station = Station::start(script(CommandMode::Silent))?;
    let mut d = Iec104Driver::new(&spec(&station, settings()), &catalog)?;
    poll_until(&mut d, |r| value(r, 1).is_some())?;
    let err = write(&mut d, 6, TagValue::Bool(false))
        .err()
        .ok_or("accepted")?;
    assert!(err.to_string().contains("no execute reply"), "{err}");
    Ok(())
}

#[test]
fn t1_timeout_closes_and_reconnects_with_backoff() -> TestResult {
    let mut sc = script(CommandMode::Positive);
    sc.respond = false;
    let station = Station::start(sc)?;
    let mut d = Iec104Driver::new(
        &spec(&station, settings()),
        &TagCatalogConfig::from_yaml_str(CATALOG)?,
    )?;
    wait_for(&station, |s| *s == Seen::Connected, 2)?;
    let start = Instant::now();
    loop {
        match d.poll(now_ms()) {
            Err(e) if e.to_string().contains("t1 expired") => break,
            _ if start.elapsed() > WAIT => return Err("no t1 failure".into()),
            _ => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    Ok(())
}

#[test]
fn t3_idle_link_is_tested() -> TestResult {
    let station = Station::start(script(CommandMode::Positive))?;
    let mut s = settings();
    s.t3_ms = 300;
    let mut d = Iec104Driver::new(
        &spec(&station, s),
        &TagCatalogConfig::from_yaml_str(CATALOG)?,
    )?;
    poll_until(&mut d, |r| value(r, 1).is_some())?;
    wait_for(&station, |s| *s == Seen::U(UFunction::TestFrAct), 2)?;
    assert_eq!(station.count(|s| *s == Seen::Connected), 1, "link stays up");
    Ok(())
}

#[test]
fn hostile_frames_close_the_link_and_it_comes_back() -> TestResult {
    let station = Station::start(script(CommandMode::Positive))?;
    let mut d = Iec104Driver::new(
        &spec(&station, settings()),
        &TagCatalogConfig::from_yaml_str(CATALOG)?,
    )?;
    poll_until(&mut d, |r| value(r, 1).is_some())?;
    let hostile = [
        Inject::Raw(vec![0x68, 0xFF, 0, 0, 0, 0]),
        Inject::Raw(vec![0x68, 0x02, 0, 0]),
        Inject::Raw(vec![0x42, 0x04, 0x43, 0, 0, 0]),
        // Truncated: one short float object with three body bytes.
        Inject::Asdu(vec![13, 1, 3, 0, 1, 0, 201, 0, 0]),
        // Oversized: one single point with two extra bytes.
        Inject::Asdu(vec![1, 1, 3, 0, 1, 0, 100, 0, 0, 1, 0, 0]),
        // I-frame with an unexpected send sequence number.
        Inject::Raw(vec![
            0x68, 0x0A, 0x00, 0x7F, 0x00, 0x00, 1, 1, 3, 0, 1, 0, 100, 0, 0, 1,
        ]),
    ];
    for (i, what) in hostile.into_iter().enumerate() {
        assert!(station.inject(what));
        wait_for(&station, |s| *s == Seen::Connected, i + 2)?;
        wait_for(&station, |s| *s == Seen::System(C_IC_NA_1), i + 2)?;
    }
    // Unknown type ids are skipped without closing.
    assert!(station.inject(Inject::Asdu(vec![70, 1, 4, 0, 1, 0, 0, 0, 0, 0])));
    assert!(station.inject(Inject::Objects(vec![Object {
        ioa: 100,
        info: Info::Single(false),
        flags: Flags::default(),
        time: None,
    }])));
    poll_until(&mut d, |r| {
        value(r, 1) == Some((TagValue::Bool(false), Quality::Good))
    })?;
    assert_eq!(station.count(|s| *s == Seen::Connected), 7);
    Ok(())
}
