//! Hostile broker bytes: malformed and oversized MQTT packets, oversized NCMD payloads, and
//! the keep alive cutting off a silent or dribbling broker.

use std::time::{Duration, Instant};

use prost::Message;

use super::keepalive::KeepAlive;
use super::mqtt::{MqttError, Packet, take_packet};
use super::payload::{self, Command, MAX_COMMAND, REBIRTH};
use super::proto::{Metric, Payload, Value};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// One `take_packet` over `wire` with a 1 KiB limit.
fn cut(wire: &[u8]) -> Result<Option<Packet>, MqttError> {
    take_packet(&mut wire.to_vec(), 1_024)
}

fn is_protocol(r: &Result<Option<Packet>, MqttError>) -> bool {
    matches!(r, Err(MqttError::Protocol(_)))
}

#[test]
fn remaining_length_longer_than_four_bytes_is_refused() {
    assert!(is_protocol(&cut(&[0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0x01])));
    // Four continuation bytes so far: still waiting is wrong, the fifth byte is refused.
    assert!(is_protocol(&cut(&[0x30, 0x80, 0x80, 0x80, 0x80])));
    // Incomplete length: wait for more.
    assert!(matches!(cut(&[0x30, 0x80, 0x80]), Ok(None)));
}

#[test]
fn oversized_length_is_refused_before_the_body_arrives() {
    // 268 435 455 bytes announced, none sent: refused at once, nothing buffered.
    assert!(is_protocol(&cut(&[0x30, 0xFF, 0xFF, 0xFF, 0x7F])));
    assert!(is_protocol(&cut(&[0x30, 0x81, 0x08])));
}

#[test]
fn zero_length_and_short_packets_are_refused() {
    assert_eq!(cut(&[0xD0, 0]).ok().flatten(), Some(Packet::PingResp));
    for wire in [
        &[0x20, 0][..],                   // CONNACK without a body
        &[0x20, 1, 0][..],                // CONNACK without a return code
        &[0x90, 2, 0, 1][..],             // SUBACK without a granted QoS
        &[0x40, 1, 0][..],                // PUBACK with half a packet id
        &[0x30, 0][..],                   // PUBLISH without a topic length
        &[0x30, 3, 0, 9, b'a'][..],       // topic length past the end
        &[0x32, 4, 0, 1, b'a', 0][..],    // QoS 1 without a whole packet id
        &[0x30, 4, 0, 2, 0xFF, 0xFE][..], // topic not UTF-8
    ] {
        assert!(is_protocol(&cut(wire)), "{wire:?}");
    }
}

#[test]
fn publish_qos_and_packet_id_are_checked() {
    let topic = [0, 1, b't'];
    let with = |first: u8, tail: &[u8]| {
        let mut wire = vec![first, u8::try_from(topic.len() + tail.len()).unwrap_or(0)];
        wire.extend_from_slice(&topic);
        wire.extend_from_slice(tail);
        cut(&wire)
    };
    assert!(is_protocol(&with(0x32, &[0, 0])), "packet id 0");
    assert!(is_protocol(&with(0x34, &[0, 1])), "QoS 2");
    assert!(is_protocol(&with(0x36, &[0, 1])), "QoS 3");
    assert_eq!(
        with(0x32, &[0, 5, 9]).ok().flatten(),
        Some(Packet::Publish {
            topic: "t".to_owned(),
            payload: vec![9],
            packet_id: Some(5),
            qos: 1,
        })
    );
}

#[test]
fn unexpected_packet_types_are_passed_over() -> TestResult {
    // A CONNECT or reserved type from the broker is skipped, and the next packet still cut.
    let mut buf = vec![0x10, 1, 0, 0xF0, 0, 0xD0, 0];
    assert_eq!(take_packet(&mut buf, 1_024)?, Some(Packet::Other(1)));
    assert_eq!(take_packet(&mut buf, 1_024)?, Some(Packet::Other(15)));
    assert_eq!(take_packet(&mut buf, 1_024)?, Some(Packet::PingResp));
    assert!(buf.is_empty());
    Ok(())
}

#[test]
fn oversized_or_hostile_commands_are_ignored() {
    let rebirth = Metric {
        name: Some(REBIRTH.to_owned()),
        value: Some(Value::Boolean(true)),
        ..Metric::default()
    };
    // A real rebirth request padded past the cap with empty metrics is not decoded.
    let mut metrics = vec![Metric::default(); MAX_COMMAND / 2];
    metrics.push(rebirth.clone());
    let padded = Payload {
        timestamp: None,
        metrics,
        seq: None,
    }
    .encode_to_vec();
    assert!(padded.len() > MAX_COMMAND);
    assert_eq!(payload::command(&padded), Command::Ignored);
    let small = Payload {
        timestamp: None,
        metrics: vec![rebirth],
        seq: None,
    }
    .encode_to_vec();
    assert_eq!(payload::command(&small), Command::Rebirth);
    // Truncated, garbage, and a length prefix past the end.
    assert_eq!(
        payload::command(small.get(..3).unwrap_or_default()),
        Command::Ignored
    );
    assert_eq!(
        payload::command(&[0x12, 0xFF, 0xFF, 0xFF, 0x0F]),
        Command::Ignored
    );
    assert_eq!(
        payload::command(&[0x12, 0x02, 0x0A, 0x80]),
        Command::Ignored
    );
}

fn at(start: Instant, secs: u64) -> Result<Instant, String> {
    start
        .checked_add(Duration::from_secs(secs))
        .ok_or_else(|| "instant overflow".to_owned())
}

#[test]
fn keep_alive_pings_on_silence_from_either_side() -> TestResult {
    let t0 = Instant::now();
    let mut ka = KeepAlive::new(Duration::from_secs(30), t0);
    assert!(!ka.check(at(t0, 14)?)?);
    // We kept sending, but the broker said nothing for half the period: ping.
    ka.sent(at(t0, 14)?);
    assert!(ka.check(at(t0, 15)?)?);
    // One ping at a time.
    assert!(!ka.check(at(t0, 20)?)?);
    ka.heard(at(t0, 21)?, &Packet::PingResp);
    // The ping counts as sent: the next one is due half a period after it.
    assert!(!ka.check(at(t0, 29)?)?);
    assert!(ka.check(at(t0, 30)?)?);
    Ok(())
}

#[test]
fn keep_alive_drops_a_broker_that_never_answers() -> TestResult {
    let t0 = Instant::now();
    let mut ka = KeepAlive::new(Duration::from_secs(30), t0);
    assert!(ka.check(at(t0, 15)?)?);
    // Other packets keep arriving, but no PINGRESP: a stuck partial packet behaves alike.
    ka.heard(at(t0, 20)?, &Packet::Other(1));
    assert!(!ka.check(at(t0, 45)?)?);
    assert!(matches!(
        ka.check(at(t0, 46)?),
        Err(MqttError::Timeout("PINGRESP"))
    ));
    Ok(())
}
