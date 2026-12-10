//! MQTT 3.1.1 packets the edge node needs: CONNECT with a will, PUBLISH at QoS 0 and 1,
//! SUBSCRIBE, PUBACK, PINGREQ, and DISCONNECT out; CONNACK, PUBLISH, PUBACK, SUBACK, and
//! PINGRESP in.

use thiserror::Error;
use zeroize::Zeroizing;

/// Largest remaining length MQTT can encode.
const MAX_REMAINING: usize = 268_435_455;

/// Why the MQTT session failed. Never carries the password.
#[derive(Debug, Error)]
pub(super) enum MqttError {
    /// Resolution, connection, or a read or write failed.
    #[error("{what}: {reason}")]
    Io {
        /// Step that failed.
        what: &'static str,
        /// Failure detail.
        reason: String,
    },
    /// The broker refused the connection with a CONNACK return code.
    #[error("broker refused the connection: {0}")]
    Refused(&'static str),
    /// The broker sent something that breaks the protocol, or a packet too large.
    #[error("protocol: {0}")]
    Protocol(String),
    /// The broker did not answer in time.
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),
}

fn protocol(reason: impl Into<String>) -> MqttError {
    MqttError::Protocol(reason.into())
}

/// Reason text of a CONNACK return code.
pub(super) const fn refusal(code: u8) -> &'static str {
    match code {
        1 => "unacceptable protocol version",
        2 => "client id rejected",
        3 => "server unavailable",
        4 => "bad user name or password",
        5 => "not authorised",
        _ => "unknown return code",
    }
}

/// One received packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Packet {
    /// CONNACK with its return code.
    ConnAck(u8),
    /// PUBLISH at QoS 0 or 1; `packet_id` is set, and not 0, for QoS 1.
    Publish {
        /// Topic name.
        topic: String,
        /// Application message.
        payload: Vec<u8>,
        /// Packet id to acknowledge.
        packet_id: Option<u16>,
        /// QoS level.
        qos: u8,
    },
    /// PUBACK of a QoS 1 publish.
    PubAck(u16),
    /// SUBACK with the packet id and the first granted QoS (0x80 on failure).
    SubAck(u16, u8),
    /// PINGRESP.
    PingResp,
    /// Any other packet type, ignored.
    Other(u8),
}

/// MQTT will: an NDEATH at QoS 1, not retained.
pub(super) struct Will<'a> {
    /// Will topic.
    pub(super) topic: &'a str,
    /// Will payload.
    pub(super) payload: &'a [u8],
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<(), MqttError> {
    let len = u16::try_from(b.len()).map_err(|_| protocol("field longer than 65535 bytes"))?;
    put_u16(out, len);
    out.extend_from_slice(b);
    Ok(())
}

/// Fixed header `first` with the remaining length of `body`, then `body`.
fn frame(first: u8, body: &[u8]) -> Result<Vec<u8>, MqttError> {
    if body.len() > MAX_REMAINING {
        return Err(protocol("packet too large"));
    }
    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    out.push(first);
    let mut len = body.len();
    loop {
        let digit = u8::try_from(len % 128).unwrap_or(0);
        len /= 128;
        out.push(if len > 0 { digit | 0x80 } else { digit });
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    Ok(out)
}

/// CONNECT with a clean session, `will`, and optional credentials.
pub(super) fn connect(
    client_id: &str,
    keep_alive_s: u16,
    will: &Will<'_>,
    username: Option<&str>,
    password: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, MqttError> {
    // Clean session, will flag, will QoS 1, no will retain.
    let mut flags = 0x02 | 0x04 | 0x08;
    if username.is_some() {
        flags |= 0x80;
    }
    if password.is_some() {
        flags |= 0x40;
    }
    let mut body = Zeroizing::new(Vec::with_capacity(64));
    put_bytes(&mut body, b"MQTT")?;
    body.push(4);
    body.push(flags);
    put_u16(&mut body, keep_alive_s);
    put_bytes(&mut body, client_id.as_bytes())?;
    put_bytes(&mut body, will.topic.as_bytes())?;
    put_bytes(&mut body, will.payload)?;
    if let Some(user) = username {
        put_bytes(&mut body, user.as_bytes())?;
    }
    if let Some(pass) = password {
        put_bytes(&mut body, pass)?;
    }
    frame(0x10, &body).map(Zeroizing::new)
}

/// PUBLISH, not retained: QoS 1 with `packet_id`, else QoS 0.
pub(super) fn publish(
    topic: &str,
    payload: &[u8],
    packet_id: Option<u16>,
) -> Result<Vec<u8>, MqttError> {
    let mut body = Vec::with_capacity(topic.len().saturating_add(payload.len()).saturating_add(4));
    put_bytes(&mut body, topic.as_bytes())?;
    if let Some(id) = packet_id {
        put_u16(&mut body, id);
    }
    body.extend_from_slice(payload);
    frame(if packet_id.is_some() { 0x32 } else { 0x30 }, &body)
}

/// SUBSCRIBE to one topic filter at QoS 1.
pub(super) fn subscribe(packet_id: u16, filter: &str) -> Result<Vec<u8>, MqttError> {
    let mut body = Vec::with_capacity(filter.len().saturating_add(5));
    put_u16(&mut body, packet_id);
    put_bytes(&mut body, filter.as_bytes())?;
    body.push(1);
    frame(0x82, &body)
}

/// PUBACK of `packet_id`.
pub(super) fn puback(packet_id: u16) -> [u8; 4] {
    let [hi, lo] = packet_id.to_be_bytes();
    [0x40, 2, hi, lo]
}

/// PINGREQ.
pub(super) const PINGREQ: [u8; 2] = [0xC0, 0];
/// DISCONNECT.
pub(super) const DISCONNECT: [u8; 2] = [0xE0, 0];

/// Remaining length starting at `buf[1]`: `Some((length, header bytes))` once complete.
fn remaining_length(buf: &[u8]) -> Result<Option<(usize, usize)>, MqttError> {
    let mut len = 0_usize;
    let mut shift = 0_u32;
    for (i, byte) in buf.iter().skip(1).take(4).enumerate() {
        len |= usize::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Ok(Some((len, i.saturating_add(2))));
        }
        shift = shift.saturating_add(7);
    }
    if buf.len() > 4 {
        return Err(protocol("remaining length longer than four bytes"));
    }
    Ok(None)
}

fn read_u16(body: &[u8], at: usize) -> Result<u16, MqttError> {
    match body.get(at..at.saturating_add(2)) {
        Some([hi, lo]) => Ok(u16::from_be_bytes([*hi, *lo])),
        _ => Err(protocol("packet too short")),
    }
}

fn decode(first: u8, body: &[u8]) -> Result<Packet, MqttError> {
    let kind = first >> 4;
    Ok(match kind {
        2 => Packet::ConnAck(*body.get(1).ok_or_else(|| protocol("short CONNACK"))?),
        3 => {
            let qos = (first >> 1) & 0x03;
            let len = usize::from(read_u16(body, 0)?);
            let end = len.saturating_add(2);
            let topic = body
                .get(2..end)
                .and_then(|t| std::str::from_utf8(t).ok())
                .ok_or_else(|| protocol("bad PUBLISH topic"))?
                .to_owned();
            let (packet_id, start) = match qos {
                0 => (None, end),
                1 => match read_u16(body, end)? {
                    0 => return Err(protocol("PUBLISH with packet id 0")),
                    id => (Some(id), end.saturating_add(2)),
                },
                // Only QoS 1 is subscribed, so a broker must not deliver QoS 2; 3 is invalid.
                _ => return Err(protocol(format!("PUBLISH with QoS {qos}"))),
            };
            let payload = body.get(start..).unwrap_or_default().to_vec();
            Packet::Publish {
                topic,
                payload,
                packet_id,
                qos,
            }
        }
        4 => Packet::PubAck(read_u16(body, 0)?),
        9 => Packet::SubAck(
            read_u16(body, 0)?,
            *body.get(2).ok_or_else(|| protocol("short SUBACK"))?,
        ),
        13 => Packet::PingResp,
        other => Packet::Other(other),
    })
}

/// Take one whole packet off the front of `buf`; `None` until one is complete.
///
/// # Errors
///
/// [`MqttError::Protocol`] for a malformed packet or one longer than `max`.
pub(super) fn take_packet(buf: &mut Vec<u8>, max: usize) -> Result<Option<Packet>, MqttError> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };
    let Some((len, header)) = remaining_length(buf)? else {
        return Ok(None);
    };
    if len > max {
        return Err(protocol(format!("packet of {len} bytes over the limit")));
    }
    let end = header.saturating_add(len);
    let Some(body) = buf.get(header..end) else {
        return Ok(None);
    };
    let packet = decode(first, body)?;
    buf.drain(..end);
    Ok(Some(packet))
}
