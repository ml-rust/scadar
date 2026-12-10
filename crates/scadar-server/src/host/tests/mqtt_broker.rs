//! Minimal MQTT 3.1.1 broker for one client at a time: answers CONNECT, SUBSCRIBE, QoS 1
//! PUBLISH, and PINGREQ, reports every packet it receives, and lets a test publish to the
//! client or drop its connection. Parsing is written apart from the client's codec.
//! [`Broker::start_tls`] serves the same over TLS, as `mqtts://` does.

use std::error::Error;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// What the broker received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Event {
    /// CONNECT: flags byte, client id, will topic and payload.
    Connect {
        flags: u8,
        client_id: String,
        will_topic: String,
        will_payload: Vec<u8>,
    },
    /// SUBSCRIBE to one filter.
    Subscribe(String),
    /// PUBLISH with its QoS.
    Publish {
        topic: String,
        payload: Vec<u8>,
        qos: u8,
    },
    /// DISCONNECT.
    Disconnect,
}

/// Running broker; stops on drop.
pub(super) struct Broker {
    pub(super) addr: SocketAddr,
    events: Receiver<Event>,
    client: Arc<Mutex<Option<TcpStream>>>,
    stop: Arc<AtomicBool>,
    tls: bool,
}

fn field(body: &[u8], at: &mut usize) -> Option<Vec<u8>> {
    let len = usize::from(u16::from_be_bytes([*body.get(*at)?, *body.get(*at + 1)?]));
    let out = body.get(*at + 2..*at + 2 + len)?.to_vec();
    *at += 2 + len;
    Some(out)
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}

fn read_packet(sock: &mut impl Read) -> Option<(u8, Vec<u8>)> {
    let mut first = [0_u8; 1];
    sock.read_exact(&mut first).ok()?;
    let [first] = first;
    let (mut len, mut shift) = (0_usize, 0);
    loop {
        let mut b = [0_u8; 1];
        sock.read_exact(&mut b).ok()?;
        let [b] = b;
        len |= usize::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 21 {
            return None;
        }
    }
    let mut body = vec![0_u8; len];
    sock.read_exact(&mut body).ok()?;
    Some((first, body))
}

/// PUBLISH at QoS 0 from the broker to the client.
fn publish_packet(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&u16::try_from(topic.len()).unwrap_or(0).to_be_bytes());
    body.extend_from_slice(topic.as_bytes());
    body.extend_from_slice(payload);
    let mut out = vec![0x30];
    let mut len = body.len();
    loop {
        let digit = u8::try_from(len % 128).unwrap_or(0);
        len /= 128;
        out.push(if len > 0 { digit | 0x80 } else { digit });
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(&body);
    out
}

fn serve(mut sock: impl Read + Write, events: &Sender<Event>) {
    while let Some((first, body)) = read_packet(&mut sock) {
        let reply: Vec<u8> = match first >> 4 {
            1 => {
                let mut at = 10;
                let flags = body.get(7).copied().unwrap_or(0);
                let client_id = field(&body, &mut at).map(text).unwrap_or_default();
                let will_topic = field(&body, &mut at).map(text).unwrap_or_default();
                let will_payload = field(&body, &mut at).unwrap_or_default();
                let _ = events.send(Event::Connect {
                    flags,
                    client_id,
                    will_topic,
                    will_payload,
                });
                vec![0x20, 2, 0, 0]
            }
            3 => {
                let qos = (first >> 1) & 3;
                let mut at = 0;
                let topic = field(&body, &mut at).map(text).unwrap_or_default();
                let id = body.get(at..at + 2).map(<[u8]>::to_vec).unwrap_or_default();
                let start = if qos > 0 { at + 2 } else { at };
                let payload = body.get(start..).unwrap_or_default().to_vec();
                let _ = events.send(Event::Publish {
                    topic,
                    payload,
                    qos,
                });
                if qos > 0 {
                    [vec![0x40, 2], id].concat()
                } else {
                    Vec::new()
                }
            }
            8 => {
                let mut at = 2;
                let filter = field(&body, &mut at).map(text).unwrap_or_default();
                let _ = events.send(Event::Subscribe(filter));
                [
                    vec![0x90, 3],
                    body.get(..2).unwrap_or_default().to_vec(),
                    vec![1],
                ]
                .concat()
            }
            12 => vec![0xD0, 0],
            14 => {
                let _ = events.send(Event::Disconnect);
                return;
            }
            _ => Vec::new(),
        };
        if !reply.is_empty() && sock.write_all(&reply).is_err() {
            return;
        }
    }
}

impl Broker {
    /// Listen on an ephemeral loopback port.
    pub(super) fn start() -> Result<Self, Box<dyn Error>> {
        Self::listen(None, "127.0.0.1:0")
    }

    /// Listen on loopback `port`, which the caller has just found free.
    pub(super) fn start_on(port: u16) -> Result<Self, Box<dyn Error>> {
        Self::listen(None, &format!("127.0.0.1:{port}"))
    }

    /// Listen on an ephemeral loopback port, TLS from the first byte with `tls`.
    pub(super) fn start_tls(tls: Arc<ServerConfig>) -> Result<Self, Box<dyn Error>> {
        Self::listen(Some(tls), "127.0.0.1:0")
    }

    fn listen(tls: Option<Arc<ServerConfig>>, bind: &str) -> Result<Self, Box<dyn Error>> {
        let secure = tls.is_some();
        let listener = TcpListener::bind(bind)?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let (tx, events) = channel();
        let client: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let (slot, flag) = (Arc::clone(&client), Arc::clone(&stop));
        thread::Builder::new()
            .name("test-mqtt-broker".to_owned())
            .spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    let Ok((sock, _)) = listener.accept() else {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    };
                    let _ = sock.set_nonblocking(false);
                    if let Ok(clone) = sock.try_clone() {
                        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(clone);
                    }
                    let tx = tx.clone();
                    let tls = tls.clone();
                    let _ = thread::Builder::new()
                        .name("test-mqtt-conn".to_owned())
                        .spawn(move || match tls {
                            None => serve(sock, &tx),
                            Some(config) => {
                                if let Ok(conn) = ServerConnection::new(config) {
                                    serve(StreamOwned::new(conn, sock), &tx);
                                }
                            }
                        });
                }
            })?;
        Ok(Self {
            addr,
            events,
            client,
            stop,
            tls: secure,
        })
    }

    /// The next event `pick` accepts within `wait`; others are skipped.
    pub(super) fn next<T>(
        &self,
        wait: Duration,
        what: &str,
        mut pick: impl FnMut(&Event) -> Option<T>,
    ) -> Result<T, Box<dyn Error>> {
        let deadline = Instant::now()
            .checked_add(wait)
            .ok_or("deadline overflow")?;
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| format!("timed out waiting for {what}"))?;
            let event = self
                .events
                .recv_timeout(left)
                .map_err(|_| format!("timed out waiting for {what}"))?;
            if let Some(found) = pick(&event) {
                return Ok(found);
            }
        }
    }

    /// Publish to the connected client at QoS 0; plain brokers only.
    pub(super) fn send(&self, topic: &str, payload: &[u8]) -> Result<(), Box<dyn Error>> {
        if self.tls {
            return Err("send is only for a plain broker".into());
        }
        let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        let sock = guard.as_mut().ok_or("no client connected")?;
        sock.write_all(&publish_packet(topic, payload))?;
        Ok(())
    }

    /// Drop the client's connection without a DISCONNECT, as a network failure would.
    pub(super) fn kick(&self) {
        if let Some(sock) = self
            .client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = sock.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.kick();
    }
}
