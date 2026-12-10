use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::deadline::DeadlineStream;
use super::error::ApiError;
use super::request::read_request;
use super::response::{HSTS, Response};
use super::routes;
use super::state::ApiBackend;
use super::stream::HttpStream;
use super::ws;
use super::ws_alarms::{self, AlarmWatch};

const ACCEPT_IDLE: Duration = Duration::from_millis(20);
const REJECT_TIMEOUT_MS: u64 = 1_000;
const MIN_HEADER_BYTES: usize = 256;
const MIN_WS_PING_MS: u64 = 50;

/// Connection and request bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpLimits {
    /// Concurrent connections, WebSocket sessions included; more get 503.
    pub max_clients: usize,
    /// Request line plus headers, in bytes; more gets 431.
    pub max_header_bytes: usize,
    /// Request body, in bytes; more gets 413.
    pub max_body_bytes: usize,
    /// Socket read and write timeout, in milliseconds.
    pub io_timeout_ms: u64,
    /// Total time to receive request head and body, in milliseconds; more gets 408.
    pub request_timeout_ms: u64,
    /// WebSocket ping interval, in milliseconds; a session silent for twice this is closed.
    pub ws_ping_ms: u64,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_clients: 64,
            max_header_bytes: 8_192,
            max_body_bytes: 65_536,
            io_timeout_ms: 5_000,
            request_timeout_ms: 10_000,
            ws_ping_ms: 15_000,
        }
    }
}

impl HttpLimits {
    fn validate(&self) -> Result<(), ApiError> {
        if self.max_clients == 0 {
            return Err(ApiError::InvalidLimits("max_clients must be at least 1"));
        }
        if self.max_header_bytes < MIN_HEADER_BYTES {
            return Err(ApiError::InvalidLimits(
                "max_header_bytes must be at least 256",
            ));
        }
        if self.io_timeout_ms == 0 {
            return Err(ApiError::InvalidLimits("io_timeout_ms must be at least 1"));
        }
        if self.request_timeout_ms < self.io_timeout_ms {
            return Err(ApiError::InvalidLimits(
                "request_timeout_ms must be at least io_timeout_ms",
            ));
        }
        if self.ws_ping_ms < MIN_WS_PING_MS {
            return Err(ApiError::InvalidLimits("ws_ping_ms must be at least 50"));
        }
        Ok(())
    }
}

/// Counts live connections against `max_clients`.
#[derive(Debug)]
pub(super) struct ClientGate {
    active: AtomicUsize,
    max: usize,
}

/// One admitted connection; releases its slot on drop.
#[derive(Debug)]
pub(super) struct Permit(Arc<ClientGate>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ClientGate {
    /// Gate admitting at most `max` connections.
    pub(super) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            active: AtomicUsize::new(0),
            max,
        })
    }

    /// Admit one connection, or `None` when full.
    pub(super) fn try_acquire(self: &Arc<Self>) -> Option<Permit> {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= self.max {
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Permit(Arc::clone(self))),
                Err(actual) => current = actual,
            }
        }
    }
}

/// Running HTTP server.
#[derive(Debug)]
pub struct HttpHandle {
    addr: SocketAddr,
    thread: JoinHandle<()>,
}

impl HttpHandle {
    /// Bound listen address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Wait for the accept loop to exit after `stop` is set; open sessions end on their own.
    pub fn join(self) -> Result<(), ApiError> {
        self.thread
            .join()
            .map_err(|_| ApiError::Io("http accept thread panicked".into()))
    }
}

/// HTTP/1.1 API and WebSocket delta server, in clear text or over TLS.
#[derive(Debug, Clone, Copy)]
pub struct HttpServer;

struct Shared {
    backend: Arc<dyn ApiBackend>,
    limits: HttpLimits,
    stop: Arc<AtomicBool>,
    tls: Option<Arc<rustls::ServerConfig>>,
}

impl HttpServer {
    /// Bind `bind` and serve clear-text HTTP on a thread per connection until `stop` is set.
    pub fn spawn<A: ToSocketAddrs>(
        bind: A,
        limits: HttpLimits,
        backend: Arc<dyn ApiBackend>,
        stop: Arc<AtomicBool>,
    ) -> Result<HttpHandle, ApiError> {
        Self::start(bind, limits, backend, stop, None)
    }

    /// Bind `bind` and serve HTTPS only with `tls` on a thread per connection until `stop`
    /// is set.
    ///
    /// The handshake runs on the connection thread and counts against
    /// [`HttpLimits::request_timeout_ms`]. Responses carry `Strict-Transport-Security` and
    /// session cookies are marked `Secure`.
    pub fn spawn_tls<A: ToSocketAddrs>(
        bind: A,
        limits: HttpLimits,
        backend: Arc<dyn ApiBackend>,
        stop: Arc<AtomicBool>,
        tls: Arc<rustls::ServerConfig>,
    ) -> Result<HttpHandle, ApiError> {
        Self::start(bind, limits, backend, stop, Some(tls))
    }

    fn start<A: ToSocketAddrs>(
        bind: A,
        limits: HttpLimits,
        backend: Arc<dyn ApiBackend>,
        stop: Arc<AtomicBool>,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Result<HttpHandle, ApiError> {
        limits.validate()?;
        let io = |e: std::io::Error| ApiError::Io(e.to_string());
        let listener = TcpListener::bind(bind).map_err(io)?;
        listener.set_nonblocking(true).map_err(io)?;
        let addr = listener.local_addr().map_err(io)?;
        let shared = Arc::new(Shared {
            backend,
            limits,
            stop,
            tls,
        });
        let thread = thread::Builder::new()
            .name("scadar-http".into())
            .spawn(move || accept_loop(&listener, &shared))
            .map_err(io)?;
        Ok(HttpHandle { addr, thread })
    }
}

fn accept_loop(listener: &TcpListener, shared: &Arc<Shared>) {
    let gate = ClientGate::new(shared.limits.max_clients);
    while !shared.stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => admit(stream, peer, &gate, shared),
            Err(_) => thread::sleep(ACCEPT_IDLE),
        }
    }
}

fn admit(stream: TcpStream, peer: SocketAddr, gate: &Arc<ClientGate>, shared: &Arc<Shared>) {
    // Accepted sockets inherit O_NONBLOCK from the listener on some platforms.
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let Some(permit) = gate.try_acquire() else {
        // A TLS client cannot read a clear-text 503; it only sees the connection close.
        if shared.tls.is_none() {
            reject(stream, shared.limits.io_timeout_ms);
        }
        return;
    };
    let shared = Arc::clone(shared);
    // A failed spawn drops the closure, its permit, and the stream.
    let _spawned = thread::Builder::new()
        .name("scadar-http-conn".into())
        .spawn(move || {
            let _permit = permit;
            serve_connection(stream, peer, &shared);
        });
}

fn reject(mut stream: TcpStream, io_timeout_ms: u64) {
    let timeout = Duration::from_millis(io_timeout_ms.min(REJECT_TIMEOUT_MS));
    if stream.set_write_timeout(Some(timeout)).is_ok() {
        let busy = ApiError::Unavailable("too many clients".into());
        let _sent = Response::error(&busy).write_to(&mut stream);
    }
}

fn serve_connection(stream: TcpStream, peer: SocketAddr, shared: &Shared) {
    let limits = &shared.limits;
    let io_timeout = Duration::from_millis(limits.io_timeout_ms);
    let _nodelay = stream.set_nodelay(true);
    if stream.set_write_timeout(Some(io_timeout)).is_err() {
        return;
    }
    let total = Duration::from_millis(limits.request_timeout_ms);
    let sock = DeadlineStream::new(stream, io_timeout, total);
    let stream = match &shared.tls {
        None => HttpStream::Plain(sock),
        // A failed or late handshake just closes: the client cannot read an HTTP reply.
        Some(config) => match HttpStream::accept_tls(Arc::clone(config), sock) {
            Ok(stream) => stream,
            Err(_) => return,
        },
    };
    let mut reader = BufReader::new(stream);
    let mut req = match read_request(&mut reader, limits) {
        Ok(req) => req,
        Err(ApiError::Io(_)) if reader.get_ref().expired() => {
            reply_and_close(reader.get_mut(), Response::error(&ApiError::RequestTimeout));
            return;
        }
        Err(ApiError::Io(_)) => return,
        Err(err) => {
            reply_and_close(reader.get_mut(), Response::error(&err));
            return;
        }
    };
    req.secure = reader.get_ref().is_tls();
    if reader.get_mut().clear_deadline().is_err() {
        return;
    }
    let backend = shared.backend.as_ref();
    if req.path == "/ws" {
        match ws::prepare(backend, &req) {
            Ok((accept, feed)) => {
                let head = ws::upgrade_head(&accept, req.secure);
                let out = reader.get_mut();
                if out
                    .write_all(head.as_bytes())
                    .and_then(|()| out.flush())
                    .is_ok()
                {
                    let ping = Duration::from_millis(limits.ws_ping_ms);
                    let alarms = ws_alarms::wanted(&req).then(AlarmWatch::default);
                    ws::serve(&mut reader, backend, &feed, ping, &shared.stop, alarms);
                    let _closed = reader.get_mut().close_write();
                }
            }
            Err(err) => reply_and_close(reader.get_mut(), Response::error(&err)),
        }
        return;
    }
    let resp = routes::handle(backend, &mut req, &peer.ip().to_string());
    reply_and_close(reader.get_mut(), resp);
}

/// Longest time spent reading off a client's unsent bytes after the reply.
const LINGER: Duration = Duration::from_millis(250);
/// Most bytes read off after the reply before the socket is dropped anyway.
const LINGER_BYTES: usize = 64 * 1024;

/// Send the reply, then close gracefully: half-close the write side (after close_notify
/// over TLS) and read off what the client is still sending, so unread input does not make
/// the kernel reset the connection and discard the reply (seen on macOS).
///
/// Over TLS the reply carries `Strict-Transport-Security`.
fn reply_and_close(out: &mut HttpStream, resp: Response) {
    let resp = if out.is_tls() {
        resp.with_header(HSTS.0, HSTS.1.to_owned())
    } else {
        resp
    };
    if resp.write_to(out).is_err() || out.close_write().is_err() || out.clear_deadline().is_err() {
        return;
    }
    let end = Instant::now() + LINGER;
    let mut buf = [0_u8; 4096];
    let mut drained = 0_usize;
    while drained < LINGER_BYTES {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || out.set_read_timeout(left).is_err() {
            return;
        }
        match out.read_raw(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => drained = drained.saturating_add(n),
        }
    }
}
