//! OPC UA server lifecycle: bind, build on its own single-threaded runtime thread, feed
//! values, and stop.

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use opcua::crypto::SecurityPolicy;
use opcua::server::diagnostics::NamespaceMetadata;
use opcua::server::node_manager::memory::{SimpleNodeManager, simple_node_manager};
use opcua::server::{Server, ServerBuilder, ServerEndpoint, ServerHandle};
use opcua::types::MessageSecurityMode;
use tokio::sync::Semaphore;

use super::super::bridge::Fanout;
use super::super::engine_loop::CvtSnapshot;
use super::super::error::HostError;
use super::super::health::HealthState;
use super::super::shutdown::{join_bounded, spawn};
use super::super::user_book::UserBook;
use super::auth::{Gate, HASH_PERMITS, HASH_WAIT, ScadarAuth};
use super::feed::Feed;
use super::space::{TagEntry, populate};
use crate::config::{OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaServerConfig};
use crate::engine::EngineInput;
use scadar_drivers::Clock;

/// Longest wait for the server to build, including first-start key generation.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// Longest wait for room in the login audit queue.
const AUTH_WAIT: Duration = Duration::from_secs(5);

/// Everything the OPC UA server takes from the host.
pub(in crate::host) struct OpcUaParts {
    /// Validated `opcua_server` section.
    pub(in crate::host) config: OpcUaServerConfig,
    /// Listen address after any override.
    pub(in crate::host) bind: String,
    /// PKI directory after resolving against the base directory.
    pub(in crate::host) pki_dir: PathBuf,
    /// Node id of this scadar server.
    pub(in crate::host) node_id: String,
    /// Catalog tags as id, name, and data type.
    pub(in crate::host) tags: Vec<(u32, String, scadar_core::TagDataType)>,
    /// Live value table.
    pub(in crate::host) cvt: CvtSnapshot,
    /// Source of change batches.
    pub(in crate::host) fanout: Arc<Fanout>,
    /// Health cells the server updates.
    pub(in crate::host) state: Arc<HealthState>,
    /// Shared user store.
    pub(in crate::host) users: Arc<UserBook>,
    /// Login audit inputs for the engine.
    pub(in crate::host) auth: SyncSender<EngineInput>,
    /// Count of login audit inputs dropped on a full queue, shared with the web API.
    pub(in crate::host) auth_dropped: Arc<AtomicU64>,
    /// Time source for login lockout.
    pub(in crate::host) clock: Arc<dyn Clock>,
}

/// Running OPC UA server: a protocol thread and a feed thread.
pub(in crate::host) struct OpcUaServer {
    handle: ServerHandle,
    stop: Arc<AtomicBool>,
    server: Option<JoinHandle<()>>,
    feed: Option<JoinHandle<()>>,
    addr: SocketAddr,
}

impl std::fmt::Debug for OpcUaServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpcUaServer")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

fn fail(reason: impl std::fmt::Display) -> HostError {
    HostError::OpcUaServer(reason.to_string())
}

const fn policy(p: OpcUaSecurityPolicy) -> SecurityPolicy {
    match p {
        OpcUaSecurityPolicy::None => SecurityPolicy::None,
        OpcUaSecurityPolicy::Basic256Sha256 => SecurityPolicy::Basic256Sha256,
        OpcUaSecurityPolicy::Aes256Sha256RsaPss => SecurityPolicy::Aes256Sha256RsaPss,
    }
}

const fn mode(m: OpcUaSecurityMode) -> MessageSecurityMode {
    match m {
        OpcUaSecurityMode::None => MessageSecurityMode::None,
        OpcUaSecurityMode::Sign => MessageSecurityMode::Sign,
        OpcUaSecurityMode::SignAndEncrypt => MessageSecurityMode::SignAndEncrypt,
    }
}

/// Build the library server for `parts` listening on `addr`.
fn build(
    parts: &OpcUaParts,
    addr: SocketAddr,
    gate: Arc<Gate>,
) -> Result<(Server, ServerHandle), String> {
    let cfg = &parts.config;
    let host = addr.ip().to_string();
    let port = addr.port();
    let url = format!("opc.tcp://{host}:{port}{}", cfg.endpoint_path);
    let mut builder = ServerBuilder::new()
        .application_name(format!("scadar {}", parts.node_id))
        .application_uri(format!("urn:scadar:{}:opcua-server", parts.node_id))
        .product_uri("urn:scadar")
        .pki_dir(parts.pki_dir.clone())
        .create_sample_keypair(true)
        .trust_client_certs(false)
        .host(host)
        .port(port)
        .discovery_urls(vec![url])
        .max_sessions(usize::try_from(cfg.max_sessions).unwrap_or(usize::MAX))
        .diagnostics_enabled(true)
        .with_authenticator(Arc::new(ScadarAuth {
            gate,
            allow_anonymous: cfg.allow_anonymous,
        }))
        .with_node_manager(simple_node_manager(
            NamespaceMetadata {
                namespace_uri: cfg.namespace(&parts.node_id),
                ..Default::default()
            },
            "scadar",
        ));
    for sec in &cfg.security {
        let p = policy(sec.policy);
        let mut endpoint = ServerEndpoint::new(cfg.endpoint_path.as_str(), p, mode(sec.mode), &[]);
        if p == SecurityPolicy::None {
            // Passwords stay encrypted with the server key on an unsecured channel.
            endpoint.password_security_policy =
                Some(SecurityPolicy::Basic256Sha256.to_str().to_owned());
        }
        builder = builder.add_endpoint(format!("{:?}-{:?}", sec.policy, sec.mode), endpoint);
    }
    builder.build()
}

impl OpcUaServer {
    /// Bind, build, and populate the server, then start its threads.
    ///
    /// # Errors
    ///
    /// [`HostError::OpcUaServer`] when the address cannot be bound, the certificate or
    /// server cannot be built, or startup times out; [`HostError::Thread`] when a thread
    /// cannot start.
    pub(in crate::host) fn start(parts: OpcUaParts) -> Result<Self, HostError> {
        let listener = TcpListener::bind(&parts.bind)
            .map_err(|e| fail(format!("bind {}: {e}", parts.bind)))?;
        let addr = listener.local_addr().map_err(fail)?;
        listener.set_nonblocking(true).map_err(fail)?;
        create_pki_dir(&parts.pki_dir)
            .map_err(|e| fail(format!("{}: {e}", parts.pki_dir.display())))?;
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = sync_channel(1);
        let state = Arc::clone(&parts.state);
        let server = spawn("scadar-opcua-server", move || {
            serve(parts, addr, listener, ready_tx);
            state.opcua_up.store(false, Ordering::Release);
        })?;
        let (handle, feed) = match ready_rx.recv_timeout(START_TIMEOUT) {
            Ok(Ok(started)) => started,
            Ok(Err(reason)) => {
                let _ = server.join();
                return Err(fail(reason));
            }
            Err(_) => return Err(fail("server did not start in time")),
        };
        let feed = Feed {
            stop: Arc::clone(&stop),
            ..feed
        };
        let feed = match spawn("scadar-opcua-feed", move || feed.run()) {
            Ok(feed) => feed,
            Err(e) => {
                // No `Self` exists to cancel the running server on drop.
                handle.cancel();
                return Err(e);
            }
        };
        Ok(Self {
            handle,
            stop,
            server: Some(server),
            feed: Some(feed),
            addr,
        })
    }

    /// Bound listen address.
    pub(in crate::host) const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Close every session and stop both threads, waiting at most `timeout` for each.
    pub(in crate::host) fn shutdown(mut self, timeout: Duration) {
        self.stop.store(true, Ordering::Release);
        self.handle.cancel();
        for thread in [self.feed.take(), self.server.take()].into_iter().flatten() {
            let _ = join_bounded(thread, timeout);
        }
    }
}

impl Drop for OpcUaServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.handle.cancel();
    }
}

/// Create the PKI directory and parents; on unix the directory is owner-only (0700).
fn create_pki_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Protocol thread body: build on a fresh runtime, report readiness, and serve until
/// cancelled.
fn serve(
    parts: OpcUaParts,
    addr: SocketAddr,
    listener: TcpListener,
    ready: SyncSender<Result<(ServerHandle, Feed), String>>,
) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = ready.try_send(Err(format!("runtime: {e}")));
            return;
        }
    };
    let gate = Arc::new(Gate {
        users: Arc::clone(&parts.users),
        auth: parts.auth.clone(),
        auth_dropped: Arc::clone(&parts.auth_dropped),
        hashing: Arc::new(Semaphore::new(HASH_PERMITS)),
        hash_wait: HASH_WAIT,
        clock: Arc::clone(&parts.clock),
        wait: AUTH_WAIT,
    });
    let started = {
        let _ctx = rt.enter();
        build(&parts, addr, gate).and_then(|(server, handle)| {
            let listener = tokio::net::TcpListener::from_std(listener)
                .map_err(|e| format!("listener: {e}"))?;
            let feed = prepare(&parts, &handle)?;
            Ok((server, handle, listener, feed))
        })
    };
    let (server, handle, listener, feed) = match started {
        Ok(s) => s,
        Err(e) => {
            let _ = ready.try_send(Err(e));
            return;
        }
    };
    parts.state.opcua_up.store(true, Ordering::Release);
    if ready.try_send(Ok((handle, feed))).is_err() {
        return;
    }
    if let Err(e) = rt.block_on(server.run_with(listener)) {
        eprintln!("scadar: opcua server stopped: {e}");
    }
}

/// Populate the address space and assemble the feed; its stop flag is set by the caller.
fn prepare(parts: &OpcUaParts, handle: &ServerHandle) -> Result<Feed, String> {
    let manager = handle
        .node_managers()
        .get_of_type::<SimpleNodeManager>()
        .ok_or("no scadar node manager")?;
    let uri = parts.config.namespace(&parts.node_id);
    let ns = handle
        .get_namespace_index(&uri)
        .ok_or_else(|| format!("namespace {uri} not registered"))?;
    let tags: Vec<TagEntry> = parts
        .tags
        .iter()
        .map(|(id, name, data_type)| TagEntry {
            id: *id,
            name: name.clone(),
            data_type: *data_type,
        })
        .collect();
    let nodes = populate(&manager, ns, &tags)?;
    Ok(Feed {
        manager,
        handle: handle.clone(),
        nodes,
        fanout: Arc::clone(&parts.fanout),
        cvt: Arc::clone(&parts.cvt),
        state: Arc::clone(&parts.state),
        stop: Arc::new(AtomicBool::new(false)),
    })
}
