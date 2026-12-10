//! Starts the simulator and `scadar run` nodes as child processes on loopback, with retries
//! when a picked port was taken in the meantime.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::config::{
    AUDITOR, FENCE_REGISTER, HR_LEVEL, HR_TSS, NodeSpec, OPERATOR, PAIR_ENV, SEED_ENV,
    catalog_yaml, node_yaml,
};
use super::error::FatError;
use super::node_api::NodeApi;
use super::process::{
    ChildGuard, Deadline, ensure_dir, free_port, random_hex, run_with_input, wait_for, write_file,
};
use super::sim_link::SimLink;
use super::suite::FatOptions;

/// Attempts to start a child on fresh ports.
const START_ATTEMPTS: u32 = 3;
/// Longest wait for a child to accept requests.
const START_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest `add-user` run (Argon2id hashing).
const ADD_USER_TIMEOUT: Duration = Duration::from_secs(60);
/// Simulator tick period in milliseconds.
const SIM_INTERVAL_MS: u64 = 100;

/// Throwaway secrets of one FAT run; passed to children through the environment only.
pub(crate) struct Secrets {
    /// Audit signing seed, 64 hex characters.
    pub(crate) seed_hex: String,
    /// Pair secret.
    pub(crate) pair_secret: String,
    /// Operator password.
    pub(crate) operator_password: String,
    /// Auditor password.
    pub(crate) auditor_password: String,
}

impl Secrets {
    /// Fresh secrets from the OS random source.
    pub(crate) fn generate() -> Result<Self, FatError> {
        Ok(Self {
            seed_hex: random_hex(32)?,
            pair_secret: random_hex(24)?,
            operator_password: random_hex(16)?,
            auditor_password: random_hex(16)?,
        })
    }

    /// The audit signing seed as bytes.
    pub(crate) fn seed(&self) -> Result<[u8; 32], FatError> {
        super::report::parse_seed_hex(&self.seed_hex)
    }

    fn apply(&self, cmd: &mut Command) {
        cmd.env(SEED_ENV, &self.seed_hex)
            .env(PAIR_ENV, &self.pair_secret);
    }
}

/// A running simulator.
pub(crate) struct SimProc {
    /// Addresses.
    pub(crate) link: SimLink,
    /// Process, held so it is killed and reaped on drop.
    _proc: ChildGuard,
}

/// A running node with its sessions.
pub(crate) struct NodeProc {
    /// Generated configuration.
    pub(crate) spec: NodeSpec,
    /// Config directory; `data/` holds the database and spill.
    pub(crate) dir: PathBuf,
    /// HTTP API.
    pub(crate) api: NodeApi,
    /// Process; stopped on drop.
    pub(crate) proc: ChildGuard,
    /// Operator session token.
    pub(crate) operator: String,
    /// Auditor session token.
    pub(crate) auditor: String,
}

impl NodeProc {
    /// SQLite database of this node.
    pub(crate) fn db_path(&self) -> PathBuf {
        self.dir.join("data").join("historian.db")
    }
}

/// Start the `wastewater` simulator, with the fence block when `fenced`. The level and TSS
/// registers start forced to 2.00 m and 15.0 mg/L, below every limit.
pub(crate) fn start_sim(opts: &FatOptions, name: &str, fenced: bool) -> Result<SimProc, FatError> {
    let log = opts.workdir.join(format!("{name}.log"));
    let mut last = String::new();
    for _ in 0..START_ATTEMPTS {
        let modbus = SocketAddr::from(([127, 0, 0, 1], free_port()?));
        let control = SocketAddr::from(([127, 0, 0, 1], free_port()?));
        let mut cmd = Command::new(&opts.sim);
        cmd.args([
            "--bind",
            &modbus.to_string(),
            "--control",
            &control.to_string(),
            "--interval-ms",
            &SIM_INTERVAL_MS.to_string(),
            "--seed",
            "7",
        ]);
        if fenced {
            cmd.args(["--fence-register", &FENCE_REGISTER.to_string()]);
        }
        let mut proc = ChildGuard::spawn(name, cmd, &log, false)?;
        let link = SimLink { modbus, control };
        let up = wait_for(
            Deadline::after(START_TIMEOUT),
            Duration::from_millis(50),
            "simulator control port",
            || match proc.exited() {
                Some(status) => Ok(Some(Err(format!("exited with {status}")))),
                None => link.command("stats").map(|_| Some(Ok(()))),
            },
        );
        match up {
            Ok(Ok(())) => {
                link.step(HR_LEVEL, 200)
                    .and_then(|()| link.step(HR_TSS, 150))
                    .map_err(|detail| FatError::NotReady {
                        what: name.to_owned(),
                        detail,
                    })?;
                return Ok(SimProc { link, _proc: proc });
            }
            Ok(Err(e)) | Err(e) => last = format!("{e}; log: {}", proc.log_tail()),
        }
    }
    Err(FatError::NotReady {
        what: name.to_owned(),
        detail: last,
    })
}

fn scadar_cmd(opts: &FatOptions, secrets: &Secrets) -> Command {
    let mut cmd = Command::new(&opts.scadar);
    secrets.apply(&mut cmd);
    cmd
}

/// Write the catalog and config of `spec` into `dir` and create both logins.
fn prepare_node(
    opts: &FatOptions,
    secrets: &Secrets,
    spec: &NodeSpec,
    dir: &Path,
) -> Result<PathBuf, FatError> {
    ensure_dir(&dir.join("data"))?;
    write_file(&dir.join("catalog.yaml"), catalog_yaml().as_bytes())?;
    let config = dir.join("scadar.yaml");
    write_file(&config, node_yaml(spec).as_bytes())?;
    let users = [
        (OPERATOR, "operator", &secrets.operator_password),
        (AUDITOR, "auditor", &secrets.auditor_password),
    ];
    for (user, role, password) in users {
        let mut cmd = scadar_cmd(opts, secrets);
        cmd.arg("add-user")
            .arg("--config")
            .arg(&config)
            .args(["--user", user, "--role", role]);
        let log = dir.join(format!("add-user-{user}.log"));
        let status = run_with_input(
            cmd,
            format!("{password}\n").as_bytes(),
            &log,
            ADD_USER_TIMEOUT,
        )?;
        if !status.success() {
            return Err(FatError::NotReady {
                what: format!("scadar add-user {user}"),
                detail: format!("exit {status}; {}", super::process::log_tail(&log)),
            });
        }
    }
    Ok(config)
}

/// Spawn `scadar run` for a prepared config.
fn spawn_node(
    opts: &FatOptions,
    secrets: &Secrets,
    spec: &NodeSpec,
    config: &Path,
    dir: &Path,
) -> Result<ChildGuard, FatError> {
    let mut cmd = scadar_cmd(opts, secrets);
    cmd.arg("run")
        .arg("--config")
        .arg(config)
        .arg("--stop-on-stdin-eof");
    ChildGuard::spawn(&spec.id, cmd, &dir.join("node.log"), true)
}

/// Wait until every node answers `/readyz` and log both users in on each.
fn await_nodes(
    secrets: &Secrets,
    started: Vec<(NodeSpec, PathBuf, ChildGuard)>,
) -> Result<Vec<NodeProc>, (String, bool)> {
    let deadline = Deadline::after(START_TIMEOUT);
    let mut nodes = Vec::new();
    for (spec, dir, mut proc) in started {
        let api = NodeApi {
            authority: format!("127.0.0.1:{}", spec.http_port),
        };
        let up = wait_for(
            deadline,
            Duration::from_millis(100),
            "/readyz",
            || match proc.exited() {
                Some(status) => Ok(Some(Err(format!("exited with {status}")))),
                None => api.ready().map(|r| r.then_some(Ok(()))),
            },
        );
        let exited = matches!(up, Ok(Err(_)));
        if let Ok(Err(e)) | Err(e) = up {
            return Err((
                format!("{}: {e}; log: {}", spec.id, proc.log_tail()),
                exited,
            ));
        }
        let operator = api
            .login(OPERATOR, &secrets.operator_password)
            .map_err(|e| (e, false))?;
        let auditor = api
            .login(AUDITOR, &secrets.auditor_password)
            .map_err(|e| (e, false))?;
        nodes.push(NodeProc {
            spec,
            dir,
            api,
            proc,
            operator,
            auditor,
        });
    }
    Ok(nodes)
}

/// Start the nodes built by `specs` (one standalone node or a pair) against `sim_port`.
///
/// `specs` receives fresh HTTP ports for each attempt. A node that exits before it is
/// ready (usually a port taken since it was picked) is retried on new ports.
pub(crate) fn start_nodes(
    opts: &FatOptions,
    secrets: &Secrets,
    names: &[&str],
    specs: impl Fn(&[u16]) -> Vec<NodeSpec>,
) -> Result<Vec<NodeProc>, FatError> {
    let mut last = String::new();
    for _ in 0..START_ATTEMPTS {
        let ports = names
            .iter()
            .map(|_| free_port())
            .collect::<Result<Vec<_>, _>>()?;
        let mut started = Vec::new();
        for spec in specs(&ports) {
            let dir = opts.workdir.join(&spec.id);
            let config = prepare_node(opts, secrets, &spec, &dir)?;
            let proc = spawn_node(opts, secrets, &spec, &config, &dir)?;
            started.push((spec, dir, proc));
        }
        match await_nodes(secrets, started) {
            Ok(nodes) => return Ok(nodes),
            Err((detail, true)) => last = detail,
            Err((detail, false)) => {
                return Err(FatError::NotReady {
                    what: names.join(", "),
                    detail,
                });
            }
        }
    }
    Err(FatError::NotReady {
        what: names.join(", "),
        detail: last,
    })
}
