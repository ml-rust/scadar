//! Incident bundle export straight from the store of a stopped node.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use scadar_core::CriticalSpill;
use scadar_store::{
    AuditStore, FileSpill, IngestItem, SpillConfig, SqliteStore, SyncPolicy, recover_audit_head,
};
use scadar_worm::ChainHead;

use super::build::resolve;
use super::secrets;
use crate::config::LoadedConfig;
use crate::engine::INCIDENT_EXPORT;
use crate::incident::{
    ExportRequest, ExportedBundle, IncidentContext, IncidentError, build_bundle,
};

/// How long the running-node probe waits for a connection.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Addresses a local client reaches the configured `http.bind` on: the literal address, or
/// every address the name resolves to, with wildcard addresses mapped to loopback.
///
/// Fails closed: a bind that neither parses nor resolves cannot rule out a running node.
fn probe_addrs(bind: &str) -> Result<Vec<SocketAddr>, IncidentError> {
    let mut addrs: Vec<SocketAddr> = match bind.parse::<SocketAddr>() {
        Ok(addr) => vec![addr],
        Err(_) => bind
            .to_socket_addrs()
            .map_err(|_| IncidentError::BindUnresolved(bind.to_owned()))?
            .collect(),
    };
    if addrs.is_empty() {
        return Err(IncidentError::BindUnresolved(bind.to_owned()));
    }
    for addr in &mut addrs {
        if addr.ip().is_unspecified() {
            addr.set_ip(match addr.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            });
        }
    }
    Ok(addrs)
}

/// Write `bytes` to a new file at `out`: a synced temp file in the same directory, then an
/// atomic no-clobber link to `out`.
fn write_new(out: &Path, bytes: &[u8]) -> Result<(), IncidentError> {
    let fail = |e: std::io::Error| IncidentError::Write {
        path: out.display().to_string(),
        message: e.to_string(),
    };
    if out.exists() {
        return Err(IncidentError::OutExists(out.display().to_string()));
    }
    let dir = match out.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = out
        .file_name()
        .map_or_else(|| "bundle".into(), |n| n.to_string_lossy().into_owned());
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        });
    let linked = written.and_then(|()| fs::hard_link(&tmp, out));
    let _ = fs::remove_file(&tmp);
    linked.map_err(|e| {
        if out.exists() {
            IncidentError::OutExists(out.display().to_string())
        } else {
            fail(e)
        }
    })?;
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Refuse when spilled audit records would move the chain head past the store's.
fn check_spill(
    loaded: &LoadedConfig,
    base: Option<&Path>,
    store: &SqliteStore,
) -> Result<(), IncidentError> {
    let spill = &loaded.config.storage.spill;
    let path = resolve(base, &spill.path);
    if !path.exists() {
        return Ok(());
    }
    let mut file = FileSpill::<IngestItem>::open(SpillConfig {
        path,
        sync: SyncPolicy::EveryAppend,
        max_bytes: spill.max_bytes,
    })?;
    let pending = file.peek_front_n(file.len())?;
    let head = recover_audit_head(store, pending.iter())?;
    let stored = store.latest_audit()?.map(|r| (r.sequence, r.record_hash));
    if head == stored {
        Ok(())
    } else {
        Err(IncidentError::SpillPending)
    }
}

/// Export a signed incident bundle from the store of a stopped node into the new file
/// `out`, then seal its `incident.export` record into the audit chain.
///
/// The file is written and synced first and renamed into place without overwriting; the
/// audit record is appended only after that, and the file is removed again if the append
/// fails, so no record names a bundle that does not exist.
///
/// The running-node probe is best effort: the operator must stop the node first.
///
/// Relative storage paths resolve against `base_dir`. Refused while a node answers on the
/// configured `http.bind`, or while the critical spill holds undelivered audit records, so
/// the offline record never forks the chain.
///
/// # Errors
///
/// [`IncidentError`] when the window is invalid or too large, `out` exists, `http.bind`
/// cannot be resolved, the node is running, the spill is pending, or storage, signing,
/// encoding, or writing fails.
pub fn export_incident_offline(
    loaded: &LoadedConfig,
    base_dir: Option<&Path>,
    window: (i64, i64),
    actor: &str,
    now_ms: i64,
    out: &Path,
) -> Result<ExportedBundle, IncidentError> {
    let cfg = &loaded.config;
    if out.exists() {
        return Err(IncidentError::OutExists(out.display().to_string()));
    }
    for addr in probe_addrs(&cfg.http.bind)? {
        if TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok() {
            return Err(IncidentError::NodeRunning(addr.to_string()));
        }
    }
    let db = resolve(base_dir, &cfg.storage.db_path);
    if !db.is_file() {
        return Err(IncidentError::Setup(format!(
            "no store at {}",
            db.display()
        )));
    }
    let mut store = SqliteStore::open(&db)?;
    check_spill(loaded, base_dir, &store)?;
    let signer = secrets::signer(&cfg.audit).map_err(|e| IncidentError::Setup(e.to_string()))?;
    let epoch = secrets::epoch(&cfg.audit).map_err(|e| IncidentError::Setup(e.to_string()))?;
    let request = ExportRequest {
        from_ms: window.0,
        to_ms: window.1,
        actor: actor.to_owned(),
        channel: "offline_cli".to_owned(),
        now_ms,
    };
    let exported = build_bundle(
        &store,
        &IncidentContext::from_loaded(loaded),
        &request,
        &signer,
        None,
    )?;
    let mut head = match store.latest_audit()? {
        Some(r) => ChainHead::after(r.sequence, &r.record_hash, epoch.max(r.epoch))?,
        None => ChainHead::genesis(epoch),
    };
    let payload = serde_json::to_string(&exported.record)?;
    let record = head.seal(&signer, now_ms, INCIDENT_EXPORT, payload)?;
    write_new(out, &exported.json)?;
    if let Err(e) = store.append_audit(&record) {
        let _ = fs::remove_file(out);
        return Err(e.into());
    }
    Ok(exported)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_addrs_maps_wildcards_and_fails_closed() {
        assert_eq!(
            probe_addrs("0.0.0.0:80").ok(),
            Some(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 80))])
        );
        assert_eq!(
            probe_addrs("[::]:80").ok(),
            Some(vec![SocketAddr::from((Ipv6Addr::LOCALHOST, 80))])
        );
        assert!(matches!(
            probe_addrs("no such host/at all"),
            Err(IncidentError::BindUnresolved(_))
        ));
        assert!(matches!(
            probe_addrs(""),
            Err(IncidentError::BindUnresolved(_))
        ));
    }
}
