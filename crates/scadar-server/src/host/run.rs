use std::mem;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::build::Host;
use super::engine_loop::CvtSnapshot;
use super::health::{HealthProbe, HealthReport};
use super::options::HostReport;
use super::reload_drivers::lock_runners;
use super::shutdown::{ShutdownHandle, join_bounded, spawn};
use scadar_drivers::DriverRunner;

/// Extra join wait for the storage thread past its drain deadline (SDT flush).
const STORAGE_JOIN_MARGIN: Duration = Duration::from_secs(2);

impl Host {
    /// Current health, with driver watchdogs refreshed now.
    #[must_use]
    pub fn health(&self) -> HealthReport {
        self.refresh_watchdogs();
        self.probe.report()
    }

    /// Cloneable health view for other threads.
    #[must_use]
    pub fn probe(&self) -> HealthProbe {
        self.probe.clone()
    }

    /// Shared CVT snapshot, updated after every engine step.
    #[must_use]
    pub fn cvt(&self) -> CvtSnapshot {
        Arc::clone(&self.cvt)
    }

    /// Bound OPC UA listen address; `None` when the OPC UA server is not running.
    #[cfg(feature = "opcua")]
    #[must_use]
    pub fn opcua_addr(&self) -> Option<SocketAddr> {
        self.opcua
            .as_ref()
            .map(super::opcua::OpcUaServer::local_addr)
    }

    /// Bound HA pair port of the `mtls` transport; `None` for other nodes.
    #[must_use]
    pub fn pair_addr(&self) -> Option<SocketAddr> {
        self.ha_listen.as_ref().map(|l| l.addr)
    }

    /// Bound HTTP listen address; `None` when HTTP is not served.
    #[must_use]
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http.as_ref().map(crate::http::HttpHandle::local_addr)
    }

    /// Block until `stop` is requested or a host thread ends, then stop in order.
    ///
    /// Driver watchdogs are refreshed once per tick while waiting, and the HTTPS
    /// certificate expiry once a day. On return `stop` is
    /// requested, so a stop-file watcher on the same handle also exits.
    #[must_use]
    pub fn run_until(mut self, stop: &ShutdownHandle) -> HostReport {
        let wait = Duration::from_millis(self.tick_ms);
        while !stop.wait_timeout(wait) {
            self.refresh_watchdogs();
            if let Some(watch) = &mut self.http_cert {
                watch.poll(i64::try_from(self.clock.now_ms()).unwrap_or(i64::MAX));
            }
            if !self.threads_alive() {
                break;
            }
        }
        stop.request();
        self.shutdown()
    }

    /// Orderly stop; each phase waits at most `shutdown_timeout_ms`.
    ///
    /// 0. Stop the OPC UA server, closing its sessions, and the Sparkplug edge node, which
    ///    publishes its death certificate, then the HTTP server: its accept
    ///    thread exits and open WebSocket sessions close with 1001 at their next poll, so
    ///    no new operator request reaches the engine. In pair mode the peer poller stops
    ///    too, so the peer sees this node unreachable.
    /// 1. Stop and join driver threads, so no new readings or write results arrive.
    /// 2. Stop the engine: it runs one final step over queued events that ends with a
    ///    sealed `server.stop` audit record, submits that step's ingest, and leaves its
    ///    writes undispatched.
    /// 3. Stop storage: it drains the queue into the stores and flushes SDT tails. Critical
    ///    items it could not deliver in time move from memory into the spill, ahead of the
    ///    items already spilled, so the next start delivers them first and in order.
    ///
    /// A thread that misses its deadline is left detached and reported as missing.
    #[must_use]
    pub fn shutdown(mut self) -> HostReport {
        let timeout = self.shutdown_timeout;
        self.http_stop.store(true, Ordering::Release);
        self.ha_stop.store(true, Ordering::Release);
        #[cfg(feature = "opcua")]
        if let Some(ua) = self.opcua.take() {
            ua.shutdown(timeout);
        }
        #[cfg(feature = "sparkplug")]
        if let Some(sp) = self.sparkplug.take() {
            // Publishes NDEATH while the engine still runs.
            sp.shutdown(timeout);
        }
        if let Some(http) = self.http.take() {
            // The accept loop checks the flag every few milliseconds.
            let _ = http.join();
        }
        for probe in [self.oidc_probe.take(), self.ldap_probe.take()]
            .into_iter()
            .flatten()
        {
            // A probe checks the flag every 100 ms; one probe is bounded by its timeout.
            let _ = join_bounded(probe, timeout);
        }
        if let Some(poller) = self.ha_poll.take() {
            // The poller checks the flag between polls; one poll is bounded by its timeout.
            let _ = join_bounded(poller, timeout);
        }
        if let Some(listener) = self.ha_listen.take() {
            // The accept loop checks the flag every few milliseconds; each connection
            // thread closes its link within one read slice.
            let _ = join_bounded(listener.handle, timeout);
        }
        let runners = mem::take(&mut *lock_runners(&self.runners));
        for runner in &runners {
            runner.stop();
        }
        let count = runners.len();
        let drivers_unjoined = spawn("scadar-driver-join", move || {
            runners
                .into_iter()
                .map(DriverRunner::join)
                .filter(Result::is_err)
                .count()
        })
        .ok()
        .and_then(|h| join_bounded(h, timeout))
        .unwrap_or(count);
        self.engine_stop.store(true, Ordering::Release);
        let engine = self.engine.take().and_then(|h| join_bounded(h, timeout));
        self.storage_stop.store(true, Ordering::Release);
        let _ = self.wake.try_send(());
        let storage = self
            .storage
            .take()
            .and_then(|h| join_bounded(h, timeout.saturating_add(STORAGE_JOIN_MARGIN)));
        HostReport {
            drivers_unjoined,
            engine,
            storage,
        }
    }

    fn threads_alive(&self) -> bool {
        self.engine.as_ref().is_some_and(|h| !h.is_finished())
            && self.storage.as_ref().is_some_and(|h| !h.is_finished())
    }

    fn refresh_watchdogs(&self) {
        let now = self.clock.now_ms();
        for runner in lock_runners(&self.runners).iter() {
            if let Some(cell) = self.probe.state.drivers.get(runner.driver_id()) {
                cell.set_watchdog(runner.last_ok_ms(), runner.watchdog_expired(now));
            }
        }
    }
}
