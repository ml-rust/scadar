//! Background reachability probe of the LDAP directory, feeding health and the
//! local-login fallback event.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::service::LdapService;
use crate::host::error::HostError;
use crate::host::shutdown::spawn;

/// Time between probes.
const PROBE_INTERVAL_MS: u64 = 60_000;
/// How often the stop flag is checked between probes.
const STOP_POLL: Duration = Duration::from_millis(100);

/// Probe `service` at once and then once a minute until `stop` is set.
///
/// One probe is bounded by `auth.ldap.timeout_ms`.
///
/// # Errors
///
/// [`HostError::Thread`] when the thread cannot start.
pub(crate) fn spawn_probe(
    service: Arc<LdapService>,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, HostError> {
    let polls = u32::try_from(PROBE_INTERVAL_MS / 100).unwrap_or(u32::MAX);
    spawn("scadar-ldap-probe", move || {
        while !stop.load(Ordering::Acquire) {
            service.probe();
            for _ in 0..polls {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                thread::sleep(STOP_POLL);
            }
        }
    })
}
