//! Background reachability probe of the directory sign-in provider, feeding health and the
//! local-login fallback event.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::provider::REFETCH_INTERVAL_MS;
use super::service::OidcService;
use crate::host::error::HostError;
use crate::host::shutdown::spawn;
use scadar_drivers::Clock;

/// How often the stop flag is checked between probes.
const STOP_POLL: Duration = Duration::from_millis(100);

/// Probe `service` at once and then once a minute until `stop` is set.
///
/// One probe is bounded by the client's 10 s exchange timeout.
///
/// # Errors
///
/// [`HostError::Thread`] when the thread cannot start.
pub(crate) fn spawn_probe(
    service: Arc<OidcService>,
    clock: Arc<dyn Clock>,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, HostError> {
    let polls = u32::try_from(REFETCH_INTERVAL_MS / 100).unwrap_or(u32::MAX);
    spawn("scadar-oidc-probe", move || {
        while !stop.load(Ordering::Acquire) {
            service.probe(i64::try_from(clock.now_ms()).unwrap_or(i64::MAX));
            for _ in 0..polls {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                thread::sleep(STOP_POLL);
            }
        }
    })
}
