//! Feed of CVT changes into the OPC UA address space, on its own thread.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use opcua::server::ServerHandle;
use opcua::server::node_manager::memory::SimpleNodeManager;
use opcua::types::{DataValue, NodeId, VariableId, Variant};
use scadar_core::VtqSample;

use super::super::bridge::Fanout;
use super::super::engine_loop::CvtSnapshot;
use super::super::health::HealthState;
use super::space::data_value;

/// Longest wait for a batch before the stop flag and session count are checked again.
const POLL: Duration = Duration::from_millis(100);

/// Pushes each engine step's changes into the address space.
///
/// It holds one fan-out subscription. A subscription dropped for falling behind, or one
/// refused because every slot is taken, is retried each poll; every new subscription
/// starts with the whole CVT, so no change is lost for good.
pub(super) struct Feed {
    pub(super) manager: Arc<SimpleNodeManager>,
    pub(super) handle: ServerHandle,
    pub(super) nodes: BTreeMap<u32, NodeId>,
    pub(super) fanout: Arc<Fanout>,
    pub(super) cvt: CvtSnapshot,
    pub(super) state: Arc<HealthState>,
    pub(super) stop: Arc<AtomicBool>,
}

impl Feed {
    /// Run until the stop flag is set.
    pub(super) fn run(self) {
        let mut rx: Option<Receiver<Vec<VtqSample>>> = None;
        while !self.stop.load(Ordering::Acquire) {
            if rx.is_none() {
                rx = self.fanout.subscribe_internal();
                if rx.is_some() {
                    // Subscribed first, so a change landing meanwhile is pushed again.
                    let all: Vec<VtqSample> = self
                        .cvt
                        .read()
                        .unwrap_or_else(PoisonError::into_inner)
                        .values()
                        .cloned()
                        .collect();
                    self.push(&all);
                }
            }
            match rx.as_ref().map(|r| r.recv_timeout(POLL)) {
                Some(Ok(batch)) => self.push(&batch),
                Some(Err(RecvTimeoutError::Timeout)) => {}
                Some(Err(RecvTimeoutError::Disconnected)) => rx = None,
                None => std::thread::sleep(POLL),
            }
            self.count_sessions();
        }
    }

    /// Set the Variables of `batch` and notify monitored items.
    fn push(&self, batch: &[VtqSample]) {
        let values: Vec<(&NodeId, DataValue)> = batch
            .iter()
            .filter_map(|s| self.nodes.get(&s.tag_id.0).map(|n| (n, data_value(s))))
            .collect();
        if values.is_empty() {
            return;
        }
        // Every node id comes from the populated space, so no update is refused.
        let _ = self.manager.set_values(
            self.handle.subscriptions(),
            values.into_iter().map(|(n, v)| (n, None, v)),
        );
    }

    fn count_sessions(&self) {
        let count = self
            .handle
            .info()
            .diagnostics
            .get(VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CurrentSessionCount)
            .and_then(|v| v.value)
            .map_or(0, |v| match v {
                Variant::UInt32(n) => u64::from(n),
                _ => 0,
            });
        self.state.opcua_sessions.store(count, Ordering::Release);
    }
}
