//! Edge node lifecycle: resolve the settings at start, run the session loop on its own
//! thread with reconnects, and stop with a death certificate.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use rustls::ClientConfig;
use scadar_core::TagDataType;
use zeroize::Zeroizing;

use super::conn::tls_config;
use super::payload::{BirthTag, Topics};
use super::session::Publisher;
use crate::config::{BrokerUrl, SparkplugConfig};
use crate::host::bridge::Fanout;
use crate::host::engine_loop::CvtSnapshot;
use crate::host::error::HostError;
use crate::host::health::HealthState;
use crate::host::shutdown::{join_bounded, spawn};
use scadar_drivers::Clock;

/// Everything the edge node takes from the host.
pub(in crate::host) struct SparkplugParts {
    /// Validated `sparkplug` section.
    pub(in crate::host) config: SparkplugConfig,
    /// Directory that relative TLS paths resolve against.
    pub(in crate::host) base_dir: Option<PathBuf>,
    /// Catalog tags as id, name, and data type.
    pub(in crate::host) tags: Vec<(u32, String, TagDataType)>,
    /// Live value table.
    pub(in crate::host) cvt: CvtSnapshot,
    /// Source of change batches.
    pub(in crate::host) fanout: Arc<Fanout>,
    /// Health cells the node updates.
    pub(in crate::host) state: Arc<HealthState>,
    /// Time source of payload timestamps.
    pub(in crate::host) clock: Arc<dyn Clock>,
    /// Publish only while this node is the HA leader (pair mode).
    pub(in crate::host) leader_only: bool,
}

/// Connection settings resolved once at start.
pub(super) struct Settings {
    /// Broker address.
    pub(super) url: BrokerUrl,
    /// TLS setup for `mqtts://`.
    pub(super) tls: Option<Arc<ClientConfig>>,
    /// MQTT client id.
    pub(super) client_id: String,
    /// MQTT user name.
    pub(super) username: Option<String>,
    /// MQTT password.
    pub(super) password: Option<Zeroizing<String>>,
    /// Shortest time between two NDATA messages.
    pub(super) publish: Duration,
    /// Node topics.
    pub(super) topics: Topics,
}

/// Running edge node: one thread.
pub(in crate::host) struct SparkplugNode {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for SparkplugNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SparkplugNode").finish_non_exhaustive()
    }
}

fn fail(reason: impl std::fmt::Display) -> HostError {
    HostError::Sparkplug(reason.to_string())
}

/// Tags in the allow-list, or every catalog tag without one, in catalog order.
fn published_tags(parts: &SparkplugParts) -> Vec<BirthTag> {
    let allowed: Option<BTreeSet<&str>> = parts
        .config
        .tags
        .as_ref()
        .map(|list| list.iter().map(String::as_str).collect());
    parts
        .tags
        .iter()
        .filter(|(_, name, _)| {
            allowed
                .as_ref()
                .is_none_or(|set| set.contains(name.as_str()))
        })
        .map(|(id, name, data_type)| BirthTag {
            id: *id,
            name: name.clone(),
            data_type: *data_type,
        })
        .collect()
}

impl SparkplugNode {
    /// Resolve the broker, password, and TLS files, then start the session thread.
    ///
    /// # Errors
    ///
    /// [`HostError::Sparkplug`] when the broker URL, password, or a TLS file cannot be used;
    /// [`HostError::Thread`] when the thread cannot start.
    pub(in crate::host) fn start(parts: SparkplugParts) -> Result<Self, HostError> {
        let cfg = &parts.config;
        let url = BrokerUrl::parse(&cfg.broker).map_err(|e| fail(format!("broker: {e}")))?;
        let tls = if url.tls {
            Some(tls_config(cfg.tls.as_ref(), parts.base_dir.as_deref()).map_err(fail)?)
        } else {
            None
        };
        let password = cfg
            .password
            .as_ref()
            .map(|p| p.resolve().map_err(|e| fail(format!("password: {e}"))))
            .transpose()?;
        let tags = published_tags(&parts);
        let types: BTreeMap<u32, TagDataType> = tags.iter().map(|t| (t.id, t.data_type)).collect();
        let settings = Settings {
            url,
            tls,
            client_id: cfg.client_id(),
            username: cfg.username.clone(),
            password,
            publish: Duration::from_millis(cfg.publish_ms),
            topics: Topics::new(&cfg.group_id, &cfg.edge_node_id),
        };
        let stop = Arc::new(AtomicBool::new(false));
        parts.state.sparkplug.enabled.store(true, Ordering::Release);
        let publisher = Publisher {
            settings,
            tags,
            types,
            cvt: parts.cvt,
            fanout: parts.fanout,
            state: parts.state,
            clock: parts.clock,
            stop: Arc::clone(&stop),
            leader_only: parts.leader_only,
            bd_seq: 0,
            connect_sent: false,
            rx: None,
        };
        let thread = spawn("scadar-sparkplug", move || publisher.run())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Publish the death certificate, disconnect, and stop the thread, waiting at most
    /// `timeout`.
    pub(in crate::host) fn shutdown(mut self, timeout: Duration) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = join_bounded(thread, timeout);
        }
    }
}

impl Drop for SparkplugNode {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}
