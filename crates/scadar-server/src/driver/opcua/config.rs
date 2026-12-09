use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use opcua::types::{MessageSecurityMode, NodeId};
use scadar_core::{TagCatalogConfig, TagDataType, TagId};
use zeroize::Zeroizing;

use crate::config::{DriverSpec, OpcUaAuth, OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaSpec};
use crate::driver::error::{DriverError, PlanError};

/// Session identity with the password already read from its secret source.
pub(super) enum Identity {
    /// Anonymous session.
    Anonymous,
    /// User name and password.
    User {
        /// User name.
        name: String,
        /// Password; never logged.
        password: Zeroizing<String>,
    },
}

/// One subscribed node.
pub(super) struct Item {
    /// Catalog tag id.
    pub tag_id: TagId,
    /// Catalog tag name.
    pub tag: String,
    /// Catalog value type.
    pub tag_type: TagDataType,
    /// Parsed node id.
    pub node: NodeId,
    /// Requested sampling interval in milliseconds; `None` follows the publish interval.
    pub sampling_ms: Option<u64>,
    /// Control writes allowed.
    pub writable: bool,
}

/// Resolved settings for the bridge thread.
pub(super) struct BridgeConfig {
    /// Driver id.
    pub driver_id: String,
    /// `opc.tcp://` endpoint URL.
    pub endpoint: String,
    /// Security policy name as async-opcua spells it.
    pub policy: &'static str,
    /// Message security mode.
    pub mode: MessageSecurityMode,
    /// Session identity.
    pub identity: Identity,
    /// PKI directory.
    pub pki_dir: PathBuf,
    /// Per-request and connect timeout.
    pub timeout: Duration,
    /// Requested session timeout in milliseconds.
    pub session_timeout_ms: u32,
    /// Subscription publish interval.
    pub publish_interval: Duration,
    /// Subscribed nodes, indexed by client handle minus one.
    pub items: Vec<Item>,
}

const fn policy_name(p: OpcUaSecurityPolicy) -> &'static str {
    match p {
        OpcUaSecurityPolicy::None => "None",
        OpcUaSecurityPolicy::Basic256Sha256 => "Basic256Sha256",
        OpcUaSecurityPolicy::Aes256Sha256RsaPss => "Aes256_Sha256_RsaPss",
    }
}

const fn mode_of(m: OpcUaSecurityMode) -> MessageSecurityMode {
    match m {
        OpcUaSecurityMode::None => MessageSecurityMode::None,
        OpcUaSecurityMode::Sign => MessageSecurityMode::Sign,
        OpcUaSecurityMode::SignAndEncrypt => MessageSecurityMode::SignAndEncrypt,
    }
}

fn config_err(msg: impl Into<String>) -> DriverError {
    DriverError::Config(msg.into())
}

fn items(ua: &OpcUaSpec, catalog: &TagCatalogConfig) -> Result<Vec<Item>, DriverError> {
    ua.points
        .iter()
        .map(|p| {
            let def = catalog
                .find_by_name(&p.tag)
                .ok_or_else(|| PlanError::UnknownTag { tag: p.tag.clone() })?;
            let node = NodeId::from_str(&p.node).map_err(|_| {
                config_err(format!(
                    "point '{}': node id '{}' does not parse",
                    p.tag, p.node
                ))
            })?;
            Ok(Item {
                tag_id: TagId(def.id),
                tag: p.tag.clone(),
                tag_type: def.data_type,
                node,
                sampling_ms: p.sampling_ms,
                writable: p.writable,
            })
        })
        .collect()
}

impl BridgeConfig {
    /// Resolve `spec` against the catalog and read the password secret.
    pub(super) fn resolve(
        spec: &DriverSpec,
        catalog: &TagCatalogConfig,
    ) -> Result<Self, DriverError> {
        let ua = spec
            .opcua
            .as_ref()
            .ok_or_else(|| config_err("kind opcua needs an opcua section"))?;
        if ua.security_policy == OpcUaSecurityPolicy::None && !ua.allow_insecure {
            return Err(config_err(
                "security_policy none needs allow_insecure: true",
            ));
        }
        let identity = match &ua.auth {
            OpcUaAuth::Anonymous(_) => Identity::Anonymous,
            OpcUaAuth::User(_) if ua.security_policy == OpcUaSecurityPolicy::None => {
                return Err(config_err(
                    "a password needs a security policy other than none",
                ));
            }
            OpcUaAuth::User(u) => Identity::User {
                name: u.username.clone(),
                password: u
                    .password
                    .resolve()
                    .map_err(|e| config_err(format!("opcua password: {e}")))?,
            },
        };
        let session_timeout_ms = u32::try_from(ua.session_timeout_ms)
            .map_err(|_| config_err("session_timeout_ms is too large"))?;
        Ok(Self {
            driver_id: spec.id.clone(),
            endpoint: spec.endpoint.clone(),
            policy: policy_name(ua.security_policy),
            mode: mode_of(ua.security_mode),
            identity,
            pki_dir: ua.pki_dir.clone(),
            timeout: Duration::from_millis(spec.timeout_ms.max(1)),
            session_timeout_ms,
            publish_interval: Duration::from_millis(ua.publish_interval_ms.max(1)),
            items: items(ua, catalog)?,
        })
    }
}
