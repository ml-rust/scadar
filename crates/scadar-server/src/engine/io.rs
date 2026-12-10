use scadar_core::{
    AlarmOutcome, AlarmPriority, AuthSession, CertEntry, IngestTier, SecurityEvent,
    SystemCondition, TagValue, TimeSample, VtqSample,
};
use scadar_store::IngestItem;

use super::error::EngineError;
use super::pair::PeerView;
use super::reload::{ConfigEvent, ConfigSwap, ReloadOutcome};
use super::replica_types::{AlarmStateDelta, AlarmStateSync};

/// Condition code raised while a driver has lost communications.
pub const SCADA_COMM_LOSS: &str = "SCADA_COMM_LOSS";
/// Condition code raised when a control readback did not match in time.
pub const SCADA_READBACK_MISMATCH: &str = "SCADA_READBACK_MISMATCH";

/// Operator request, authorized against the carried session.
#[derive(Debug, Clone, PartialEq)]
pub enum OperatorAction {
    /// Reserve an SBO tag for a command.
    Select {
        /// Target tag.
        tag_id: u32,
        /// Command correlation id.
        command_id: String,
        /// Commanded value.
        value: TagValue,
        /// Reason code.
        reason: String,
    },
    /// Second-operator approval of a four-eyes reservation.
    Approve {
        /// Target tag.
        tag_id: u32,
        /// Command correlation id.
        command_id: String,
    },
    /// Execute a reserved command, or write a `single`-policy tag directly.
    Operate {
        /// Target tag.
        tag_id: u32,
        /// Command correlation id.
        command_id: String,
        /// Commanded value.
        value: TagValue,
        /// Reason code.
        reason: String,
    },
    /// Cancel a reservation.
    Cancel {
        /// Target tag.
        tag_id: u32,
        /// Command correlation id.
        command_id: String,
        /// Reason code.
        reason: String,
    },
    /// Acknowledge an alarm.
    Ack {
        /// Alarm tag.
        tag_id: u32,
    },
    /// Shelve an alarm for a bounded time.
    Shelve {
        /// Alarm tag.
        tag_id: u32,
        /// Shelve duration in milliseconds.
        duration_ms: i64,
        /// Reason.
        reason: String,
    },
    /// Unshelve an alarm.
    Unshelve {
        /// Alarm tag.
        tag_id: u32,
    },
}

impl OperatorAction {
    /// True for control actions (select, approve, operate, cancel).
    #[must_use]
    pub const fn is_control(&self) -> bool {
        matches!(
            self,
            Self::Select { .. } | Self::Approve { .. } | Self::Operate { .. } | Self::Cancel { .. }
        )
    }

    /// Target tag.
    #[must_use]
    pub const fn tag_id(&self) -> u32 {
        match self {
            Self::Select { tag_id, .. }
            | Self::Approve { tag_id, .. }
            | Self::Operate { tag_id, .. }
            | Self::Cancel { tag_id, .. }
            | Self::Ack { tag_id }
            | Self::Shelve { tag_id, .. }
            | Self::Unshelve { tag_id } => *tag_id,
        }
    }

    /// Stable action label.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Select { .. } => "select",
            Self::Approve { .. } => "approve",
            Self::Operate { .. } => "operate",
            Self::Cancel { .. } => "cancel",
            Self::Ack { .. } => "ack",
            Self::Shelve { .. } => "shelve",
            Self::Unshelve { .. } => "unshelve",
        }
    }
}

/// Operator request with the session it runs under; the updated session is replied.
#[derive(Debug, Clone, PartialEq)]
pub struct OperatorCommand {
    /// Caller correlation id echoed in the reply.
    pub correlation_id: u64,
    /// Authenticated session.
    pub session: AuthSession,
    /// Requested action.
    pub action: OperatorAction,
}

/// One engine input, applied in order within a step.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineInput {
    /// Samples polled by a driver.
    Readings {
        /// Driver id.
        driver_id: String,
        /// Samples; each tag must belong to the driver.
        readings: Vec<VtqSample>,
    },
    /// A driver lost communications.
    CommLost {
        /// Driver id.
        driver_id: String,
    },
    /// A driver regained communications.
    CommRestored {
        /// Driver id.
        driver_id: String,
    },
    /// Outcome of a [`DriverWrite`].
    WriteResult {
        /// Request id of the write.
        request_id: u64,
        /// Whether the device accepted the write.
        ok: bool,
        /// Driver detail text.
        detail: String,
    },
    /// Operator request.
    Operator(OperatorCommand),
    /// Lease heartbeat of the HA peer.
    PeerLease {
        /// Peer node id.
        peer_id: String,
        /// Peer leadership term.
        term: u64,
        /// Peer lease expiry in Unix milliseconds.
        lease_expires_at_ms: i64,
    },
    /// Result of one authenticated peer lease poll in pair mode.
    HaPeer {
        /// The peer's verified view; `None` when it could not be reached or verified.
        view: Option<PeerView>,
    },
    /// Operator alarm state replicated from the pair leader; applied only on a standby.
    AlarmState(AlarmStateSync),
    /// Witness reachability for pair mode.
    Witness {
        /// Whether the witness is reachable.
        reachable: bool,
    },
    /// Failed login.
    AuthFailure {
        /// Username tried.
        actor: String,
        /// Remote peer address, if any.
        peer: Option<String>,
        /// Why the login failed when more than a wrong password, such as a rejected
        /// one-time code; never secret material.
        reason: Option<String>,
    },
    /// The HA pair link refused a peer: a failed TLS handshake, a wrong peer name, or a bad
    /// lease MAC. Raises one `AUTH` security event, rate-limited.
    PeerAuthFailure {
        /// Peer address or node id.
        peer: String,
        /// Why it was refused; never key material.
        reason: String,
    },
    /// Successful login.
    AuthSuccess {
        /// Username.
        actor: String,
    },
    /// A session ended by sign-out: seals one `auth.logout` record naming the user.
    Logout {
        /// Username of the ended session.
        actor: String,
        /// Remote peer address, if known.
        peer: Option<String>,
    },
    /// Successful directory sign-in through an OpenID Connect provider or an LDAP
    /// directory: seals the usual login record with the provider's issuer or the
    /// directory's URL.
    DirectoryLogin {
        /// `oidc:<username>` or `ldap:<username>`.
        actor: String,
        /// Issuer or directory URL that vouched for the user.
        issuer: String,
    },
    /// A local password login succeeded while the configured directory was unreachable.
    /// Seals and forwards one `AUTH` warning for every use, never rate-limited.
    LoginFallback {
        /// Local username.
        actor: String,
        /// Remote peer address, if any.
        peer: Option<String>,
        /// Issuer or directory URL that could not be reached.
        issuer: String,
    },
    /// Sealed audit records were exported: seals one `audit.export` record.
    AuditExport {
        /// Exporting user.
        actor: String,
        /// First sequence requested.
        from_sequence: u64,
        /// Records handed out.
        records: u64,
    },
    /// An incident bundle was exported: seals one `incident.export` record.
    IncidentExport(super::lifecycle::IncidentExportRecord),
    /// A configuration reload step: seals one `config.<step>` record.
    Config(ConfigEvent),
    /// Swap in the tables of a new configuration; answered in [`Outputs::reloads`].
    ConfigSwap(Box<ConfigSwap>),
    /// Host clock observation.
    TimeSample(TimeSample),
    /// Current certificate validity ends.
    Certificates(Vec<CertEntry>),
    /// Storage condition change reported by the ingest queue.
    Storage(SystemCondition),
    /// Periodic housekeeping: staleness, alarm timers, SBO expiry, readback, time sync.
    Tick,
    /// The host started this engine: seals one `server.start` record.
    ///
    /// Handled before every other input of its step, whatever its position, so the record
    /// opens the run. Only the first one counts; later ones are ignored.
    Startup,
    /// The host is stopping: seals one `server.stop` record and refuses control from then on.
    ///
    /// Writes produced earlier in the same step move from `driver_writes` to
    /// `abandoned_writes`; their request ids and those of writes still awaiting a result are
    /// listed in the record. Send it as the last input of the final step.
    Shutdown {
        /// Why the host stops, such as an operator request or a failed thread.
        reason: String,
    },
}

/// Southbound write to dispatch after the step's `ingest` is submitted.
#[derive(Debug, Clone, PartialEq)]
pub struct DriverWrite {
    /// Request id echoed in [`EngineInput::WriteResult`].
    pub request_id: u64,
    /// Target driver.
    pub driver_id: String,
    /// Target tag.
    pub tag_id: u32,
    /// Value to write.
    pub value: TagValue,
    /// Fencing term to stamp on the write.
    pub fencing_term: u64,
    /// Audit sequence of the sealed grant record.
    pub grant_sequence: u64,
}

/// Edge-triggered system condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionChange {
    /// Condition code.
    pub code: &'static str,
    /// Subject, such as a driver id or tag name.
    pub subject: String,
    /// Annunciation priority.
    pub priority: AlarmPriority,
    /// True when raised, false when cleared.
    pub active: bool,
}

/// Alarm outcome for the operator display.
#[derive(Debug, Clone, PartialEq)]
pub struct Annunciation {
    /// Core alarm outcome.
    pub outcome: AlarmOutcome,
    /// Configured priority of the alarm, if tag-bound.
    pub priority: Option<AlarmPriority>,
    /// Configured flood group, if any.
    pub flood_group: Option<String>,
}

/// Reply to an [`OperatorCommand`].
#[derive(Debug, Clone, PartialEq)]
pub struct OperatorReply {
    /// Correlation id of the command.
    pub correlation_id: u64,
    /// Session after authorization; store it back.
    pub session: AuthSession,
    /// Outcome.
    pub result: Result<(), EngineError>,
}

/// Everything one step produced.
///
/// Submit `ingest` in order (critical items together with `submit_critical_batch`, then
/// its spill flush; telemetry with `submit_telemetry`) before dispatching `driver_writes`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Outputs {
    /// Historian samples and sealed audit records with their ingest tier.
    pub ingest: Vec<(IngestTier, IngestItem)>,
    /// Changed CVT entries.
    pub cvt_deltas: Vec<VtqSample>,
    /// Authorized southbound writes.
    pub driver_writes: Vec<DriverWrite>,
    /// Writes withdrawn by [`EngineInput::Shutdown`]; never dispatch them.
    pub abandoned_writes: Vec<DriverWrite>,
    /// SIEM events after rate limiting.
    pub siem: Vec<SecurityEvent>,
    /// System condition changes.
    pub conditions: Vec<ConditionChange>,
    /// Alarm outcomes.
    pub annunciations: Vec<Annunciation>,
    /// Operator replies.
    pub replies: Vec<OperatorReply>,
    /// Errors not tied to an operator reply.
    pub faults: Vec<EngineError>,
    /// Replies to configuration swaps.
    pub reloads: Vec<ReloadOutcome>,
    /// Operator alarm state changes of a pair node, in sequence order: published by the
    /// leader for its standby, adopted by a standby from its leader.
    pub alarm_state: Vec<AlarmStateDelta>,
}
