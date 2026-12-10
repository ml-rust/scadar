//! Configuration reload inside the engine: audit records for each reload step, and the
//! atomic swap of catalog, driver, write policy, and alarm tables.

use scadar_core::{AlarmMachine, AlarmState};
use serde::Serialize;

use super::error::EngineError;
use super::io::Outputs;
use super::runtime::RuntimeParts;
use super::state::{Comm, DriverLink, Engine};
use crate::config::{ConfigSource, LoadedConfig};

/// Step of a configuration reload, sealed as `config.<step>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigAction {
    /// A new configuration was validated and staged.
    Stage,
    /// A second engineer approved a staged configuration.
    Approve,
    /// A staged configuration went live.
    Apply,
    /// The previous configuration went live again.
    Rollback,
    /// A reload request was refused; the reason is in the record.
    Refuse,
}

impl ConfigAction {
    /// Audit event type of this step.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::Stage => "config.stage",
            Self::Approve => "config.approve",
            Self::Apply => "config.apply",
            Self::Rollback => "config.rollback",
            Self::Refuse => "config.refuse",
        }
    }
}

/// Audit payload of one reload step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigEvent {
    /// Step.
    pub action: ConfigAction,
    /// User who asked for the step.
    pub actor: String,
    /// Staged configuration id, when one is involved.
    pub staged_id: Option<u64>,
    /// User who staged it.
    pub stager: Option<String>,
    /// User who approved it, when approved.
    pub approver: Option<String>,
    /// SHA-256 of the running configuration's bytes.
    pub current_sha: String,
    /// SHA-256 of the new configuration's bytes.
    pub new_sha: Option<String>,
    /// SHA-256 of the new configuration's catalog bytes.
    pub new_catalog_sha: Option<String>,
    /// Digest of the new configuration's equipment type packs, as
    /// [`ConfigSource::equipment_sha`]; `None` when it has none.
    pub new_equipment_sha: Option<String>,
    /// True when any change needs a second engineer.
    pub sensitive: bool,
    /// Number of changes.
    pub changes: usize,
    /// Why the request was refused.
    pub reason: Option<String>,
    /// Route that was refused before reaching the reload service, when it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
}

impl ConfigEvent {
    /// Record the digests of the configuration being moved to.
    pub(crate) fn set_new_source(&mut self, source: &ConfigSource) {
        self.new_sha = Some(source.config_sha.clone());
        self.new_catalog_sha = Some(source.catalog_sha.clone());
        self.new_equipment_sha.clone_from(&source.equipment_sha);
    }
}

/// Engine tables of a new configuration, built off the engine thread and swapped in whole
/// by [`super::EngineInput::ConfigSwap`].
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigSwap {
    correlation_id: u64,
    deadline_ms: u64,
    event: ConfigEvent,
    parts: RuntimeParts,
}

impl ConfigSwap {
    /// Build the tables of `loaded`; nothing in the engine changes until the swap input.
    ///
    /// The engine refuses the swap, changing nothing, when its step clock is past
    /// `deadline_ms` (engine clock milliseconds) on receipt.
    ///
    /// # Errors
    ///
    /// [`EngineError`] when a tag is unknown, a limit is invalid, or an alarm repeats.
    pub fn build(
        correlation_id: u64,
        deadline_ms: u64,
        loaded: &LoadedConfig,
        event: ConfigEvent,
    ) -> Result<Self, EngineError> {
        Ok(Self {
            correlation_id,
            deadline_ms,
            event,
            parts: RuntimeParts::build(loaded)?,
        })
    }

    /// Caller correlation id echoed in the [`ReloadOutcome`].
    #[must_use]
    pub const fn correlation_id(&self) -> u64 {
        self.correlation_id
    }

    /// Latest engine clock time, in milliseconds, at which the swap may still apply.
    #[must_use]
    pub const fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }
}

/// Alarm dropped by a reload, with its last state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemovedAlarm {
    /// Tag name.
    pub tag: String,
    /// ISA-18.2 state when removed.
    pub state: AlarmState,
    /// Whether the condition was active.
    pub condition_active: bool,
}

/// What a swap changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReloadSummary {
    /// Alarms that start in normal.
    pub alarms_added: Vec<String>,
    /// Alarms cleared by the reload.
    pub alarms_removed: Vec<RemovedAlarm>,
    /// Alarms that kept their state, acknowledgement, and shelve.
    pub alarms_kept: usize,
    /// Sequence of the sealed `config.apply` or `config.rollback` record.
    pub audit_sequence: u64,
}

/// Engine reply to a [`ConfigSwap`].
#[derive(Debug, Clone, PartialEq)]
pub struct ReloadOutcome {
    /// Correlation id of the swap.
    pub correlation_id: u64,
    /// Summary, or why nothing changed.
    pub result: Result<ReloadSummary, EngineError>,
}

/// Reason sealed in the `config.refuse` record of a swap received after its deadline.
const EXPIRED: &str = "expired";

#[derive(Serialize)]
struct ApplyPayload<'a> {
    #[serde(flatten)]
    event: &'a ConfigEvent,
    alarms_added: &'a [String],
    alarms_removed: &'a [RemovedAlarm],
    alarms_kept: usize,
}

impl Engine {
    /// Seal one `config.<step>` record.
    pub(super) fn on_config_event(
        &mut self,
        now: i64,
        event: &ConfigEvent,
        out: &mut Outputs,
    ) -> Result<(), EngineError> {
        self.audit
            .seal(out, now, event.action.event_type(), event)
            .map(|_| ())
    }

    /// Swap in the tables of `swap` and reply; on any error nothing changes.
    pub(super) fn on_config_swap(&mut self, now: i64, swap: ConfigSwap, out: &mut Outputs) {
        let correlation_id = swap.correlation_id;
        let result = self.apply_swap(now, swap, out);
        out.reloads.push(ReloadOutcome {
            correlation_id,
            result,
        });
    }

    fn apply_swap(
        &mut self,
        now: i64,
        swap: ConfigSwap,
        out: &mut Outputs,
    ) -> Result<ReloadSummary, EngineError> {
        if self.stopping {
            return Err(EngineError::Stopping);
        }
        let ConfigSwap {
            deadline_ms,
            mut event,
            parts,
            ..
        } = swap;
        if now > i64::try_from(deadline_ms).unwrap_or(i64::MAX) {
            event.action = ConfigAction::Refuse;
            event.reason = Some(EXPIRED.to_owned());
            self.audit
                .seal(out, now, event.action.event_type(), &event)?;
            return Err(EngineError::SwapExpired { deadline_ms });
        }
        let mut alarms = self.alarms.clone();
        let mut summary = ReloadSummary::default();
        for (tag, old) in &self.bindings {
            match parts.bindings.get(tag) {
                None => {
                    if let Some(m) = alarms.remove(*tag) {
                        summary.alarms_removed.push(RemovedAlarm {
                            tag: self.tag_name(*tag),
                            state: m.state(),
                            condition_active: m.is_condition_active(),
                        });
                    }
                }
                Some(new) => {
                    if new.priority != old.priority
                        && let Some(m) = alarms.remove(*tag)
                    {
                        alarms.insert(m.with_priority(new.priority))?;
                    }
                    summary.alarms_kept = summary.alarms_kept.saturating_add(1);
                }
            }
        }
        for (tag, binding) in &parts.bindings {
            if !self.bindings.contains_key(tag) {
                alarms.insert(AlarmMachine::new(*tag).with_priority(binding.priority))?;
                let name = parts.names.get(tag).cloned();
                summary
                    .alarms_added
                    .push(name.unwrap_or_else(|| tag.0.to_string()));
            }
        }
        let payload = ApplyPayload {
            event: &event,
            alarms_added: &summary.alarms_added,
            alarms_removed: &summary.alarms_removed,
            alarms_kept: summary.alarms_kept,
        };
        summary.audit_sequence = self
            .audit
            .seal(out, now, event.action.event_type(), &payload)?;
        // Sealed: from here on nothing can fail, so the swap is all or nothing.
        let drivers = parts
            .drivers
            .into_iter()
            .map(|(id, tags)| {
                let comm = self.drivers.get(&id).map_or(Comm::Unknown, |l| l.comm);
                (id, DriverLink { tags, comm })
            })
            .collect();
        self.alarms = alarms;
        self.bindings = parts.bindings;
        self.names = parts.names;
        self.replica
            .track(self.bindings.keys().filter_map(|t| self.names.get(t)));
        self.max_age = parts.max_age;
        self.classes = parts.classes;
        self.data_types = parts.data_types;
        self.drivers = drivers;
        self.tag_driver = parts.tag_driver;
        self.write_targets = parts.write_targets;
        Ok(summary)
    }
}
