use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::vtq::{TagId, TagValue};

/// Default Select-Before-Operate reservation time-to-live in milliseconds (`5_000` ms).
pub const DEFAULT_SBO_TTL_MS: i64 = 5_000;

/// Configuration governing [`SboGate`] reservation lifetimes and two-person approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SboConfig {
    /// Maximum reservation lifetime in milliseconds; must be greater than zero.
    pub ttl_ms: i64,
    /// When `true`, `operate` requires prior approval from a second distinct operator.
    pub require_second_approver: bool,
}

impl Default for SboConfig {
    fn default() -> Self {
        Self {
            ttl_ms: DEFAULT_SBO_TTL_MS,
            require_second_approver: false,
        }
    }
}

impl SboConfig {
    /// Validate SBO configuration bounds.
    pub fn validate(&self) -> CoreResult<()> {
        if self.ttl_ms <= 0 {
            return Err(CoreError::InvalidSboTtl {
                ttl_ms: self.ttl_ms,
            });
        }
        Ok(())
    }
}

/// Lifecycle action recorded for a Select-Before-Operate control transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SboAction {
    /// Operator reserved a target tag for a specific command.
    Select,
    /// Second operator approved a reserved command under four-eyes control.
    Approve,
    /// Requester executed the reserved command within the active TTL window.
    Operate,
    /// Operator cancelled an active reservation prior to execution.
    Cancel,
    /// Reservation expired after exceeding its configured TTL.
    Expire,
}

impl SboAction {
    /// Return the canonical action label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::Approve => "approve",
            Self::Operate => "operate",
            Self::Cancel => "cancel",
            Self::Expire => "expire",
        }
    }

    /// Return the canonical audit event type string for this action.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::Select => "sbo.select",
            Self::Approve => "sbo.approve",
            Self::Operate => "sbo.operate",
            Self::Cancel => "sbo.cancel",
            Self::Expire => "sbo.expire",
        }
    }
}

/// Active Select-Before-Operate lock held for a single [`TagId`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SboReservation {
    /// Target SCADA output tag identifier.
    pub tag_id: TagId,
    /// Caller-supplied command correlation identifier.
    pub command_id: String,
    /// Target setpoint or discrete command value.
    pub target_value: TagValue,
    /// Operator who initiated the `select` phase.
    pub requester: String,
    /// Operational reason code justifying the control action.
    pub reason_code: String,
    /// Timestamp when the reservation was created (Unix milliseconds).
    pub selected_at_ms: i64,
    /// Inclusive expiration deadline in Unix milliseconds.
    pub expires_at_ms: i64,
    /// Second operator who approved the reservation, if any.
    pub approver: Option<String>,
    /// Timestamp when four-eyes approval was granted (Unix milliseconds).
    pub approved_at_ms: Option<i64>,
}

/// Canonical audit payload emitted by SBO lifecycle transitions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SboAuditPayload {
    /// SBO lifecycle action performed.
    pub action: SboAction,
    /// Target SCADA output tag identifier.
    pub tag_id: TagId,
    /// Command correlation identifier.
    pub command_id: String,
    /// Target setpoint or discrete command value.
    pub target_value: TagValue,
    /// Actor executing this lifecycle step (`"system"` for TTL expiry).
    pub operator: String,
    /// Operator who initiated the reservation.
    pub requester: String,
    /// Second operator who approved the reservation, if approved.
    pub approver: Option<String>,
    /// Reason code attached to the action.
    pub reason_code: String,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Reservation expiration timestamp in Unix milliseconds.
    pub expires_at_ms: i64,
}

impl SboAuditPayload {
    /// Return the canonical audit event type for this SBO action.
    #[must_use]
    pub const fn event_type(&self) -> &'static str {
        self.action.event_type()
    }

    /// Serialize this audit payload to deterministic compact JSON.
    pub fn to_canonical_json(&self) -> CoreResult<String> {
        if let TagValue::Float(v) = self.target_value
            && !v.is_finite()
        {
            return Err(CoreError::NonFiniteValue {
                tag_id: self.tag_id.0,
            });
        }
        serde_json::to_string(self).map_err(|e| CoreError::Serialization(e.to_string()))
    }
}

/// Execution receipt returned when [`SboGate::operate`] commits a reserved command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SboOperateReceipt {
    /// Target SCADA output tag identifier.
    pub tag_id: TagId,
    /// Executed command correlation identifier.
    pub command_id: String,
    /// Command value committed to the output tag.
    pub target_value: TagValue,
    /// Operator who selected and executed the command.
    pub requester: String,
    /// Second operator who approved the command, if any.
    pub approver: Option<String>,
    /// Operational reason code for the command.
    pub reason_code: String,
    /// Timestamp when the reservation was created (Unix milliseconds).
    pub selected_at_ms: i64,
    /// Timestamp when the command was executed (Unix milliseconds).
    pub operated_at_ms: i64,
    /// Corresponding `sbo.operate` audit payload.
    pub audit: SboAuditPayload,
}

/// Deterministic Select-Before-Operate (SBO) control gate enforcing single-in-flight tag locks,
/// bounded TTL windows, optional four-eyes approval, and audit payload emission.
#[derive(Debug, Clone)]
pub struct SboGate {
    config: SboConfig,
    reservations: BTreeMap<TagId, SboReservation>,
}

impl SboGate {
    /// Create a new [`SboGate`] after validating `config`.
    pub fn new(config: SboConfig) -> CoreResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            reservations: BTreeMap::new(),
        })
    }

    /// Return the active gate configuration.
    #[must_use]
    pub const fn config(&self) -> SboConfig {
        self.config
    }

    /// Reserve `tag_id` for a command, auto-evicting any expired reservation on the same tag.
    pub fn select(
        &mut self,
        tag_id: TagId,
        command_id: impl Into<String>,
        target_value: TagValue,
        operator: impl Into<String>,
        reason_code: impl Into<String>,
        now_ms: i64,
    ) -> CoreResult<SboAuditPayload> {
        let command_id = command_id.into();
        let operator = operator.into();
        let reason_code = reason_code.into();

        require_non_empty(&command_id, "command_id")?;
        require_non_empty(&operator, "operator")?;
        require_non_empty(&reason_code, "reason_code")?;

        if let TagValue::Float(v) = target_value
            && !v.is_finite()
        {
            return Err(CoreError::NonFiniteValue { tag_id: tag_id.0 });
        }

        if let Entry::Occupied(entry) = self.reservations.entry(tag_id) {
            if now_ms > entry.get().expires_at_ms {
                entry.remove();
            } else {
                let existing = entry.get();
                return Err(CoreError::SboLockActive {
                    tag_id: tag_id.0,
                    command_id: existing.command_id.clone(),
                    expires_at_ms: existing.expires_at_ms,
                });
            }
        }

        let expires_at_ms = now_ms.saturating_add(self.config.ttl_ms);
        let reservation = SboReservation {
            tag_id,
            command_id,
            target_value,
            requester: operator.clone(),
            reason_code: reason_code.clone(),
            selected_at_ms: now_ms,
            expires_at_ms,
            approver: None,
            approved_at_ms: None,
        };

        let audit = build_audit_payload(
            &reservation,
            SboAction::Select,
            operator,
            reason_code,
            now_ms,
        );
        self.reservations.insert(tag_id, reservation);
        Ok(audit)
    }

    /// Record four-eyes approval from a second distinct operator for an active reservation.
    pub fn approve(
        &mut self,
        tag_id: TagId,
        command_id: &str,
        second_operator: impl Into<String>,
        now_ms: i64,
    ) -> CoreResult<SboAuditPayload> {
        let second_operator = second_operator.into();
        require_non_empty(command_id, "command_id")?;
        require_non_empty(&second_operator, "second_operator")?;

        let reservation = self
            .reservations
            .get_mut(&tag_id)
            .ok_or(CoreError::SboNotFound { tag_id: tag_id.0 })?;

        validate_active_reservation(reservation, tag_id, command_id, now_ms)?;

        if let Some(existing_approver) = &reservation.approver {
            return Err(CoreError::SboDuplicateApproval {
                tag_id: tag_id.0,
                command_id: reservation.command_id.clone(),
                approver: existing_approver.clone(),
            });
        }

        if reservation.requester == second_operator {
            return Err(CoreError::SboSameOperatorApproval {
                tag_id: tag_id.0,
                operator: second_operator,
            });
        }

        reservation.approver = Some(second_operator.clone());
        reservation.approved_at_ms = Some(now_ms);
        let reason_code = reservation.reason_code.clone();
        Ok(build_audit_payload(
            reservation,
            SboAction::Approve,
            second_operator,
            reason_code,
            now_ms,
        ))
    }

    /// Execute a reserved command if the lock is active, monotonic, authorized, and approved.
    pub fn operate(
        &mut self,
        tag_id: TagId,
        command_id: &str,
        operator: impl Into<String>,
        now_ms: i64,
    ) -> CoreResult<SboOperateReceipt> {
        let operator = operator.into();
        require_non_empty(command_id, "command_id")?;
        require_non_empty(&operator, "operator")?;

        let Entry::Occupied(entry) = self.reservations.entry(tag_id) else {
            return Err(CoreError::SboNotFound { tag_id: tag_id.0 });
        };
        let reservation = entry.get();

        validate_active_reservation(reservation, tag_id, command_id, now_ms)?;

        if let Some(approved_at_ms) = reservation.approved_at_ms
            && now_ms < approved_at_ms
        {
            return Err(CoreError::NonMonotonicTimestamp {
                previous_ms: approved_at_ms,
                found_ms: now_ms,
            });
        }

        if operator != reservation.requester {
            return Err(CoreError::SboOperatorMismatch {
                tag_id: tag_id.0,
                expected: reservation.requester.clone(),
                found: operator,
            });
        }

        if self.config.require_second_approver && reservation.approver.is_none() {
            return Err(CoreError::SboApprovalRequired {
                tag_id: tag_id.0,
                command_id: reservation.command_id.clone(),
            });
        }

        let removed = entry.remove();

        let audit = build_audit_payload(
            &removed,
            SboAction::Operate,
            operator,
            removed.reason_code.clone(),
            now_ms,
        );

        Ok(SboOperateReceipt {
            tag_id: removed.tag_id,
            command_id: removed.command_id,
            target_value: removed.target_value,
            requester: removed.requester,
            approver: removed.approver,
            reason_code: removed.reason_code,
            selected_at_ms: removed.selected_at_ms,
            operated_at_ms: now_ms,
            audit,
        })
    }

    /// Cancel an active reservation prior to execution and emit a `sbo.cancel` audit payload.
    pub fn cancel(
        &mut self,
        tag_id: TagId,
        command_id: &str,
        operator: impl Into<String>,
        reason_code: impl Into<String>,
        now_ms: i64,
    ) -> CoreResult<SboAuditPayload> {
        let operator = operator.into();
        let reason_code = reason_code.into();
        require_non_empty(command_id, "command_id")?;
        require_non_empty(&operator, "operator")?;
        require_non_empty(&reason_code, "reason_code")?;

        let Entry::Occupied(entry) = self.reservations.entry(tag_id) else {
            return Err(CoreError::SboNotFound { tag_id: tag_id.0 });
        };

        validate_active_reservation(entry.get(), tag_id, command_id, now_ms)?;

        let removed = entry.remove();

        Ok(build_audit_payload(
            &removed,
            SboAction::Cancel,
            operator,
            reason_code,
            now_ms,
        ))
    }

    /// Evict all reservations whose expiration deadline precedes `now_ms` in deterministic [`TagId`] order.
    pub fn purge_expired(&mut self, now_ms: i64) -> Vec<SboAuditPayload> {
        let expired_tags: Vec<TagId> = self
            .reservations
            .iter()
            .filter_map(|(tag_id, res)| (now_ms > res.expires_at_ms).then_some(*tag_id))
            .collect();

        let mut payloads = Vec::with_capacity(expired_tags.len());
        for tag_id in expired_tags {
            if let Some(res) = self.reservations.remove(&tag_id) {
                let reason = res.reason_code.clone();
                payloads.push(build_audit_payload(
                    &res,
                    SboAction::Expire,
                    "system".to_owned(),
                    reason,
                    now_ms,
                ));
            }
        }
        payloads
    }

    /// Return the map of all currently in-flight reservations ordered by [`TagId`].
    #[must_use]
    pub const fn in_flight(&self) -> &BTreeMap<TagId, SboReservation> {
        &self.reservations
    }

    /// Look up the current reservation for `tag_id`, if present.
    #[must_use]
    pub fn reservation(&self, tag_id: TagId) -> Option<&SboReservation> {
        self.reservations.get(&tag_id)
    }
}

fn require_non_empty(value: &str, field: &'static str) -> CoreResult<()> {
    if value.trim().is_empty() {
        return Err(CoreError::EmptyField { field });
    }
    Ok(())
}

fn validate_active_reservation(
    reservation: &SboReservation,
    tag_id: TagId,
    command_id: &str,
    now_ms: i64,
) -> CoreResult<()> {
    if reservation.command_id != command_id {
        return Err(CoreError::SboCommandMismatch {
            tag_id: tag_id.0,
            expected: reservation.command_id.clone(),
            found: command_id.to_owned(),
        });
    }
    if now_ms < reservation.selected_at_ms {
        return Err(CoreError::NonMonotonicTimestamp {
            previous_ms: reservation.selected_at_ms,
            found_ms: now_ms,
        });
    }
    if now_ms > reservation.expires_at_ms {
        return Err(CoreError::SboExpired {
            tag_id: tag_id.0,
            command_id: reservation.command_id.clone(),
            expires_at_ms: reservation.expires_at_ms,
            now_ms,
        });
    }
    Ok(())
}

fn build_audit_payload(
    reservation: &SboReservation,
    action: SboAction,
    operator: String,
    reason_code: String,
    timestamp_ms: i64,
) -> SboAuditPayload {
    SboAuditPayload {
        action,
        tag_id: reservation.tag_id,
        command_id: reservation.command_id.clone(),
        target_value: reservation.target_value.clone(),
        operator,
        requester: reservation.requester.clone(),
        approver: reservation.approver.clone(),
        reason_code,
        timestamp_ms,
        expires_at_ms: reservation.expires_at_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_then_operate_releases_lock_and_emits_audit() -> CoreResult<()> {
        let mut gate = SboGate::new(SboConfig::default())?;
        let select_audit = gate.select(
            TagId(101),
            "cmd-001",
            TagValue::Bool(true),
            "op.amina",
            "START_CLARIFIER_PUMP",
            1_000,
        )?;
        assert_eq!(select_audit.event_type(), "sbo.select");
        assert_eq!(gate.in_flight().len(), 1);

        let receipt = gate.operate(TagId(101), "cmd-001", "op.amina", 6_000)?;
        assert_eq!(receipt.command_id, "cmd-001");
        assert_eq!(receipt.operated_at_ms, 6_000);
        assert_eq!(receipt.audit.event_type(), "sbo.operate");
        assert!(gate.in_flight().is_empty());
        Ok(())
    }

    #[test]
    fn four_eyes_requires_distinct_approver_and_blocks_duplicate() -> CoreResult<()> {
        let mut gate = SboGate::new(SboConfig {
            ttl_ms: 5_000,
            require_second_approver: true,
        })?;
        gate.select(
            TagId(202),
            "cmd-4eyes",
            TagValue::Float(42.5),
            "op.amina",
            "SETPOINT_DOSE",
            10_000,
        )?;

        // Cannot operate before approval.
        let missing = gate.operate(TagId(202), "cmd-4eyes", "op.amina", 10_500);
        assert!(matches!(
            missing,
            Err(CoreError::SboApprovalRequired { .. })
        ));

        // Requester cannot self-approve.
        let same_op = gate.approve(TagId(202), "cmd-4eyes", "op.amina", 11_000);
        assert!(matches!(
            same_op,
            Err(CoreError::SboSameOperatorApproval { .. })
        ));

        // Second distinct operator approves.
        let approve_audit = gate.approve(TagId(202), "cmd-4eyes", "sup.tariq", 11_500)?;
        assert_eq!(approve_audit.event_type(), "sbo.approve");
        assert_eq!(approve_audit.approver.as_deref(), Some("sup.tariq"));

        // Duplicate approval is rejected.
        let dup = gate.approve(TagId(202), "cmd-4eyes", "sup.zara", 12_000);
        assert!(matches!(dup, Err(CoreError::SboDuplicateApproval { .. })));

        // Requester can now operate; wrong operator is rejected first if tried.
        let wrong_op = gate.operate(TagId(202), "cmd-4eyes", "sup.tariq", 12_500);
        assert!(matches!(
            wrong_op,
            Err(CoreError::SboOperatorMismatch { .. })
        ));

        let receipt = gate.operate(TagId(202), "cmd-4eyes", "op.amina", 13_000)?;
        assert_eq!(receipt.approver.as_deref(), Some("sup.tariq"));
        assert!(gate.in_flight().is_empty());
        Ok(())
    }

    #[test]
    fn ttl_expiry_blocks_operate_and_allows_auto_evict_or_purge() -> CoreResult<()> {
        let mut gate = SboGate::new(SboConfig {
            ttl_ms: 2_000,
            require_second_approver: false,
        })?;
        gate.select(
            TagId(10),
            "cmd-a",
            TagValue::Int(1),
            "op.amina",
            "VALVE_OPEN",
            1_000,
        )?;

        // Operate past expires_at_ms (3_000) fails with SboExpired.
        let expired = gate.operate(TagId(10), "cmd-a", "op.amina", 3_001);
        assert!(matches!(
            expired,
            Err(CoreError::SboExpired {
                tag_id: 10,
                expires_at_ms: 3_000,
                now_ms: 3_001,
                ..
            })
        ));

        // Selecting a new command on the same tag auto-evicts the expired lock.
        gate.select(
            TagId(10),
            "cmd-b",
            TagValue::Int(2),
            "op.tariq",
            "VALVE_CLOSE",
            3_001,
        )?;
        assert_eq!(
            gate.reservation(TagId(10)).map(|r| r.command_id.as_str()),
            Some("cmd-b")
        );

        // Selecting another tag and purging expired emits deterministic sbo.expire payloads.
        gate.select(
            TagId(5),
            "cmd-c",
            TagValue::Bool(false),
            "op.amina",
            "RESET",
            3_500,
        )?;
        let purged = gate.purge_expired(6_000);
        assert_eq!(purged.len(), 2);
        assert_eq!(purged.first().map(|p| p.tag_id), Some(TagId(5)));
        assert_eq!(purged.get(1).map(|p| p.tag_id), Some(TagId(10)));
        assert_eq!(
            purged.first().map(SboAuditPayload::event_type),
            Some("sbo.expire")
        );
        assert!(gate.in_flight().is_empty());
        Ok(())
    }

    #[test]
    fn rejects_clock_regression_lock_conflict_nan_and_invalid_config() -> CoreResult<()> {
        assert!(matches!(
            SboGate::new(SboConfig {
                ttl_ms: 0,
                require_second_approver: false,
            }),
            Err(CoreError::InvalidSboTtl { ttl_ms: 0 })
        ));

        let mut gate = SboGate::new(SboConfig::default())?;
        let nan_err = gate.select(
            TagId(1),
            "cmd-nan",
            TagValue::Float(f64::NAN),
            "op.amina",
            "BAD_VALUE",
            1_000,
        );
        assert!(matches!(
            nan_err,
            Err(CoreError::NonFiniteValue { tag_id: 1 })
        ));

        let empty_reason = gate.select(
            TagId(1),
            "cmd-empty",
            TagValue::Bool(true),
            "op.amina",
            "   ",
            1_000,
        );
        assert!(matches!(
            empty_reason,
            Err(CoreError::EmptyField {
                field: "reason_code"
            })
        ));

        gate.select(
            TagId(1),
            "cmd-1",
            TagValue::Bool(true),
            "op.amina",
            "OPEN",
            5_000,
        )?;

        // Single-in-flight lock conflict on same tag.
        let conflict = gate.select(
            TagId(1),
            "cmd-2",
            TagValue::Bool(false),
            "op.tariq",
            "CLOSE",
            6_000,
        );
        assert!(matches!(conflict, Err(CoreError::SboLockActive { .. })));

        // Clock regression on operate is rejected.
        let regressive = gate.operate(TagId(1), "cmd-1", "op.amina", 4_999);
        assert!(matches!(
            regressive,
            Err(CoreError::NonMonotonicTimestamp {
                previous_ms: 5_000,
                found_ms: 4_999,
            })
        ));

        // Cancel clears lock and emits sbo.cancel.
        let cancelled = gate.cancel(TagId(1), "cmd-1", "sup.tariq", "ABORT_TEST", 5_500)?;
        assert_eq!(cancelled.event_type(), "sbo.cancel");
        assert!(gate.in_flight().is_empty());
        Ok(())
    }

    #[test]
    fn canonical_json_is_deterministic() -> CoreResult<()> {
        let mut gate_a = SboGate::new(SboConfig::default())?;
        let mut gate_b = SboGate::new(SboConfig::default())?;

        let audit_a = gate_a.select(
            TagId(99),
            "cmd-det",
            TagValue::Float(12.25),
            "op.amina",
            "DOSE_TRIM",
            100_000,
        )?;
        let audit_b = gate_b.select(
            TagId(99),
            "cmd-det",
            TagValue::Float(12.25),
            "op.amina",
            "DOSE_TRIM",
            100_000,
        )?;

        let json_a = audit_a.to_canonical_json()?;
        let json_b = audit_b.to_canonical_json()?;
        assert_eq!(json_a, json_b);
        assert!(json_a.contains("\"action\":\"select\""));
        Ok(())
    }
}
