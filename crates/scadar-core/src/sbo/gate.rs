use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::mem;

use crate::error::{CoreError, CoreResult, require_non_empty};
use crate::sbo::config::{SboAction, SboConfig};
use crate::sbo::types::{SboAuditPayload, SboOperateReceipt, SboReservation, SboSelect};
use crate::vtq::{TagId, TagValue};
use crate::write_policy::WritePolicy;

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

    /// Reserve `tag_id` under the gate-wide approval flag.
    pub fn select(
        &mut self,
        tag_id: TagId,
        command_id: impl Into<String>,
        target_value: TagValue,
        operator: impl Into<String>,
        reason_code: impl Into<String>,
        now_ms: i64,
    ) -> CoreResult<SboAuditPayload> {
        let policy = if self.config.require_second_approver {
            WritePolicy::SboFourEyes
        } else {
            WritePolicy::Sbo
        };
        self.select_with_policy(SboSelect {
            tag_id,
            command_id: command_id.into(),
            target_value,
            operator: operator.into(),
            reason_code: reason_code.into(),
            policy,
            now_ms,
        })
    }

    /// Reserve a tag under its write policy, auto-evicting an expired reservation on the same tag.
    ///
    /// Four-eyes applies when the policy or the gate config requires it. `Single` is rejected.
    pub fn select_with_policy(&mut self, request: SboSelect) -> CoreResult<SboAuditPayload> {
        let SboSelect {
            tag_id,
            command_id,
            target_value,
            operator,
            reason_code,
            policy,
            now_ms,
        } = request;

        require_non_empty(&command_id, "command_id")?;
        require_non_empty(&operator, "operator")?;
        require_non_empty(&reason_code, "reason_code")?;

        if !policy.requires_sbo() {
            return Err(CoreError::WritePolicyMismatch {
                tag_id: tag_id.0,
                policy: policy.as_str(),
            });
        }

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
            four_eyes: policy.requires_second_approver() || self.config.require_second_approver,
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

        if (self.config.require_second_approver || reservation.four_eyes)
            && reservation.approver.is_none()
        {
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

    /// Cancel every open reservation in [`TagId`] order and return one `sbo.cancel` payload each.
    ///
    /// The cancelling actor is `"system"`; `reason_code` is attached to every payload. Expired
    /// reservations still held are cancelled too, so none survives a shutdown.
    pub fn cancel_all(&mut self, reason_code: &str, now_ms: i64) -> Vec<SboAuditPayload> {
        mem::take(&mut self.reservations)
            .into_values()
            .map(|res| {
                build_audit_payload(
                    &res,
                    SboAction::Cancel,
                    "system".to_owned(),
                    reason_code.to_owned(),
                    now_ms,
                )
            })
            .collect()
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
        four_eyes: reservation.four_eyes,
    }
}
