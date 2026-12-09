use crate::auth::{AuthSession, Permission};
use crate::error::{CoreError, CoreResult, require_non_empty};
use crate::ha::{FencingGuard, FencingToken, HaController};
use crate::quality::Quality;
use crate::sbo::{SboAction, SboAuditPayload, SboConfig, SboGate, SboOperateReceipt, SboSelect};
use crate::vtq::{TagId, TagValue};
use crate::watchdog::ControlMode;
use crate::write_policy::WritePolicy;

/// Inputs for one control select or write.
#[derive(Debug, Clone, PartialEq)]
pub struct WriteContext<'a> {
    /// Target output tag.
    pub tag_id: TagId,
    /// Tag write policy from the catalog.
    pub policy: WritePolicy,
    /// Command correlation identifier.
    pub command_id: &'a str,
    /// Value to write; SBO writes must match the selected value.
    pub target_value: TagValue,
    /// Operational reason code.
    pub reason_code: &'a str,
    /// Evaluation time in Unix milliseconds.
    pub now_ms: i64,
    /// Current PLC control mode.
    pub control_mode: ControlMode,
    /// Current PLC communications quality.
    pub plc_quality: Quality,
}

/// Snapshot of local HA write authority, built by the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HaView {
    /// `true` when this node may open a PLC write socket.
    pub can_write: bool,
    /// Active fencing token, if this node leads unfenced.
    pub token: Option<FencingToken>,
}

impl HaView {
    /// Build a view from `ha` at `now_ms`.
    #[must_use]
    pub fn from_controller(ha: &HaController, now_ms: i64) -> Self {
        Self {
            can_write: ha.can_open_plc_write_socket(now_ms),
            token: ha.fencing_token(),
        }
    }
}

/// Authorized control write ready to send to the PLC.
#[derive(Debug, Clone, PartialEq)]
pub struct WriteGrant {
    /// Target output tag.
    pub tag_id: TagId,
    /// Effective write policy applied.
    pub policy: WritePolicy,
    /// Fencing term to stamp on the southbound write.
    pub fencing_term: u64,
    /// SBO receipt; `None` for `Single` writes.
    pub receipt: Option<SboOperateReceipt>,
    /// Audit payload for this write.
    pub audit: SboAuditPayload,
}

/// Stateless control write authorizer.
///
/// Checks run cheapest-first and non-mutating first. A denial never consumes a reservation,
/// advances the fencing guard, or refreshes session activity, except denials raised by
/// [`SboGate::operate`] itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteAuthorizer;

impl WriteAuthorizer {
    /// Return the policy actually enforced: gate-wide four-eyes overrides the tag policy.
    #[must_use]
    pub const fn effective_policy(policy: WritePolicy, config: SboConfig) -> WritePolicy {
        if config.require_second_approver {
            WritePolicy::SboFourEyes
        } else {
            policy
        }
    }

    /// Reserve a tag for an SBO write after mode, HA, fence, and permission checks.
    pub fn select(
        ctx: &WriteContext<'_>,
        session: &mut AuthSession,
        sbo: &mut SboGate,
        ha: &HaView,
        fence: &FencingGuard,
    ) -> CoreResult<SboAuditPayload> {
        validate_inputs(ctx)?;
        let policy = Self::effective_policy(ctx.policy, sbo.config());
        if !policy.requires_sbo() {
            return Err(CoreError::WritePolicyMismatch {
                tag_id: ctx.tag_id.0,
                policy: policy.as_str(),
            });
        }
        check_environment(ctx, ha, fence)?;
        session.authorize(Permission::OperateControl, ctx.now_ms)?;
        sbo.select_with_policy(SboSelect {
            tag_id: ctx.tag_id,
            command_id: ctx.command_id.to_owned(),
            target_value: ctx.target_value.clone(),
            operator: session.username().to_owned(),
            reason_code: ctx.reason_code.to_owned(),
            policy,
            now_ms: ctx.now_ms,
        })
    }

    /// Record second-operator approval; needs [`Permission::ApproveSecondControl`].
    pub fn approve(
        tag_id: TagId,
        command_id: &str,
        now_ms: i64,
        session: &mut AuthSession,
        sbo: &mut SboGate,
    ) -> CoreResult<SboAuditPayload> {
        require_non_empty(command_id, "command_id")?;
        session.authorize(Permission::ApproveSecondControl, now_ms)?;
        sbo.approve(tag_id, command_id, session.username(), now_ms)
    }

    /// Authorize a control write.
    ///
    /// Order: mode and PLC quality, HA leadership, fence peek, operator permission, policy
    /// (direct write or SBO operate), fence commit.
    pub fn authorize(
        ctx: &WriteContext<'_>,
        session: &mut AuthSession,
        sbo: &mut SboGate,
        ha: &HaView,
        fence: &mut FencingGuard,
    ) -> CoreResult<WriteGrant> {
        validate_inputs(ctx)?;
        let policy = Self::effective_policy(ctx.policy, sbo.config());
        let term = check_environment(ctx, ha, fence)?;
        if policy.requires_sbo()
            && let Some(reservation) = sbo.reservation(ctx.tag_id)
            && reservation.command_id == ctx.command_id
            && reservation.target_value != ctx.target_value
        {
            return Err(CoreError::SboValueMismatch {
                tag_id: ctx.tag_id.0,
            });
        }
        session.authorize(Permission::OperateControl, ctx.now_ms)?;

        let (receipt, audit) = if policy.requires_sbo() {
            let receipt =
                sbo.operate(ctx.tag_id, ctx.command_id, session.username(), ctx.now_ms)?;
            let audit = receipt.audit.clone();
            (Some(receipt), audit)
        } else {
            (None, direct_write_audit(ctx, session.username()))
        };

        fence.validate_write(term)?;
        Ok(WriteGrant {
            tag_id: ctx.tag_id,
            policy,
            fencing_term: term,
            receipt,
            audit,
        })
    }
}

fn validate_inputs(ctx: &WriteContext<'_>) -> CoreResult<()> {
    require_non_empty(ctx.command_id, "command_id")?;
    require_non_empty(ctx.reason_code, "reason_code")?;
    if let TagValue::Float(v) = ctx.target_value
        && !v.is_finite()
    {
        return Err(CoreError::NonFiniteValue {
            tag_id: ctx.tag_id.0,
        });
    }
    Ok(())
}

/// Run the non-mutating mode, HA, and fence checks; return the fencing term.
fn check_environment(ctx: &WriteContext<'_>, ha: &HaView, fence: &FencingGuard) -> CoreResult<u64> {
    if ctx.control_mode != ControlMode::Remote || !ctx.plc_quality.allows_process_evaluation() {
        return Err(CoreError::WriteNotPermittedInMode {
            mode: ctx.control_mode.as_str(),
            quality: ctx.plc_quality.as_str(),
        });
    }
    let term = match (&ha.token, ha.can_write) {
        (Some(token), true) => token.term,
        _ => return Err(CoreError::NotActiveLeader),
    };
    fence.check_write(term)?;
    Ok(term)
}

fn direct_write_audit(ctx: &WriteContext<'_>, operator: &str) -> SboAuditPayload {
    SboAuditPayload {
        action: SboAction::DirectWrite,
        tag_id: ctx.tag_id,
        command_id: ctx.command_id.to_owned(),
        target_value: ctx.target_value.clone(),
        operator: operator.to_owned(),
        requester: operator.to_owned(),
        approver: None,
        reason_code: ctx.reason_code.to_owned(),
        timestamp_ms: ctx.now_ms,
        expires_at_ms: ctx.now_ms,
        four_eyes: false,
    }
}
