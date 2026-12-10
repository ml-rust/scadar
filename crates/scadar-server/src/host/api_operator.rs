//! Engine round-trips of [`HostApi`]: queueing an input for the engine and carrying one
//! operator request through it.

use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};

use scadar_core::AuthSession;

use super::api::HostApi;
use super::bridge::{ApiCall, send_within};
use super::coerce::coerce;
use crate::engine::{EngineInput, OperatorCommand, OperatorReply};
use crate::http::{ApiError, OperatorRequest, OperatorResponse};

impl HostApi {
    /// Queue `input` for the engine's next step, waiting at most the reply wait for room.
    pub(super) fn submit(
        &self,
        input: EngineInput,
        reply: Option<SyncSender<OperatorReply>>,
    ) -> Result<(), ApiError> {
        let call = ApiCall {
            input,
            reply,
            reload: None,
        };
        send_within(&self.calls, call, self.reply_wait)
    }

    /// Wait for the engine's reply to an operator input.
    ///
    /// On timeout the input stays queued or in flight and the engine may still apply it,
    /// so the caller is told the outcome is unknown rather than that it failed.
    fn wait_reply(&self, rx: &Receiver<OperatorReply>) -> Result<OperatorReply, ApiError> {
        rx.recv_timeout(self.reply_wait).map_err(|e| match e {
            RecvTimeoutError::Timeout => ApiError::Unavailable(
                "engine reply timed out; the outcome is unknown and the engine may still \
                 apply it, so check the audit log before retrying"
                    .into(),
            ),
            RecvTimeoutError::Disconnected => ApiError::Unavailable("engine stopped".into()),
        })
    }

    /// One operator request on `session`, whose lock the caller holds.
    pub(super) fn operator_locked(
        &self,
        request: &OperatorRequest,
        session: &mut AuthSession,
    ) -> Result<OperatorResponse, ApiError> {
        let &(tag_id, data_type) = self
            .tags
            .get(&request.tag)
            .ok_or_else(|| ApiError::BadRequest(format!("unknown tag '{}'", request.tag)))?;
        let mut typed = request.clone();
        typed.value = typed
            .value
            .take()
            .map(|v| coerce(v, data_type))
            .transpose()?;
        let action = typed.to_action(tag_id)?;
        let correlation_id = self.next_correlation.fetch_add(1, Ordering::AcqRel);
        let (tx, rx) = sync_channel(1);
        let command = OperatorCommand {
            correlation_id,
            session: session.clone(),
            action,
        };
        self.submit(EngineInput::Operator(command), Some(tx))?;
        let reply = self.wait_reply(&rx)?;
        *session = reply.session;
        reply.result.map_err(|e| ApiError::from(&e))?;
        Ok(OperatorResponse {
            correlation_id,
            verb: request.verb,
            tag: request.tag.clone(),
        })
    }
}
