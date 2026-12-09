use std::fmt;

use scadar_core::IngestTier;
use scadar_store::IngestItem;
use scadar_worm::{ChainHead, WormSigner};
use serde::Serialize;

use super::error::EngineError;
use super::io::Outputs;

/// Last stored audit record, as returned by `scadar_store::recover_audit_head`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditHead {
    /// Sequence of the last stored record.
    pub sequence: u64,
    /// Hash of the last stored record.
    pub record_hash: String,
}

impl From<(u64, String)> for AuditHead {
    fn from((sequence, record_hash): (u64, String)) -> Self {
        Self {
            sequence,
            record_hash,
        }
    }
}

/// Audit chain parameters for [`super::Engine::new`].
pub struct AuditSetup {
    /// Record signer.
    pub signer: Box<dyn WormSigner>,
    /// Epoch stamped on new records; never below the stored head's epoch.
    pub epoch: u64,
    /// Last stored record; `None` starts a new chain.
    pub head: Option<AuditHead>,
}

impl fmt::Debug for AuditSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditSetup")
            .field("kid", &self.signer.kid())
            .field("epoch", &self.epoch)
            .field("head", &self.head)
            .finish()
    }
}

/// Single place where the engine seals WORM records.
pub(super) struct Auditor {
    signer: Box<dyn WormSigner>,
    head: ChainHead,
}

impl fmt::Debug for Auditor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Auditor")
            .field("kid", &self.signer.kid())
            .field("head", &self.head)
            .finish()
    }
}

impl Auditor {
    pub(super) fn new(setup: AuditSetup) -> Result<Self, EngineError> {
        let head = match setup.head {
            Some(h) => ChainHead::after(h.sequence, &h.record_hash, setup.epoch)?,
            None => ChainHead::genesis(setup.epoch),
        };
        Ok(Self {
            signer: setup.signer,
            head,
        })
    }

    pub(super) const fn head(&self) -> &ChainHead {
        &self.head
    }

    /// Seal `payload` as JSON and queue it as a critical item; returns its sequence.
    pub(super) fn seal<P: Serialize + ?Sized>(
        &mut self,
        out: &mut Outputs,
        timestamp_ms: i64,
        event_type: &str,
        payload: &P,
    ) -> Result<u64, EngineError> {
        let json =
            serde_json::to_string(payload).map_err(|e| EngineError::Payload(e.to_string()))?;
        self.seal_json(out, timestamp_ms, event_type, json)
    }

    /// Seal an already canonical JSON payload; returns its sequence.
    pub(super) fn seal_json(
        &mut self,
        out: &mut Outputs,
        timestamp_ms: i64,
        event_type: &str,
        json: String,
    ) -> Result<u64, EngineError> {
        let record = self
            .head
            .seal(self.signer.as_ref(), timestamp_ms, event_type, json)?;
        let sequence = record.sequence;
        out.ingest
            .push((IngestTier::Critical, IngestItem::Audit(record)));
        Ok(sequence)
    }
}
