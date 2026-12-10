use scadar_worm::{Ed25519SoftwareSigner, decode_hex};
use zeroize::Zeroizing;

use super::error::HostError;
use crate::config::{AuditConfig, EpochSource, ServerError};

/// Ed25519 signer from the configured seed source (64 lowercase hex characters).
pub(super) fn signer(audit: &AuditConfig) -> Result<Ed25519SoftwareSigner, HostError> {
    let hex = audit.signer.seed.resolve().map_err(ServerError::from)?;
    let bytes = Zeroizing::new(decode_hex(&hex, 32).map_err(|e| HostError::Seed {
        reason: e.to_string(),
    })?);
    let seed =
        Zeroizing::new(
            <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| HostError::Seed {
                reason: "expected 32 bytes".to_owned(),
            })?,
        );
    Ok(Ed25519SoftwareSigner::from_seed(
        audit.signer.kid.clone(),
        *seed,
    ))
}

/// Chain epoch: the fixed value, or a decimal integer read from the secret source.
pub(super) fn epoch(audit: &AuditConfig) -> Result<u64, HostError> {
    match &audit.epoch {
        EpochSource::Fixed(epoch) => Ok(*epoch),
        EpochSource::Secret(source) => {
            let raw = source.resolve().map_err(ServerError::from)?;
            raw.parse::<u64>().map_err(|e| HostError::Epoch {
                reason: e.to_string(),
            })
        }
    }
}
