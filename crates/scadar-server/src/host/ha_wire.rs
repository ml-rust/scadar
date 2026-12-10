//! Wire format of the HA pair lease exchange.
//!
//! The poller sends `GET /api/ha/lease?nonce=<16 random bytes as hex>`. The peer answers a
//! JSON [`LeaseMessage`] echoing the nonce, stamped with its clock, and carrying its
//! [`PeerView`]; header [`HA_MAC_HEADER`] holds the lowercase hex HMAC-SHA256 of
//! `"scadar-ha-lease-v1\n" || body` under the shared pair secret. The poller accepts the
//! view only when the MAC matches (constant-time), the nonce is its own (no replay), the
//! node id is the configured peer, and the peer clock is within the skew bound.

use scadar_core::{constant_time_eq, hmac_sha256};
use scadar_worm::{decode_hex, encode_hex};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::engine::PeerView;
use crate::http::{ApiError, ClientResponse, HA_MAC_HEADER, SignedLease};

/// Version of [`LeaseMessage`].
pub(super) const LEASE_WIRE_VERSION: u32 = 1;

/// Domain separation prefix of the lease MAC.
const MAC_DOMAIN: &[u8] = b"scadar-ha-lease-v1\n";

/// Body of `GET /api/ha/lease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LeaseMessage {
    /// Always [`LEASE_WIRE_VERSION`].
    pub(super) version: u32,
    /// Nonce of the request, echoed.
    pub(super) nonce: String,
    /// Responder clock in Unix milliseconds.
    pub(super) now_ms: i64,
    /// Responder HA view.
    pub(super) view: PeerView,
}

/// Why a peer poll produced no usable view. Never carries the secret or the MAC.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(super) enum PeerFault {
    /// The request failed.
    #[error("peer unreachable: {0}")]
    Unreachable(String),
    /// The peer answered a non-200 status.
    #[error("peer answered status {0}")]
    Status(u16),
    /// The MAC header is missing or does not match the body.
    #[error("peer lease failed authentication")]
    BadMac,
    /// The pair TLS handshake failed: a certificate from another CA, a wrong peer name,
    /// or a refused client certificate.
    #[error("pair link authentication failed: {0}")]
    AuthFailed(String),
    /// The body is not a lease message.
    #[error("peer lease malformed: {0}")]
    Malformed(String),
    /// The message version is not supported.
    #[error("peer lease version {0} is not supported")]
    Version(u32),
    /// The nonce is not the one sent.
    #[error("peer lease does not echo the request nonce")]
    Nonce,
    /// The view names another node.
    #[error("peer lease from '{found}' where '{expected}' was expected")]
    WrongPeer {
        /// Configured peer id.
        expected: String,
        /// Node id in the view.
        found: String,
    },
    /// The peer clock differs too much from the local clock.
    #[error("peer clock differs by {skew_ms} ms, more than {max_ms} ms")]
    Skew {
        /// Observed difference.
        skew_ms: i64,
        /// Allowed difference.
        max_ms: i64,
    },
}

impl PeerFault {
    /// True when the peer answered but the answer failed verification.
    pub(super) const fn is_rejection(&self) -> bool {
        !matches!(self, Self::Unreachable(_) | Self::Status(_))
    }

    /// True when the peer could not prove who it is.
    pub(super) const fn is_auth_failure(&self) -> bool {
        matches!(self, Self::BadMac | Self::AuthFailed(_))
    }
}

fn mac(secret: &[u8], body: &[u8]) -> [u8; 32] {
    let mut message = Vec::with_capacity(MAC_DOMAIN.len().saturating_add(body.len()));
    message.extend_from_slice(MAC_DOMAIN);
    message.extend_from_slice(body);
    hmac_sha256(secret, &message)
}

/// Serialize and sign `message` under `secret`.
pub(super) fn sign(secret: &[u8], message: &LeaseMessage) -> Result<SignedLease, ApiError> {
    let body = serde_json::to_vec(message).map_err(|e| ApiError::Io(e.to_string()))?;
    let mac = encode_hex(&mac(secret, &body));
    Ok(SignedLease { body, mac })
}

/// Constant-time check of `mac_hex` against the MAC of `body`.
pub(super) fn verify(secret: &[u8], body: &[u8], mac_hex: &str) -> bool {
    let Ok(bytes) = decode_hex(mac_hex, 32) else {
        return false;
    };
    let Ok(given) = <[u8; 32]>::try_from(bytes.as_slice()) else {
        return false;
    };
    constant_time_eq(&mac(secret, body), &given)
}

/// What a poll expects of the reply.
pub(super) struct Expect<'a> {
    /// Pair secret.
    pub(super) secret: &'a [u8],
    /// Configured peer node id.
    pub(super) peer_id: &'a str,
    /// Nonce sent.
    pub(super) nonce: &'a str,
    /// Local clock when the reply arrived.
    pub(super) local_now_ms: i64,
    /// Largest accepted clock difference.
    pub(super) max_skew_ms: i64,
}

/// Verify `response` and return the peer view it carries.
pub(super) fn check(expect: &Expect<'_>, response: &ClientResponse) -> Result<PeerView, PeerFault> {
    if response.status != 200 {
        return Err(PeerFault::Status(response.status));
    }
    let mac_hex = response.header(HA_MAC_HEADER).ok_or(PeerFault::BadMac)?;
    if !verify(expect.secret, &response.body, mac_hex) {
        return Err(PeerFault::BadMac);
    }
    let message: LeaseMessage =
        serde_json::from_slice(&response.body).map_err(|e| PeerFault::Malformed(e.to_string()))?;
    check_lease(message, expect)
}

/// Check an authenticated lease message against `expect`; `expect.secret` is not used.
pub(super) fn check_lease(
    message: LeaseMessage,
    expect: &Expect<'_>,
) -> Result<PeerView, PeerFault> {
    if message.version != LEASE_WIRE_VERSION {
        return Err(PeerFault::Version(message.version));
    }
    if message.nonce != expect.nonce {
        return Err(PeerFault::Nonce);
    }
    if message.view.node_id != expect.peer_id {
        return Err(PeerFault::WrongPeer {
            expected: expect.peer_id.to_owned(),
            found: message.view.node_id,
        });
    }
    let skew_ms = message
        .now_ms
        .saturating_sub(expect.local_now_ms)
        .saturating_abs();
    if skew_ms > expect.max_skew_ms {
        return Err(PeerFault::Skew {
            skew_ms,
            max_ms: expect.max_skew_ms,
        });
    }
    Ok(message.view)
}
