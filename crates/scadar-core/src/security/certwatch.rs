use std::collections::BTreeMap;

use crate::siem::{SecurityEvent, SecurityEventKind, SecuritySeverity};

const DAY_MS: i64 = 86_400_000;

/// Certificate to watch. The caller extracts `not_after_ms` from the certificate; the core does
/// no X.509 parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertEntry {
    /// Stable identifier, for example a file path or subject name.
    pub id: String,
    /// End of validity in Unix milliseconds.
    pub not_after_ms: i64,
}

/// Expiry proximity tier, ordered from least to most urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CertTier {
    /// At most 90 days left.
    Days90,
    /// At most 60 days left.
    Days60,
    /// At most 30 days left.
    Days30,
    /// Zero or fewer days left.
    Expired,
}

impl CertTier {
    /// Tier for `remaining_ms` until expiry; boundaries are inclusive. `None` above 90 days.
    #[must_use]
    pub const fn from_remaining_ms(remaining_ms: i64) -> Option<Self> {
        if remaining_ms <= 0 {
            Some(Self::Expired)
        } else if remaining_ms <= 30 * DAY_MS {
            Some(Self::Days30)
        } else if remaining_ms <= 60 * DAY_MS {
            Some(Self::Days60)
        } else if remaining_ms <= 90 * DAY_MS {
            Some(Self::Days90)
        } else {
            None
        }
    }

    /// Short label used in event details.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Days90 => "90d",
            Self::Days60 => "60d",
            Self::Days30 => "30d",
            Self::Expired => "expired",
        }
    }

    /// SIEM severity for this tier.
    #[must_use]
    pub const fn severity(self) -> SecuritySeverity {
        match self {
            Self::Days90 => SecuritySeverity::Notice,
            Self::Days60 => SecuritySeverity::Warning,
            Self::Days30 => SecuritySeverity::Error,
            Self::Expired => SecuritySeverity::Critical,
        }
    }
}

/// Tier change for one certificate.
///
/// `tier` is `Some` when the certificate entered a worse tier and `None` for a single cleared
/// event after renewal (the tier improved or no longer applies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertExpiryEvent {
    /// Certificate identifier.
    pub id: String,
    /// Validity end in Unix milliseconds.
    pub not_after_ms: i64,
    /// New tier, or `None` when cleared.
    pub tier: Option<CertTier>,
    /// Milliseconds until expiry at evaluation time (negative once expired).
    pub remaining_ms: i64,
}

impl CertExpiryEvent {
    /// Build the SIEM event stamped `timestamp_ms`; cleared events are Informational.
    #[must_use]
    pub fn to_security_event(
        &self,
        hostname: impl Into<String>,
        app_name: impl Into<String>,
        timestamp_ms: i64,
    ) -> SecurityEvent {
        let (severity, label, message) = match self.tier {
            Some(t) => (
                t.severity(),
                t.as_str(),
                format!("certificate {} expiry tier {}", self.id, t.as_str()),
            ),
            None => (
                SecuritySeverity::Informational,
                "cleared",
                format!("certificate {} expiry cleared", self.id),
            ),
        };
        SecurityEvent::new(
            SecurityEventKind::CertExpiry,
            severity,
            timestamp_ms,
            hostname,
            app_name,
            self.id.clone(),
            message,
        )
        .with_detail("cert_id", self.id.clone())
        .with_detail("tier", label)
        .with_detail("not_after_ms", self.not_after_ms.to_string())
        .with_detail("remaining_ms", self.remaining_ms.to_string())
    }
}

/// Tracks certificate expiry tiers and reports only changes.
///
/// Emits when a certificate's tier worsens (skipping intermediate tiers) and once with
/// `tier == None` when it improves (renewal). After an improvement the improved tier is the new
/// baseline, so it is not announced again. Identifiers no longer listed are forgotten.
#[derive(Debug, Clone, Default)]
pub struct CertWatcher {
    seen: BTreeMap<String, CertTier>,
}

impl CertWatcher {
    /// Create an empty watcher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate `certs` at `now_ms`; events are sorted by id. Duplicate ids use the earliest expiry.
    pub fn evaluate(&mut self, certs: &[CertEntry], now_ms: i64) -> Vec<CertExpiryEvent> {
        let mut current: BTreeMap<&str, i64> = BTreeMap::new();
        for c in certs {
            let slot = current.entry(c.id.as_str()).or_insert(c.not_after_ms);
            *slot = (*slot).min(c.not_after_ms);
        }
        self.seen.retain(|id, _| current.contains_key(id.as_str()));
        let mut out = Vec::new();
        for (id, not_after_ms) in current {
            let remaining_ms = not_after_ms.saturating_sub(now_ms);
            let tier = CertTier::from_remaining_ms(remaining_ms);
            let prev = self.seen.get(id).copied();
            let (emit, event_tier) = match (prev, tier) {
                (None, Some(t)) => (true, Some(t)),
                (Some(p), Some(t)) if t > p => (true, Some(t)),
                (Some(p), t) if t < Some(p) => (true, None),
                _ => (false, None),
            };
            match tier {
                Some(t) => {
                    self.seen.insert(id.to_owned(), t);
                }
                None => {
                    self.seen.remove(id);
                }
            }
            if emit {
                out.push(CertExpiryEvent {
                    id: id.to_owned(),
                    not_after_ms,
                    tier: event_tier,
                    remaining_ms,
                });
            }
        }
        out
    }
}
