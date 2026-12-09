use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

/// RFC 5424 security/authorization (`authpriv`) syslog facility code (`10`).
pub const SYSLOG_FACILITY_AUTHPRIV: u8 = 10;

/// RFC 5424 severity level with deterministic mapping to CEF (`0..=10`) severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecuritySeverity {
    /// System is unusable (RFC 5424 severity `0`, CEF `10`).
    Emergency,
    /// Action must be taken immediately (RFC 5424 severity `1`, CEF `9`).
    Alert,
    /// Critical conditions (RFC 5424 severity `2`, CEF `8`).
    Critical,
    /// Error conditions (RFC 5424 severity `3`, CEF `7`).
    Error,
    /// Warning conditions (RFC 5424 severity `4`, CEF `5`).
    Warning,
    /// Normal but significant condition (RFC 5424 severity `5`, CEF `4`).
    Notice,
    /// Informational messages (RFC 5424 severity `6`, CEF `2`).
    Informational,
    /// Debug-level messages (RFC 5424 severity `7`, CEF `1`).
    Debug,
}

impl SecuritySeverity {
    /// Return the RFC 5424 numeric severity code (`0..=7`).
    #[must_use]
    pub const fn syslog_code(self) -> u8 {
        match self {
            Self::Emergency => 0,
            Self::Alert => 1,
            Self::Critical => 2,
            Self::Error => 3,
            Self::Warning => 4,
            Self::Notice => 5,
            Self::Informational => 6,
            Self::Debug => 7,
        }
    }

    /// Return the CEF numeric severity score (`0..=10`).
    #[must_use]
    pub const fn cef_code(self) -> u8 {
        match self {
            Self::Emergency => 10,
            Self::Alert => 9,
            Self::Critical => 8,
            Self::Error => 7,
            Self::Warning => 5,
            Self::Notice => 4,
            Self::Informational => 2,
            Self::Debug => 1,
        }
    }
}

/// Security and operational audit event categories exported to SIEM receivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEventKind {
    /// Operator or service authentication / authorization decision.
    Auth,
    /// Tag catalog or runtime configuration reload.
    ConfigReload,
    /// Field PLC communications loss or timeout.
    PlcCommsLoss,
    /// Cryptographic WORM archive or compliance report seal.
    WormSeal,
    /// Manual laboratory sample entry or bitemporal revision.
    ManualLabEntry,
}

impl SecurityEventKind {
    /// Return the canonical RFC 5424 `MSGID` / CEF `Device Event Class ID`.
    #[must_use]
    pub const fn event_id(self) -> &'static str {
        match self {
            Self::Auth => "AUTH",
            Self::ConfigReload => "CONFIG_RELOAD",
            Self::PlcCommsLoss => "PLC_COMMS_LOSS",
            Self::WormSeal => "WORM_SEAL",
            Self::ManualLabEntry => "MANUAL_LAB_ENTRY",
        }
    }

    /// Return the human-readable CEF event name.
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Auth => "Authentication Event",
            Self::ConfigReload => "Configuration Reload",
            Self::PlcCommsLoss => "PLC Communications Loss",
            Self::WormSeal => "WORM Archive Seal",
            Self::ManualLabEntry => "Manual Lab Entry",
        }
    }
}

/// Structured security audit event formatted for RFC 5424 Syslog or CEF SIEM ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Event category.
    pub kind: SecurityEventKind,
    /// Event severity.
    pub severity: SecuritySeverity,
    /// Event timestamp in Unix milliseconds (UTC).
    pub timestamp_ms: i64,
    /// Originating host or edge node name.
    pub hostname: String,
    /// Emitting application or daemon name.
    pub app_name: String,
    /// Operator, service account, or device identifier associated with the event.
    pub actor: String,
    /// Human-readable event summary.
    pub message: String,
    /// Deterministic ordered key-value attributes attached to the event.
    #[serde(default)]
    pub details: BTreeMap<String, String>,
}

impl SecurityEvent {
    /// Create a new [`SecurityEvent`] with empty details.
    #[must_use]
    pub fn new(
        kind: SecurityEventKind,
        severity: SecuritySeverity,
        timestamp_ms: i64,
        hostname: impl Into<String>,
        app_name: impl Into<String>,
        actor: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            severity,
            timestamp_ms,
            hostname: hostname.into(),
            app_name: app_name.into(),
            actor: actor.into(),
            message: message.into(),
            details: BTreeMap::new(),
        }
    }

    /// Attach a key-value detail attribute and return `self` for builder-style chaining.
    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

/// Format a [`SecurityEvent`] as an RFC 5424 Syslog message.
///
/// Uses the `authpriv` facility (`10`), UTC RFC 3339 millisecond timestamps,
/// `[scadar@32473 ...]` structured data with RFC 5424 escaping, and newline
/// sanitization to prevent log injection.
#[must_use]
pub fn format_rfc5424(event: &SecurityEvent) -> String {
    let pri = u16::from(SYSLOG_FACILITY_AUTHPRIV) * 8 + u16::from(event.severity.syslog_code());
    let timestamp = format_utc_rfc3339_ms(event.timestamp_ms);
    let hostname = sanitize_syslog_token(&event.hostname, 255);
    let app_name = sanitize_syslog_token(&event.app_name, 48);
    let msgid = event.kind.event_id();

    let mut sd = String::from("[scadar@32473");
    let _ = write!(sd, " actor=\"{}\"", escape_sd_param(&event.actor));
    for (k, v) in &event.details {
        let key = sanitize_sd_name(k);
        if !key.is_empty() {
            let _ = write!(sd, " {key}=\"{}\"", escape_sd_param(v));
        }
    }
    sd.push(']');

    let msg = sanitize_single_line(&event.message);
    format!("<{pri}>1 {timestamp} {hostname} {app_name} - {msgid} {sd} {msg}")
}

/// Format a [`SecurityEvent`] as a CEF (Common Event Format) v0 string.
///
/// Header fields escape `\` and `|`; extension values escape `\`, `=`, `\r`, and `\n`.
#[must_use]
pub fn format_cef(event: &SecurityEvent) -> String {
    let device_version = env!("CARGO_PKG_VERSION");
    let sig_id = escape_cef_header(event.kind.event_id());
    let name = escape_cef_header(event.kind.display_name());
    let severity = event.severity.cef_code();

    let mut ext = String::new();
    let _ = write!(ext, "rt={}", event.timestamp_ms);
    let _ = write!(ext, " shost={}", escape_cef_ext_value(&event.hostname));
    let _ = write!(ext, " sproc={}", escape_cef_ext_value(&event.app_name));
    let _ = write!(ext, " suser={}", escape_cef_ext_value(&event.actor));
    let _ = write!(ext, " msg={}", escape_cef_ext_value(&event.message));

    for (k, v) in &event.details {
        let key = sanitize_cef_ext_key(k);
        if !key.is_empty() {
            let _ = write!(ext, " {key}={}", escape_cef_ext_value(v));
        }
    }

    format!("CEF:0|ml-rust|scadar|{device_version}|{sig_id}|{name}|{severity}|{ext}")
}

/// Format Unix milliseconds into an ISO-8601 / RFC 3339 UTC string (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
fn format_utc_rfc3339_ms(timestamp_ms: i64) -> String {
    let secs = timestamp_ms.div_euclid(1_000);
    let millis = timestamp_ms.rem_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn sanitize_syslog_token(input: &str, max_len: usize) -> String {
    let cleaned: String = input
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "-".to_owned()
    } else {
        cleaned
    }
}

fn sanitize_sd_name(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '=' | ' ' | ']' | '"'))
        .take(32)
        .collect()
}

fn escape_sd_param(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ']' => out.push_str("\\]"),
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_single_line(input: &str) -> String {
    input
        .chars()
        .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
        .collect()
}

fn escape_cef_header(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_cef_ext_key(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect()
}

fn escape_cef_ext_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc5424_and_cef_for_all_security_event_kinds() {
        let kinds = [
            (SecurityEventKind::Auth, SecuritySeverity::Notice, "AUTH"),
            (
                SecurityEventKind::ConfigReload,
                SecuritySeverity::Informational,
                "CONFIG_RELOAD",
            ),
            (
                SecurityEventKind::PlcCommsLoss,
                SecuritySeverity::Critical,
                "PLC_COMMS_LOSS",
            ),
            (
                SecurityEventKind::WormSeal,
                SecuritySeverity::Notice,
                "WORM_SEAL",
            ),
            (
                SecurityEventKind::ManualLabEntry,
                SecuritySeverity::Informational,
                "MANUAL_LAB_ENTRY",
            ),
        ];

        // 2026-12-08T00:00:00.500Z
        let ts_ms = 1_796_688_000_500_i64;
        for (kind, severity, expected_id) in kinds {
            let ev = SecurityEvent::new(
                kind,
                severity,
                ts_ms,
                "edge-wwtp-01",
                "scadar-shadow",
                "op.amina",
                "test event",
            )
            .with_detail("plc", "10.0.0.12");

            let rfc = format_rfc5424(&ev);
            let expected_pri = 10 * 8 + severity.syslog_code();
            assert!(rfc.starts_with(&format!("<{expected_pri}>1 2026-12-08T00:00:00.500Z ")));
            assert!(rfc.contains(&format!("edge-wwtp-01 scadar-shadow - {expected_id} ")));
            assert!(rfc.contains("[scadar@32473 actor=\"op.amina\" plc=\"10.0.0.12\"] test event"));

            let cef = format_cef(&ev);
            assert!(cef.starts_with("CEF:0|ml-rust|scadar|"));
            assert!(cef.contains(&format!(
                "|{expected_id}|{}|{}|",
                kind.display_name(),
                severity.cef_code()
            )));
            assert!(cef.contains("suser=op.amina"));
            assert!(cef.contains("plc=10.0.0.12"));
        }
    }

    #[test]
    fn escapes_injection_and_delimiters_in_rfc5424_and_cef() {
        let ev = SecurityEvent::new(
            SecurityEventKind::ManualLabEntry,
            SecuritySeverity::Warning,
            0,
            "edge 01\n",
            "scadar",
            "lab\"user]\\",
            "BOD5=18.5\nforged=1",
        )
        .with_detail("lab_id", "LAB=01\\A");

        let rfc = format_rfc5424(&ev);
        assert!(!rfc.contains('\n'));
        assert!(
            rfc.starts_with("<84>1 1970-01-01T00:00:00.000Z edge01 scadar - MANUAL_LAB_ENTRY ")
        );
        assert!(rfc.contains("actor=\"lab\\\"user\\]\\\\\""));

        let cef = format_cef(&ev);
        assert!(!cef.contains('\n'));
        assert!(cef.contains("msg=BOD5\\=18.5\\nforged\\=1"));
        assert!(cef.contains("lab_id=LAB\\=01\\\\A"));
    }
}
