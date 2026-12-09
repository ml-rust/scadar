use std::fmt::Write as _;

use super::event::SecurityEvent;

/// RFC 5424 security/authorization (`authpriv`) syslog facility code (`10`).
pub const SYSLOG_FACILITY_AUTHPRIV: u8 = 10;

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
