//! Alarm-change notices on the `/ws` feed.
//!
//! Sent only to clients that open `/ws?alarms=1`, so binary-only clients see no change.
//! Each notice is a text frame `{"type":"alarms","rev":N}`: the first one right after the
//! snapshot, then one whenever the alarm list's revision moves. Clients then fetch
//! `GET /api/alarms`. A notice carries no rows; several quick changes may share one notice.

use super::request::Request;
use super::state::ApiBackend;
use super::ws::{OP_TEXT, encode_frame};

/// Query parameter that asks for alarm notices.
const QUERY: &str = "alarms";

/// True when the upgrade request asks for alarm notices with `alarms=1`.
pub(super) fn wanted(req: &Request) -> bool {
    req.query_param(QUERY) == Some("1")
}

/// JSON text of the notice for revision `rev`.
pub(super) fn notice(rev: u64) -> String {
    format!("{{\"type\":\"alarms\",\"rev\":{rev}}}")
}

/// Alarm revision last announced to one client.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct AlarmWatch {
    sent: Option<u64>,
}

impl AlarmWatch {
    /// Text frame announcing the current revision when it differs from the last one sent;
    /// the first call always answers one.
    pub(super) fn due(&mut self, backend: &dyn ApiBackend) -> Option<Vec<u8>> {
        let rev = backend.alarm_rev();
        if self.sent == Some(rev) {
            return None;
        }
        self.sent = Some(rev);
        Some(encode_frame(OP_TEXT, notice(rev).as_bytes()))
    }
}
