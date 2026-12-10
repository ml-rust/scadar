use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};

use scadar_core::{Quality, Role, TagDataType, TagId, TagValue, VtqSample};

use crate::config::LoadedMimic;
use crate::http::error::ApiError;
use crate::http::request::{Request, read_request};
use crate::http::response::Response;
use crate::http::server::HttpLimits;
use crate::http::state::{
    ApiBackend, HealthView, OperatorRequest, OperatorResponse, SessionInfo, SessionToken,
    SignedLease, TagMeta,
};

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

pub(super) const OPERATOR_TOKEN: &str = "tok-operator";
pub(super) const AUDITOR_TOKEN: &str = "tok-auditor";
/// Sanitised SVG of the mock's one mimic, `plant`.
pub(super) const MIMIC_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg"><text data-tag="FLOW" data-bind="text">0</text></svg>"#;

/// Backend double with two users and a bounded feed per subscriber.
pub(super) struct MockBackend {
    pub ready: bool,
    pub feed_capacity: usize,
    pub max_subscribers: usize,
    pub feeds: Mutex<Vec<SyncSender<Vec<VtqSample>>>>,
    pub last_request: Mutex<Option<OperatorRequest>>,
    pub oidc: bool,
    pub revoked: Mutex<Vec<String>>,
    pub mimics: Vec<LoadedMimic>,
}

impl MockBackend {
    pub(super) fn new() -> Self {
        Self {
            ready: true,
            feed_capacity: 4,
            max_subscribers: 4,
            feeds: Mutex::new(Vec::new()),
            last_request: Mutex::new(None),
            oidc: false,
            revoked: Mutex::new(Vec::new()),
            mimics: vec![LoadedMimic {
                id: "plant".to_owned(),
                title: "Plant".to_owned(),
                svg: MIMIC_SVG.to_owned(),
            }],
        }
    }

    /// Deliver a batch; a full or closed feed is dropped. Returns live feed count.
    pub(super) fn publish(&self, batch: &[VtqSample]) -> usize {
        let Ok(mut feeds) = self.feeds.lock() else {
            return 0;
        };
        feeds.retain(|tx| match tx.try_send(batch.to_vec()) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        });
        feeds.len()
    }

    pub(super) fn subscribers(&self) -> usize {
        self.feeds.lock().map_or(0, |f| f.len())
    }
}

pub(super) fn sample(tag: u32, value: f64) -> VtqSample {
    VtqSample::new(TagId(tag), TagValue::Float(value), 1_000, Quality::Good)
}

impl ApiBackend for MockBackend {
    fn snapshot(&self) -> Vec<VtqSample> {
        vec![sample(1, 1.5)]
    }

    fn subscribe(&self) -> Option<Receiver<Vec<VtqSample>>> {
        let mut feeds = self.feeds.lock().ok()?;
        if feeds.len() >= self.max_subscribers {
            return None;
        }
        let (tx, rx) = sync_channel(self.feed_capacity);
        feeds.push(tx);
        Some(rx)
    }

    fn health(&self) -> HealthView {
        HealthView {
            live: true,
            ready: self.ready,
            detail: serde_json::json!({ "engine": "ok" }),
        }
    }

    fn metrics(&self) -> String {
        "scadar_up 1\n".to_owned()
    }

    fn operator(&self, request: OperatorRequest) -> Result<OperatorResponse, ApiError> {
        request.to_action(7)?;
        let reply = match request.tag.as_str() {
            "LOCKED" => Err(ApiError::Conflict("sbo lock active".into())),
            "DENIED" => Err(ApiError::Forbidden("permission denied".into())),
            "BUSY" => Err(ApiError::Unavailable("engine timeout".into())),
            _ => Ok(OperatorResponse {
                correlation_id: 42,
                verb: request.verb,
                tag: request.tag.clone(),
            }),
        };
        if let Ok(mut last) = self.last_request.lock() {
            *last = Some(request);
        }
        reply
    }

    /// `eng` needs the code `123456` and then gets the operator token.
    fn login(
        &self,
        user: &str,
        password: &str,
        code: Option<&str>,
        _peer: &str,
    ) -> Result<SessionToken, ApiError> {
        match (user, password, code) {
            ("op", "pw", _) => SessionToken::new(OPERATOR_TOKEN),
            ("aud", "pw", _) => SessionToken::new(AUDITOR_TOKEN),
            ("eng", "pw", None) => Err(ApiError::MfaRequired),
            ("eng", "pw", Some("123456")) => SessionToken::new(OPERATOR_TOKEN),
            _ => Err(ApiError::Unauthorized),
        }
    }

    fn session(&self, token: &SessionToken) -> Option<SessionInfo> {
        let revoked = self.revoked.lock().ok()?;
        if revoked.iter().any(|t| t == token.as_str()) {
            return None;
        }
        let (username, role) = match token.as_str() {
            OPERATOR_TOKEN => ("op", Role::Operator),
            AUDITOR_TOKEN => ("aud", Role::Auditor),
            _ => return None,
        };
        Some(SessionInfo {
            username: username.to_owned(),
            role,
        })
    }

    fn audit_export(
        &self,
        _token: &SessionToken,
        from_seq: u64,
        limit: u32,
    ) -> Result<Vec<u8>, ApiError> {
        Ok(format!("{{\"from\":{from_seq},\"limit\":{limit}}}\n").into_bytes())
    }

    fn logout(&self, token: &SessionToken) -> Result<(), ApiError> {
        if let Ok(mut revoked) = self.revoked.lock() {
            revoked.push(token.as_str().to_owned());
        }
        Ok(())
    }

    fn oidc_enabled(&self) -> bool {
        self.oidc
    }

    fn mimics(&self) -> &[LoadedMimic] {
        &self.mimics
    }

    fn node_id(&self) -> String {
        "node-a".to_owned()
    }

    fn tags(&self) -> Vec<TagMeta> {
        vec![
            TagMeta {
                id: 1,
                name: "FLOW".to_owned(),
                unit: Some("m3/h".to_owned()),
                data_type: TagDataType::Float,
            },
            TagMeta {
                id: 2,
                name: "PUMP.RUN".to_owned(),
                unit: None,
                data_type: TagDataType::Bool,
            },
        ]
    }

    fn ha_lease(&self, nonce: &str) -> Result<SignedLease, ApiError> {
        Ok(SignedLease {
            body: format!("{{\"nonce\":\"{nonce}\"}}").into_bytes(),
            mac: "ab".repeat(32),
        })
    }
}

/// Parse a raw request with default limits.
pub(super) fn parse(raw: &str) -> Result<Request, ApiError> {
    read_request(&mut raw.as_bytes(), &HttpLimits::default())
}

/// Render a response to text.
pub(super) fn render(resp: &Response) -> Result<String, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    resp.write_to(&mut out)?;
    Ok(String::from_utf8(out)?)
}
