//! `scadar run` public interfaces as the FAT suite uses them: health, login, CVT, control,
//! audit export, and the WebSocket feed, over the `scadar-server` client.

use std::time::Duration;

use scadar_core::{Quality, VtqSample};
use scadar_server::{ClientRequest, ClientResponse, MAX_AUDIT_LIMIT, WsClient, send_request};
use scadar_worm::WormRecord;
use serde::Deserialize;
use serde_json::{Value, json};

/// Timeout of every HTTP exchange.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest HTTP response accepted.
const MAX_RESPONSE: usize = 64 * 1_024 * 1_024;
/// Most audit pages read by [`NodeApi::audit_all`].
const MAX_AUDIT_PAGES: u64 = 100;

#[derive(Deserialize)]
struct CvtReply {
    samples: Vec<VtqSample>,
}

#[derive(Deserialize)]
struct LoginReply {
    token: String,
}

/// HTTP endpoint of one node.
#[derive(Debug, Clone)]
pub(crate) struct NodeApi {
    /// `HOST:PORT`.
    pub(crate) authority: String,
}

fn body_text(resp: &ClientResponse) -> String {
    String::from_utf8_lossy(&resp.body)
        .chars()
        .take(300)
        .collect()
}

impl NodeApi {
    fn call(&self, req: &ClientRequest<'_>) -> Result<ClientResponse, String> {
        send_request(&self.authority, req, HTTP_TIMEOUT, MAX_RESPONSE)
            .map_err(|e| format!("{} {}: {e}", req.method, req.path))
    }

    fn ok(&self, req: &ClientRequest<'_>) -> Result<ClientResponse, String> {
        let resp = self.call(req)?;
        if resp.status != 200 {
            return Err(format!(
                "{} {} answered {}: {}",
                req.method,
                req.path,
                resp.status,
                body_text(&resp)
            ));
        }
        Ok(resp)
    }

    /// `true` when `/readyz` answers 200.
    pub(crate) fn ready(&self) -> Result<bool, String> {
        Ok(self.call(&ClientRequest::get("/readyz"))?.status == 200)
    }

    /// Body of `/metrics` in the Prometheus text format.
    pub(crate) fn metrics(&self) -> Result<String, String> {
        let resp = self.ok(&ClientRequest::get("/metrics"))?;
        String::from_utf8(resp.body).map_err(|e| format!("/metrics body: {e}"))
    }

    /// The `detail` object of `/healthz`.
    pub(crate) fn health(&self) -> Result<Value, String> {
        let resp = self.call(&ClientRequest::get("/healthz"))?;
        let view: Value =
            serde_json::from_slice(&resp.body).map_err(|e| format!("/healthz body: {e}"))?;
        view.get("detail")
            .cloned()
            .ok_or_else(|| "/healthz has no detail".to_owned())
    }

    /// Log in and return the session token.
    pub(crate) fn login(&self, user: &str, password: &str) -> Result<String, String> {
        let body = json!({ "user": user, "password": password }).to_string();
        let resp = self
            .ok(&ClientRequest {
                method: "POST",
                path: "/api/login",
                bearer: None,
                json_body: Some(body.as_bytes()),
            })
            .map_err(|e| format!("login as {user}: {e}"))?;
        let reply: LoginReply =
            serde_json::from_slice(&resp.body).map_err(|e| format!("login reply: {e}"))?;
        Ok(reply.token)
    }

    /// Every sample of `/api/cvt`.
    pub(crate) fn cvt(&self, token: &str) -> Result<Vec<VtqSample>, String> {
        let resp = self.ok(&ClientRequest {
            bearer: Some(token),
            ..ClientRequest::get("/api/cvt")
        })?;
        let reply: CvtReply =
            serde_json::from_slice(&resp.body).map_err(|e| format!("/api/cvt body: {e}"))?;
        Ok(reply.samples)
    }

    /// `(value, quality)` of tag `id` in the CVT.
    pub(crate) fn cvt_tag(&self, token: &str, id: u32) -> Result<Option<(f64, Quality)>, String> {
        Ok(self
            .cvt(token)?
            .into_iter()
            .find(|s| s.tag_id.0 == id)
            .map(|s| (s.value.as_f64(), s.quality)))
    }

    /// Post one operator action; non-200 replies are errors carrying the status.
    pub(crate) fn control(&self, token: &str, body: &Value) -> Result<Value, String> {
        let raw = body.to_string();
        let resp = self.ok(&ClientRequest {
            method: "POST",
            path: "/api/control",
            bearer: Some(token),
            json_body: Some(raw.as_bytes()),
        })?;
        serde_json::from_slice(&resp.body).map_err(|e| format!("/api/control reply: {e}"))
    }

    /// Select then operate `tag` to `value` under `command_id`.
    pub(crate) fn select_operate(
        &self,
        token: &str,
        tag: &str,
        command_id: &str,
        value: f64,
    ) -> Result<(), String> {
        for action in ["select", "operate"] {
            let body = json!({
                "action": action,
                "tag": tag,
                "command_id": command_id,
                "value": value,
                "reason": "factory acceptance test",
            });
            self.control(token, &body)
                .map_err(|e| format!("{action} {tag}: {e}"))?;
        }
        Ok(())
    }

    /// Audit records `from..from+limit` as exported by `/api/audit`.
    pub(crate) fn audit(
        &self,
        token: &str,
        from: u64,
        limit: u32,
    ) -> Result<Vec<WormRecord>, String> {
        let path = format!("/api/audit?from={from}&limit={limit}");
        let resp = self.ok(&ClientRequest {
            bearer: Some(token),
            ..ClientRequest::get(&path)
        })?;
        resp.body
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                serde_json::from_slice::<WormRecord>(line).map_err(|e| format!("audit line: {e}"))
            })
            .collect()
    }

    /// Every stored audit record from `from` on, paging through `/api/audit`.
    pub(crate) fn audit_all(&self, token: &str, from: u64) -> Result<Vec<WormRecord>, String> {
        let mut out = Vec::new();
        let mut next = from;
        for _ in 0..MAX_AUDIT_PAGES {
            let page = self.audit(token, next, MAX_AUDIT_LIMIT)?;
            let full = page.len() == usize::try_from(MAX_AUDIT_LIMIT).unwrap_or(usize::MAX);
            next = page.last().map_or(next, |r| r.sequence.saturating_add(1));
            out.extend(page);
            if !full {
                return Ok(out);
            }
        }
        Err(format!("audit export longer than {MAX_AUDIT_PAGES} pages"))
    }

    /// Open the `/ws` live feed with the token in the `Authorization` header.
    pub(crate) fn ws(&self, token: &str) -> Result<WsClient, String> {
        WsClient::connect(&self.authority, "/ws", Some(token), HTTP_TIMEOUT)
            .map_err(|e| format!("/ws: {e}"))
    }
}

/// `(role, term)` from a health detail.
pub(crate) fn ha_role_term(detail: &Value) -> Option<(String, u64)> {
    let ha = detail.get("ha")?;
    Some((
        ha.get("role")?.as_str()?.to_owned(),
        ha.get("term")?.as_u64()?,
    ))
}

/// Numeric storage field from a health detail.
pub(crate) fn storage_u64(detail: &Value, key: &str) -> Option<u64> {
    detail.get("storage")?.get(key)?.as_u64()
}

/// Active conditions (`code:subject`) from a health detail.
pub(crate) fn conditions(detail: &Value) -> Vec<String> {
    detail
        .get("active_conditions")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Field at `path` in a record's JSON payload, if present.
pub(crate) fn payload_field(record: &WormRecord, path: &[&str]) -> Option<Value> {
    let value: Value = serde_json::from_str(&record.payload).ok()?;
    path.iter().try_fold(&value, |v, key| v.get(*key)).cloned()
}
