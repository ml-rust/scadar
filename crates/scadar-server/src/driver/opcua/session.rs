use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use opcua::client::transport::TcpConnector;
use opcua::client::{
    Client, ClientBuilder, DataChangeCallback, IdentityToken, MonitoredItem, Session,
    SessionEventLoop, SessionPollResult,
};
use opcua::types::{
    AttributeId, DataValue, EndpointDescription, MonitoredItemCreateRequest, NumericRange,
    ReadValueId, StatusCode, TimestampsToReturn, UserTokenPolicy, WriteValue,
};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::bridge::{Ctx, Sample, WriteJob, mark_down, with_link};
use super::config::{BridgeConfig, Identity};
use super::convert::{ConvertError, to_variant};
use crate::driver::error::{DriverError, PlanError};

/// Longest backoff of the library's own session reconnect.
const SESSION_RETRY_MAX: Duration = Duration::from_secs(30);

/// Subscription keep-alive count; the lifetime count is three times this.
const KEEP_ALIVE_COUNT: u32 = 10;

/// How one session attempt ended.
pub(super) enum Exit {
    /// The driver was dropped.
    Closed,
    /// The attempt failed; the bridge backs off and retries.
    Failed {
        /// Failure text.
        reason: String,
        /// The session had been up.
        was_up: bool,
    },
}

fn failed(reason: impl Into<String>, was_up: bool) -> Exit {
    Exit::Failed {
        reason: reason.into(),
        was_up,
    }
}

fn ua_err(op: &'static str, message: impl Into<String>) -> DriverError {
    DriverError::OpcUa {
        op,
        message: message.into(),
    }
}

fn build_client(cfg: &BridgeConfig) -> Result<Client, String> {
    let secure = cfg.policy != "None";
    ClientBuilder::new()
        .application_name("scadar")
        .application_uri("urn:scadar:opcua-client")
        .product_uri("urn:scadar")
        .pki_dir(cfg.pki_dir.clone())
        .create_sample_keypair(secure)
        .trust_server_certs(false)
        .verify_server_certs(true)
        .session_retry_limit(-1)
        .session_retry_initial(Duration::from_secs(1))
        .session_retry_max(SESSION_RETRY_MAX)
        .request_timeout(cfg.timeout)
        .session_timeout(cfg.session_timeout_ms)
        .session_name(format!("scadar-{}", cfg.driver_id))
        .client()
        .map_err(|errors| format!("client config: {}", errors.join("; ")))
}

fn identity(cfg: &BridgeConfig) -> IdentityToken {
    match &cfg.identity {
        Identity::Anonymous => IdentityToken::Anonymous,
        Identity::User { name, password } => {
            IdentityToken::new_user_name(name.clone(), password.as_str().to_owned())
        }
    }
}

/// Forward session events to the link until the loop ends.
async fn watch_events(event_loop: SessionEventLoop<TcpConnector>, ctx: Ctx) -> String {
    let stream = event_loop.enter();
    tokio::pin!(stream);
    loop {
        match stream.next().await {
            Some(Ok(SessionPollResult::ConnectionLost(code))) => {
                mark_down(&ctx.link, format!("connection lost: {code}"));
            }
            Some(Ok(SessionPollResult::ReconnectFailed(code))) => {
                mark_down(&ctx.link, format!("reconnect failed: {code}"));
            }
            Some(Ok(SessionPollResult::Reconnected(_))) => with_link(&ctx.link, |l| l.up = true),
            Some(Ok(_)) => {}
            Some(Err(code)) => return format!("session ended: {code}"),
            None => return "session closed".to_owned(),
        }
    }
}

/// Create one subscription with a monitored item per configured node. Items the server
/// refuses are queued as samples carrying the refusal status.
async fn subscribe(cfg: &BridgeConfig, session: &Session, ctx: &Ctx) -> Result<(), String> {
    let cb = ctx.clone();
    let callback = DataChangeCallback::new(move |value: DataValue, item: &MonitoredItem| {
        if let Some(index) = usize::try_from(item.client_handle())
            .ok()
            .and_then(|h| h.checked_sub(1))
        {
            cb.push(Sample { index, value });
        }
    });
    let sub = timeout(
        cfg.timeout,
        session.create_subscription(
            cfg.publish_interval,
            KEEP_ALIVE_COUNT.saturating_mul(3),
            KEEP_ALIVE_COUNT,
            0,
            0,
            true,
            callback,
        ),
    )
    .await
    .map_err(|_| "create subscription timed out".to_owned())?
    .map_err(|e| format!("create subscription: {e}"))?;
    let publish_ms = u64::try_from(cfg.publish_interval.as_millis()).unwrap_or(u64::MAX);
    let mut requests = Vec::with_capacity(cfg.items.len());
    for (i, item) in cfg.items.iter().enumerate() {
        let handle =
            u32::try_from(i.saturating_add(1)).map_err(|_| "too many points".to_owned())?;
        let mut req = MonitoredItemCreateRequest::from(item.node.clone());
        req.requested_parameters.client_handle = handle;
        let ms = item.sampling_ms.unwrap_or(publish_ms);
        req.requested_parameters.sampling_interval =
            f64::from(u32::try_from(ms).unwrap_or(u32::MAX));
        req.requested_parameters.queue_size = 1;
        req.requested_parameters.discard_oldest = true;
        requests.push(req);
    }
    let created = timeout(
        cfg.timeout,
        session.create_monitored_items(sub, TimestampsToReturn::Both, requests),
    )
    .await
    .map_err(|_| "create monitored items timed out".to_owned())?
    .map_err(|e| format!("create monitored items: {e}"))?;
    for (index, result) in created.iter().enumerate() {
        if !result.result.status_code.is_good() {
            ctx.push(Sample {
                index,
                value: DataValue {
                    status: Some(result.result.status_code),
                    ..DataValue::default()
                },
            });
        }
    }
    Ok(())
}

/// Read the node's current value, convert the tag value to the same variant type, and write.
async fn write(cfg: &BridgeConfig, session: &Session, job: &WriteJob) -> Result<(), DriverError> {
    let item = cfg
        .items
        .get(job.index)
        .ok_or_else(|| ua_err("write", "no such point"))?;
    if !item.writable {
        return Err(PlanError::NotWritable(item.tag_id).into());
    }
    let read = timeout(
        cfg.timeout,
        session.read(
            &[ReadValueId::from(item.node.clone())],
            TimestampsToReturn::Neither,
            0.0,
        ),
    )
    .await
    .map_err(|_| ua_err("read before write", "timed out"))?
    .map_err(|e| ua_err("read before write", e.to_string()))?;
    let current = read
        .into_iter()
        .next()
        .ok_or_else(|| ua_err("read before write", "empty response"))?;
    if let Some(status) = current.status.filter(|s| !s.is_good()) {
        return Err(ua_err("read before write", status.to_string()));
    }
    let template = current
        .value
        .ok_or_else(|| ua_err("read before write", "node has no value"))?;
    let variant = to_variant(&template, &job.value).map_err(|e| match e {
        ConvertError::Type => PlanError::ValueType(item.tag_id),
        ConvertError::Range => PlanError::ValueRange(item.tag_id),
    })?;
    let value = WriteValue {
        node_id: item.node.clone(),
        attribute_id: AttributeId::Value as u32,
        index_range: NumericRange::None,
        value: DataValue::value_only(variant),
    };
    let statuses = timeout(cfg.timeout, session.write(&[value]))
        .await
        .map_err(|_| ua_err("write", "timed out"))?
        .map_err(|e| ua_err("write", e.to_string()))?;
    match statuses.first() {
        Some(s) if s.is_good() => Ok(()),
        Some(s) => Err(ua_err("write", s.to_string())),
        None => Err(ua_err("write", StatusCode::BadUnexpectedError.to_string())),
    }
}

async fn disconnect(cfg: &BridgeConfig, session: &Session) {
    let _ = timeout(cfg.timeout, session.disconnect()).await;
}

/// One session from connect to failure or close.
pub(super) async fn run_session(
    cfg: &BridgeConfig,
    ctx: &Ctx,
    jobs: &mut mpsc::Receiver<WriteJob>,
) -> Exit {
    let mut client = match build_client(cfg) {
        Ok(c) => c,
        Err(e) => return failed(e, false),
    };
    let endpoint: EndpointDescription = (
        cfg.endpoint.as_str(),
        cfg.policy,
        cfg.mode,
        UserTokenPolicy::anonymous(),
    )
        .into();
    let connect = timeout(
        cfg.timeout,
        client.connect_to_matching_endpoint(endpoint, identity(cfg)),
    );
    tokio::pin!(connect);
    let connected = loop {
        tokio::select! {
            r = &mut connect => break r,
            job = jobs.recv() => match job {
                Some(job) => job.answer(Err(ua_err("write", "not connected"))),
                None => return Exit::Closed,
            },
        }
    };
    let (session, event_loop): (Arc<Session>, _) = match connected {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return failed(format!("connect: {e}"), false),
        Err(_) => return failed("connect timed out", false),
    };
    let events = tokio::spawn(watch_events(event_loop, ctx.clone()));
    let ready = timeout(cfg.timeout, session.wait_for_connection()).await;
    let setup = match ready {
        Ok(true) => subscribe(cfg, &session, ctx).await,
        Ok(false) => Err("session did not activate".to_owned()),
        Err(_) => Err("session activation timed out".to_owned()),
    };
    if let Err(reason) = setup {
        disconnect(cfg, &session).await;
        events.abort();
        return failed(reason, false);
    }
    with_link(&ctx.link, |l| l.up = true);
    tokio::pin!(events);
    loop {
        tokio::select! {
            job = jobs.recv() => match job {
                Some(job) => {
                    let result = write(cfg, &session, &job).await;
                    job.answer(result);
                }
                None => {
                    disconnect(cfg, &session).await;
                    events.abort();
                    return Exit::Closed;
                }
            },
            ended = &mut events => {
                let reason = ended.unwrap_or_else(|e| format!("session task: {e}"));
                return failed(reason, true);
            }
        }
    }
}
