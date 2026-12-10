mod assets;
mod auth;
mod base64;
mod client;
mod deadline;
mod error;
mod history;
mod request;
mod response;
mod routes;
mod routes_config;
mod routes_oidc;
mod routes_ui;
mod server;
mod state;
mod stream;
#[cfg(test)]
mod tests;
mod ws;
mod ws_alarms;
mod ws_client;

pub use auth::SESSION_COOKIE;
pub(crate) use base64::{decode_url, encode, encode_url};
pub use client::{ClientError, ClientRequest, ClientResponse, send_request};
pub(crate) use client::{get, parse_head};
pub use error::ApiError;
pub use routes::{DEFAULT_AUDIT_LIMIT, MAX_AUDIT_LIMIT};
pub use server::{HttpHandle, HttpLimits, HttpServer};
pub use state::{
    ApiBackend, ControlVerb, HA_LEASE_PATH, HA_MAC_HEADER, HealthView, MAX_TOKEN_LEN, OidcCallback,
    OidcRedirect, OperatorRequest, OperatorResponse, SessionInfo, SessionToken, SignedLease,
    TagMeta,
};
pub use ws::MAX_CLIENT_PAYLOAD;
pub use ws_client::{
    MAX_SERVER_PAYLOAD, WsClient, WsMessage, decode_deltas, encode_masked_frame, parse_server_frame,
};
