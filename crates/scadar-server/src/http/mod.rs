mod auth;
mod base64;
mod client;
mod deadline;
mod error;
mod request;
mod response;
mod routes;
mod server;
mod state;
#[cfg(test)]
mod tests;
mod ws;

pub use auth::SESSION_COOKIE;
pub(crate) use client::{ClientResponse, get};
pub use error::ApiError;
pub use routes::{DEFAULT_AUDIT_LIMIT, MAX_AUDIT_LIMIT};
pub use server::{HttpHandle, HttpLimits, HttpServer};
pub use state::{
    ApiBackend, ControlVerb, HA_LEASE_PATH, HA_MAC_HEADER, HealthView, MAX_TOKEN_LEN,
    OperatorRequest, OperatorResponse, SessionInfo, SessionToken, SignedLease,
};
pub use ws::MAX_CLIENT_PAYLOAD;
