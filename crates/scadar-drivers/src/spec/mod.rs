//! Driver settings as they appear in a site configuration: driver kind, Modbus points, OPC UA
//! client settings, and `env:`/`file:` secret sources.

mod driver;
mod opcua;
mod secret;
#[cfg(test)]
mod tests_secret;

pub use driver::{DriverArea, DriverKind, DriverSpec, PointDataKind, PointSpec, WordOrder};
pub use opcua::{
    OpcUaAnonymous, OpcUaAuth, OpcUaPointSpec, OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaSpec,
    OpcUaUserAuth, node_id_is_valid,
};
pub use secret::{MAX_SECRET_BYTES, SecretError, SecretSource, read_secret_file, wide_mode};
