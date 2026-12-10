//! Driver settings as they appear in a site configuration: driver kind, Modbus points, OPC UA
//! and IEC 60870-5-104 client settings, and `env:`/`file:` secret sources.

mod driver;
mod iec104;
mod opcua;
mod secret;
#[cfg(test)]
mod tests_secret;

pub use driver::{DriverArea, DriverKind, DriverSpec, PointDataKind, PointSpec, WordOrder};
pub use iec104::{
    IEC104_DEFAULT_PORT, IEC104_MAX_IOA, IEC104_MAX_TIMER_MS, IEC104_MAX_WINDOW, Iec104Command,
    Iec104PointSpec, Iec104PointType, Iec104Spec, Iec104Tls, iec104_endpoint,
};
pub use opcua::{
    OpcUaAnonymous, OpcUaAuth, OpcUaPointSpec, OpcUaSecurityMode, OpcUaSecurityPolicy, OpcUaSpec,
    OpcUaUserAuth, node_id_is_valid,
};
pub use secret::{MAX_SECRET_BYTES, SecretError, SecretSource, read_secret_file, wide_mode};
