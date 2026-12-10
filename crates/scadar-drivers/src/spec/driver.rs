use serde::Deserialize;

use super::iec104::Iec104Spec;
use super::opcua::OpcUaSpec;

/// Driver transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverKind {
    /// Modbus TCP master.
    ModbusTcp,
    /// In-process simulator.
    Sim,
    /// OPC UA client; settings under `opcua`.
    Opcua,
    /// IEC 60870-5-104 client (controlling station); settings under `iec104`.
    Iec104,
}

/// Modbus data area of a point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverArea {
    /// Holding registers.
    Holding,
    /// Input registers.
    Input,
    /// Coils.
    Coil,
    /// Discrete inputs.
    Discrete,
}

impl DriverArea {
    /// True for single-bit areas.
    #[must_use]
    pub const fn is_bit(self) -> bool {
        matches!(self, Self::Coil | Self::Discrete)
    }
}

/// Register word order for multi-register values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WordOrder {
    /// Most significant word first.
    #[default]
    Big,
    /// Least significant word first.
    Little,
}

/// Wire data type of a point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PointDataKind {
    /// Unsigned 16-bit.
    U16,
    /// Signed 16-bit.
    I16,
    /// Unsigned 32-bit over two registers.
    U32,
    /// Signed 32-bit over two registers.
    I32,
    /// IEEE-754 32-bit float over two registers.
    F32,
}

impl PointDataKind {
    /// Registers occupied by one value.
    #[must_use]
    pub const fn registers(self) -> u32 {
        match self {
            Self::U16 | Self::I16 => 1,
            Self::U32 | Self::I32 | Self::F32 => 2,
        }
    }
}

const fn default_scale() -> f64 {
    1.0
}

/// One polled point bound to a catalog tag.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointSpec {
    /// Catalog tag name.
    pub tag: String,
    /// Data area.
    pub area: DriverArea,
    /// Start address.
    pub address: u16,
    /// Engineering value = raw * scale + offset; default 1.0.
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// Engineering offset; default 0.0.
    #[serde(default)]
    pub offset: f64,
    /// Word order for multi-register values; default big.
    #[serde(default)]
    pub word_order: WordOrder,
    /// Wire data type.
    pub data: PointDataKind,
}

/// One field-device driver.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverSpec {
    /// Unique driver id.
    pub id: String,
    /// Transport kind.
    pub kind: DriverKind,
    /// Endpoint, for example `10.0.0.5:502`, `opc.tcp://10.0.0.6:4840`, or `10.0.0.7:2404`.
    pub endpoint: String,
    /// Modbus unit id; required for `modbus_tcp`, refused for `opcua`.
    #[serde(default)]
    pub unit_id: Option<u8>,
    /// Poll period in milliseconds.
    pub poll_ms: u64,
    /// Request timeout in milliseconds.
    pub timeout_ms: u64,
    /// PLC heartbeat watchdog timeout in milliseconds.
    pub watchdog_timeout_ms: u64,
    /// Optional holding register written to fence a deposed HA node.
    #[serde(default)]
    pub fence_register: Option<u16>,
    /// Polled Modbus points.
    #[serde(default)]
    pub points: Vec<PointSpec>,
    /// OPC UA client settings; required for `kind: opcua`, refused otherwise.
    #[serde(default)]
    pub opcua: Option<OpcUaSpec>,
    /// IEC 60870-5-104 client settings; required for `kind: iec104`, refused otherwise.
    #[serde(default)]
    pub iec104: Option<Iec104Spec>,
}
