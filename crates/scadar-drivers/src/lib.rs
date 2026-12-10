//! Field-device drivers for scadar: a Modbus TCP master, an in-process simulator, an OPC UA
//! client behind the `opcua` feature, and an IEC 60870-5-104 client behind the `iec104`
//! feature. Each driver runs on one poll thread under a [`DriverRunner`]; [`spec`] holds the
//! serde driver settings shared by every scadar program.

mod clock;
mod error;
#[cfg(feature = "iec104")]
mod iec104;
#[cfg(any(feature = "opcua", feature = "iec104"))]
mod link_state;
mod modbus;
#[cfg(feature = "opcua")]
mod opcua_client;
mod plan;
mod plan_point;
mod runner;
mod sim;
pub mod spec;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_io;
#[cfg(test)]
mod tests_retire;
mod traits;
mod transport;

pub use clock::{Clock, SystemClock, VirtualClock};
pub use error::{DriverError, PlanError};
#[cfg(feature = "iec104")]
pub use iec104::Iec104Driver;
pub use modbus::{MAX_BACKOFF_MS, ModbusTcpDriver, backoff_delay_ms};
#[cfg(feature = "opcua")]
pub use opcua_client::OpcUaDriver;
pub use plan::{BlockData, MAX_READ_GAP, PlanPoint, PollPlan, ReadRequest, WireWrite};
pub use runner::{DriverEvent, DriverRunner, RunnerConfig};
pub use sim::SimDriver;
pub use traits::{FieldDriver, PointReading, WriteAck, WriteCommand, build_driver};
