mod clock;
mod error;
mod modbus;
mod plan;
mod runner;
mod sim;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_io;
mod traits;
mod transport;

pub use clock::{Clock, SystemClock, VirtualClock};
pub use error::{DriverError, PlanError};
pub use modbus::{MAX_BACKOFF_MS, ModbusTcpDriver, backoff_delay_ms};
pub use plan::{BlockData, MAX_READ_GAP, PlanPoint, PollPlan, ReadRequest, WireWrite};
#[cfg(test)]
pub(crate) use runner::CommTracker;
pub use runner::{DriverEvent, DriverRunner, RunnerConfig};
pub use sim::SimDriver;
pub use traits::{FieldDriver, PointReading, WriteAck, WriteCommand, build_driver};
