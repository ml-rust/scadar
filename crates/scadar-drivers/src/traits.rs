use scadar_core::{TagCatalogConfig, TagId, TagValue, VtqSample};

use super::error::DriverError;
use super::modbus::ModbusTcpDriver;
use super::plan::{PollPlan, WireWrite};
use super::sim::SimDriver;
use crate::spec::{DriverKind, DriverSpec};

/// One polled value for a catalog tag.
#[derive(Debug, Clone, PartialEq)]
pub struct PointReading {
    /// Catalog tag id.
    pub tag_id: TagId,
    /// Value, timestamp, and quality.
    pub vtq: VtqSample,
}

/// Authorized control write for one tag.
#[derive(Debug, Clone, PartialEq)]
pub struct WriteCommand {
    /// Caller correlation id, echoed in the result.
    pub request_id: u64,
    /// Target tag.
    pub tag_id: TagId,
    /// Engineering value.
    pub value: TagValue,
    /// HA fencing term from the write grant; required when the driver has a fence register.
    pub fencing_term: Option<u64>,
}

/// Device confirmation of a write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteAck {
    /// Correlation id from the command.
    pub request_id: u64,
    /// Target tag.
    pub tag_id: TagId,
    /// Fencing term written before the value, if any.
    pub fencing_term: Option<u64>,
}

/// Synchronous field-device driver run by one [`DriverRunner`](super::DriverRunner) thread.
pub trait FieldDriver: Send {
    /// Driver id from the config.
    fn id(&self) -> &str;

    /// Read plan and point map.
    fn plan(&self) -> &PollPlan;

    /// Read every point once; readings are Good.
    ///
    /// # Errors
    ///
    /// [`DriverError`] on any transport, protocol, or conversion failure.
    fn poll(&mut self, now_ms: u64) -> Result<Vec<PointReading>, DriverError>;

    /// Write one value, preceded by the fencing term when a fence register is set.
    ///
    /// # Errors
    ///
    /// [`DriverError`] when the write is refused or not confirmed.
    fn write(&mut self, command: WriteCommand) -> Result<WriteAck, DriverError>;
}

/// Wire writes for `command`: the fencing term first when the plan has a fence register.
pub(super) fn write_sequence(
    plan: &PollPlan,
    command: &WriteCommand,
) -> Result<Vec<WireWrite>, DriverError> {
    let point = plan
        .point(command.tag_id)
        .ok_or(super::error::PlanError::NotBound(command.tag_id))?;
    let value = point.encode_write(&command.value)?;
    if plan.fence_register().is_none() {
        return Ok(vec![value]);
    }
    let term = command
        .fencing_term
        .ok_or(DriverError::MissingFencingTerm)?;
    let mut seq: Vec<WireWrite> = plan.fence_write(term)?.into_iter().collect();
    seq.push(value);
    Ok(seq)
}

/// Build the driver for `spec`.
///
/// # Errors
///
/// [`DriverError::Plan`] when the points do not resolve against `catalog`;
/// [`DriverError::Config`] for unusable settings, or for `kind: opcua` or `kind: iec104` in a
/// build without the matching feature.
pub fn build_driver(
    spec: &DriverSpec,
    catalog: &TagCatalogConfig,
) -> Result<Box<dyn FieldDriver>, DriverError> {
    Ok(match spec.kind {
        DriverKind::ModbusTcp => Box::new(ModbusTcpDriver::new(spec, catalog)?),
        DriverKind::Sim => Box::new(SimDriver::new(spec, catalog)?),
        #[cfg(feature = "opcua")]
        DriverKind::Opcua => Box::new(super::opcua_client::OpcUaDriver::new(spec, catalog)?),
        #[cfg(not(feature = "opcua"))]
        DriverKind::Opcua => {
            return Err(DriverError::Config(
                "kind opcua needs scadar built with the opcua feature".to_owned(),
            ));
        }
        #[cfg(feature = "iec104")]
        DriverKind::Iec104 => Box::new(super::iec104::Iec104Driver::new(spec, catalog)?),
        #[cfg(not(feature = "iec104"))]
        DriverKind::Iec104 => {
            return Err(DriverError::Config(
                "kind iec104 needs scadar built with the iec104 feature".to_owned(),
            ));
        }
    })
}
