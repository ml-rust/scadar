use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use fieldr_modbus::{FunctionCode, ModbusPdu};
use scadar_core::TagCatalogConfig;

use super::error::DriverError;
use super::plan::{BlockData, PollPlan, WireWrite};
use super::traits::{FieldDriver, PointReading, WriteAck, WriteCommand, write_sequence};
use super::transport::exchange;
use crate::config::{DriverArea, DriverSpec};

/// Longest reconnect delay in milliseconds.
pub const MAX_BACKOFF_MS: u64 = 30_000;

/// Reconnect delay after `failures` consecutive failures: `poll_ms` doubled per failure,
/// capped at [`MAX_BACKOFF_MS`] (or `poll_ms` when larger). No jitter.
#[must_use]
pub fn backoff_delay_ms(poll_ms: u64, failures: u32) -> u64 {
    let shift = failures.saturating_sub(1).min(20);
    poll_ms
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_MS.max(poll_ms))
}

/// Blocking Modbus TCP master for one device.
///
/// Socket errors and protocol mismatches drop the connection; the next attempt waits
/// [`backoff_delay_ms`]. Exception responses keep the connection.
#[derive(Debug)]
pub struct ModbusTcpDriver {
    id: String,
    endpoint: String,
    unit_id: u8,
    timeout: Duration,
    poll_ms: u64,
    plan: PollPlan,
    stream: Option<TcpStream>,
    next_tid: u16,
    failures: u32,
    retry_at_ms: u64,
    last_now_ms: u64,
}

const fn read_function(area: DriverArea) -> FunctionCode {
    match area {
        DriverArea::Holding => FunctionCode::ReadHoldingRegisters,
        DriverArea::Input => FunctionCode::ReadInputRegisters,
        DriverArea::Coil => FunctionCode::ReadCoils,
        DriverArea::Discrete => FunctionCode::ReadDiscreteInputs,
    }
}

impl ModbusTcpDriver {
    /// Build from config; connects lazily on the first poll or write.
    ///
    /// # Errors
    ///
    /// [`DriverError::Plan`] when the points do not resolve against `catalog`;
    /// [`DriverError::Config`] without a unit id.
    pub fn new(spec: &DriverSpec, catalog: &TagCatalogConfig) -> Result<Self, DriverError> {
        Ok(Self {
            id: spec.id.clone(),
            endpoint: spec.endpoint.clone(),
            unit_id: spec
                .unit_id
                .ok_or_else(|| DriverError::Config("modbus_tcp needs unit_id".to_owned()))?,
            timeout: Duration::from_millis(spec.timeout_ms.max(1)),
            poll_ms: spec.poll_ms,
            plan: PollPlan::build(spec, catalog)?,
            stream: None,
            next_tid: 0,
            failures: 0,
            retry_at_ms: 0,
            last_now_ms: 0,
        })
    }

    /// True while a connection is open.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    /// Consecutive failed transactions.
    #[must_use]
    pub const fn failures(&self) -> u32 {
        self.failures
    }

    fn connect(&self) -> Result<TcpStream, DriverError> {
        let addr = self
            .endpoint
            .to_socket_addrs()
            .map_err(|e| DriverError::io("resolve", &e))?
            .next()
            .ok_or_else(|| DriverError::Resolve(self.endpoint.clone()))?;
        let s = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|e| DriverError::io("connect", &e))?;
        s.set_read_timeout(Some(self.timeout))
            .and_then(|()| s.set_write_timeout(Some(self.timeout)))
            .and_then(|()| s.set_nodelay(true))
            .map_err(|e| DriverError::io("configure", &e))?;
        Ok(s)
    }

    fn transact(&mut self, pdu: ModbusPdu) -> Result<ModbusPdu, DriverError> {
        if self.stream.is_none() {
            if self.last_now_ms < self.retry_at_ms {
                return Err(DriverError::Backoff {
                    retry_at_ms: self.retry_at_ms,
                });
            }
            self.stream = Some(self.connect()?);
        }
        let tid = self.next_tid;
        self.next_tid = tid.wrapping_add(1);
        let unit = self.unit_id;
        match self.stream.as_mut() {
            Some(stream) => exchange(stream, tid, unit, pdu),
            None => Err(DriverError::Io {
                op: "connect",
                message: "no connection".to_owned(),
            }),
        }
    }

    /// Record a failure; drops the connection unless the device answered.
    fn fail(&mut self, e: DriverError) -> DriverError {
        if !matches!(
            e,
            DriverError::Exception { .. } | DriverError::Plan(_) | DriverError::Backoff { .. }
        ) {
            self.stream = None;
            self.failures = self.failures.saturating_add(1);
            self.retry_at_ms = self
                .last_now_ms
                .saturating_add(backoff_delay_ms(self.poll_ms, self.failures));
        }
        e
    }

    fn read_block(
        &mut self,
        area: DriverArea,
        start: u16,
        count: u16,
    ) -> Result<BlockData, DriverError> {
        let function = read_function(area);
        let pdu = self.transact(ModbusPdu::ReadRequest {
            function,
            start_address: start,
            quantity: count,
        })?;
        let n = usize::from(count);
        match pdu {
            ModbusPdu::ReadRegistersResponse { values, .. } if values.len() == n => {
                Ok(BlockData::Registers(values))
            }
            ModbusPdu::ReadBitsResponse { mut values, .. } if values.len() >= n => {
                values.truncate(n);
                Ok(BlockData::Bits(values))
            }
            _ => Err(DriverError::UnexpectedResponse {
                function: function.as_byte(),
            }),
        }
    }

    fn poll_inner(&mut self, now_ms: u64) -> Result<Vec<PointReading>, DriverError> {
        let mut out = Vec::new();
        for i in 0..self.plan.requests().len() {
            let Some((area, start, count)) = self
                .plan
                .requests()
                .get(i)
                .map(|r| (r.area, r.start, r.count))
            else {
                break;
            };
            let data = self.read_block(area, start, count)?;
            if let Some(req) = self.plan.requests().get(i) {
                out.extend(self.plan.decode(req, &data, now_ms)?);
            }
        }
        Ok(out)
    }

    fn send_write(&mut self, write: &WireWrite) -> Result<(), DriverError> {
        let (pdu, function) = match write {
            WireWrite::Coil { address, value } => (
                ModbusPdu::WriteSingleCoil {
                    address: *address,
                    value: *value,
                },
                FunctionCode::WriteSingleCoil,
            ),
            WireWrite::Register { address, value } => (
                ModbusPdu::WriteSingleRegister {
                    address: *address,
                    value: *value,
                },
                FunctionCode::WriteSingleRegister,
            ),
            WireWrite::Registers { start, values } => (
                ModbusPdu::WriteMultipleRegistersRequest {
                    start_address: *start,
                    values: values.clone(),
                },
                FunctionCode::WriteMultipleRegisters,
            ),
        };
        let echo = pdu.clone();
        let resp = self.transact(pdu)?;
        let confirmed = match (write, &resp) {
            (
                WireWrite::Registers { start, values },
                ModbusPdu::WriteMultipleRegistersResponse {
                    start_address,
                    quantity,
                },
            ) => start == start_address && usize::from(*quantity) == values.len(),
            _ => resp == echo,
        };
        if confirmed {
            Ok(())
        } else {
            Err(DriverError::UnexpectedResponse {
                function: function.as_byte(),
            })
        }
    }
}

impl FieldDriver for ModbusTcpDriver {
    fn id(&self) -> &str {
        &self.id
    }

    fn plan(&self) -> &PollPlan {
        &self.plan
    }

    fn poll(&mut self, now_ms: u64) -> Result<Vec<PointReading>, DriverError> {
        self.last_now_ms = now_ms;
        match self.poll_inner(now_ms) {
            Ok(r) => {
                self.failures = 0;
                Ok(r)
            }
            Err(e) => Err(self.fail(e)),
        }
    }

    fn write(&mut self, command: WriteCommand) -> Result<WriteAck, DriverError> {
        let seq = write_sequence(&self.plan, &command)?;
        for w in &seq {
            if let Err(e) = self.send_write(w) {
                return Err(self.fail(e));
            }
        }
        Ok(WriteAck {
            request_id: command.request_id,
            tag_id: command.tag_id,
            fencing_term: self.plan.fence_register().and(command.fencing_term),
        })
    }
}
