//! Client side of `scadar-sim`: its plain-text control port and direct Modbus TCP access.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use fieldr_modbus::{FunctionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusTcpFrame};

use crate::sim::MAX_CONTROL_LINE;

/// Socket timeout of every simulator exchange.
const SIM_TIMEOUT: Duration = Duration::from_secs(3);

/// Outcome of a Modbus write the PLC answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteOutcome {
    /// The PLC stored the values.
    Accepted,
    /// The PLC answered with this exception code.
    Exception(u8),
}

/// Addresses of one running simulator.
#[derive(Debug, Clone, Copy)]
pub(super) struct SimLink {
    /// Modbus TCP address.
    pub(super) modbus: SocketAddr,
    /// Control-port address.
    pub(super) control: SocketAddr,
}

fn connect(addr: SocketAddr) -> Result<TcpStream, String> {
    let stream = TcpStream::connect_timeout(&addr, SIM_TIMEOUT)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(SIM_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(SIM_TIMEOUT)))
        .map_err(|e| format!("socket timeout {addr}: {e}"))?;
    Ok(stream)
}

impl SimLink {
    /// Send one control command and return its reply line; an `ERR` reply is an error.
    pub(super) fn command(&self, line: &str) -> Result<String, String> {
        let mut stream = connect(self.control)?;
        stream
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|e| format!("control write '{line}': {e}"))?;
        let limit = u64::try_from(MAX_CONTROL_LINE.saturating_mul(16)).unwrap_or(u64::MAX);
        let mut reply = String::new();
        BufReader::new(stream.take(limit))
            .read_line(&mut reply)
            .map_err(|e| format!("control read '{line}': {e}"))?;
        let reply = reply.trim().to_owned();
        if reply.is_empty() || reply.starts_with("ERR") {
            return Err(format!("simulator refused '{line}': '{reply}'"));
        }
        Ok(reply)
    }

    /// Force holding register `address` to `value`.
    pub(super) fn step(&self, address: u16, value: u16) -> Result<(), String> {
        self.command(&format!("step hr:{address} {value}"))
            .map(|_| ())
    }

    /// Counters from `stats` as key/value pairs.
    pub(super) fn stats(&self) -> Result<BTreeMap<String, String>, String> {
        let line = self.command("stats")?;
        Ok(line
            .split_whitespace()
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect())
    }

    /// One numeric counter from `stats`.
    pub(super) fn stat(&self, key: &str) -> Result<u64, String> {
        let stats = self.stats()?;
        stats
            .get(key)
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| format!("stats has no numeric '{key}': {stats:?}"))
    }

    fn exchange(&self, pdu: ModbusPdu) -> Result<ModbusPdu, String> {
        let mut stream = connect(self.modbus)?;
        let tx_id = 0x0FA7;
        let wire = ModbusTcpFrame::new(tx_id, 1, pdu)
            .encode_request()
            .map_err(|e| format!("encode request: {e}"))?;
        stream
            .write_all(&wire)
            .map_err(|e| format!("modbus write: {e}"))?;
        let mut mbap = [0_u8; MBAP_HEADER_LEN - 1];
        stream
            .read_exact(&mut mbap)
            .map_err(|e| format!("modbus header: {e}"))?;
        let [_, _, _, _, hi, lo] = mbap;
        let length = usize::from(u16::from_be_bytes([hi, lo]));
        if !(2..=260).contains(&length) {
            return Err(format!("modbus length {length} out of range"));
        }
        let mut frame = mbap.to_vec();
        let mut tail = vec![0_u8; length];
        stream
            .read_exact(&mut tail)
            .map_err(|e| format!("modbus body: {e}"))?;
        frame.extend_from_slice(&tail);
        let resp =
            ModbusTcpFrame::decode_response(&frame).map_err(|e| format!("modbus decode: {e}"))?;
        if resp.transaction_id != tx_id {
            return Err("modbus transaction id mismatch".to_owned());
        }
        Ok(resp.pdu)
    }

    /// Read `quantity` holding registers from `start` (FC03).
    pub(super) fn read_holding(&self, start: u16, quantity: u16) -> Result<Vec<u16>, String> {
        match self.exchange(ModbusPdu::ReadRequest {
            function: FunctionCode::ReadHoldingRegisters,
            start_address: start,
            quantity,
        })? {
            ModbusPdu::ReadRegistersResponse { values, .. }
                if values.len() == usize::from(quantity) =>
            {
                Ok(values)
            }
            other => Err(format!(
                "FC03 {start}+{quantity}: unexpected reply {other:?}"
            )),
        }
    }

    /// Write holding registers from `start` (FC16).
    pub(super) fn write_holding(&self, start: u16, values: &[u16]) -> Result<WriteOutcome, String> {
        match self.exchange(ModbusPdu::WriteMultipleRegistersRequest {
            start_address: start,
            values: values.to_vec(),
        })? {
            ModbusPdu::WriteMultipleRegistersResponse { .. } => Ok(WriteOutcome::Accepted),
            ModbusPdu::Exception { code, .. } => Ok(WriteOutcome::Exception(code.as_byte())),
            other => Err(format!("FC16 {start}: unexpected reply {other:?}")),
        }
    }
}

/// A `u64` fencing term as four registers, most significant word first.
pub(super) fn term_words(term: u64) -> [u16; 4] {
    let word = |shift: u32| u16::try_from((term >> shift) & 0xFFFF).unwrap_or(u16::MAX);
    [word(48), word(32), word(16), word(0)]
}
