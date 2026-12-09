//! Modbus TCP FC03 loop check (`FAT-01`).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use fieldr_modbus::{FunctionCode, MBAP_HEADER_LEN, ModbusPdu, ModbusTcpFrame};
use scadar_core::{Cvt, Quality, TagId, TagValue, VtqSample};

const MODBUS_TIMEOUT: Duration = Duration::from_secs(2);
const MODBUS_START_ADDRESS: u16 = 0;
const MODBUS_QUANTITY: u16 = 4;

/// Read holding registers from the PLC and load them into a CVT.
pub(super) fn run_fat_01_modbus_fc03(
    plc_addr: &str,
    unit_id: u8,
    now_ms: i64,
) -> Result<String, String> {
    let addrs: Vec<_> = plc_addr
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve PLC address '{plc_addr}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "PLC address '{plc_addr}' resolved to zero endpoints"
        ));
    }

    let mut stream: Option<TcpStream> = None;
    let mut last_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, MODBUS_TIMEOUT) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(e) => {
                last_err = format!("{addr}: {e}");
            }
        }
    }

    let Some(mut stream) = stream else {
        return Err(format!(
            "Modbus TCP connect to '{plc_addr}' failed: {last_err}"
        ));
    };

    stream
        .set_read_timeout(Some(MODBUS_TIMEOUT))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(MODBUS_TIMEOUT))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let tx_id = 1_u16;
    let req = ModbusTcpFrame::new(
        tx_id,
        unit_id,
        ModbusPdu::ReadRequest {
            function: FunctionCode::ReadHoldingRegisters,
            start_address: MODBUS_START_ADDRESS,
            quantity: MODBUS_QUANTITY,
        },
    );
    let wire = req
        .encode_request()
        .map_err(|e| format!("failed to encode Modbus FC03 request: {e}"))?;
    stream
        .write_all(&wire)
        .map_err(|e| format!("failed to write Modbus FC03 request: {e}"))?;

    let mut mbap = [0_u8; MBAP_HEADER_LEN - 1];
    stream
        .read_exact(&mut mbap)
        .map_err(|e| format!("failed to read Modbus MBAP header: {e}"))?;
    let (Some(&hi), Some(&lo)) = (mbap.get(4), mbap.get(5)) else {
        return Err("short Modbus MBAP header".to_owned());
    };
    let length = usize::from(u16::from_be_bytes([hi, lo]));
    if !(2..=260).contains(&length) {
        return Err(format!("invalid Modbus response length {length}"));
    }

    let header_len = mbap.len();
    let mut resp_bytes = Vec::with_capacity(header_len + length);
    resp_bytes.extend_from_slice(&mbap);
    resp_bytes.resize(header_len + length, 0);
    let tail = resp_bytes
        .get_mut(header_len..)
        .ok_or_else(|| "invalid Modbus response buffer slice".to_owned())?;
    stream
        .read_exact(tail)
        .map_err(|e| format!("failed to read Modbus response payload: {e}"))?;

    let resp = ModbusTcpFrame::decode_response(&resp_bytes)
        .map_err(|e| format!("failed to decode Modbus FC03 response: {e}"))?;
    if resp.transaction_id != tx_id {
        return Err(format!(
            "Modbus transaction_id mismatch: expected {tx_id}, got {}",
            resp.transaction_id
        ));
    }
    if resp.unit_id != unit_id {
        return Err(format!(
            "Modbus unit_id mismatch: expected {unit_id}, got {}",
            resp.unit_id
        ));
    }

    let values = match resp.pdu {
        ModbusPdu::ReadRegistersResponse { values, .. } => values,
        ModbusPdu::Exception { function, code } => {
            return Err(format!(
                "Modbus exception on FC03 (function=0x{function:02x}, code={code:?})"
            ));
        }
        other => {
            return Err(format!("unexpected Modbus PDU: {other:?}"));
        }
    };

    if values.len() != usize::from(MODBUS_QUANTITY) {
        return Err(format!(
            "expected {} holding registers, received {}",
            MODBUS_QUANTITY,
            values.len()
        ));
    }

    let mut cvt = Cvt::new();
    for (idx, &raw) in values.iter().enumerate() {
        let tag_num = u32::try_from(idx + 1).map_err(|e| format!("tag id overflow: {e}"))?;
        let sample = VtqSample::new(
            TagId(tag_num),
            TagValue::Int(i64::from(raw)),
            now_ms,
            Quality::Good,
        );
        cvt.update(sample)
            .map_err(|e| format!("failed to update CVT tag {tag_num}: {e}"))?;
    }

    Ok(format!(
        "FC03 read {} holding registers from '{plc_addr}' (unit_id={unit_id}): {values:?}",
        values.len()
    ))
}
