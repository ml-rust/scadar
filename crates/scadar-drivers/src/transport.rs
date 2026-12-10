use std::io::{Read, Write};

use fieldr_modbus::{MBAP_HEADER_LEN, ModbusPdu, ModbusTcpFrame};

use super::error::DriverError;

/// Smallest and largest MBAP length field: unit id plus a 1..=253 byte PDU.
const MBAP_LENGTH: std::ops::RangeInclusive<u16> = 2..=254;

fn codec(e: &impl std::fmt::Display) -> DriverError {
    DriverError::Codec(e.to_string())
}

/// Send one request and read its response, validating transaction id, unit id, and function.
///
/// Exception responses become [`DriverError::Exception`].
pub(super) fn exchange<S: Read + Write>(
    stream: &mut S,
    transaction_id: u16,
    unit_id: u8,
    pdu: ModbusPdu,
) -> Result<ModbusPdu, DriverError> {
    let function = pdu.function_byte();
    let wire = ModbusTcpFrame::new(transaction_id, unit_id, pdu)
        .encode_request()
        .map_err(|e| codec(&e))?;
    stream
        .write_all(&wire)
        .map_err(|e| DriverError::io("write", &e))?;

    let mut head = [0u8; MBAP_HEADER_LEN - 1];
    stream
        .read_exact(&mut head)
        .map_err(|e| DriverError::io("read header", &e))?;
    let [_, _, _, _, l0, l1] = head;
    let length = u16::from_be_bytes([l0, l1]);
    if !MBAP_LENGTH.contains(&length) {
        return Err(DriverError::FrameLength(length));
    }
    let mut tail = vec![0u8; usize::from(length)];
    stream
        .read_exact(&mut tail)
        .map_err(|e| DriverError::io("read body", &e))?;
    let mut frame = Vec::with_capacity(head.len() + tail.len());
    frame.extend_from_slice(&head);
    frame.extend_from_slice(&tail);

    let resp = ModbusTcpFrame::decode_response(&frame).map_err(|e| codec(&e))?;
    if resp.transaction_id != transaction_id {
        return Err(DriverError::TransactionMismatch {
            expected: transaction_id,
            actual: resp.transaction_id,
        });
    }
    if resp.unit_id != unit_id {
        return Err(DriverError::UnitMismatch {
            expected: unit_id,
            actual: resp.unit_id,
        });
    }
    if let ModbusPdu::Exception { function: f, code } = resp.pdu {
        return Err(DriverError::Exception {
            function: f,
            code: code.as_byte(),
        });
    }
    if resp.pdu.function_byte() != function {
        return Err(DriverError::UnexpectedResponse { function });
    }
    Ok(resp.pdu)
}
