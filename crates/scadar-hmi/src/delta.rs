use scadar_core::{Quality, TagId, VtqSample};
use serde::{Deserialize, Serialize};

use crate::error::{HmiError, HmiResult};

/// Fixed wire size in bytes of a single binary WebSocket delta (`u32 + f64 + u8`).
pub const BINARY_DELTA_LEN: usize = 13;

/// Fixed 13-byte little-endian WebSocket telemetry delta (`tag_u32 + val_f64 + quality_u8`).
///
/// Layout:
/// - Bytes `0..4`: `tag_id` (`u32`, little-endian)
/// - Bytes `4..12`: `value` (`f64`, IEEE-754 little-endian)
/// - Byte `12`: `quality` (`u8`, [`Quality::to_u8`])
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BinaryDelta {
    /// Numeric tag identifier (`u32`).
    pub tag_id: u32,
    /// Numeric process value (`f64`).
    pub value: f64,
    /// Sample quality code (`u8`).
    pub quality: Quality,
}

impl BinaryDelta {
    /// Construct a new [`BinaryDelta`].
    #[must_use]
    pub const fn new(tag_id: u32, value: f64, quality: Quality) -> Self {
        Self {
            tag_id,
            value,
            quality,
        }
    }

    /// Convert a [`VtqSample`] into a [`BinaryDelta`], rejecting non-finite floats.
    pub fn from_vtq(sample: &VtqSample) -> HmiResult<Self> {
        let value = sample.value.as_f64();
        if !value.is_finite() {
            return Err(HmiError::NonFiniteDeltaValue {
                tag_id: sample.tag_id.0,
            });
        }
        Ok(Self {
            tag_id: sample.tag_id.0,
            value,
            quality: sample.quality,
        })
    }

    /// Return the strongly typed [`TagId`].
    #[must_use]
    pub const fn tag_id(&self) -> TagId {
        TagId(self.tag_id)
    }

    /// Encode this delta into its canonical 13-byte little-endian wire frame.
    #[must_use]
    pub fn encode(&self) -> [u8; BINARY_DELTA_LEN] {
        let mut buf = [0u8; BINARY_DELTA_LEN];
        buf[0..4].copy_from_slice(&self.tag_id.to_le_bytes());
        buf[4..12].copy_from_slice(&self.value.to_le_bytes());
        buf[12] = self.quality.to_u8();
        buf
    }

    /// Decode a 13-byte little-endian wire frame into a [`BinaryDelta`].
    pub fn decode(bytes: &[u8]) -> HmiResult<Self> {
        if bytes.len() != BINARY_DELTA_LEN {
            return Err(HmiError::InvalidDeltaLength {
                expected: BINARY_DELTA_LEN,
                found: bytes.len(),
            });
        }
        let tag_id = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let value = f64::from_le_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        if !value.is_finite() {
            return Err(HmiError::NonFiniteDeltaValue { tag_id });
        }
        let quality = Quality::from_u8(bytes[12])?;
        Ok(Self {
            tag_id,
            value,
            quality,
        })
    }
}

/// Encode a slice of deltas into a contiguous binary WebSocket frame.
#[must_use]
pub fn encode_batch(deltas: &[BinaryDelta]) -> Vec<u8> {
    let mut out = Vec::with_capacity(deltas.len() * BINARY_DELTA_LEN);
    for delta in deltas {
        out.extend_from_slice(&delta.encode());
    }
    out
}

/// Decode a contiguous binary WebSocket frame into a `Vec<BinaryDelta>`.
pub fn decode_batch(bytes: &[u8]) -> HmiResult<Vec<BinaryDelta>> {
    let (chunks, remainder) = bytes.as_chunks::<BINARY_DELTA_LEN>();
    if !remainder.is_empty() {
        return Err(HmiError::InvalidDeltaLength {
            expected: BINARY_DELTA_LEN,
            found: bytes.len(),
        });
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        out.push(BinaryDelta::decode(chunk)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_delta_13_byte_roundtrip_single_and_batch() -> HmiResult<()> {
        let d1 = BinaryDelta::new(101, 42.75, Quality::Good);
        let d2 = BinaryDelta::new(202, -0.125, Quality::Substituted);

        let wire = d1.encode();
        assert_eq!(wire.len(), 13);
        assert_eq!(BinaryDelta::decode(&wire)?, d1);

        let batch = encode_batch(&[d1, d2]);
        assert_eq!(batch.len(), 26);
        assert_eq!(decode_batch(&batch)?, vec![d1, d2]);
        Ok(())
    }

    #[test]
    fn binary_delta_rejects_bad_length_quality_and_nan() {
        assert!(matches!(
            BinaryDelta::decode(&[0u8; 12]),
            Err(HmiError::InvalidDeltaLength {
                expected: 13,
                found: 12
            })
        ));

        let mut bad_q = BinaryDelta::new(1, 1.0, Quality::Good).encode();
        bad_q[12] = 99;
        assert!(matches!(
            BinaryDelta::decode(&bad_q),
            Err(HmiError::Core(_))
        ));

        let nan_wire = BinaryDelta::new(7, f64::NAN, Quality::BadCommFailure).encode();
        assert!(matches!(
            BinaryDelta::decode(&nan_wire),
            Err(HmiError::NonFiniteDeltaValue { tag_id: 7 })
        ));
    }
}
