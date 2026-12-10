use std::collections::BTreeMap;

use fieldr_modbus::{
    RegisterItem, RegisterValue, WordOrder as WireOrder, coalesce_coils,
    coalesce_holding_registers, decode_registers, encode_registers,
};
use scadar_core::{Quality, TagCatalogConfig, TagDataType, TagId, TagValue, VtqSample};

use super::error::PlanError;
use super::plan_point::resolve;
pub use super::plan_point::{PlanPoint, WireWrite};
use super::traits::PointReading;
use crate::spec::{DriverArea, DriverSpec};

/// Largest unused gap, in registers or bits, merged into one read request.
pub const MAX_READ_GAP: u32 = 8;

/// One coalesced read request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRequest {
    /// Data area.
    pub area: DriverArea,
    /// First address read.
    pub start: u16,
    /// Registers or bits read.
    pub count: u16,
    /// Indices into [`PollPlan::points`] covered, by address.
    pub points: Vec<usize>,
}

/// Response payload for one [`ReadRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockData {
    /// Register words.
    Registers(Vec<u16>),
    /// Coil or discrete bits.
    Bits(Vec<bool>),
}

/// Coalesced read plan and point map for one driver.
#[derive(Debug, Clone, PartialEq)]
pub struct PollPlan {
    points: Vec<PlanPoint>,
    requests: Vec<ReadRequest>,
    by_tag: BTreeMap<TagId, usize>,
    fence_register: Option<u16>,
}

impl PollPlan {
    /// Resolve points against the catalog and coalesce reads per area.
    ///
    /// Requests hold at most 125 registers or 2000 bits; gaps up to [`MAX_READ_GAP`] merge.
    ///
    /// # Errors
    ///
    /// [`PlanError`] for unknown tags, unsupported bindings, or address overflow.
    pub fn build(spec: &DriverSpec, catalog: &TagCatalogConfig) -> Result<Self, PlanError> {
        let points = spec
            .points
            .iter()
            .map(|p| resolve(p, catalog))
            .collect::<Result<Vec<_>, _>>()?;
        let mut by_area: BTreeMap<DriverArea, Vec<usize>> = BTreeMap::new();
        let mut by_tag = BTreeMap::new();
        for (i, p) in points.iter().enumerate() {
            by_area.entry(p.area).or_default().push(i);
            by_tag.entry(p.tag_id).or_insert(i);
        }
        let mut requests = Vec::new();
        for (area, idx) in by_area {
            let items: Vec<RegisterItem> = idx
                .iter()
                .filter_map(|&i| points.get(i))
                .map(|p| RegisterItem::new(u32::from(p.address), p.width()))
                .collect();
            let blocks = if area.is_bit() {
                coalesce_coils(&items, MAX_READ_GAP)
            } else {
                coalesce_holding_registers(&items, MAX_READ_GAP)
            }
            .map_err(|e| PlanError::Coalesce(e.to_string()))?;
            for b in blocks {
                let start = u16::try_from(b.start()).map_err(|_| PlanError::AddressOverflow {
                    address: u16::MAX,
                    width: u32::from(b.count()),
                })?;
                let end = b.start() + u32::from(b.count());
                let mut covered: Vec<usize> = idx
                    .iter()
                    .copied()
                    .filter(|&i| {
                        points.get(i).is_some_and(|p| {
                            u32::from(p.address) >= b.start() && u32::from(p.address) < end
                        })
                    })
                    .collect();
                covered.sort_by_key(|&i| points.get(i).map(|p| p.address));
                requests.push(ReadRequest {
                    area,
                    start,
                    count: b.count(),
                    points: covered,
                });
            }
        }
        Ok(Self {
            points,
            requests,
            by_tag,
            fence_register: spec.fence_register,
        })
    }

    /// Plan without Modbus reads for a subscription driver: one read-only placeholder point per
    /// tag, used only for comm-loss readings and tag lookup.
    #[cfg(any(feature = "opcua", feature = "iec104"))]
    pub(crate) fn tags_only(tags: &[(TagId, String, TagDataType)]) -> Self {
        let points: Vec<PlanPoint> = tags
            .iter()
            .map(|(tag_id, tag, tag_type)| PlanPoint {
                tag_id: *tag_id,
                tag: tag.clone(),
                tag_type: *tag_type,
                area: DriverArea::Input,
                address: 0,
                data: crate::spec::PointDataKind::U16,
                word_order: crate::spec::WordOrder::Big,
                scale: 1.0,
                offset: 0.0,
            })
            .collect();
        let mut by_tag = BTreeMap::new();
        for (i, p) in points.iter().enumerate() {
            by_tag.entry(p.tag_id).or_insert(i);
        }
        Self {
            points,
            requests: Vec::new(),
            by_tag,
            fence_register: None,
        }
    }

    /// Resolved points in config order.
    #[must_use]
    pub fn points(&self) -> &[PlanPoint] {
        &self.points
    }

    /// Coalesced read requests, by area then address.
    #[must_use]
    pub fn requests(&self) -> &[ReadRequest] {
        &self.requests
    }

    /// Point bound to `tag_id`, if any.
    #[must_use]
    pub fn point(&self, tag_id: TagId) -> Option<&PlanPoint> {
        self.by_tag.get(&tag_id).and_then(|&i| self.points.get(i))
    }

    /// Configured fencing register.
    #[must_use]
    pub const fn fence_register(&self) -> Option<u16> {
        self.fence_register
    }

    /// FC16 write of a `u64` fencing term over four registers, most significant word first.
    ///
    /// # Errors
    ///
    /// [`PlanError::AddressOverflow`] when the four registers pass 65535.
    pub fn fence_write(&self, term: u64) -> Result<Option<WireWrite>, PlanError> {
        let Some(start) = self.fence_register else {
            return Ok(None);
        };
        if start.checked_add(3).is_none() {
            return Err(PlanError::AddressOverflow {
                address: start,
                width: 4,
            });
        }
        Ok(Some(WireWrite::Registers {
            start,
            values: encode_registers(RegisterValue::U64(term), WireOrder::BigEndian),
        }))
    }

    /// Decode one response block into Good readings stamped `now_ms`.
    ///
    /// # Errors
    ///
    /// [`PlanError`] when the block is short or values do not convert.
    pub fn decode(
        &self,
        request: &ReadRequest,
        data: &BlockData,
        now_ms: u64,
    ) -> Result<Vec<PointReading>, PlanError> {
        let ts = i64::try_from(now_ms).map_err(|_| PlanError::Timestamp(now_ms))?;
        let expected = usize::from(request.count);
        let actual = match data {
            BlockData::Registers(w) if !request.area.is_bit() => w.len(),
            BlockData::Bits(b) if request.area.is_bit() => b.len(),
            _ => 0,
        };
        if actual < expected {
            return Err(PlanError::ShortBlock {
                start: request.start,
                expected,
                actual,
            });
        }
        let mut out = Vec::with_capacity(request.points.len());
        for p in request.points.iter().filter_map(|&i| self.points.get(i)) {
            let at = usize::from(p.address.saturating_sub(request.start));
            let short = PlanError::ShortBlock {
                start: request.start,
                expected,
                actual,
            };
            let raw = match data {
                BlockData::Bits(bits) => RegisterValue::U16(u16::from(*bits.get(at).ok_or(short)?)),
                BlockData::Registers(words) => {
                    let slice = words.get(at..at + usize::from(p.width())).ok_or(short)?;
                    decode_registers(slice, p.data.into(), p.word_order.into())
                        .map_err(|_| PlanError::ValueType(p.tag_id))?
                }
            };
            let value = p.to_value(raw)?;
            out.push(PointReading {
                tag_id: p.tag_id,
                vtq: VtqSample::new(p.tag_id, value, ts, Quality::Good),
            });
        }
        Ok(out)
    }

    /// BadCommFailure readings for every point, holding the last known value or a typed zero.
    ///
    /// # Errors
    ///
    /// [`PlanError::Timestamp`] when `now_ms` exceeds `i64::MAX`.
    pub fn bad_readings(
        &self,
        now_ms: u64,
        last: &BTreeMap<TagId, TagValue>,
    ) -> Result<Vec<PointReading>, PlanError> {
        let ts = i64::try_from(now_ms).map_err(|_| PlanError::Timestamp(now_ms))?;
        Ok(self
            .points
            .iter()
            .map(|p| {
                let value = last.get(&p.tag_id).cloned().unwrap_or(match p.tag_type {
                    TagDataType::Float => TagValue::Float(0.0),
                    TagDataType::Int => TagValue::Int(0),
                    TagDataType::Bool => TagValue::Bool(false),
                });
                PointReading {
                    tag_id: p.tag_id,
                    vtq: VtqSample::new(p.tag_id, value, ts, Quality::BadCommFailure),
                }
            })
            .collect())
    }
}
