use std::collections::BTreeMap;

use fieldr_modbus::{
    RegisterItem, RegisterType, RegisterValue, WordOrder as WireOrder, coalesce_coils,
    coalesce_holding_registers, decode_registers, encode_registers,
};
use scadar_core::{Quality, TagCatalogConfig, TagDataType, TagId, TagValue, VtqSample};

use super::error::PlanError;
use super::traits::PointReading;
use crate::config::{DriverArea, DriverSpec, PointDataKind, WordOrder};

impl From<WordOrder> for WireOrder {
    fn from(order: WordOrder) -> Self {
        match order {
            WordOrder::Big => Self::BigEndian,
            WordOrder::Little => Self::LittleEndian,
        }
    }
}

impl From<PointDataKind> for RegisterType {
    fn from(kind: PointDataKind) -> Self {
        match kind {
            PointDataKind::U16 => Self::U16,
            PointDataKind::I16 => Self::I16,
            PointDataKind::U32 => Self::U32,
            PointDataKind::I32 => Self::I32,
            PointDataKind::F32 => Self::F32,
        }
    }
}

/// Integer view of a decoded value; `None` for floats and 64-bit types.
fn value_as_i64(value: RegisterValue) -> Option<i64> {
    match value {
        RegisterValue::U16(v) => Some(i64::from(v)),
        RegisterValue::I16(v) => Some(i64::from(v)),
        RegisterValue::U32(v) => Some(i64::from(v)),
        RegisterValue::I32(v) => Some(i64::from(v)),
        _ => None,
    }
}

/// Largest unused gap, in registers or bits, merged into one read request.
pub const MAX_READ_GAP: u32 = 8;

/// One configured point resolved against the catalog.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanPoint {
    /// Catalog tag id.
    pub tag_id: TagId,
    /// Catalog tag name.
    pub tag: String,
    /// Catalog value type.
    pub tag_type: TagDataType,
    /// Data area.
    pub area: DriverArea,
    /// Start address.
    pub address: u16,
    /// Wire data type.
    pub data: PointDataKind,
    /// Multi-register word order.
    pub word_order: WordOrder,
    /// Engineering scale.
    pub scale: f64,
    /// Engineering offset.
    pub offset: f64,
}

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

/// One wire-level write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireWrite {
    /// Single coil (FC05).
    Coil {
        /// Coil address.
        address: u16,
        /// Coil state.
        value: bool,
    },
    /// Single holding register (FC06).
    Register {
        /// Register address.
        address: u16,
        /// Register value.
        value: u16,
    },
    /// Contiguous holding registers (FC16).
    Registers {
        /// First register address.
        start: u16,
        /// Register values.
        values: Vec<u16>,
    },
}

impl PlanPoint {
    /// Registers or bits occupied.
    #[must_use]
    pub const fn width(&self) -> u16 {
        if self.area.is_bit() {
            1
        } else {
            match self.data {
                PointDataKind::U16 | PointDataKind::I16 => 1,
                PointDataKind::U32 | PointDataKind::I32 | PointDataKind::F32 => 2,
            }
        }
    }

    fn identity(&self) -> bool {
        self.scale == 1.0 && self.offset == 0.0
    }

    fn to_value(&self, raw: RegisterValue) -> Result<TagValue, PlanError> {
        let err = || PlanError::ValueType(self.tag_id);
        match self.tag_type {
            TagDataType::Float => Ok(TagValue::Float(raw.to_f64() * self.scale + self.offset)),
            TagDataType::Int => value_as_i64(raw).map(TagValue::Int).ok_or_else(err),
            TagDataType::Bool => value_as_i64(raw)
                .map(|v| TagValue::Bool(v != 0))
                .ok_or_else(err),
        }
    }

    /// Wire value for an integer; `None` when out of range or the wire type is `F32`.
    fn int_register(&self, v: i64) -> Option<RegisterValue> {
        match self.data {
            PointDataKind::U16 => u16::try_from(v).ok().map(RegisterValue::U16),
            PointDataKind::I16 => i16::try_from(v).ok().map(RegisterValue::I16),
            PointDataKind::U32 => u32::try_from(v).ok().map(RegisterValue::U32),
            PointDataKind::I32 => i32::try_from(v).ok().map(RegisterValue::I32),
            PointDataKind::F32 => None,
        }
    }

    /// Wire value for an engineering float; integer wire types round half away from zero.
    fn float_register(&self, eng: f64) -> Option<RegisterValue> {
        let raw = self.raw_from_eng(eng);
        let ty = RegisterType::from(self.data);
        let raw = if ty == RegisterType::F32 {
            raw
        } else {
            raw.round()
        };
        RegisterValue::from_f64(ty, raw).ok()
    }

    fn raw_from_eng(&self, v: f64) -> f64 {
        (v - self.offset) / self.scale
    }

    /// Encode an engineering value as the wire write for this point.
    ///
    /// # Errors
    ///
    /// [`PlanError`] for read-only areas, mismatched value types, or out-of-range values.
    pub fn encode_write(&self, value: &TagValue) -> Result<WireWrite, PlanError> {
        let id = self.tag_id;
        let int = match (self.tag_type, value) {
            (TagDataType::Bool, TagValue::Bool(b)) => Some(i64::from(*b)),
            (TagDataType::Int, TagValue::Int(i)) => Some(*i),
            (TagDataType::Float, TagValue::Float(_)) => None,
            _ => return Err(PlanError::ValueType(id)),
        };
        match self.area {
            DriverArea::Input | DriverArea::Discrete => Err(PlanError::NotWritable(id)),
            DriverArea::Coil => {
                let bit = match (int, value) {
                    (Some(i), _) => i,
                    (None, TagValue::Float(f)) => {
                        match RegisterValue::from_f64(
                            RegisterType::U16,
                            self.raw_from_eng(*f).round(),
                        ) {
                            Ok(RegisterValue::U16(b)) => i64::from(b),
                            _ => return Err(PlanError::ValueRange(id)),
                        }
                    }
                    _ => return Err(PlanError::ValueType(id)),
                };
                match bit {
                    0 | 1 => Ok(WireWrite::Coil {
                        address: self.address,
                        value: bit == 1,
                    }),
                    _ => Err(PlanError::ValueRange(id)),
                }
            }
            DriverArea::Holding => {
                let register = match (int, value) {
                    (Some(i), _) => self.int_register(i),
                    (None, TagValue::Float(f)) => self.float_register(*f),
                    _ => return Err(PlanError::ValueType(id)),
                }
                .ok_or(PlanError::ValueRange(id))?;
                let words = encode_registers(register, self.word_order.into());
                let single = match words.as_slice() {
                    &[value] => Some(value),
                    _ => None,
                };
                Ok(match single {
                    Some(value) => WireWrite::Register {
                        address: self.address,
                        value,
                    },
                    None => WireWrite::Registers {
                        start: self.address,
                        values: words,
                    },
                })
            }
        }
    }
}

/// Coalesced read plan and point map for one driver.
#[derive(Debug, Clone, PartialEq)]
pub struct PollPlan {
    points: Vec<PlanPoint>,
    requests: Vec<ReadRequest>,
    by_tag: BTreeMap<TagId, usize>,
    fence_register: Option<u16>,
}

fn resolve(
    spec: &crate::config::PointSpec,
    catalog: &TagCatalogConfig,
) -> Result<PlanPoint, PlanError> {
    let def = catalog
        .find_by_name(&spec.tag)
        .ok_or_else(|| PlanError::UnknownTag {
            tag: spec.tag.clone(),
        })?;
    let refuse = |reason| PlanError::Unsupported {
        tag: spec.tag.clone(),
        reason,
    };
    let point = PlanPoint {
        tag_id: TagId(def.id),
        tag: spec.tag.clone(),
        tag_type: def.data_type,
        area: spec.area,
        address: spec.address,
        data: spec.data,
        word_order: spec.word_order,
        scale: spec.scale,
        offset: spec.offset,
    };
    if !point.scale.is_finite() || point.scale == 0.0 || !point.offset.is_finite() {
        return Err(refuse("scale must be finite and non-zero, offset finite"));
    }
    if point.area.is_bit() && point.data != PointDataKind::U16 {
        return Err(refuse("coil and discrete points use u16"));
    }
    if point.tag_type != TagDataType::Float {
        if point.data == PointDataKind::F32 {
            return Err(refuse("f32 needs a float tag"));
        }
        if !point.identity() {
            return Err(refuse("int and bool tags need scale 1 and offset 0"));
        }
    }
    let end = u32::from(point.address) + u32::from(point.width());
    if end > 65_536 {
        return Err(PlanError::AddressOverflow {
            address: point.address,
            width: u32::from(point.width()),
        });
    }
    Ok(point)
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
    #[cfg(feature = "opcua")]
    pub(crate) fn tags_only(tags: &[(TagId, String, TagDataType)]) -> Self {
        let points: Vec<PlanPoint> = tags
            .iter()
            .map(|(tag_id, tag, tag_type)| PlanPoint {
                tag_id: *tag_id,
                tag: tag.clone(),
                tag_type: *tag_type,
                area: DriverArea::Input,
                address: 0,
                data: PointDataKind::U16,
                word_order: WordOrder::Big,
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
