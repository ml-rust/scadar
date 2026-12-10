//! A configured Modbus point resolved against the tag catalog, and its wire-level encoding.

use fieldr_modbus::{RegisterType, RegisterValue, WordOrder as WireOrder, encode_registers};
use scadar_core::{TagCatalogConfig, TagDataType, TagId, TagValue};

use super::error::PlanError;
use crate::spec::{DriverArea, PointDataKind, PointSpec, WordOrder};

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

    pub(super) fn identity(&self) -> bool {
        self.scale == 1.0 && self.offset == 0.0
    }

    pub(super) fn to_value(&self, raw: RegisterValue) -> Result<TagValue, PlanError> {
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

pub(super) fn resolve(
    spec: &PointSpec,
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
