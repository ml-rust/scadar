//! The subset of the Sparkplug B `Payload` message (`sparkplug_b.proto`, proto2) that the
//! edge node sends and reads. Field numbers match the official schema; every scalar is
//! `optional`, so a zero such as `seq: 0` is still written, as proto2 requires.

/// Sparkplug data type `Int64`, used by `int` catalog tags.
pub(in crate::host) const DATATYPE_INT64: u32 = 4;
/// Sparkplug data type `UInt64`, used by `bdSeq`.
pub(in crate::host) const DATATYPE_UINT64: u32 = 8;
/// Sparkplug data type `Double`, used by `float` catalog tags.
pub(in crate::host) const DATATYPE_DOUBLE: u32 = 10;
/// Sparkplug data type `Boolean`, used by `bool` catalog tags and node controls.
pub(in crate::host) const DATATYPE_BOOLEAN: u32 = 11;

/// One Sparkplug B message body.
#[derive(Clone, PartialEq, prost::Message)]
pub(in crate::host) struct Payload {
    /// Time the message was built, Unix milliseconds.
    #[prost(uint64, optional, tag = "1")]
    pub(in crate::host) timestamp: Option<u64>,
    /// Metrics carried.
    #[prost(message, repeated, tag = "2")]
    pub(in crate::host) metrics: Vec<Metric>,
    /// Message sequence number, 0 to 255.
    #[prost(uint64, optional, tag = "3")]
    pub(in crate::host) seq: Option<u64>,
}

/// One metric of a payload.
#[derive(Clone, PartialEq, prost::Message)]
pub(in crate::host) struct Metric {
    /// Metric name; sent in births, left out of data messages in favour of the alias.
    #[prost(string, optional, tag = "1")]
    pub(in crate::host) name: Option<String>,
    /// Numeric alias declared in the birth certificate.
    #[prost(uint64, optional, tag = "2")]
    pub(in crate::host) alias: Option<u64>,
    /// Sample time, Unix milliseconds.
    #[prost(uint64, optional, tag = "3")]
    pub(in crate::host) timestamp: Option<u64>,
    /// Sparkplug data type code.
    #[prost(uint32, optional, tag = "4")]
    pub(in crate::host) datatype: Option<u32>,
    /// True when the metric has no usable value.
    #[prost(bool, optional, tag = "7")]
    pub(in crate::host) is_null: Option<bool>,
    /// Value, absent when `is_null`.
    #[prost(oneof = "Value", tags = "10, 11, 12, 13, 14, 15")]
    pub(in crate::host) value: Option<Value>,
}

/// Metric value; integer types are carried unsigned, signed ones as two's complement.
#[derive(Clone, PartialEq, prost::Oneof)]
pub(in crate::host) enum Value {
    /// 8, 16, and 32-bit integers.
    #[prost(uint32, tag = "10")]
    Int(u32),
    /// 64-bit integers.
    #[prost(uint64, tag = "11")]
    Long(u64),
    /// 32-bit float.
    #[prost(float, tag = "12")]
    Float(f32),
    /// 64-bit float.
    #[prost(double, tag = "13")]
    Double(f64),
    /// Boolean.
    #[prost(bool, tag = "14")]
    Boolean(bool),
    /// String.
    #[prost(string, tag = "15")]
    String(String),
}
