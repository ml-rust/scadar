//! Browser-first SCADA HMI contract: SVG binding validator against `scadar-core`
//! tag catalogs and 13-byte binary WebSocket delta codec.

mod delta;
mod error;
mod fanout;
mod mimic;
mod svg;

pub use delta::{BINARY_DELTA_LEN, BinaryDelta, decode_batch, encode_batch};
pub use error::{HmiError, HmiResult};
pub use fanout::{
    ClientId, ClientStats, Delivery, DeltaFanout, Frame, MAX_TICK_MS, MIN_TICK_MS, TickReport,
};
pub use mimic::{MimicPipe, MimicPlacement, build_sprite_sheet, compose_isa101_mimic};
pub use svg::{
    ALLOWED_BIND_MODES, SvgElementBinding, SvgValidationReport, extract_svg_bindings,
    validate_svg_bindings,
};
