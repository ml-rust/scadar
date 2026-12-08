//! Browser-first SCADA HMI contract: SVG binding validator against `scadar-core`
//! tag catalogs and 13-byte binary WebSocket delta codec.

mod delta;
mod error;
mod svg;

pub use delta::{BINARY_DELTA_LEN, BinaryDelta, decode_batch, encode_batch};
pub use error::{HmiError, HmiResult};
pub use svg::{
    ALLOWED_BIND_MODES, SvgElementBinding, SvgValidationReport, extract_svg_bindings,
    validate_svg_bindings,
};
