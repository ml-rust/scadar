use scadar_core::TagCatalogConfig;
use serde::{Deserialize, Serialize};

use crate::error::{HmiError, HmiResult};

/// Supported SVG `data-bind` visual binding modes.
pub const ALLOWED_BIND_MODES: &[&str] = &[
    "text",
    "fill",
    "stroke",
    "visibility",
    "rotate",
    "bar-height",
    "bar-width",
    "state-class",
];

/// Parsed `data-tag` / `data-bind` / `data-faceplate` attributes from a single SVG element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvgElementBinding {
    /// Symbolic tag name from `data-tag`.
    pub tag_name: String,
    /// Optional visual binding mode from `data-bind`.
    pub bind_mode: Option<String>,
    /// Optional faceplate identifier from `data-faceplate`.
    pub faceplate: Option<String>,
}

/// Result summary from validating an SVG schematic against a [`TagCatalogConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SvgValidationReport {
    /// All validated element bindings extracted from the SVG document.
    pub bindings: Vec<SvgElementBinding>,
}

/// Extract all `data-tag`, `data-bind`, and `data-faceplate` bindings from an SVG document.
pub fn extract_svg_bindings(svg: &str) -> HmiResult<Vec<SvgElementBinding>> {
    let mut bindings = Vec::new();
    let bytes = svg.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Skip comments, processing instructions, closing tags, and declarations.
        if i + 1 < bytes.len() && matches!(bytes[i + 1], b'!' | b'?' | b'/') {
            i += 1;
            continue;
        }

        let start = i + 1;
        let mut j = start;
        let mut in_quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            if let Some(q) = in_quote {
                if b == q {
                    in_quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                in_quote = Some(b);
            } else if b == b'>' {
                break;
            }
            j += 1;
        }

        if in_quote.is_some() || j >= bytes.len() {
            return Err(HmiError::MalformedSvg(
                "unterminated SVG element or attribute quote".to_owned(),
            ));
        }

        let tag_body = &svg[start..j];
        let attrs = parse_attributes(tag_body)?;

        let mut data_tag: Option<String> = None;
        let mut data_bind: Option<String> = None;
        let mut data_faceplate: Option<String> = None;

        for (k, v) in attrs {
            match k {
                "data-tag" => data_tag = Some(v.to_owned()),
                "data-bind" => data_bind = Some(v.to_owned()),
                "data-faceplate" => data_faceplate = Some(v.to_owned()),
                _ => {}
            }
        }

        if let Some(tag_name) = data_tag {
            bindings.push(SvgElementBinding {
                tag_name,
                bind_mode: data_bind,
                faceplate: data_faceplate,
            });
        } else if data_bind.is_some() {
            return Err(HmiError::MissingCompanionTag {
                attribute: "data-bind".to_owned(),
            });
        } else if data_faceplate.is_some() {
            return Err(HmiError::MissingCompanionTag {
                attribute: "data-faceplate".to_owned(),
            });
        }

        i = j + 1;
    }

    Ok(bindings)
}

fn parse_attributes(tag_body: &str) -> HmiResult<Vec<(&str, &str)>> {
    let bytes = tag_body.as_bytes();
    let mut i = 0usize;

    // Skip element name.
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
        i += 1;
    }

    let mut attrs = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &tag_body[name_start..i];

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // consume '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            return Err(HmiError::MalformedSvg(format!(
                "expected quoted value for attribute '{name}'"
            )));
        }
        let quote = bytes[i];
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(HmiError::MalformedSvg(format!(
                "unterminated quoted value for attribute '{name}'"
            )));
        }
        let value = &tag_body[val_start..i];
        i += 1; // consume closing quote
        attrs.push((name, value));
    }

    Ok(attrs)
}

/// Validate all SVG `data-tag`, `data-bind`, and `data-faceplate` bindings against `catalog`.
pub fn validate_svg_bindings(
    svg: &str,
    catalog: &TagCatalogConfig,
) -> HmiResult<SvgValidationReport> {
    let bindings = extract_svg_bindings(svg)?;

    for binding in &bindings {
        let Some(tag_def) = catalog.find_by_name(&binding.tag_name) else {
            return Err(HmiError::UnknownTagBinding {
                tag_name: binding.tag_name.clone(),
            });
        };

        if let Some(mode) = &binding.bind_mode
            && !ALLOWED_BIND_MODES.contains(&mode.as_str())
        {
            return Err(HmiError::UnsupportedBindMode {
                tag_name: binding.tag_name.clone(),
                mode: mode.clone(),
            });
        }

        if let Some(svg_fp) = &binding.faceplate
            && let Some(expected_fp) = &tag_def.faceplate
            && svg_fp != expected_fp
        {
            return Err(HmiError::FaceplateMismatch {
                tag_name: binding.tag_name.clone(),
                expected: expected_fp.clone(),
                found: svg_fp.clone(),
            });
        }
    }

    Ok(SvgValidationReport { bindings })
}

#[cfg(test)]
mod tests {
    use scadar_core::{
        TAG_CATALOG_SCHEMA_VERSION, TagClass, TagDataType, TagDefinition, WritePolicy,
    };

    use super::*;

    fn sample_catalog() -> TagCatalogConfig {
        TagCatalogConfig {
            schema_version: TAG_CATALOG_SCHEMA_VERSION,
            tags: vec![
                TagDefinition {
                    id: 101,
                    name: "PUMP_01.FLOW".to_owned(),
                    data_type: TagDataType::Float,
                    unit: Some("m3/h".to_owned()),
                    faceplate: Some("pump-standard".to_owned()),
                    max_age_ms: None,
                    write_policy: WritePolicy::default(),
                    class: TagClass::default(),
                    historian: None,
                },
                TagDefinition {
                    id: 102,
                    name: "VALVE_01.OPEN".to_owned(),
                    data_type: TagDataType::Bool,
                    unit: None,
                    faceplate: None,
                    max_age_ms: None,
                    write_policy: WritePolicy::default(),
                    class: TagClass::default(),
                    historian: None,
                },
            ],
        }
    }

    #[test]
    fn validates_known_svg_bindings_and_rejects_unknown_tag_or_mode() -> HmiResult<()> {
        let catalog = sample_catalog();
        let valid_svg = r#"
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100">
  <text x="10" y="20" data-tag="PUMP_01.FLOW" data-bind="text" data-faceplate="pump-standard">0.0</text>
  <rect x="80" y="10" width="20" height="20" data-tag="VALVE_01.OPEN" data-bind="fill" />
</svg>
"#;
        let report = validate_svg_bindings(valid_svg, &catalog)?;
        assert_eq!(report.bindings.len(), 2);

        let unknown_tag_svg =
            r#"<svg><text data-tag="MISSING.TAG" data-bind="text">0</text></svg>"#;
        assert!(matches!(
            validate_svg_bindings(unknown_tag_svg, &catalog),
            Err(HmiError::UnknownTagBinding { .. })
        ));

        let bad_mode_svg =
            r#"<svg><text data-tag="PUMP_01.FLOW" data-bind="eval-js">0</text></svg>"#;
        assert!(matches!(
            validate_svg_bindings(bad_mode_svg, &catalog),
            Err(HmiError::UnsupportedBindMode { .. })
        ));

        let bad_fp_svg =
            r#"<svg><text data-tag="PUMP_01.FLOW" data-faceplate="valve-fp">0</text></svg>"#;
        assert!(matches!(
            validate_svg_bindings(bad_fp_svg, &catalog),
            Err(HmiError::FaceplateMismatch { .. })
        ));

        let orphan_bind_svg = r#"<svg><text data-bind="text">0</text></svg>"#;
        assert!(matches!(
            validate_svg_bindings(orphan_bind_svg, &catalog),
            Err(HmiError::MissingCompanionTag { .. })
        ));
        Ok(())
    }
}
