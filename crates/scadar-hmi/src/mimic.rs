use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use symblr::{SymbolCard, SymbolRegistry};

use crate::error::{HmiError, HmiResult};

/// Equipment placement inside an ISA-101 SVG process mimic diagram.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MimicPlacement {
    /// Canonical `symblr` symbol identifier (for example `"pid.pump.centrifugal"`).
    pub symbol_id: String,
    /// Symbolic SCADA tag name bound to `data-tag` (non-empty, whitespace-free).
    pub tag_id: String,
    /// Top-left X coordinate in mimic SVG user units (`>= 0.0`).
    pub x: f64,
    /// Top-left Y coordinate in mimic SVG user units (`>= 0.0`).
    pub y: f64,
    /// Rendered symbol width in SVG user units (`> 0.0`).
    pub width: f64,
    /// Rendered symbol height in SVG user units (`> 0.0`).
    pub height: f64,
    /// Static equipment caption rendered beneath the symbol.
    pub label: String,
    /// Optional faceplate identifier emitted as `data-faceplate`.
    pub faceplate: Option<String>,
}

/// Process or signal piping polyline connecting mimic equipment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MimicPipe {
    /// Ordered polyline vertices `(x, y)` in mimic SVG user units (`points.len() >= 2`).
    pub points: Vec<(f64, f64)>,
    /// Optional static line caption rendered near the first segment midpoint.
    pub label: Option<String>,
    /// True for primary process lines; false for secondary or signal lines.
    pub primary: bool,
}

#[derive(Clone, Copy)]
struct XmlEscaped<'a>(&'a str);

impl std::fmt::Display for XmlEscaped<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for ch in self.0.chars() {
            match ch {
                '&' => f.write_str("&amp;")?,
                '<' => f.write_str("&lt;")?,
                '>' => f.write_str("&gt;")?,
                '"' => f.write_str("&quot;")?,
                '\'' => f.write_str("&apos;")?,
                other => f.write_char(other)?,
            }
        }
        Ok(())
    }
}

fn validate_positive_dim(value: f64, name: &str) -> HmiResult<()> {
    if !value.is_finite() || value <= 0.0 {
        return Err(HmiError::InvalidMimicSpec(format!(
            "{name} must be finite and positive"
        )));
    }
    Ok(())
}

fn validate_non_negative_coord(value: f64, name: &str) -> HmiResult<()> {
    if !value.is_finite() || value < 0.0 {
        return Err(HmiError::InvalidMimicSpec(format!(
            "{name} must be finite and non-negative"
        )));
    }
    Ok(())
}

fn resolve_and_validate_symbols<'a>(
    registry: &'a SymbolRegistry,
    ids: impl IntoIterator<Item = &'a str>,
) -> HmiResult<Vec<&'a SymbolCard>> {
    let unique_ids: BTreeSet<&'a str> = ids.into_iter().collect();
    let mut cards = Vec::with_capacity(unique_ids.len());
    for id in unique_ids {
        let card = registry
            .get_by_str(id)
            .ok_or_else(|| HmiError::UnknownSymbol {
                symbol_id: id.to_owned(),
            })?;
        card.validate().map_err(|err| HmiError::InvalidSymbol {
            symbol_id: card.id.as_str().to_owned(),
            reason: err.to_string(),
        })?;
        cards.push(card);
    }
    Ok(cards)
}

fn write_symbol_defs(out: &mut String, cards: &[&SymbolCard]) {
    out.push_str("<defs>");
    for card in cards {
        let _ = write!(
            out,
            "<symbol id=\"{}\" viewBox=\"{}\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"{}\" stroke-linecap=\"round\" stroke-linejoin=\"round\">{}</symbol>",
            XmlEscaped(card.id.as_str()),
            card.geometry.view_box.to_svg_attr(),
            card.geometry.default_stroke_width,
            card.geometry.markup
        );
    }
    out.push_str("</defs>");
}

/// Build a hidden SVG `<defs>` sprite sheet containing deduplicated, validated `symblr` symbols.
pub fn build_sprite_sheet(registry: &SymbolRegistry, ids: &[&str]) -> HmiResult<String> {
    let cards = resolve_and_validate_symbols(registry, ids.iter().copied())?;
    let mut out = String::from("<svg xmlns=\"http://www.w3.org/2000/svg\" style=\"display:none\">");
    write_symbol_defs(&mut out, &cards);
    out.push_str("</svg>");
    Ok(out)
}

/// Compose an ISA-101 muted SVG mimic diagram embedding `symblr` `<defs>` symbols,
/// process piping polylines, and `data-tag` / `data-bind` / `data-faceplate` equipment bindings.
pub fn compose_isa101_mimic(
    title: &str,
    width: f64,
    height: f64,
    registry: &SymbolRegistry,
    placements: &[MimicPlacement],
    pipes: &[MimicPipe],
) -> HmiResult<String> {
    validate_positive_dim(width, "mimic width")?;
    validate_positive_dim(height, "mimic height")?;

    for placement in placements {
        if placement.tag_id.is_empty() || placement.tag_id.chars().any(char::is_whitespace) {
            return Err(HmiError::InvalidMimicSpec(format!(
                "placement tag_id '{}' must be non-empty and whitespace-free",
                placement.tag_id
            )));
        }
        validate_non_negative_coord(placement.x, "placement x")?;
        validate_non_negative_coord(placement.y, "placement y")?;
        validate_positive_dim(placement.width, "placement width")?;
        validate_positive_dim(placement.height, "placement height")?;
        if let Some(fp) = &placement.faceplate
            && fp.trim().is_empty()
        {
            return Err(HmiError::InvalidMimicSpec(
                "placement faceplate must not be blank".to_owned(),
            ));
        }
    }

    for pipe in pipes {
        if pipe.points.len() < 2 {
            return Err(HmiError::InvalidMimicSpec(
                "pipe must contain at least 2 points".to_owned(),
            ));
        }
        for &(px, py) in &pipe.points {
            validate_non_negative_coord(px, "pipe point x")?;
            validate_non_negative_coord(py, "pipe point y")?;
        }
    }

    let cards =
        resolve_and_validate_symbols(registry, placements.iter().map(|p| p.symbol_id.as_str()))?;

    let escaped_title = XmlEscaped(title);
    let mut out = String::new();
    let _ = write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" class=\"isa101-mimic\" role=\"img\" aria-label=\"{escaped_title}\">"
    );
    let _ = write!(out, "<title>{escaped_title}</title>");
    write_symbol_defs(&mut out, &cards);
    let _ = write!(
        out,
        "<rect x=\"0\" y=\"0\" width=\"{width}\" height=\"{height}\" fill=\"#1b2026\" stroke=\"#313842\" stroke-width=\"1\"/>"
    );
    let _ = write!(
        out,
        "<text x=\"16\" y=\"24\" fill=\"#8c98a6\" font-size=\"13\" font-weight=\"600\">{escaped_title}</text>"
    );

    for pipe in pipes {
        out.push_str("<polyline points=\"");
        for (idx, &(px, py)) in pipe.points.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            let _ = write!(out, "{px},{py}");
        }
        if pipe.primary {
            out.push_str(
                "\" fill=\"none\" stroke=\"#6e7a88\" stroke-width=\"3\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>",
            );
        } else {
            out.push_str(
                "\" fill=\"none\" stroke=\"#49535f\" stroke-width=\"1.5\" stroke-dasharray=\"4 3\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>",
            );
        }
        if let Some(label) = &pipe.label
            && let (Some(&(x0, y0)), Some(&(x1, y1))) = (pipe.points.first(), pipe.points.get(1))
        {
            let mx = (x0 + x1) * 0.5;
            let my = (y0 + y1) * 0.5 - 6.0;
            let _ = write!(
                out,
                "<text x=\"{mx}\" y=\"{my}\" text-anchor=\"middle\" fill=\"#8c98a6\" font-size=\"10\">{}</text>",
                XmlEscaped(label)
            );
        }
    }

    for placement in placements {
        let tag = XmlEscaped(&placement.tag_id);
        let sym = XmlEscaped(&placement.symbol_id);
        let label = XmlEscaped(&placement.label);
        let cx = placement.x + placement.width * 0.5;
        let label_y = placement.y + placement.height + 14.0;
        let value_y = placement.y + placement.height + 28.0;

        if let Some(fp) = &placement.faceplate {
            let _ = write!(
                out,
                "<g class=\"isa101-equip state-normal\" data-tag=\"{tag}\" data-bind=\"state-class\" data-faceplate=\"{}\">",
                XmlEscaped(fp)
            );
        } else {
            let _ = write!(
                out,
                "<g class=\"isa101-equip state-normal\" data-tag=\"{tag}\" data-bind=\"state-class\">"
            );
        }
        let _ = write!(
            out,
            "<use href=\"#{sym}\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\"/>",
            placement.x, placement.y, placement.width, placement.height
        );
        let _ = write!(
            out,
            "<text x=\"{cx}\" y=\"{label_y}\" text-anchor=\"middle\" fill=\"#8c98a6\" font-size=\"11\">{label}</text>"
        );
        let _ = write!(
            out,
            "<text x=\"{cx}\" y=\"{value_y}\" text-anchor=\"middle\" fill=\"#d9e0e7\" font-size=\"12\" font-weight=\"600\" data-tag=\"{tag}\" data-bind=\"text\">--</text>"
        );
        out.push_str("</g>");
    }

    out.push_str("</svg>");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use scadar_core::{
        TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig, TagClass, TagDataType, TagDefinition,
        WritePolicy,
    };

    use super::*;
    use crate::svg::validate_svg_bindings;

    fn sample_catalog() -> TagCatalogConfig {
        TagCatalogConfig {
            schema_version: TAG_CATALOG_SCHEMA_VERSION,
            tags: vec![
                TagDefinition {
                    id: 1,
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
                    id: 2,
                    name: "TANK_01.LEVEL".to_owned(),
                    data_type: TagDataType::Float,
                    unit: Some("m".to_owned()),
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
    fn builds_deterministic_deduplicated_sprite_sheet() -> HmiResult<()> {
        let registry = SymbolRegistry::with_builtin_symbols();
        let sheet = build_sprite_sheet(
            &registry,
            &[
                "water.tank.storage",
                "pid.pump.centrifugal",
                "water.tank.storage",
            ],
        )?;
        assert!(sheet.starts_with(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" style=\"display:none\"><defs>"
        ));
        assert!(sheet.ends_with("</defs></svg>"));

        let pump_pos = sheet
            .find("id=\"pid.pump.centrifugal\"")
            .ok_or_else(|| HmiError::MalformedSvg("missing pump symbol".to_owned()))?;
        let tank_pos = sheet
            .find("id=\"water.tank.storage\"")
            .ok_or_else(|| HmiError::MalformedSvg("missing tank symbol".to_owned()))?;
        assert!(pump_pos < tank_pos);
        assert_eq!(sheet.matches("id=\"water.tank.storage\"").count(), 1);
        Ok(())
    }

    #[test]
    fn rejects_unknown_symbol_in_sprite_sheet_and_mimic() {
        let registry = SymbolRegistry::with_builtin_symbols();
        assert!(matches!(
            build_sprite_sheet(&registry, &["pid.missing.device"]),
            Err(HmiError::UnknownSymbol { .. })
        ));

        let placements = vec![MimicPlacement {
            symbol_id: "pid.missing.device".to_owned(),
            tag_id: "PUMP_01.FLOW".to_owned(),
            x: 10.0,
            y: 10.0,
            width: 48.0,
            height: 48.0,
            label: "Missing".to_owned(),
            faceplate: None,
        }];
        assert!(matches!(
            compose_isa101_mimic("Test", 400.0, 200.0, &registry, &placements, &[]),
            Err(HmiError::UnknownSymbol { .. })
        ));
    }

    #[test]
    fn rejects_invalid_mimic_geometry_and_tag_ids() {
        let registry = SymbolRegistry::with_builtin_symbols();
        let valid_place = MimicPlacement {
            symbol_id: "pid.pump.centrifugal".to_owned(),
            tag_id: "PUMP_01.FLOW".to_owned(),
            x: 20.0,
            y: 40.0,
            width: 48.0,
            height: 48.0,
            label: "P-01".to_owned(),
            faceplate: None,
        };

        assert!(matches!(
            compose_isa101_mimic(
                "Bad",
                0.0,
                200.0,
                &registry,
                std::slice::from_ref(&valid_place),
                &[],
            ),
            Err(HmiError::InvalidMimicSpec(_))
        ));

        let mut bad_tag = valid_place.clone();
        bad_tag.tag_id = "PUMP 01".to_owned();
        assert!(matches!(
            compose_isa101_mimic("Bad", 400.0, 200.0, &registry, &[bad_tag], &[]),
            Err(HmiError::InvalidMimicSpec(_))
        ));

        let bad_pipe = MimicPipe {
            points: vec![(10.0, 20.0)],
            label: None,
            primary: true,
        };
        assert!(matches!(
            compose_isa101_mimic("Bad", 400.0, 200.0, &registry, &[valid_place], &[bad_pipe]),
            Err(HmiError::InvalidMimicSpec(_))
        ));
    }

    #[test]
    fn composed_isa101_mimic_roundtrips_through_svg_binding_validator() -> HmiResult<()> {
        let registry = SymbolRegistry::with_builtin_symbols();
        let catalog = sample_catalog();
        let placements = vec![
            MimicPlacement {
                symbol_id: "pid.pump.centrifugal".to_owned(),
                tag_id: "PUMP_01.FLOW".to_owned(),
                x: 60.0,
                y: 80.0,
                width: 56.0,
                height: 56.0,
                label: "Pump <01> & Main".to_owned(),
                faceplate: Some("pump-standard".to_owned()),
            },
            MimicPlacement {
                symbol_id: "water.tank.storage".to_owned(),
                tag_id: "TANK_01.LEVEL".to_owned(),
                x: 220.0,
                y: 76.0,
                width: 64.0,
                height: 64.0,
                label: "Storage Tank".to_owned(),
                faceplate: None,
            },
        ];
        let pipes = vec![MimicPipe {
            points: vec![(116.0, 108.0), (220.0, 108.0)],
            label: Some("Feed Line".to_owned()),
            primary: true,
        }];

        let svg = compose_isa101_mimic(
            "WWTP \"Overview\" <Stage 1>",
            480.0,
            240.0,
            &registry,
            &placements,
            &pipes,
        )?;
        assert!(svg.contains("<defs>"));
        assert!(svg.contains("<polyline points=\"116,108 220,108\""));
        assert!(svg.contains("Pump &lt;01&gt; &amp; Main"));
        assert!(svg.contains("WWTP &quot;Overview&quot; &lt;Stage 1&gt;"));
        assert!(svg.contains("href=\"#pid.pump.centrifugal\""));
        assert!(svg.contains("data-faceplate=\"pump-standard\""));

        let report = validate_svg_bindings(&svg, &catalog)?;
        assert_eq!(report.bindings.len(), 4);
        Ok(())
    }
}
