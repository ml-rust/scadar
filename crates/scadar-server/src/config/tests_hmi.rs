use std::fs;
use std::path::Path;

use super::tests::{BASE, TestResult, temp_dir};
use super::*;

const CATALOG: &str = "schema_version: 1\ntags:\n  - { id: 1, name: A, data_type: float }\n  - { id: 2, name: B, data_type: bool }\n";

const GOOD: &str = r#"<svg viewBox="0 0 10 10"><text data-tag="A" data-bind="text">0</text><rect data-tag="B" data-bind="fill" style="stroke: #000"/></svg>"#;

/// Write the catalog and `svg` into a fresh directory and load `BASE` plus `hmi`.
fn load_with(
    name: &str,
    svg: &str,
    hmi: &str,
) -> Result<ServerResult<LoadedConfig>, Box<dyn std::error::Error>> {
    let dir = temp_dir(name)?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    fs::write(dir.join("plant.svg"), svg)?;
    let result = load_text(&format!("{BASE}{hmi}"), &dir);
    fs::remove_dir_all(dir)?;
    Ok(result)
}

const ONE: &str = "hmi:\n  mimics:\n    - { id: plant, title: Plant, file: plant.svg }\n";

fn issue_paths(result: ServerResult<LoadedConfig>) -> Vec<String> {
    match result {
        Err(ServerError::Validation { issues }) => issues.into_iter().map(|i| i.path).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn mimic_is_loaded_sanitised() -> TestResult {
    let loaded = load_with("hmi-ok", GOOD, ONE)??;
    let mimic = loaded.mimics.first().ok_or("no mimic")?;
    assert_eq!(
        (mimic.id.as_str(), mimic.title.as_str()),
        ("plant", "Plant")
    );
    assert!(
        mimic
            .svg
            .starts_with(r#"<svg xmlns="http://www.w3.org/2000/svg""#)
    );
    assert!(mimic.svg.contains(r##"stroke="#000""##));
    assert!(!mimic.svg.contains("style"));
    Ok(())
}

#[test]
fn unknown_tag_binding_refuses_the_config() -> TestResult {
    let svg = GOOD.replace("data-tag=\"A\"", "data-tag=\"MISSING\"");
    let paths = issue_paths(load_with("hmi-tag", &svg, ONE)?);
    assert_eq!(paths, ["hmi.mimics[0].file"]);
    let svg = GOOD.replace("data-bind=\"text\"", "data-bind=\"eval\"");
    assert_eq!(
        issue_paths(load_with("hmi-mode", &svg, ONE)?),
        ["hmi.mimics[0].file"]
    );
    Ok(())
}

#[test]
fn unsafe_svg_refuses_the_config() -> TestResult {
    let svg = GOOD.replace("<rect", "<rect onclick=\"x()\"");
    assert_eq!(
        issue_paths(load_with("hmi-unsafe", &svg, ONE)?),
        ["hmi.mimics[0].file"]
    );
    Ok(())
}

#[test]
fn missing_file_and_bad_ids_are_reported() -> TestResult {
    let hmi = "hmi:\n  mimics:\n    - { id: 'a b', title: '', file: plant.svg }\n    - { id: 'a b', title: T, file: none.svg }\n";
    let paths = issue_paths(load_with("hmi-ids", GOOD, hmi)?);
    assert_eq!(
        paths,
        [
            "hmi.mimics[0].id",
            "hmi.mimics[0].title",
            "hmi.mimics[1].id",
            "hmi.mimics[1].id"
        ]
    );
    let hmi = "hmi:\n  mimics:\n    - { id: x, title: T, file: none.svg }\n";
    assert_eq!(
        issue_paths(load_with("hmi-missing", GOOD, hmi)?),
        ["hmi.mimics[0].file"]
    );
    Ok(())
}

#[test]
fn scoped_load_keeps_mimics_inside_the_config_dir() -> TestResult {
    let dir = temp_dir("hmi-scope")?;
    fs::write(dir.join("catalog.yaml"), CATALOG)?;
    let hmi = "hmi:\n  mimics:\n    - { id: x, title: T, file: ../plant.svg }\n";
    let paths = issue_paths(load_text_scoped(&format!("{BASE}{hmi}"), &dir));
    fs::remove_dir_all(dir)?;
    assert_eq!(paths, ["hmi.mimics[0].file"]);
    Ok(())
}

#[test]
fn example_mimic_validates() -> TestResult {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/server/scadar.yaml");
    let loaded = load(&path)?;
    let mimic = loaded.mimics.first().ok_or("example has no mimic")?;
    assert!(mimic.svg.contains("data-tag=\"TANK_01.LEVEL\""));
    Ok(())
}
