//! Automated OpenSCADA SQLite/CSV tag and alarm catalog importer.
//!
//! Reads legacy OpenSCADA tag definitions from CSV or SQLite, validates engineering units
//! and alarm/engineering bounds, and emits a validated `scadar` `schema_version = 1` YAML catalog.

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use rusqlite::{Connection, OpenFlags};
use scadar_core::{
    TAG_CATALOG_SCHEMA_VERSION, TagCatalogConfig, TagClass, TagDataType, TagDefinition, WritePolicy,
};

/// Parsed CLI options for `scadar-migrate`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MigrateConfig {
    input: String,
    output: String,
}

/// Intermediate row parsed from an OpenSCADA CSV or SQLite catalog before validation.
#[derive(Debug, Clone)]
struct LegacyTagRow {
    id: u32,
    name: String,
    data_type: String,
    unit: Option<String>,
    faceplate: Option<String>,
    min_eu: Option<f64>,
    max_eu: Option<f64>,
    alarm_lo: Option<f64>,
    alarm_hi: Option<f64>,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<MigrateConfig>, String> {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--input" => {
                input = Some(
                    iter.next()
                        .ok_or_else(|| "missing value for --input".to_owned())?,
                );
            }
            "--output" => {
                output = Some(
                    iter.next()
                        .ok_or_else(|| "missing value for --output".to_owned())?,
                );
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    let input = input.ok_or_else(|| "missing required --input <path>".to_owned())?;
    let output = output.ok_or_else(|| "missing required --output <path>".to_owned())?;
    Ok(Some(MigrateConfig { input, output }))
}

fn usage() -> &'static str {
    "usage: scadar-migrate --input <catalog.csv|catalog.sqlite> --output <tags.yaml>"
}

fn parse_data_type(raw: &str) -> Result<TagDataType, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "float" | "real" | "f32" | "f64" | "analog" => Ok(TagDataType::Float),
        "int" | "integer" | "i32" | "i64" | "u16" | "u32" => Ok(TagDataType::Int),
        "bool" | "boolean" | "discrete" | "coil" => Ok(TagDataType::Bool),
        other => Err(format!("unsupported OpenSCADA data_type '{other}'")),
    }
}

fn parse_opt_f64(raw: &str, field: &str, row_num: usize) -> Result<Option<f64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let val = trimmed
        .parse::<f64>()
        .map_err(|e| format!("row {row_num}: invalid float for {field} '{trimmed}': {e}"))?;
    if !val.is_finite() {
        return Err(format!("row {row_num}: {field} must be finite"));
    }
    Ok(Some(val))
}

fn validate_and_convert(rows: &[LegacyTagRow]) -> Result<TagCatalogConfig, String> {
    if rows.is_empty() {
        return Err("input catalog contains zero tags".to_owned());
    }

    let mut tags = Vec::with_capacity(rows.len());
    for (idx, row) in rows.iter().enumerate() {
        let row_num = idx + 1;
        let data_type = parse_data_type(&row.data_type)
            .map_err(|e| format!("row {row_num} ({}): {e}", row.name))?;

        let unit = match &row.unit {
            Some(u) => {
                let trimmed = u.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    if trimmed.chars().any(char::is_control) {
                        return Err(format!(
                            "row {row_num} ({}): engineering unit contains control characters",
                            row.name
                        ));
                    }
                    Some(trimmed.to_owned())
                }
            }
            None => None,
        };

        // Engineering unit and alarm bounds checks.
        for (label, val) in [
            ("min_eu", row.min_eu),
            ("max_eu", row.max_eu),
            ("alarm_lo", row.alarm_lo),
            ("alarm_hi", row.alarm_hi),
        ] {
            if let Some(v) = val
                && !v.is_finite()
            {
                return Err(format!(
                    "row {row_num} ({}): {label} must be finite",
                    row.name
                ));
            }
        }

        if let (Some(lo), Some(hi)) = (row.min_eu, row.max_eu)
            && lo >= hi
        {
            return Err(format!(
                "row {row_num} ({}): min_eu ({lo}) must be strictly less than max_eu ({hi})",
                row.name
            ));
        }

        if let (Some(alo), Some(ahi)) = (row.alarm_lo, row.alarm_hi)
            && alo >= ahi
        {
            return Err(format!(
                "row {row_num} ({}): alarm_lo ({alo}) must be strictly less than alarm_hi ({ahi})",
                row.name
            ));
        }

        if let Some(min_eu) = row.min_eu {
            if let Some(alo) = row.alarm_lo
                && alo < min_eu
            {
                return Err(format!(
                    "row {row_num} ({}): alarm_lo ({alo}) is below min_eu ({min_eu})",
                    row.name
                ));
            }
            if let Some(ahi) = row.alarm_hi
                && ahi < min_eu
            {
                return Err(format!(
                    "row {row_num} ({}): alarm_hi ({ahi}) is below min_eu ({min_eu})",
                    row.name
                ));
            }
        }

        if let Some(max_eu) = row.max_eu {
            if let Some(alo) = row.alarm_lo
                && alo > max_eu
            {
                return Err(format!(
                    "row {row_num} ({}): alarm_lo ({alo}) exceeds max_eu ({max_eu})",
                    row.name
                ));
            }
            if let Some(ahi) = row.alarm_hi
                && ahi > max_eu
            {
                return Err(format!(
                    "row {row_num} ({}): alarm_hi ({ahi}) exceeds max_eu ({max_eu})",
                    row.name
                ));
            }
        }

        let faceplate = row
            .faceplate
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        tags.push(TagDefinition {
            id: row.id,
            name: row.name.trim().to_owned(),
            data_type,
            unit,
            faceplate,
            max_age_ms: None,
            write_policy: WritePolicy::default(),
            class: TagClass::default(),
            historian: None,
        });
    }

    let catalog = TagCatalogConfig {
        schema_version: TAG_CATALOG_SCHEMA_VERSION,
        tags,
    };
    catalog
        .validate()
        .map_err(|e| format!("catalog validation failed: {e}"))?;
    Ok(catalog)
}

fn load_csv_str(content: &str) -> Result<Vec<LegacyTagRow>, String> {
    let mut lines = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let header_line = lines
        .next()
        .ok_or_else(|| "CSV input is empty".to_owned())?;
    let headers: Vec<String> = header_line
        .split(',')
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let col_idx = |names: &[&str]| -> Option<usize> {
        names
            .iter()
            .find_map(|target| headers.iter().position(|h| h == target))
    };

    let idx_id = col_idx(&["id", "tag_id"]).ok_or_else(|| "CSV missing 'id' column".to_owned())?;
    let idx_name =
        col_idx(&["name", "tag_name"]).ok_or_else(|| "CSV missing 'name' column".to_owned())?;
    let idx_type = col_idx(&["data_type", "type"])
        .ok_or_else(|| "CSV missing 'data_type' or 'type' column".to_owned())?;
    let idx_unit = col_idx(&["unit", "ed", "eu"]);
    let idx_faceplate = col_idx(&["faceplate"]);
    let idx_min_eu = col_idx(&["min_eu", "min"]);
    let idx_max_eu = col_idx(&["max_eu", "max"]);
    let idx_alarm_lo = col_idx(&["alarm_lo", "lo"]);
    let idx_alarm_hi = col_idx(&["alarm_hi", "hi"]);

    let mut rows = Vec::new();
    for (i, line) in lines.enumerate() {
        let row_num = i + 2;
        let fields: Vec<&str> = line.split(',').collect();
        let get = |idx: usize| -> &str { fields.get(idx).copied().unwrap_or("") };

        let id_str = get(idx_id).trim();
        let id = id_str
            .parse::<u32>()
            .map_err(|e| format!("row {row_num}: invalid id '{id_str}': {e}"))?;
        let name = get(idx_name).trim().to_owned();
        let data_type = get(idx_type).trim().to_owned();
        let unit = idx_unit.map(|idx| get(idx).trim().to_owned());
        let faceplate = idx_faceplate.map(|idx| get(idx).trim().to_owned());
        let min_eu = match idx_min_eu {
            Some(idx) => parse_opt_f64(get(idx), "min_eu", row_num)?,
            None => None,
        };
        let max_eu = match idx_max_eu {
            Some(idx) => parse_opt_f64(get(idx), "max_eu", row_num)?,
            None => None,
        };
        let alarm_lo = match idx_alarm_lo {
            Some(idx) => parse_opt_f64(get(idx), "alarm_lo", row_num)?,
            None => None,
        };
        let alarm_hi = match idx_alarm_hi {
            Some(idx) => parse_opt_f64(get(idx), "alarm_hi", row_num)?,
            None => None,
        };

        rows.push(LegacyTagRow {
            id,
            name,
            data_type,
            unit,
            faceplate,
            min_eu,
            max_eu,
            alarm_lo,
            alarm_hi,
        });
    }
    Ok(rows)
}

fn load_sqlite_conn(conn: &Connection) -> Result<Vec<LegacyTagRow>, String> {
    let table = ["tags", "daq_tags", "oscada_tags"]
        .into_iter()
        .find(|name| {
            conn.query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [name],
                |_| Ok(()),
            )
            .is_ok()
        })
        .ok_or_else(|| {
            "SQLite database has no recognized tag table ('tags', 'daq_tags', or 'oscada_tags')"
                .to_owned()
        })?;

    let sql = format!(
        "SELECT id, name, data_type, unit, faceplate, min_eu, max_eu, alarm_lo, alarm_hi
         FROM {table}
         ORDER BY id ASC"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("failed to query table '{table}': {e}"))?;

    let iter = stmt
        .query_map([], |row| {
            let id_raw: i64 = row.get(0)?;
            Ok(LegacyTagRow {
                id: u32::try_from(id_raw).unwrap_or(0),
                name: row.get(1)?,
                data_type: row.get(2)?,
                unit: row.get(3)?,
                faceplate: row.get(4)?,
                min_eu: row.get(5)?,
                max_eu: row.get(6)?,
                alarm_lo: row.get(7)?,
                alarm_hi: row.get(8)?,
            })
        })
        .map_err(|e| format!("failed to read rows from '{table}': {e}"))?;

    let mut rows = Vec::new();
    for item in iter {
        rows.push(item.map_err(|e| format!("SQLite row error: {e}"))?);
    }
    Ok(rows)
}

fn migrate_file(input: &Path, output: &Path) -> Result<usize, String> {
    let ext = input
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let rows = match ext.as_str() {
        "csv" => {
            let raw = fs::read_to_string(input)
                .map_err(|e| format!("failed to read '{}': {e}", input.display()))?;
            load_csv_str(&raw)?
        }
        "sqlite" | "sqlite3" | "db" => {
            let conn = Connection::open_with_flags(input, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| format!("failed to open SQLite '{}': {e}", input.display()))?;
            load_sqlite_conn(&conn)?
        }
        other => {
            return Err(format!(
                "unsupported input extension '.{other}' (expected .csv, .sqlite, .sqlite3, or .db)"
            ));
        }
    };

    let catalog = validate_and_convert(&rows)?;
    let yaml = catalog
        .to_yaml_string()
        .map_err(|e| format!("failed to serialize YAML: {e}"))?;

    // Round-trip verify emitted YAML against scadar-core schema_version = 1 validator.
    TagCatalogConfig::from_yaml_str(&yaml)
        .map_err(|e| format!("emitted YAML failed verification: {e}"))?;

    fs::write(output, yaml).map_err(|e| format!("failed to write '{}': {e}", output.display()))?;
    Ok(catalog.tags.len())
}

fn run() -> Result<(), String> {
    let Some(cfg) = parse_args(env::args().skip(1))? else {
        println!("{}", usage());
        return Ok(());
    };
    let count = migrate_file(Path::new(&cfg.input), Path::new(&cfg.output))?;
    println!(
        "migrated {count} tags from '{}' to '{}' (schema_version={TAG_CATALOG_SCHEMA_VERSION})",
        cfg.input, cfg.output
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_csv_and_sqlite_to_valid_schema_v1_yaml() -> Result<(), String> {
        let csv = "\
id,name,data_type,unit,faceplate,min_eu,max_eu,alarm_lo,alarm_hi
1,WWTP.INFLOW,float,m3/h,flow-meter,0,400,20,320
2,WWTP.AERATION_DO,real,mg/L,do-probe,0,10,1.0,4.0
3,WWTP.BLOWER1_RUN,bool,,motor-std,,,,
";
        let rows = load_csv_str(csv)?;
        let catalog = validate_and_convert(&rows)?;
        let yaml = catalog.to_yaml_string().map_err(|e| e.to_string())?;
        let parsed = TagCatalogConfig::from_yaml_str(&yaml).map_err(|e| e.to_string())?;
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.tags.len(), 3);

        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE TABLE oscada_tags (
                id INTEGER, name TEXT, data_type TEXT, unit TEXT, faceplate TEXT,
                min_eu REAL, max_eu REAL, alarm_lo REAL, alarm_hi REAL
             );
             INSERT INTO oscada_tags VALUES (10, 'CLARIFIER.TSS', 'float', 'mg/L', 'sensor', 0.0, 100.0, 1.0, 45.0);",
        )
        .map_err(|e| e.to_string())?;
        let sql_rows = load_sqlite_conn(&conn)?;
        let sql_catalog = validate_and_convert(&sql_rows)?;
        assert_eq!(sql_catalog.tags.len(), 1);
        assert_eq!(sql_catalog.tags[0].name, "CLARIFIER.TSS");
        Ok(())
    }

    #[test]
    fn rejects_invalid_alarm_bounds_and_control_char_units() {
        let bad_bounds = "\
id,name,data_type,unit,faceplate,min_eu,max_eu,alarm_lo,alarm_hi
1,WWTP.DO,float,mg/L,,0,10,1.0,15.0
";
        let rows = load_csv_str(bad_bounds);
        assert!(rows.is_ok());
        if let Ok(r) = rows {
            assert!(validate_and_convert(&r).is_err());
        }

        let bad_unit = vec![LegacyTagRow {
            id: 1,
            name: "T1".to_owned(),
            data_type: "float".to_owned(),
            unit: Some("mg/L\x07".to_owned()),
            faceplate: None,
            min_eu: None,
            max_eu: None,
            alarm_lo: None,
            alarm_hi: None,
        }];
        assert!(validate_and_convert(&bad_unit).is_err());
    }
}
