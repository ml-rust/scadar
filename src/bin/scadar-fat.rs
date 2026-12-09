//! Automated Factory/Site Acceptance Test (FAT/SAT) CLI runner for `scadar`.
//!
//! Runs `FAT-01`..`FAT-04` against a Modbus TCP PLC endpoint, prints the JSON report,
//! optionally persists JSON (`--output`) and Markdown (`--markdown`) reports, and exits
//! with status code `0` if every check passed or `1` if any check failed.

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use scadar::run_fat_suite;

const DEFAULT_PLC: &str = "127.0.0.1:5020";
const DEFAULT_UNIT_ID: u8 = 1;

/// Parsed CLI options for `scadar-fat`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FatCliConfig {
    plc: String,
    unit_id: u8,
    output: Option<String>,
    markdown: Option<String>,
}

impl Default for FatCliConfig {
    fn default() -> Self {
        Self {
            plc: DEFAULT_PLC.to_owned(),
            unit_id: DEFAULT_UNIT_ID,
            output: None,
            markdown: None,
        }
    }
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<FatCliConfig>, String> {
    let mut cfg = FatCliConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--plc" => {
                cfg.plc = iter
                    .next()
                    .ok_or_else(|| "missing value for --plc".to_owned())?;
            }
            "--unit-id" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --unit-id".to_owned())?;
                cfg.unit_id = val
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --unit-id '{val}': {e}"))?;
            }
            "--output" => {
                cfg.output = Some(
                    iter.next()
                        .ok_or_else(|| "missing value for --output".to_owned())?,
                );
            }
            "--markdown" => {
                cfg.markdown = Some(
                    iter.next()
                        .ok_or_else(|| "missing value for --markdown".to_owned())?,
                );
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok(Some(cfg))
}

fn usage() -> &'static str {
    "usage: scadar-fat [--plc ADDR] [--unit-id U8] [--output PATH] [--markdown PATH]\n\
     defaults: --plc 127.0.0.1:5020 --unit-id 1"
}

fn write_report_file(path: &str, contents: &str) -> Result<(), String> {
    let target = Path::new(path);
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    fs::write(target, contents).map_err(|e| format!("failed to write report '{path}': {e}"))
}

fn run() -> Result<bool, String> {
    let Some(cfg) = parse_args(env::args().skip(1))? else {
        println!("{}", usage());
        return Ok(true);
    };

    let report = run_fat_suite(&cfg.plc, cfg.unit_id);
    let json = report
        .to_json()
        .map_err(|e| format!("failed to serialize FAT report JSON: {e}"))?;

    if let Some(output_path) = &cfg.output {
        write_report_file(output_path, &json)?;
    }
    if let Some(markdown_path) = &cfg.markdown {
        let md = report.to_markdown();
        write_report_file(markdown_path, &md)?;
    }

    println!("{json}");
    Ok(report.all_passed)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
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
    fn parses_cli_flags_and_defaults() -> Result<(), String> {
        let defaults = parse_args(Vec::<String>::new())?
            .ok_or_else(|| "expected default config".to_owned())?;
        assert_eq!(defaults.plc, "127.0.0.1:5020");
        assert_eq!(defaults.unit_id, 1);
        assert_eq!(defaults.output, None);
        assert_eq!(defaults.markdown, None);

        let custom = parse_args(
            [
                "--plc",
                "127.0.0.1:15020",
                "--unit-id",
                "7",
                "--output",
                "out/fat.json",
                "--markdown",
                "out/fat.md",
            ]
            .into_iter()
            .map(str::to_owned),
        )?
        .ok_or_else(|| "expected custom config".to_owned())?;
        assert_eq!(custom.plc, "127.0.0.1:15020");
        assert_eq!(custom.unit_id, 7);
        assert_eq!(custom.output.as_deref(), Some("out/fat.json"));
        assert_eq!(custom.markdown.as_deref(), Some("out/fat.md"));

        assert!(parse_args(["--help".to_owned()])?.is_none());
        assert!(parse_args(["--unknown".to_owned()]).is_err());
        assert!(parse_args(["--unit-id".to_owned(), "999".to_owned()]).is_err());
        Ok(())
    }
}
