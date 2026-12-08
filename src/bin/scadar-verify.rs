//! Lightweight offline WORM archive verifier depending only on `scadar-worm` and `serde_json`.

use std::env;
use std::fs;
use std::process::ExitCode;

use scadar_worm::{ArchiveBundle, verify_bundle};

fn run() -> Result<String, String> {
    let mut args = env::args().skip(1);
    let Some(path) = args.next() else {
        return Err("usage: scadar-verify <archive-bundle.json>".to_owned());
    };
    if args.next().is_some() {
        return Err("usage: scadar-verify <archive-bundle.json>".to_owned());
    }

    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed to read archive bundle '{path}': {e}"))?;
    let bundle: ArchiveBundle = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse archive bundle JSON '{path}': {e}"))?;
    let report = verify_bundle(&bundle)
        .map_err(|e| format!("archive verification failed for '{path}': {e}"))?;
    serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize verification report: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}
