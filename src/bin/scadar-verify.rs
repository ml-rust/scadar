//! Lightweight offline WORM archive and incident bundle verifier depending only on
//! `scadar-worm` and `serde_json`.
//!
//! The bundle's trust store is accepted only when anchored to the Ed25519 root public key
//! given with `--trust-root`. A bundle whose `kind` is `scadar.incident` is checked as an
//! incident bundle; any other bundle as an archive bundle.

use std::env;
use std::fs;
use std::process::ExitCode;

use scadar_worm::{
    ArchiveBundle, INCIDENT_BUNDLE_KIND, IncidentBundle, MANIFEST_SCHEMA_VERSION, SigAlg,
    TrustRoot, WormError, verify_bundle, verify_incident_bundle,
};

const USAGE: &str =
    "usage: scadar-verify --trust-root <ed25519-public-key-hex> <archive-or-incident-bundle.json>";

/// Parsed command-line arguments.
struct Args {
    trust_root_hex: String,
    path: String,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Args, String> {
    let mut trust_root_hex = None;
    let mut path = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--trust-root" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("missing value for --trust-root\n{USAGE}"))?;
                if trust_root_hex.replace(value).is_some() {
                    return Err(format!("--trust-root given more than once\n{USAGE}"));
                }
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown argument '{other}'\n{USAGE}"));
            }
            _ => {
                if path.replace(arg).is_some() {
                    return Err(USAGE.to_owned());
                }
            }
        }
    }
    let Some(trust_root_hex) = trust_root_hex else {
        return Err(format!("missing required --trust-root\n{USAGE}"));
    };
    let Some(path) = path else {
        return Err(USAGE.to_owned());
    };
    Ok(Args {
        trust_root_hex,
        path,
    })
}

fn run() -> Result<String, String> {
    let args = parse_args(env::args().skip(1))?;
    let path = &args.path;
    let trust_root = TrustRoot::from_public_key_hex(SigAlg::Ed25519, args.trust_root_hex.trim())
        .map_err(|e| format!("invalid --trust-root: {e}"))?;

    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read archive bundle '{path}': {e}"))?;

    // Report an unsupported schema explicitly rather than as a missing-field parse error.
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse archive bundle JSON '{path}': {e}"))?;
    if value.get("kind").and_then(serde_json::Value::as_str) == Some(INCIDENT_BUNDLE_KIND) {
        return verify_incident(value, path, &trust_root);
    }
    let schema = value
        .get("manifest")
        .and_then(|m| m.get("schema_version"))
        .and_then(serde_json::Value::as_u64);
    if let Some(found) = schema
        && found != u64::from(MANIFEST_SCHEMA_VERSION)
    {
        let found = u32::try_from(found).unwrap_or(u32::MAX);
        return Err(format!(
            "archive verification failed for '{path}': {}",
            WormError::UnsupportedSchema { found }
        ));
    }

    let bundle: ArchiveBundle = serde_json::from_value(value)
        .map_err(|e| format!("failed to parse archive bundle JSON '{path}': {e}"))?;
    let report = verify_bundle(&bundle, &trust_root)
        .map_err(|e| format!("archive verification failed for '{path}': {e}"))?;
    serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize verification report: {e}"))
}

fn verify_incident(
    value: serde_json::Value,
    path: &str,
    trust_root: &TrustRoot,
) -> Result<String, String> {
    let bundle: IncidentBundle = serde_json::from_value(value)
        .map_err(|e| format!("failed to parse incident bundle JSON '{path}': {e}"))?;
    let report = verify_incident_bundle(&bundle, trust_root)
        .map_err(|e| format!("incident bundle verification failed for '{path}': {e}"))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn trust_root_is_required() {
        assert!(parse_args(args(&["bundle.json"])).is_err());
        assert!(parse_args(args(&["--trust-root"])).is_err());
        assert!(parse_args(args(&["--trust-root", "ab", "a.json", "b.json"])).is_err());
    }

    #[test]
    fn parses_trust_root_and_path_in_any_order() -> Result<(), String> {
        let a = parse_args(args(&["bundle.json", "--trust-root", "ab"]))?;
        assert_eq!(a.trust_root_hex, "ab");
        assert_eq!(a.path, "bundle.json");
        Ok(())
    }
}
