//! Factory acceptance test (FAT) runner for `scadar`.
//!
//! `scadar-fat run` starts `scadar-sim` and `scadar run` nodes as child processes on
//! loopback, runs `FAT-01`..`FAT-08` against their public interfaces, prints the JSON
//! report, optionally writes JSON and Markdown copies and signs the report, and exits `0`
//! only when every check passed.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use scadar::{FatOptions, parse_seed_hex, run_fat};

const USAGE: &str =
    "usage: scadar-fat run [--scadar PATH] [--sim PATH] [--verify PATH] [--workdir DIR]
                      [--report PATH] [--markdown PATH] [--sign-seed PATH --sign-kid KID]
  --scadar     scadar binary under test (default: next to scadar-fat)
  --sim        scadar-sim binary used as the PLC (default: next to scadar-fat)
  --verify     scadar-verify binary FAT-03 also runs (default: next to scadar-fat, if present)
  --workdir    directory for configs, databases, bundles, and logs (default: ./fat-work);
               each run uses a new run-<ms> subdirectory
  --report     write the JSON report here
  --markdown   write a Markdown summary here
  --sign-seed  sign the report with the Ed25519 seed in this file (64 hex characters)
  --sign-kid   key id recorded with the signature (default: fat-report)
Exit status: 0 when all checks pass, 1 when a check fails, 2 on a usage or setup error.";

/// Parsed `run` options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Cli {
    scadar: Option<PathBuf>,
    sim: Option<PathBuf>,
    verify: Option<PathBuf>,
    workdir: Option<PathBuf>,
    report: Option<PathBuf>,
    markdown: Option<PathBuf>,
    sign_seed: Option<PathBuf>,
    sign_kid: Option<String>,
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Option<Cli>, String> {
    let mut iter = args.into_iter();
    match iter.next().as_deref() {
        Some("run") => {}
        Some("-h" | "--help") | None => return Ok(None),
        Some(other) => return Err(format!("unknown command '{other}'\n{USAGE}")),
    }
    let mut cli = Cli::default();
    while let Some(arg) = iter.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            return Ok(None);
        }
        let mut value = || {
            iter.next()
                .ok_or_else(|| format!("missing value for {arg}\n{USAGE}"))
        };
        match arg.as_str() {
            "--scadar" => cli.scadar = Some(value()?.into()),
            "--sim" => cli.sim = Some(value()?.into()),
            "--verify" => cli.verify = Some(value()?.into()),
            "--workdir" => cli.workdir = Some(value()?.into()),
            "--report" => cli.report = Some(value()?.into()),
            "--markdown" => cli.markdown = Some(value()?.into()),
            "--sign-seed" => cli.sign_seed = Some(value()?.into()),
            "--sign-kid" => cli.sign_kid = Some(value()?),
            other => return Err(format!("unknown argument '{other}'\n{USAGE}")),
        }
    }
    if cli.sign_kid.is_some() && cli.sign_seed.is_none() {
        return Err(format!("--sign-kid needs --sign-seed\n{USAGE}"));
    }
    Ok(Some(cli))
}

/// `name` (with the platform suffix) next to the running executable.
fn sibling(name: &str) -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    Some(
        exe.parent()?
            .join(format!("{name}{}", env::consts::EXE_SUFFIX)),
    )
}

fn write_file(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create '{}': {e}", parent.display()))?;
    }
    fs::write(path, contents).map_err(|e| format!("cannot write '{}': {e}", path.display()))
}

fn run(cli: Cli) -> Result<bool, String> {
    let required = |given: Option<PathBuf>, name: &str| {
        given
            .or_else(|| sibling(name))
            .ok_or_else(|| format!("cannot locate {name}; pass its path\n{USAGE}"))
    };
    let opts = FatOptions {
        scadar: required(cli.scadar, "scadar")?,
        sim: required(cli.sim, "scadar-sim")?,
        verify: cli
            .verify
            .or_else(|| sibling("scadar-verify").filter(|p| p.is_file())),
        workdir: cli.workdir.unwrap_or_else(|| PathBuf::from("fat-work")),
    };
    let seed = cli
        .sign_seed
        .as_deref()
        .map(|path| {
            let text = fs::read_to_string(path)
                .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
            parse_seed_hex(&text).map_err(|e| e.to_string())
        })
        .transpose()?;
    let mut report = run_fat(&opts).map_err(|e| e.to_string())?;
    if let Some(seed) = seed {
        let kid = cli.sign_kid.as_deref().unwrap_or("fat-report");
        report.sign(kid, seed).map_err(|e| e.to_string())?;
    }
    let json = report
        .to_json()
        .map_err(|e| format!("cannot serialize the report: {e}"))?;
    if let Some(path) = &cli.report {
        write_file(path, &json)?;
    }
    if let Some(path) = &cli.markdown {
        write_file(path, &report.to_markdown())?;
    }
    println!("{json}");
    Ok(report.all_passed)
}

fn main() -> ExitCode {
    let cli = match parse_args(env::args().skip(1)) {
        Ok(Some(cli)) => cli,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    match run(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(msg) => {
            eprintln!("scadar-fat: {msg}");
            ExitCode::from(2)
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
    fn parses_run_flags() -> Result<(), String> {
        let cli = parse_args(args(&[
            "run",
            "--scadar",
            "bin/scadar",
            "--sim",
            "bin/scadar-sim",
            "--workdir",
            "w",
            "--report",
            "r.json",
            "--sign-seed",
            "seed.hex",
        ]))?
        .ok_or("expected options")?;
        assert_eq!(cli.scadar, Some(PathBuf::from("bin/scadar")));
        assert_eq!(cli.sim, Some(PathBuf::from("bin/scadar-sim")));
        assert_eq!(cli.workdir, Some(PathBuf::from("w")));
        assert_eq!(cli.report, Some(PathBuf::from("r.json")));
        assert_eq!(cli.sign_seed, Some(PathBuf::from("seed.hex")));
        assert_eq!(cli.markdown, None);
        Ok(())
    }

    #[test]
    fn refuses_bad_input() -> Result<(), String> {
        assert!(parse_args(args(&[]))?.is_none());
        assert!(parse_args(args(&["run", "--help"]))?.is_none());
        assert!(parse_args(args(&["--plc", "127.0.0.1:502"])).is_err());
        assert!(parse_args(args(&["run", "--scadar"])).is_err());
        assert!(parse_args(args(&["run", "--bogus"])).is_err());
        assert!(parse_args(args(&["run", "--sign-kid", "k"])).is_err());
        Ok(())
    }
}
