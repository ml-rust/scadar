//! `scadar` server command line: configuration checking and the example configuration.

use std::env;
use std::path::Path;
use std::process::ExitCode;

use scadar_server::load;

const EXAMPLE_CONFIG: &str = include_str!("../../examples/server/scadar.yaml");
const EXAMPLE_CATALOG: &str = include_str!("../../examples/server/catalog.yaml");

const USAGE: &str = "usage: scadar <command>
  check-config <path>       load and validate a server configuration
  print-default-config      print an annotated example configuration
  print-default-catalog     print the example tag catalog it refers to
  run                       not yet available";

fn check_config(path: &str) -> Result<(), String> {
    let loaded = load(Path::new(path)).map_err(|e| e.to_string())?;
    let cfg = &loaded.config;
    println!(
        "OK: {path} (node {}, {} drivers, {} alarms, {} catalog tags)",
        cfg.node.id,
        cfg.drivers.len(),
        cfg.alarms.len(),
        loaded.catalog.tags.len()
    );
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["check-config", path] => check_config(path),
        ["print-default-config"] => {
            print!("{EXAMPLE_CONFIG}");
            Ok(())
        }
        ["print-default-catalog"] => {
            print!("{EXAMPLE_CATALOG}");
            Ok(())
        }
        ["run", ..] => Err("'run' is not yet available in this release".to_owned()),
        _ => Err(USAGE.to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
    }
}
