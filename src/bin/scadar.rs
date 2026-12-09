//! `scadar` server command line: run a node, check a configuration, and print the example
//! configuration.

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use scadar_server::{Host, HostOptions, ShutdownHandle, SystemClock, load};

const EXAMPLE_CONFIG: &str = include_str!("../../examples/server/scadar.yaml");
const EXAMPLE_CATALOG: &str = include_str!("../../examples/server/catalog.yaml");

const USAGE: &str = "usage: scadar <command>
  check-config <path>       load and validate a server configuration
  print-default-config      print an annotated example configuration
  print-default-catalog     print the example tag catalog it refers to
  run --config <path> [--stop-file <path>] [--stop-on-stdin-eof]
                            run a node until SIGINT, SIGTERM, or SIGHUP arrives, the
                            stop file appears, or stdin closes; relative storage paths
                            resolve against the config directory";

/// How often the stop file is checked.
const STOP_FILE_POLL: Duration = Duration::from_millis(500);

struct RunArgs<'a> {
    config: &'a str,
    stop_file: Option<PathBuf>,
    stdin_eof: bool,
}

fn parse_run<'a>(args: &[&'a str]) -> Result<RunArgs<'a>, String> {
    let mut config = None;
    let mut stop_file = None;
    let mut stdin_eof = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match *arg {
            "--config" => config = it.next().copied(),
            "--stop-file" => stop_file = it.next().map(PathBuf::from),
            "--stop-on-stdin-eof" => stdin_eof = true,
            _ => return Err(USAGE.to_owned()),
        }
    }
    Ok(RunArgs {
        config: config.ok_or_else(|| USAGE.to_owned())?,
        stop_file,
        stdin_eof,
    })
}

fn run_node(args: &[&str]) -> Result<(), String> {
    let args = parse_run(args)?;
    let path = Path::new(args.config);
    let loaded = load(path).map_err(|e| e.to_string())?;
    let node = loaded.config.node.id.clone();
    let mut options = HostOptions::new(Arc::new(SystemClock));
    options.base_dir = path.parent().map(Path::to_path_buf);
    let stop = ShutdownHandle::new();
    let on_signal = stop.clone();
    if let Err(e) = ctrlc::set_handler(move || on_signal.request()) {
        eprintln!(
            "scadar: warning: cannot install the stop signal handler ({e}); stop with --stop-file or --stop-on-stdin-eof"
        );
    }
    if let Some(file) = args.stop_file {
        if file.exists() {
            return Err(format!(
                "stop file {} already exists; remove it first",
                file.display()
            ));
        }
        stop.watch_stop_file(file, STOP_FILE_POLL)
            .map_err(|e| e.to_string())?;
    }
    if args.stdin_eof {
        stop.watch_stdin_eof().map_err(|e| e.to_string())?;
    }
    let host = Host::build(loaded, options).map_err(|e| e.to_string())?;
    let health = host.health();
    println!(
        "scadar: node {node} running ({} drivers, next audit sequence {})",
        health.drivers.len(),
        health.audit_next_sequence
    );
    let report = host.run_until(&stop);
    let json = serde_json::to_string(&report).map_err(|e| e.to_string())?;
    println!("scadar: node {node} stopped {json}");
    if report.clean() {
        Ok(())
    } else {
        Err("shutdown was not clean; see the report above".to_owned())
    }
}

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
        ["run", rest @ ..] => run_node(rest),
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
