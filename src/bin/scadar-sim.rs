//! Live Modbus TCP virtual PLC simulator.
//!
//! Thin CLI over [`scadar::sim`]: pick a scenario with `--scenario`, print its register map with
//! `--print-map`, and optionally open the fault-control port with `--control`.

use std::env;
use std::process::ExitCode;

use scadar::sim::{SimError, SimServer, parse_args, usage};

fn run() -> Result<(), SimError> {
    let Some(cfg) = parse_args(env::args().skip(1))? else {
        println!("{}", usage());
        return Ok(());
    };
    if cfg.print_map {
        print!("{}", cfg.scenario.render_map());
        return Ok(());
    }
    let server = SimServer::bind(&cfg)?;
    if let Some(addr) = server.control_addr()? {
        eprintln!("scadar-sim control port on {addr}");
    }
    server.serve()
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}
