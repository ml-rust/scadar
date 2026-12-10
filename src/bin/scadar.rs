//! `scadar` server command line: run a node, check a configuration, add a user, enrol a
//! TOTP second factor, export an incident bundle, generate HA pair certificates, and print
//! the example configuration.

use std::env;
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use scadar_core::Role;
use scadar_server::{
    Clock, ConfigDiff, Host, HostOptions, ShutdownHandle, SystemClock, add_user,
    check_mfa_enrolment, export_incident_offline, generate_pair_certs, load, parse_time_ms,
    totp_enrolment, write_totp_secret,
};
use zeroize::Zeroize;

const EXAMPLE_CONFIG: &str = include_str!("../../examples/server/scadar.yaml");
const EXAMPLE_CATALOG: &str = include_str!("../../examples/server/catalog.yaml");
const EXAMPLE_EQUIPMENT: &str = include_str!("../../examples/server/equipment/core.yaml");

const USAGE: &str = "usage: scadar <command>
  check-config <path>       load and validate a server configuration, and check that
                            every account of a security.mfa_required_roles role in
                            the user store has auth.users.<name>.totp
  config diff --config <current> --new <new> [--json]
                            validate <new> like check-config and list its changes
                            against <current>, each marked safe or sensitive
  print-default-config      print an annotated example configuration
  print-default-catalog     print the example tag catalog it refers to
  print-default-equipment   print the equipment type pack it refers to
  add-user --config <path> --user <name> --role <role>
                            create or replace a login in the config's auth.store_path;
                            reads the password from the first line of stdin; role is
                            viewer, operator, engineer, admin, or auditor
  totp-new --user <name> (--config <path> | --node <id>) [--out <file>]
                            print a new base32 TOTP secret and its otpauth:// URI for
                            an authenticator app (account <name>@<node id>); --out
                            also writes the secret to a new mode 0600 file, for
                            auth.users.<name>.totp: file:<file>
  incident-export --config <path> --from <time> --to <time> --out <path> [--actor <name>]
                            write a signed incident bundle for a window from the store of
                            a stopped node and seal an incident.export audit record; times
                            are Unix milliseconds or RFC 3339; verify the bundle with
                            scadar-verify --trust-root <printed public key>
  pair-certs --out <dir> --nodes <id>,<id>
                            write a private CA (ca.pem, ca.key) and a certificate and
                            key per node for ha.transport mtls; keys are mode 0600 and
                            existing files are never overwritten
  run --config <path> [--stop-file <path>] [--stop-on-stdin-eof]
                            run a node until SIGINT, SIGTERM, or SIGHUP arrives, the
                            stop file appears, or stdin closes; relative storage paths
                            resolve against the config directory";

/// Most bytes `add-user` reads from stdin for the password line, newline included.
const MAX_PASSWORD_LINE: u64 = 1_024;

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
    if let Some(addr) = host.http_addr() {
        eprintln!("scadar: http listening on {addr}");
    }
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

fn parse_role(name: &str) -> Result<Role, String> {
    Ok(match name {
        "viewer" => Role::Viewer,
        "operator" => Role::Operator,
        "engineer" => Role::Engineer,
        "admin" => Role::Admin,
        "auditor" => Role::Auditor,
        _ => return Err(format!("unknown role '{name}'\n{USAGE}")),
    })
}

fn add_user_cmd(args: &[&str]) -> Result<(), String> {
    let (mut config, mut user, mut role) = (None, None, None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match *arg {
            "--config" => config = it.next().copied(),
            "--user" => user = it.next().copied(),
            "--role" => role = it.next().copied(),
            _ => return Err(USAGE.to_owned()),
        }
    }
    let (Some(config), Some(user), Some(role)) = (config, user, role) else {
        return Err(USAGE.to_owned());
    };
    let role = parse_role(role)?;
    let path = Path::new(config);
    let loaded = load(path).map_err(|e| e.to_string())?;
    let mut password = String::new();
    let read = std::io::stdin()
        .lock()
        .take(MAX_PASSWORD_LINE)
        .read_line(&mut password);
    // A line cut off at the limit is refused rather than saved truncated.
    let complete = password.ends_with('\n')
        || u64::try_from(password.len()).is_ok_and(|n| n < MAX_PASSWORD_LINE);
    let trimmed = password.trim_end_matches(['\r', '\n']);
    let result = match read {
        Ok(_) if !complete => Err(format!(
            "password line longer than {MAX_PASSWORD_LINE} bytes"
        )),
        Ok(_) if trimmed.is_empty() => Err("no password on stdin".to_owned()),
        Ok(_) => add_user(&loaded, path.parent(), user, role, trimmed).map_err(|e| e.to_string()),
        Err(e) => Err(format!("reading the password: {e}")),
    };
    password.zeroize();
    let store = result?;
    println!("scadar: user {user} saved to {}", store.display());
    Ok(())
}

fn incident_export_cmd(args: &[&str]) -> Result<(), String> {
    let (mut config, mut from, mut to, mut out, mut actor) = (None, None, None, None, None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let slot = match *arg {
            "--config" => &mut config,
            "--from" => &mut from,
            "--to" => &mut to,
            "--out" => &mut out,
            "--actor" => &mut actor,
            _ => return Err(USAGE.to_owned()),
        };
        *slot = it.next().copied();
    }
    let (Some(config), Some(from), Some(to), Some(out)) = (config, from, to, out) else {
        return Err(USAGE.to_owned());
    };
    let window = (
        parse_time_ms(from).map_err(|e| e.to_string())?,
        parse_time_ms(to).map_err(|e| e.to_string())?,
    );
    let out = Path::new(out);
    if out.exists() {
        return Err(format!(
            "{} already exists; choose a new --out",
            out.display()
        ));
    }
    let path = Path::new(config);
    let loaded = load(path).map_err(|e| e.to_string())?;
    let now = i64::try_from(SystemClock.now_ms()).unwrap_or(i64::MAX);
    let exported = export_incident_offline(
        &loaded,
        path.parent(),
        window,
        actor.unwrap_or("local-cli"),
        now,
        out,
    )
    .map_err(|e| e.to_string())?;
    let r = &exported.record;
    println!(
        "scadar: incident bundle {} written to {} ({} audit records, sha256 {}); verify with scadar-verify --trust-root {}",
        r.incident_id,
        out.display(),
        r.records,
        r.bundle_sha256,
        exported.public_key_hex
    );
    Ok(())
}

fn check_config(path: &str) -> Result<(), String> {
    let file = Path::new(path);
    let loaded = load(file).map_err(|e| e.to_string())?;
    let mfa_users = check_mfa_enrolment(&loaded, file.parent()).map_err(|e| e.to_string())?;
    let cfg = &loaded.config;
    println!(
        "OK: {path} (node {}, {} drivers, {} equipment instances, {} alarms, {} catalog tags, {mfa_users} accounts with a second factor)",
        cfg.node.id,
        cfg.drivers.len(),
        cfg.equipment.len(),
        cfg.alarms.len(),
        loaded.catalog.tags.len()
    );
    if let Some(warning) = cfg.http.cleartext_warning(&cfg.http.bind) {
        eprintln!("warning: {warning}");
    }
    Ok(())
}

fn totp_new_cmd(args: &[&str]) -> Result<(), String> {
    let (mut user, mut config, mut node, mut out) = (None, None, None, None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let slot = match *arg {
            "--user" => &mut user,
            "--config" => &mut config,
            "--node" => &mut node,
            "--out" => &mut out,
            _ => return Err(USAGE.to_owned()),
        };
        *slot = it.next().copied();
    }
    let node = match (config, node) {
        (Some(config), None) => {
            load(Path::new(config))
                .map_err(|e| e.to_string())?
                .config
                .node
                .id
        }
        (None, Some(node)) => node.to_owned(),
        _ => return Err(format!("totp-new needs --config or --node\n{USAGE}")),
    };
    let user = user
        .filter(|u| !u.is_empty())
        .ok_or_else(|| USAGE.to_owned())?;
    let enrolment = totp_enrolment(user, &node).map_err(|e| e.to_string())?;
    if let Some(out) = out {
        write_totp_secret(Path::new(out), &enrolment).map_err(|e| e.to_string())?;
        eprintln!("scadar: secret written to {out}; set auth.users.{user}.totp: file:{out}");
    }
    println!("secret {}", enrolment.secret.as_str());
    println!("uri    {}", enrolment.uri.as_str());
    Ok(())
}

fn config_diff(args: &[&str]) -> Result<(), String> {
    let (mut current, mut new, mut as_json) = (None, None, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match *arg {
            "--config" => current = it.next().copied(),
            "--new" => new = it.next().copied(),
            "--json" => as_json = true,
            _ => return Err(USAGE.to_owned()),
        }
    }
    let (Some(current), Some(new)) = (current, new) else {
        return Err(USAGE.to_owned());
    };
    let old = load(Path::new(current)).map_err(|e| format!("{current}: {e}"))?;
    let next = load(Path::new(new)).map_err(|e| format!("{new}: {e}"))?;
    let diff = ConfigDiff::between(&old, &next);
    if as_json {
        let report = serde_json::json!({
            "current_sha": old.source.config_sha,
            "current_catalog_sha": old.source.catalog_sha,
            "new_sha": next.source.config_sha,
            "new_catalog_sha": next.source.catalog_sha,
            "current_equipment_sha": old.source.equipment_sha,
            "new_equipment_sha": next.source.equipment_sha,
            "sensitive": diff.sensitive(),
            "requires_restart": diff.needs_node_restart().count() > 0,
            "changes": diff.changes,
        });
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        println!("current {current} sha256 {}", old.source.config_sha);
        println!("new     {new} sha256 {}", next.source.config_sha);
        if old.source.catalog_sha != next.source.catalog_sha {
            println!("tag catalog file changed");
        }
        if old.source.equipment_sha != next.source.equipment_sha {
            println!("equipment type packs changed");
        }
        print!("{}", diff.render());
    }
    Ok(())
}

fn pair_certs_cmd(args: &[&str]) -> Result<(), String> {
    let (mut out, mut nodes) = (None, None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match *arg {
            "--out" => out = it.next().copied(),
            "--nodes" => nodes = it.next().copied(),
            other => {
                return Err(format!(
                    "pair-certs: unexpected argument '{other}'\n{USAGE}"
                ));
            }
        }
    }
    let (Some(out), Some(nodes)) = (out, nodes) else {
        return Err(format!("pair-certs needs --out and --nodes\n{USAGE}"));
    };
    let nodes: Vec<String> = nodes.split(',').map(|n| n.trim().to_owned()).collect();
    let files = generate_pair_certs(Path::new(out), &nodes).map_err(|e| e.to_string())?;
    println!(
        "ca certificate {} (ha.tls.peer_ca on every node)",
        files.ca_cert.display()
    );
    println!("ca key         {} (keep offline)", files.ca_key.display());
    for (node, cert, key) in &files.nodes {
        println!("{node}: cert {} key {}", cert.display(), key.display());
    }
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
        ["config", "diff", rest @ ..] => config_diff(rest),
        ["print-default-config"] => {
            print!("{EXAMPLE_CONFIG}");
            Ok(())
        }
        ["print-default-catalog"] => {
            print!("{EXAMPLE_CATALOG}");
            Ok(())
        }
        ["print-default-equipment"] => {
            print!("{EXAMPLE_EQUIPMENT}");
            Ok(())
        }
        ["run", rest @ ..] => run_node(rest),
        ["add-user", rest @ ..] => add_user_cmd(rest),
        ["incident-export", rest @ ..] => incident_export_cmd(rest),
        ["totp-new", rest @ ..] => totp_new_cmd(rest),
        ["pair-certs", rest @ ..] => pair_certs_cmd(rest),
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
