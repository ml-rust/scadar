<div align="center">

# scadar

<h3>Open-source SCADA in Rust. Runs on plain Linux. Audit trail you can verify offline.</h3>

<p>
Supervise PLCs, RTUs, and IEDs, keep plant history, manage alarms, gate control writes, and prove what happened with a signed audit chain.
Designed for water, power distribution, oil and gas, manufacturing, and buildings.
</p>

<p>
  <a href="https://docs.rs/scadar"><strong>Docs</strong></a>
  ·
  <a href="https://crates.io/crates/scadar"><strong>Crate</strong></a>
  ·
  <a href="#try-it-in-60-seconds"><strong>Try It</strong></a>
  ·
  <a href="#roadmap"><strong>Roadmap</strong></a>
  ·
  <a href="#cli-tools"><strong>CLI Tools</strong></a>
  ·
  <a href="#workspace-crates"><strong>Crates</strong></a>
  ·
  <a href="#building-from-source"><strong>Build</strong></a>
</p>

<p>
  <a href="https://discord.gg/jBhFk9kHPg">
    <img src="https://img.shields.io/discord/1453357769720594543?label=Discord&logo=discord&logoColor=white&color=5865F2" alt="Join the Discord">
  </a>
</p>

<p>
  <a href="https://github.com/ml-rust/scadar/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/ml-rust/scadar/ci.yml?branch=main&label=ci" alt="CI status">
  </a>
  <a href="https://crates.io/crates/scadar">
    <img src="https://img.shields.io/crates/v/scadar" alt="crates.io">
  </a>
  <a href="https://docs.rs/scadar">
    <img src="https://img.shields.io/docsrs/scadar" alt="docs.rs">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/crates/l/scadar" alt="License">
  </a>
  <a href="https://github.com/ml-rust/scadar/stargazers">
    <img src="https://img.shields.io/github/stars/ml-rust/scadar?style=social" alt="GitHub stars">
  </a>
</p>

</div>

<p align="center">
  <img src="assets/hmi-preview.svg" alt="Illustrative scadar HMI screen for the wastewater demo scenario: process mimic, alarm banner, and historian trend" width="900">
</p>

`scadar` is an open, general-purpose supervisory control and data acquisition (SCADA) platform written in Rust. The goal is parity with commercial SCADA across water, power distribution, oil and gas, and manufacturing or building sites.

Today `scadar` is a set of libraries and CLI tools: Modbus TCP polling, ISA-18.2 alarms, a SQLite historian, gated control writes, lease-fenced HA, and a signed audit chain with an offline verifier. The single integrated server that wires them together is the next release. See [What Works Today](#what-works-today) and the [Roadmap](#roadmap).

The demo simulator and the screen above model a wastewater plant. The tag, alarm, and write models are industry-neutral.

## Why scadar

| Need | What scadar does |
| --- | --- |
| Prove what happened, without trusting the server | Ed25519-signed SHA-256 hash chain over alarms, operator actions, and reports. `scadar-verify` checks an archive offline against a pinned root key. No database needed. |
| Failover must never double-write to field devices | Lease-fenced Active-Standby pair. Each node uses its own fencing terms, and the controller's fence register refuses writes from a node holding a stale term. |
| Fewer memory-safety bugs on the attack surface | Written in Rust with `unsafe_code = "forbid"` in every scadar crate. `unwrap`, `expect`, and `panic` are denied by lint. |
| Your data stays readable without scadar | Open YAML tag catalog, plain SQLite storage, JSON archive bundles. Apache-2.0. |
| No Windows Server or database licences | Runs on plain Linux. Embedded SQLite historian. Offline vendored source release for air-gapped sites. |
| Bad data must not hide a real alarm | Bad or stale input holds the alarm and raises a quality alarm. |

## Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="scadar architecture: PLCs, RTUs, IEDs and meters, fieldr codecs, scadar-core, historian and audit chain, browser HMI, one-way OT to IT boundary, active and standby nodes with a witness" width="900">
</p>

- `fieldr` owns field protocol codecs. Modbus TCP ships today.
- `scadar-core` holds the live value table, alarms, command gates, watchdog, auth, security monitors, and HA state.
- `scadar-store` and `scadar-worm` persist history, ingest, and the audit chain. `scadar-worm` has no SQLite dependency.
- Data leaves the OT zone one way. IT systems receive syslog, reports, and archive bundles. Nothing writes back.

## What Works Today

Each version below is published on crates.io.

| Capability | Crate | Released in |
| --- | --- | --- |
| VTQ live value table (`Cvt`), versioned YAML/JSON tag catalog | `scadar-core` | v0.1.0 |
| ISA-18.2 alarm state machine | `scadar-core` | v0.1.0 |
| SQLite WAL historian and audit store, Swinging Door Trending | `scadar-store` | v0.1.0 |
| SHA-256 hash chain, Merkle root, offline bundle verifier | `scadar-worm` | v0.1.0 |
| SVG binding validator, binary WebSocket delta codec | `scadar-hmi` | v0.1.0 |
| Alarm manager: bounded shelve and out-of-service, flood detection, visible suppression, quality alarms | `scadar-core` | v0.2.0 |
| Select-before-operate gate, per-tag write policy (`single`, `sbo`, `sbo_four_eyes`), `WriteAuthorizer` | `scadar-core` | v0.2.0 |
| PLC heartbeat watchdog, run-hour and start counters | `scadar-core` | v0.2.0 |
| Lease-fenced Active-Standby HA state machine with witness | `scadar-core` | v0.2.0 |
| Role-based access control designed to IEC 62443-4-2 SL-2 requirements (not certified), break-glass, idle read-only downgrade | `scadar-core` | v0.2.0 |
| RFC 5424 syslog and CEF security events, shift handover logbook | `scadar-core` | v0.2.0 |
| Bitemporal manual samples, sealed compliance reports (effluent standards today) | `scadar-store` | v0.2.0 |
| Ed25519-signed records and manifests, HA epoch in every hash, root-anchored key trust store | `scadar-worm` | v0.2.0 |
| ISA-101 mimic composer, delta fan-out per viewport | `scadar-hmi` | v0.2.0 |
| Modbus TCP shadow historian, simulator, migrator, FAT suite, offline vendored release | `scadar` | v0.2.0 |
| Tag classes (`telemetry`, `compliance`, `soe`): compliance and SOE tags stored raw, never compressed or dropped | `scadar-core`, `scadar-store` | v0.3.0 |
| Critical ingest routed to a spill, `SCADA_STORAGE_DEGRADED` condition | `scadar-core` | v0.3.0 |
| Argon2id password hashing with rehash on login, FIPS-approved PBKDF2 mode | `scadar-core` | v0.3.0 |
| Security monitors: event aggregator, login failure bursts, time sync, certificate expiry | `scadar-core` | v0.4.0 |
| At-least-once ingest pipeline, crash-safe checksummed spill file | `scadar-store` | v0.4.0 |
| One `scadar run` server: Modbus TCP drivers, live alarms, select-before-operate writes with readback, history, audit chain | `scadar-server`, `scadar` | v0.5.0 |
| Web API, Prometheus metrics, operator logins (`scadar add-user`), live WebSocket feed | `scadar-server` | v0.5.0 |
| Active-standby pair with signed lease polling and per-node fencing terms | `scadar-server`, `scadar-core` | v0.5.0 |
| `scadar-fat` runs `FAT-01`..`FAT-08` against the real binaries; [operations guide](docs/operations.md), [threat model](docs/threat-model.md), systemd unit | `scadar` | v0.5.0 |

Not yet available: protocols other than Modbus TCP, OPC UA, and state replication between the two nodes of a pair.

## Try It in 60 Seconds

Run the virtual plant PLC in one terminal and the dashboard server in another:

```bash
# Terminal 1: start a virtual Modbus TCP plant PLC (wastewater demo scenario)
cargo run --bin scadar-sim -- --bind 127.0.0.1:15020

# Terminal 2: start the historian and dashboard at http://127.0.0.1:8080
# Demo only: a throwaway Ed25519 signing seed (64 lowercase hex characters)
export SCADAR_SIGNING_SEED_HEX=$(openssl rand -hex 32)
cargo run --bin scadar-shadow -- --plc 127.0.0.1:15020 --http 127.0.0.1:8080
```

Run the automated Factory Acceptance Test (FAT) suite. It starts its own simulators and `scadar run` nodes on free loopback ports and needs neither terminal above:

```bash
cargo build --bins
target/debug/scadar-fat run --workdir fat-work --report fat-report.json --markdown fat-report.md
```

## Safety Model

<p align="center">
  <img src="assets/safety-model.svg" alt="scadar command path through role check, select-before-operate, four-eyes, fencing check to PLC write, and the PLC-side heartbeat watchdog loop" width="900">
</p>

| Rule | Mechanism |
| --- | --- |
| No software safety interlocks | Interlocks and trips stay in PLC logic and hardwiring. scadar only supervises. |
| Every write is authorized | `WriteAuthorizer` checks remote mode, PLC quality, HA leadership, fencing term, role, and write policy. |
| Two-step writes | `SboGate`: select one tag, operate within the TTL (at most 5 s), or the reservation expires. |
| Four-eyes on critical tags | `sbo_four_eyes` write policy demands a second, distinct operator. |
| Comms loss falls back to the PLC | `PlcWatchdog` writes a rising heartbeat. The PLC program reverts to local AUTO when it stalls. |
| No split-brain writes | `HaController` and `FencingGuard` reject writes from a node without the current lease term. |
| Bad data never clears an alarm | Bad, stale, and config-error samples hold the alarm and raise a quality alarm. |
| Emergency access stays open | Break-glass login is time-limited and audited. |

## Audit and Evidence Chain

<p align="center">
  <img src="assets/audit-chain.svg" alt="scadar audit chain: hash-chained signed records, sealed manifest with Merkle root, archive bundle verified offline by scadar-verify against a pinned trust root" width="900">
</p>

- Every record hashes the previous record's hash. Editing one record breaks every later hash.
- Each record and each sealed manifest carries an Ed25519 signature.
- The hash binds the HA epoch, so a failover cannot fork the chain unnoticed.
- A pinned root key signs every key admission, rotation, and revocation.
- `scadar-verify` checks chain, Merkle root, signatures, and key trust offline. It needs no database.
- v1 archives and databases are refused, not silently re-signed.

## Roadmap

<p align="center">
  <img src="assets/roadmap.svg" alt="scadar roadmap: shipped v0.1 to v0.4, then v0.5 integrated server, v0.6 OPC UA, v0.7 historian queries, then later capabilities" width="900">
</p>

Tag numbers are plans, not dates. A tag moves with its content.

| Stage | Capabilities |
| --- | --- |
| Shipped (v0.1 to v0.5) | Everything in [What Works Today](#what-works-today). |
| v0.6: OPC UA | OPC UA server. OPC UA client as a driver. |
| v0.7: historian queries | Aggregates, interpolation, totalizers. Cold archive in an open schema. |
| Later | Signed incident bundle. Config reload with two-person approval and rollback. Replicated HA log over mTLS. Directory sign-in (LDAP, OIDC, MFA). Equipment templates with CSV round-trip. Built-in operator screens (ISA-101). Alarm call-out. DNP3, IEC 60870-5-104, and MQTT Sparkplug. Importers from other SCADA systems. |

Interlocks stay in the PLC at every stage.

## CLI Tools

| Binary | What It Does |
| --- | --- |
| `scadar` | Runs a site from one YAML config (`scadar run`), checks configs (`check-config`), and creates logins (`add-user`) |
| `scadar-shadow` | Polls Modbus TCP PLCs read-only, saves compressed history and audit logs, and serves the browser dashboard |
| `scadar-sim` | Simulates a Modbus TCP plant PLC for demos, training, and CI tests; pick a process with `--scenario` (`wastewater`, `pump-station`, `feeder`, `tank-farm`) |
| `scadar-fat` | Runs `FAT-01`..`FAT-08` against the real `scadar` and `scadar-sim` binaries and exports JSON (optionally signed) and Markdown sign-off reports |
| `scadar-migrate` | Converts legacy OpenSCADA CSV and SQLite tag tables into validated `schema_version = 1` YAML |
| `scadar-verify` | Checks signed WORM archives and key rotation records offline against a pinned trust root, without SQLite |

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `scadar` | Facade crate (`default = ["hmi"]`), FAT/SAT suite, and all CLI binaries |
| `scadar-server` | Server config, field drivers, deterministic runtime engine, node host, web API, and active-standby pair |
| `scadar-worm` | Ed25519-signed SHA-256 hash chain, Merkle proofs, root-anchored key trust store, and offline archive checker |
| `scadar-core` | Live tag table, tag catalog and classes, ISA-18.2 alarms, SBO gate, `WriteAuthorizer`, PLC watchdog, ingest policy, RBAC and Argon2id auth, security monitors, and Active-Standby HA |
| `scadar-store` | Storage traits, WAL-mode SQLite store, Swinging Door compression, `HistorianWriter`, at-least-once `IngestPipeline`, `FileSpill`, manual samples, and sealed compliance reports |
| `scadar-hmi` | SVG binding checker (`data-tag`, `data-bind`, `data-faceplate`), ISA-101 mimic composer, delta fan-out, and 13-byte binary WebSocket delta codec |

## Quick Start

Requires Rust 1.95 or newer. Add `scadar`:

```bash
cargo add scadar
```

Update a live tag, trigger an ISA-18.2 alarm, and encode a 13-byte dashboard update:

```rust
use scadar::core::{
    AlarmEvent, AlarmMachine, AlarmState, Cvt, Quality, TagId, TagValue, VtqSample,
};
use scadar::hmi::BinaryDelta;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cvt = Cvt::new();
    let sample = VtqSample::new(TagId(101), TagValue::Float(42.5), 1_700_000_000_000, Quality::Good);
    cvt.update(sample)?;

    let mut alarm = AlarmMachine::new(TagId(101));
    assert_eq!(alarm.state(), AlarmState::Normal);
    alarm.apply(AlarmEvent::Activate, 1_700_000_000_000)?;
    assert_eq!(alarm.state(), AlarmState::UnackActive);

    let delta = BinaryDelta::new(101, 42.5, Quality::Good);
    let wire = delta.encode();
    assert_eq!(BinaryDelta::decode(&wire)?, delta);
    Ok(())
}
```

Check a sealed archive offline against the pinned Ed25519 trust root (raw 32-byte public key as hex):

```bash
cargo run --bin scadar-verify -- --trust-root <64-hex-root-public-key> path/to/archive-bundle.json
```

`scadar-shadow` signs audit records with the Ed25519 seed in `SCADAR_SIGNING_SEED_HEX` (64 lowercase hex characters, required) and stamps them with the HA epoch in `SCADAR_EPOCH` (default `1`).

## Building from Source

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --all-targets
cargo test --workspace --doc
```

The vendored release archive builds offline: `cargo build --offline --locked --release`.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). The [threat model](docs/threat-model.md) lists the controls in place and their limits.

## License

Apache-2.0. See [LICENSE](LICENSE).
