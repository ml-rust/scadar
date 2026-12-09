<div align="center">

# scadar

<h3>Open-source SCADA in pure Rust. One binary. Zero cloud lock-in.</h3>

<p>
Monitor PLCs, keep years of plant history, manage alarms, and prove what happened with a tamper-evident audit trail.
No JVM, no Windows Server, no SQL Server licenses.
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
  <img src="assets/hmi-preview.svg" alt="scadar plant dashboard and trend preview" width="900">
</p>

`scadar` is a supervisory control and data acquisition (SCADA) system for process plants, written in Rust.
Today it polls Modbus TCP PLCs, stores compressed history in SQLite, signs and hash-chains every audit event, and serves a browser HMI.
It is growing into a full supervisory system for water and wastewater plants: replicated failover, controlled writes, and signed reports.

## Why scadar

| Problem in legacy plants | What scadar does |
| --- | --- |
| Historian keeps days, not years | Embedded SQLite WAL historian with Swinging Door compression. No database server. |
| No audit trail, or one anyone can edit | Ed25519-signed SHA-256 hash chain over alarms, operator actions, and reports. Checked offline by `scadar-verify`. |
| Failover can split-brain and double-write to PLCs | Lease-fenced Active-Standby with a witness. A stale node cannot write. |
| Fat Windows clients on every desk | Browser HMI with ISA-101 SVG mimics. No client install. |
| Proprietary formats and per-core licenses | Apache-2.0, open YAML config, open storage, one static binary on Linux. |

## Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="scadar architecture: field devices, fieldr codecs, scadar-core, historian and audit chain, browser HMI, one-way OT to IT boundary, active and standby nodes with a witness" width="900">
</p>

- `fieldr` owns field protocol codecs. Modbus TCP ships today.
- `scadar-core` holds the live value table, alarms, command gates, watchdog, and HA state.
- `scadar-store` and `scadar-worm` persist history and the audit chain. `scadar-worm` has no SQLite dependency.
- Data leaves the OT zone one way. IT systems receive syslog, reports, and archive bundles. Nothing writes back.

## What Works Today

"0.1.0" is on crates.io. "main" is merged and unreleased (next release: 0.2.0).

| Capability | Crate | Status |
| --- | --- | --- |
| VTQ live value table (`Cvt`), versioned YAML/JSON tag catalog | `scadar-core` | 0.1.0 |
| ISA-18.2 alarm state machine | `scadar-core` | 0.1.0 |
| Alarm manager: bounded shelve and out-of-service, flood detection, visible suppression | `scadar-core` | main |
| Quality-aware alarms: bad or stale input holds state and raises a quality alarm | `scadar-core` | main |
| Select-before-operate gate with optional four-eyes approval | `scadar-core` | main |
| PLC heartbeat watchdog (`Remote`, `Advisory`, `LocalAuto`) | `scadar-core` | main |
| Lease-fenced Active-Standby HA state machine with witness | `scadar-core` | main |
| Role-based access control (modelled on IEC 62443-4-2), local password fallback, break-glass, idle read-only downgrade | `scadar-core` | main |
| RFC 5424 syslog and CEF security event formatting | `scadar-core` | main |
| Shift handover logbook | `scadar-core` | main |
| SQLite WAL historian and audit store, Swinging Door Trending | `scadar-store` | 0.1.0 |
| Bitemporal manual lab samples, sealed effluent compliance reports | `scadar-store` | main |
| SHA-256 hash chain, Merkle root, offline bundle verifier | `scadar-worm` | 0.1.0 |
| Ed25519-signed records and manifests, HA epoch in every hash, root-anchored key trust store with signed rotation and revocation | `scadar-worm` | main |
| SVG binding validator, 13-byte binary WebSocket delta | `scadar-hmi` | 0.1.0 |
| ISA-101 mimic composer, delta fan-out per viewport | `scadar-hmi` | main |
| Shadow historian, simulator, migrator, FAT suite, offline vendored release | `scadar` | main |

`scadar-shadow` is read-only today. Command gates exist as library primitives; runtime wiring is on the [roadmap](#roadmap).

## Try It in 60 Seconds

Run the virtual plant PLC in one terminal and the dashboard server in another:

```bash
# Terminal 1: start a virtual Modbus TCP plant PLC
cargo run --bin scadar-sim -- --bind 127.0.0.1:15020

# Terminal 2: start the historian and dashboard at http://127.0.0.1:8080
# Demo only: a throwaway Ed25519 signing seed (64 lowercase hex characters)
export SCADAR_SIGNING_SEED_HEX=$(openssl rand -hex 32)
cargo run --bin scadar-shadow -- --plc 127.0.0.1:15020 --http 127.0.0.1:8080
```

Run the automated Factory Acceptance Test (FAT) suite against the virtual PLC:

```bash
cargo run --bin scadar-fat -- --plc 127.0.0.1:15020 --output fat-report.json --markdown fat-report.md
```

## Safety Model

<p align="center">
  <img src="assets/safety-model.svg" alt="scadar command path through role check, select-before-operate, four-eyes, fencing check to PLC write, and the PLC-side heartbeat watchdog loop" width="900">
</p>

| Rule | Mechanism |
| --- | --- |
| No software safety interlocks | Interlocks and trips stay in PLC logic and hardwiring. scadar only supervises. |
| Two-step writes | `SboGate`: select one tag, operate within the TTL (default 5 s), or the reservation expires. |
| Four-eyes on critical tags | `SboConfig::require_second_approver` demands a second, distinct operator. |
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
- Goal: a tamper-evident audit trail admissible as evidence.

## Roadmap

<p align="center">
  <img src="assets/roadmap.svg" alt="scadar roadmap in four stages: shipped, in progress, next, later" width="900">
</p>

| Stage | Capabilities |
| --- | --- |
| Shipped | Everything in [What Works Today](#what-works-today). |
| In progress | SBO TTL cap, per-tag write policy (`single`, `sbo`, `sbo_four_eyes`), write authorizer. Equipment runtime and start counters. Argon2id fallback password hashing. |
| Next | Alarm and command runtime wiring. mTLS HA transport with a replicated audit, alarm, and command log. 6-hour incident forensic bundle, OT security alerts, certificate expiry alerts, time-sync health. Signed FAT acceptance sheets. Config reload with two-person approval and rollback. Operator training replay. systemd and hardware watchdog. Backup and restore. |
| Later | Parquet cold archive with a frozen open schema, readable without scadar. Signed PDF/A-3 compliance reports. TPM-backed signer. DNP3, IEC-104, and Sparkplug B telemetry. One-way data-diode replicator. Advisory process twin (activated sludge models) and energy optimisation. Air-gapped operator copilot. |

The advisory twin never writes to a PLC. Interlocks stay in the PLC at every stage.

## CLI Tools

| Binary | What It Does |
| --- | --- |
| `scadar-shadow` | Polls Modbus TCP PLCs, saves compressed history and audit logs, and serves the browser dashboard |
| `scadar-sim` | Simulates a Modbus TCP plant PLC for demos, training, and CI tests |
| `scadar-fat` | Runs automated FAT/SAT checks (`FAT-01`..`FAT-04`) and exports JSON and Markdown sign-off reports |
| `scadar-migrate` | Converts legacy OpenSCADA CSV and SQLite tag tables into validated `schema_version = 1` YAML |
| `scadar-verify` | Checks signed WORM archives and key rotation records offline against a pinned trust root, without SQLite |

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `scadar` | Facade crate (`default = ["hmi"]`), FAT/SAT suite, and all CLI binaries |
| `scadar-worm` | Ed25519-signed SHA-256 hash chain, Merkle proofs, root-anchored key trust store, and offline archive checker |
| `scadar-core` | Live tag table, YAML/JSON config, ISA-18.2 alarms, SBO gate, PLC watchdog, shift logbook, RBAC/break-glass auth, and Active-Standby HA |
| `scadar-store` | Storage traits, WAL-mode SQLite store, Swinging Door compression, manual lab entries, and sealed compliance reports |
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

## License

Apache-2.0. See [LICENSE](LICENSE).
