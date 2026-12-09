<div align="center">

# scadar

<h3>Open-source SCADA in pure Rust. One binary. Zero cloud lock-in.</h3>

<p>
Monitor PLCs, record years of plant history, manage alarms, and prove audit compliance locally.
No JVM, no Windows Server, and no SQL Server licenses.
</p>

<p>
  <a href="https://docs.rs/scadar"><strong>Docs</strong></a>
  ·
  <a href="https://crates.io/crates/scadar"><strong>Crate</strong></a>
  ·
  <a href="#try-it-in-60-seconds"><strong>Try It</strong></a>
  ·
  <a href="#cli-tools"><strong>CLI Tools</strong></a>
  ·
  <a href="#workspace-crates"><strong>Crates</strong></a>
  ·
  <a href="#quick-start"><strong>Quick Start</strong></a>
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

`scadar` monitors industrial plants, saves long-term sensor history, and serves a browser dashboard from one Rust binary.

- **Long-term data storage**: Save years of sensor readings and manual lab tests in embedded SQLite without external database servers.
- **Tamper-evident audit logs**: Hash-chain every alarm, operator action, and compliance report with SHA-256 and check archives offline.
- **Safe plant control**: Gate remote commands with select-before-operate timers, dual-operator approval, and automatic local fallback on comms loss.
- **Offline security**: Enforce role-based access, local password fallback, idle read-only downgrade, and emergency break-glass login without cloud servers.
- **Browser dashboard**: Display live plant diagrams and 24-hour trends in any modern browser over 13-byte binary updates.

## Try It in 60 Seconds

Run the virtual plant PLC in one terminal and the dashboard server in another:

```bash
# Terminal 1: start a virtual Modbus TCP plant PLC
cargo run --bin scadar-sim -- --bind 127.0.0.1:15020

# Terminal 2: start the historian and dashboard at http://127.0.0.1:8080
cargo run --bin scadar-shadow -- --plc 127.0.0.1:15020 --http 127.0.0.1:8080
```

Run the automated Factory Acceptance Test (FAT) suite against the virtual PLC:

```bash
cargo run --bin scadar-fat -- --plc 127.0.0.1:15020 --output fat-report.json --markdown fat-report.md
```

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
| `scadar-hmi` | SVG binding checker (`data-tag`, `data-bind`, `data-faceplate`) and 13-byte binary WebSocket delta codec |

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
