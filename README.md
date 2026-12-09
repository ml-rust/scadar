<div align="center">

# scadar

<h3>Pure-Rust SCADA runtime, cryptographic WORM audit chain, historian, and browser-first HMI workspace.</h3>

<p>
Deterministic VTQ Current Value Table, ISA-18.2 alarm management, SHA-256 WORM archive verification with TPM key continuity,
embedded SQLite historian with Swinging Door Trending compression, and SVG HMI binding validation with 13-byte binary WebSocket deltas.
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
  <img src="assets/hmi-preview.svg" alt="scadar ISA-101 shadow historian and process overview" width="900">
</p>

`scadar` is a pure-Rust (`#![forbid(unsafe_code)]`) open-source SCADA runtime, historian, and browser-first HMI. Run a full plant monitoring stack from a single static binary — no JVM, no Windows Server, no SQL Server licenses, and no cloud dependency.

- **Drop-in shadow historian & audit trail**: Poll existing Modbus TCP PLCs alongside legacy SCADA, compress streams with Swinging Door Trending (SDT) into WAL-mode SQLite, fuse backdated manual lab samples (`BOD5`, `COD`, `TSS`), and seal tamper-evident SHA-256 WORM compliance archives verified offline by `scadar-verify`.
- **Control safety & HA built in**: Supervisory Select-Before-Operate (`SboGate`) with TTL and 4-eyes approval, PLC comms heartbeat watchdog reverting to `LocalAuto` on timeout, electronic shift handover logbook, and lease-fenced Active-Standby HA with monotonic fencing tokens.
- **Safety-first IEC 62443 security**: Offline PBKDF2-HMAC-SHA256 credential fallback, RBAC separation of duties, remote exponential backoff that never locks local control-room consoles, emergency Break-Glass override with critical SIEM alerts, and read-only idle session downgrade (never blanks live P&IDs).
- **Zero-bundler browser HMI**: Vanilla ES2022 + Canvas 2D + SVG 1.1 live dashboard over 13-byte binary deltas and SSE — works offline in any ESR browser for decades.

## Try It in 60 Seconds

Start the virtual plant PLC in one terminal and the Shadow Historian + Web UI in another:

```bash
# Terminal 1: virtual Modbus TCP plant PLC
cargo run --bin scadar-sim -- --bind 127.0.0.1:15020

# Terminal 2: live shadow historian + read-only dashboard at http://127.0.0.1:8080
cargo run --bin scadar-shadow -- --plc 127.0.0.1:15020 --http 127.0.0.1:8080
```

Run the automated Factory Acceptance Test (FAT) suite against the live simulator:

```bash
cargo run --bin scadar-fat -- --plc 127.0.0.1:15020 --output fat-report.json --markdown fat-report.md
```

## CLI Tools

| Binary | What It Does |
| --- | --- |
| `scadar-shadow` | Live Modbus TCP shadow historian, WORM audit logger, compliance API, and browser dashboard (`http://127.0.0.1:8080`) |
| `scadar-sim` | Virtual Modbus TCP plant PLC simulator for local demos, operator training, and CI soak tests |
| `scadar-fat` | Automated FAT/SAT acceptance runner (`FAT-01`..`FAT-04`: Modbus loop, ISA-18.2 alarms, WORM tamper, HA fencing) exporting JSON & Markdown sign-off sheets |
| `scadar-migrate` | Imports legacy OpenSCADA CSV/SQLite tag and alarm configs into validated `schema_version = 1` YAML |
| `scadar-verify` | Standalone, zero-SQLite offline cryptographic verifier for sealed WORM archives and TPM key continuity |

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `scadar` | Facade crate (`default = ["hmi"]`), FAT/SAT runner (`fat`), and CLI binaries (`scadar-shadow`, `scadar-sim`, `scadar-fat`, `scadar-migrate`, `scadar-verify`) |
| `scadar-worm` | Zero-SQLite SHA-256 hash chain, Merkle root builder, `KeyTrustStore` with TPM-replacement continuity records, and manifest verifier |
| `scadar-core` | VTQ `Cvt`, versioned YAML/JSON tag catalog, ISA-18.2 alarms, two-tier ingest, RFC 5424/CEF SIEM, `SboGate`, `PlcWatchdog`, `ShiftLogbook`, IEC 62443 RBAC/Break-Glass `CredentialStore`, and lease-fenced `HaController` + `FencingGuard` |
| `scadar-store` | `HistorianStore` and `AuditStore` traits, WAL-mode `SqliteStore`, Swinging Door Trending (SDT), bitemporal manual lab samples, and sealed `ComplianceReport` generator |
| `scadar-hmi` | SVG `data-tag`/`data-bind`/`data-faceplate` binding validator and 13-byte binary WebSocket delta codec |

## Quick Start

Requires Rust 1.95 or newer. Add `scadar`:

```bash
cargo add scadar
```

Update a tag in the Current Value Table, run an ISA-18.2 alarm transition, and encode a 13-byte HMI delta:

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

Verify an offline WORM archive manifest with `scadar-verify`:

```bash
cargo run --bin scadar-verify -- path/to/archive-bundle.json
```

## Building from Source

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --all-targets
cargo test --workspace --doc
```

## License

Apache-2.0. See [LICENSE](LICENSE).
