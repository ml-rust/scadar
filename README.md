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
  <a href="#workspace-crates"><strong>Crates</strong></a>
  ·
  <a href="#quick-start"><strong>Quick Start</strong></a>
  ·
  <a href="#building-from-source"><strong>Build</strong></a>
  ·
  <a href="LICENSE"><strong>License</strong></a>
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

`scadar` is a pure-Rust (`#![forbid(unsafe_code)]`) open-source SCADA and industrial automation workspace for supervisory control, ISA-18.2 alarm management, IEC 62443-aligned cryptographic WORM audit trails, embedded time-series historian storage, and browser-first ISA-101 HMI telemetry.

- **Isolated cryptographic WORM verification**: `scadar-worm` has zero SQLite and zero Arrow dependencies. The `scadar-verify` binary verifies offline archives using only `scadar-worm` and `serde_json`.
- **Deterministic SCADA core**: `scadar-core` maintains a VTQ (`Value`, `Timestamp`, `Quality`) Current Value Table, enforces `schema_version = 1` tag catalogs in YAML or JSON, implements ISA-18.2 alarm state transitions, and isolates bounded telemetry and critical ingest tiers.
- **Embedded Tier-1 historian**: `scadar-store` defines `HistorianStore` and `AuditStore` traits, ships an embedded WAL-mode `SqliteStore`, and compresses analog streams with Swinging Door Trending (SDT).
- **Browser-first HMI contract**: `scadar-hmi` checks SVG `data-tag`, `data-bind`, and `data-faceplate` bindings against the tag catalog and encodes live updates into 13-byte binary WebSocket deltas (`tag_u32 + val_f64 + quality_u8`).

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `scadar` | Facade crate re-exporting workspace crates (`default = ["hmi"]`) and the `scadar-verify` offline archive verifier binary |
| `scadar-worm` | Zero-SQLite SHA-256 hash chain, Merkle root builder, `KeyTrustStore` with TPM-replacement continuity records, and manifest verifier |
| `scadar-core` | VTQ Current Value Table (`Cvt`), versioned YAML/JSON tag catalog (`schema_version = 1`), ISA-18.2 alarm state machine, and two-tier bounded ingest policy |
| `scadar-store` | `HistorianStore` and `AuditStore` traits, embedded `SqliteStore`, and Swinging Door Trending (SDT) compressor |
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
