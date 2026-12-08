# AGENTS.md

Workspace rules for `scadar` — pure-Rust SCADA runtime, cryptographic WORM audit chain, SQLite historian, and browser-first HMI workspace.

## Architectural Invariants

- **Zero `unsafe`**: `unsafe_code = "forbid"` across the entire workspace.
- **Strict lint policy**: `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, and `unreachable` are `"deny"`; `missing_docs` is `"warn"`. Return typed errors everywhere.
- **Wiring-only module roots**: `lib.rs` and `mod.rs` files contain only module declarations and `pub use` re-exports — never implementations, structs, or tests.
- **WORM isolation (`scadar-worm`)**: `scadar-worm` has zero SQLite and zero Arrow dependencies. `scadar-verify` imports only `scadar-worm` and `serde_json` for lightweight offline archive verification.
- **Deterministic SCADA core (`scadar-core`)**: Current Value Table (`Cvt`) stores VTQ (`Value`, `Timestamp`, `Quality`) samples deterministically; tag catalogs require explicit `schema_version = 1`; alarm transitions follow ISA-18.2; ingest separates bounded telemetry and critical tiers.
- **Tier-1 storage (`scadar-store`)**: `HistorianStore` and `AuditStore` traits decouple runtime callers from storage backends. `SqliteStore` provides embedded WAL-mode persistence alongside Swinging Door Trending (SDT) compression.
- **Browser-first HMI (`scadar-hmi`)**: Validate SVG `data-tag`, `data-bind`, and `data-faceplate` attributes against `TagCatalogConfig` and encode live updates into fixed 13-byte binary WebSocket deltas (`tag_u32 + val_f64 + quality_u8`).

## Public Repo Hygiene

- Never put internal plans, research notes, strategic direction, or dev logs in `README.md`, `docs/`, code comments, or commits. Keep them in gitignored `research/`, `plans/`, or `devlog/`.
- Never commit `.cargo/config.toml`, machine-local paths, or a `Cargo.lock` generated with local `[patch.crates-io]` overrides.

## Build & Test

- Copy `.cargo/config.toml.example` to `.cargo/config.toml` if patching local sibling crates.
- Check before committing:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo doc --workspace --no-deps` (with `RUSTDOCFLAGS="-D warnings"`)
  - `cargo nextest run --workspace --all-targets`
  - `cargo test --workspace --doc`
