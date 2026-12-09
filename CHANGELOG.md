# Changelog

All notable changes to `scadar` are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`scadar` uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `release`: attach an offline vendored source archive, its lockfile, and SHA256SUMS to each GitHub Release, built and tested offline first. Build it with `cargo build --offline --locked --release`.
- `scadar-hmi`: add deterministic delta fan-out (`DeltaFanout`) with per-tick change detection, one shared encoded frame per distinct viewport, and lossless merge for slow clients. Call `tick` every 250 to 500 ms and `take` per client.
- `scadar-hmi`, `scadar`: add ISA-101 SVG mimic composer (`compose_isa101_mimic`), `symblr` sprite sheet builder (`build_sprite_sheet`), live P&ID mimic rendering, and `POST /api/lab` endpoint in `scadar-shadow`.
- `scadar-core`, `scadar`: add lease-fenced Active-Standby HA state machine (`HaController`, `FencingGuard`, `FencingToken`) and automated `scadar-fat` FAT/SAT acceptance CLI and report suite (`run_fat_suite`, `FatReport`).
- `scadar-core`: add IEC 62443-4-2 RBAC (`Role`, `Permission`), PBKDF2-HMAC-SHA256 `CredentialStore`, break-glass emergency override, and idle `AuthSession` downgrade.
- `scadar-core`: add Select-Before-Operate control gate (`SboGate`), PLC heartbeat watchdog (`PlcWatchdog`), and shift handover logbook (`ShiftLogbook`).
- `scadar-core`: add RFC 5424 Syslog and CEF security event formatters (`SecurityEvent`, `SecuritySeverity`, `SecurityEventKind`, `format_rfc5424`, `format_cef`) and `TagCatalogConfig::to_yaml_string`.
- `scadar-store`: add bitemporal manual lab sample storage (`LabSample`, `LabSampleQuery`, `SqliteStore::record_lab_sample`, `SqliteStore::query_lab_samples`) and sealed effluent compliance report generation (`EffluentStandard`, `ComplianceReport`, `SealedComplianceReport`).
- `scadar`: add `scadar-sim` Modbus TCP virtual PLC simulator, `scadar-migrate` OpenSCADA CSV/SQLite to `schema_version = 1` YAML importer, `scadar-shadow` read-only shadow historian and ES2022 Canvas 2D web UI, and Phase 0 end-to-end integration tests.

## [0.1.0] - 2026-12-08

### Added

- `scadar-worm`: add zero-SQLite SHA-256 WORM hash chain, Merkle root builder, `KeyTrustStore` with TPM-replacement continuity records, and archive manifest verifier.
- `scadar-core`: add deterministic VTQ Current Value Table (`Cvt`), versioned YAML/JSON `TagCatalogConfig` (`schema_version = 1`), ISA-18.2 alarm state machine, and two-tier bounded ingest policy.
- `scadar-store`: add `HistorianStore` and `AuditStore` traits, bundled `SqliteStore` backend, and Swinging Door Trending (SDT) compressor.
- `scadar-hmi`: add SVG `data-tag`/`data-bind`/`data-faceplate` binding validator and 13-byte binary WebSocket delta codec.
- `scadar`: add facade crate re-exports and standalone `scadar-verify` offline archive verifier binary.

[Unreleased]: https://github.com/ml-rust/scadar/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ml-rust/scadar/releases/tag/v0.1.0
