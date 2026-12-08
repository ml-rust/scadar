# Changelog

All notable changes to `scadar` are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`scadar` uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-08

### Added

- `scadar-worm`: add zero-SQLite SHA-256 WORM hash chain, Merkle root builder, `KeyTrustStore` with TPM-replacement continuity records, and archive manifest verifier.
- `scadar-core`: add deterministic VTQ Current Value Table (`Cvt`), versioned YAML/JSON `TagCatalogConfig` (`schema_version = 1`), ISA-18.2 alarm state machine, and two-tier bounded ingest policy.
- `scadar-store`: add `HistorianStore` and `AuditStore` traits, bundled `SqliteStore` backend, and Swinging Door Trending (SDT) compressor.
- `scadar-hmi`: add SVG `data-tag`/`data-bind`/`data-faceplate` binding validator and 13-byte binary WebSocket delta codec.
- `scadar`: add facade crate re-exports and standalone `scadar-verify` offline archive verifier binary.

[Unreleased]: https://github.com/ml-rust/scadar/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ml-rust/scadar/releases/tag/v0.1.0
