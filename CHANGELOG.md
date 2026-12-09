# Changelog

All notable changes to `scadar` are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`scadar` uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `scadar-core`: add `TwoTierIngestPolicy::claim_batch`, `commit_batch`, and `requeue_batch` (at most `MAX_CLAIM_BATCH` items per claim), keeping FIFO order across a partly delivered batch. Commit the delivered prefix before requeuing the rest.
- `scadar-core`: add `CriticalSpill::peek_front_n` (default returns the front item only) and `CoreError::IngestClaimOutOfOrder`. Override `peek_front_n` in custom spills so batch claims read past the spill front.
- `scadar-store`: add `FileSpill::peek_front_n`, which reads several spilled items in one call. No action needed.
- `scadar-store`: add `IngestPipeline::from_parts` and `into_parts`, which compose and split an `IngestQueue` and an `IngestSink`. Split the pipeline when storage writes run on their own thread.
- `scadar-store`: add `IngestQueue` and `Batch`, the spill-durable producer side of ingest that performs no storage I/O. Share it as `Arc<Mutex<IngestQueue<_>>>` and hold the lock only for one call.
- `scadar-store`: add `IngestSink` and `DeliveryReport` that write a claimed `Batch` into historian and audit stores and report the settled prefix. Run `deliver` on a storage thread, then `ack_batch` the settled prefix and `requeue_batch` the rest.
- `scadar-store`: add `recover_audit_head` that returns the audit chain head across stored and spilled records. Call it at startup before appending audit records.
- `scadar-core`: add `Serialize` and `Deserialize` to `AggregatorConfig` and `TimeSyncConfig`; missing fields take defaults and unknown fields are refused. Load them from YAML or JSON directly.
- `scadar-core`: add `BurstConfig` and `FailureBurstDetector::from_config`. Build the detector from a configured `BurstConfig`.
- `scadar-core`: `AuthConfig` fields take defaults when absent, so a partial config parses. Set only the fields you change.
- `scadar-server`: add the `ServerConfig` YAML schema (node, drivers, alarms, storage, audit, HA, auth, SBO, security, SIEM) with `load`, which resolves the tag catalog relative to the config file and reports every cross-validation error with its config path. Call `load` at startup and print `ServerError::Validation` as is.
- `scadar-server`: add `SecretSource` (`env:VAR` or `file:PATH`) that resolves to a zeroizing string and refuses secret files wider than mode 0600 on unix. Reference signing seeds and epochs by source instead of inline values.
- `scadar`: add the `scadar` binary with `check-config <path>`, `print-default-config`, and `print-default-catalog`; `run` is not yet available and exits 2. Run `check-config` before deploying a config.
- `scadar-core`: add optional per-tag `historian` settings (`HistorianSettings` with `sdt_deviation` and `max_interval_ms`) to the tag catalog; catalogs without it still load. Set `sdt_deviation` only on telemetry tags, since compliance and SOE tags are stored raw and are rejected.
- `scadar-store`: add `HistorianWriter::from_catalog` that registers one SDT compressor per telemetry tag from catalog settings. Build the writer from the catalog instead of registering compressors by hand.
- `scadar-store`: add `SdtDefaults` with validated catalog-wide deviation and heartbeat used when a tag sets no `historian` override. Pass it to `HistorianWriter::from_catalog`.
- `scadar-sim`: add `--scenario` with `wastewater` (default), `pump-station`, `feeder`, and `tank-farm` processes, each with seeded noise and a documented holding, input, coil, and discrete register map. Run `scadar-sim --scenario <name> --print-map` to see the map and `--seed` to repeat a run.
- `scadar-sim`: honour FC05, FC06, FC15, and FC16 as scenario commands (pump start and stop, breaker open and close, valve open percent, setpoints). Read the status back after a write.
- `scadar-sim`: add `--fence-register <addr>` so an FC16 or FC06 write that includes the fence register must carry a term at least as high as the highest seen; lower terms get exception 0x04 and are counted. Write a rising term with every command batch.
- `scadar-sim`: add an event sequence number in input registers 900 and 901 (high word first) that increments on every discrete state change. Compare it before and after a test to prove no event was lost.
- `scadar-sim`: add `--control <addr:port>`, a plain-text line port with `pause <ms>`, `rst`, `freeze`, `thaw`, `step <register> <value>`, and `stats`; unknown commands answer `ERR`. Use it to inject faults in soak tests.
- `scadar-sim`: move the simulator into the `scadar::sim` library module (`SimCore`, `SimServer`, `Scenario`). Embed it to run the simulator in tests without a subprocess.
- `scadar-server`: add the `FieldDriver` trait, `PointReading`, `WriteCommand`, `WriteAck`, and `build_driver`, which builds a Modbus TCP or simulator driver from a `DriverSpec` and the tag catalog. Build drivers with `build_driver` after `load`.
- `scadar-server`: add `PollPlan`, which coalesces points per area into reads of at most 125 registers or 2000 bits, merges gaps up to 8, decodes u16, i16, u32, i32, and f32 in big or little word order, and applies scale and offset. Int and bool tags need scale 1 and offset 0; f32 points need float tags.
- `scadar-server`: add `ModbusTcpDriver`, a blocking Modbus TCP master that checks transaction id, unit id, and function, reports exceptions as `DriverError::Exception`, writes with FC05, FC06, or FC16, and reconnects with backoff from `poll_ms` doubling to 30 s. Set `timeout_ms` to the device response time.
- `scadar-server`: with `fence_register` set, every write first writes the u64 fencing term as four holding registers (most significant word first) in one FC16, and a write without a term is refused; config validation now reserves `fence_register` to `fence_register + 3`. Keep those four registers free on the PLC and reject lower terms there.
- `scadar-server`: add `SimDriver`, an in-process driver over a register image with scripted value changes, injected poll faults, and fencing-term checks. Use it for engine and host tests without sockets.
- `scadar-server`: add `DriverRunner`, one poll thread per driver that emits `DriverEvent` (`Readings`, `CommLost` with BadCommFailure points, `CommRestored`, `WriteResult`) on a bounded channel, applies queued writes between polls, and tracks the last good poll for `watchdog_expired`. Drop the event receiver or call `join` to stop it.
- `scadar-server`: add `Clock`, `SystemClock`, and `VirtualClock`. Pass `VirtualClock` to `DriverRunner::spawn` for deterministic tests.
- `scadar-server`: add `Engine`, a deterministic runtime whose `step(now_ms, inputs)` turns driver readings, comm loss and restore, write results, operator commands, HA peer leases, auth outcomes, clock samples, certificates, and storage conditions into CVT deltas, historian samples, sealed audit records, SIEM events, conditions, annunciations, and gated driver writes. Build it with `Engine::new(&loaded, AuditSetup { signer, epoch, head })` and submit each step's `ingest` before dispatching its `driver_writes`.
- `scadar-server`: mark every tag of a driver `BadCommFailure` on `EngineInput::CommLost`, seal a `comm.lost` record, and raise `SCADA_COMM_LOSS`; `EngineInput::Tick` marks samples past `max_age_ms` stale. Send `Tick` on a fixed cadence.
- `scadar-server`: evaluate configured `alarms` with deadband through the ISA-18.2 alarm manager and seal every outcome, acknowledge, and shelve as an `alarm.*` audit record. Route alarm actions through `OperatorAction::Ack`, `Shelve`, and `Unshelve`.
- `scadar-server`: route control writes through SBO and `WriteAuthorizer`, seal the grant before its `DriverWrite` (which carries `grant_sequence` and `fencing_term`), seal each write result, and raise `SCADA_READBACK_MISMATCH` when the read-back value does not match in time. Report driver outcomes as `EngineInput::WriteResult`.
- `scadar-server`: refuse every control action in shadow mode with `EngineError::ShadowMode`, sealed as `control.refused` and reported as a `WriteDenied` SIEM event. Expect refusals in `OperatorReply::result`.
- `scadar-server`: rate-limit security events (auth failures and bursts, comm loss, time sync, clock steps, certificate expiry, write denials) through `SecurityAggregator` and seal each forwarded event. Format `Outputs::siem` with `format_rfc5424` or `format_cef`.
- `scadar-worm`: add `ChainHead` and `seal_record` to seal records one at a time from a stored head without holding the chain in memory, and `WormError::SequenceExhausted`. Resume with `ChainHead::after` from `recover_audit_head`.
- `scadar-core`: add `AlarmLimits` (hi, lo, deadband) with `in_alarm_region`. Pass its result to `AlarmManager::evaluate`.
- `scadar-core`: add `ReadbackMonitor` and `ReadbackOutcome` to confirm a written value within a tolerance or report a mismatch at the deadline, with `CoreError::InvalidReadbackTolerance` and `InvalidReadbackTimeout`. Arm it after a successful write and call `tick` regularly.
- `scadar-core`: add `TimeSyncTransition::to_security_event` and `TimeSyncState::as_str`. Forward time sync transitions to the SIEM with it.

### Changed

- `scadar-core`: `TagDefinition` gains `historian` and `TagDefinition` and `TagCatalogConfig` no longer implement `Eq` because they now hold `f64`. Add `historian: None` to struct literals and compare with `PartialEq` only.
- `scadar-server`: drivers convert register values with `fieldr-modbus` 0.3, and Modbus exception codes outside the named set are reported as `DriverError::Exception` instead of `DriverError::Codec`. Match on `DriverError::Exception` for every device exception.

## [0.4.0] - 2026-12-09

### Added

- `scadar-core`: add ten `SecurityEventKind` variants (`AuthFailureBurst`, `BreakGlassUse`, `WriteDenied`, `ConfigChange`, `NewModbusPeer`, `UnexpectedFunctionCode`, `ClockStep`, `TimeSyncDegraded`, `CertExpiry`, `AuditChainFailure`) with `default_severity`, `is_unsuppressible`, and `event_type`. Match new variants when handling `SecurityEventKind`.
- `scadar-core`: add `SecurityAggregator` that rate-limits security events per kind, actor, and peer with suppression summaries, and never suppresses break-glass, clock step, or audit chain failures. Route SIEM events through `SecurityAggregator::offer` and call `flush` on shutdown.
- `scadar-core`: add `FailureBurstDetector` that raises a warning at 5 failures and an error at 20 within 60 s per actor. Call `record_failure` on each failed login and `record_success` on success.
- `scadar-core`: add `TimeSyncMonitor` with hysteresis, `SCADA_TIME_DEGRADED` and `SCADA_TIME_UNSYNCED` conditions, clock step detection, and a `TimeSyncConfig::ptp` preset. Feed it `TimeSample` values and call `tick` regularly to catch stale samples.
- `scadar-core`: add `CertWatcher` that reports certificate expiry at 90, 60, 30, and 0 days once per tier and a cleared event after renewal. Pass `CertEntry` values parsed by the caller to `evaluate`.
- `scadar-core`: add `TwoTierIngestPolicy::claim_next`, `commit_claim`, and `requeue_claim` so a spilled critical item is acknowledged only after delivery. Settle every `Claim` before claiming the next one.
- `scadar-store`: add `FileSpill`, a checksummed append-only critical spill file with torn-tail recovery (`SpillConfig`, `SyncPolicy`, `SpillStats`). Pass it to `TwoTierIngestPolicy::with_spill` and set `max_bytes` to the disk budget.
- `scadar-store`: add `IngestPipeline` that delivers `IngestItem` samples and sealed audit records at least once, with idempotent audit replay checked by `record_hash`. Call `pump` in the ingest loop and annunciate `PumpReport::condition_change`.
- `scadar-store`: add `AuditStore::audit_by_sequence` as a required method. Implement it in custom `AuditStore` backends.

### Fixed

- `scadar-shadow`: count and log CVT, historian, and store write failures during ingest instead of dropping them, and report the count as `ingest_errors` in the CVT JSON. Alert on a non-zero `ingest_errors`.

## [0.3.0] - 2026-12-09

### Added

- `scadar-core`: add per-tag `class` (`telemetry`, `compliance`, `soe`) in the tag catalog, default `telemetry`, with `TagClass` and `TagCatalogConfig::class_map`. Set `compliance` or `soe` on tags that must be stored raw and never dropped.
- `scadar-core`: add `CriticalSpill` and `NoSpill` so critical ingest overflows to a spill instead of being rejected. Pass a durable spill to `TwoTierIngestPolicy::with_spill`.
- `scadar-core`: add `DegradedMonitor` and edge-triggered `SCADA_STORAGE_DEGRADED` `SystemCondition` (raise at 10% critical backlog, clear below 5%). Poll `take_condition_change` and annunciate it.
- `scadar-store`: add `HistorianWriter` that SDT-compresses only telemetry tags and stores compliance and SOE tags raw. Route every historian write through `HistorianWriter::process`.
- `scadar-core`: hash passwords and break-glass tokens with Argon2id by default (`PasswordHasherPolicy`, `CredentialRecord` PHC strings) and rehash legacy PBKDF2 or below-policy credentials on the next successful login. Persist the store after `authenticate_with_outcome` reports `rehashed`.
- `scadar-core`: add FIPS mode `PasswordHasherPolicy::fips_pbkdf2` (PBKDF2-HMAC-SHA256, at least 600000 iterations); the algorithm is FIPS-approved, the implementation is not a validated module. Set `AuthConfig::hasher` to it where policy requires an approved algorithm.

### Changed

- `scadar-core`: `TwoTierIngestPolicy` coalesces telemetry to the latest value per tag, evicts the oldest tag at capacity, and `pop_next` returns `CoreResult`. Replace `push` with `push_critical` and `push_telemetry`. A refused `push_critical` returns the item in `CriticalRejected`; retry or escalate it.
- `scadar-core`: `CoreError::CriticalQueueFull` and `IngestStats::critical_rejected` are removed. Handle `CriticalRejected` (cause `CoreError::CriticalSpillFailed`) when a critical push cannot be stored.
- `scadar-core`: `UserRecord` and `BreakGlassToken` store a `credential: CredentialRecord` instead of `salt`, hash, and `iterations`; stores written by 0.2.0 still load. Salts longer than 48 bytes return `CoreError::PasswordSaltTooLong`. Pass salts of 16 to 48 bytes.

## [0.2.0] - 2026-12-09

### Added

- `release`: attach an offline vendored source archive, its lockfile, and SHA256SUMS to each GitHub Release, built and tested offline first. Build it with `cargo build --offline --locked --release`.
- `scadar-hmi`: add deterministic delta fan-out (`DeltaFanout`) with per-tick change detection, one shared encoded frame per distinct viewport, and lossless merge for slow clients. Call `tick` every 250 to 500 ms and `take` per client.
- `scadar-core`: add per-tag `WritePolicy` (`single`, `sbo`, `sbo_four_eyes`) as `write_policy` in the tag catalog, default `sbo`. Set `sbo_four_eyes` on tags that need a second approver.
- `scadar-core`: add `WriteAuthorizer` that gates control writes on remote mode, PLC quality, HA leadership, fencing term, RBAC, and write policy (`WriteContext`, `HaView`, `WriteGrant`). Route every PLC write through `WriteAuthorizer::authorize` and stamp `WriteGrant::fencing_term`.
- `scadar-core`: add `SboGate::select_with_policy` (`SboSelect`), `SboAction::DirectWrite` audit events, and `FencingGuard::check_write`. Use `select_with_policy` to apply per-tag four-eyes.
- `scadar-core`: add `RuntimeTotalizer` run-hour and start counter with quality-gated hold, persistable `RuntimeState`, and `RuntimeSnapshot::delta_since`. Call `resume` after restoring state so downtime is excluded.
- `scadar-core`: add `AlarmManager` with shelve and out-of-service banner (`BypassBanner`), flood detection (`FloodDetector`, `FloodReport`), visible designed and flood-only suppression (`SuppressionGroup`, `FloodSuppression`), and quality alarms (`QualityAlarmKind`). Call `AlarmManager::tick` regularly to expire bypasses and release suppressed alarms.
- `scadar-core`: add `AlarmPriority`, `OosKind`, `AlarmPolicy` duration limits, and `Cvt::mark_stale` with optional per-tag `max_age_ms` in the tag catalog. Set `max_age_ms` on tags that must go stale.
- `scadar-hmi`, `scadar`: add ISA-101 SVG mimic composer (`compose_isa101_mimic`), `symblr` sprite sheet builder (`build_sprite_sheet`), live P&ID mimic rendering, and `POST /api/lab` endpoint in `scadar-shadow`.
- `scadar-core`, `scadar`: add lease-fenced Active-Standby HA state machine (`HaController`, `FencingGuard`, `FencingToken`) and automated `scadar-fat` FAT/SAT acceptance CLI and report suite (`run_fat_suite`, `FatReport`).
- `scadar-core`: add role-based access control (`Role`, `Permission`) modelled on IEC 62443-4-2 requirements, PBKDF2-HMAC-SHA256 `CredentialStore`, break-glass emergency override, and idle `AuthSession` downgrade.
- `scadar-core`: add Select-Before-Operate control gate (`SboGate`), PLC heartbeat watchdog (`PlcWatchdog`), and shift handover logbook (`ShiftLogbook`).
- `scadar-core`: add RFC 5424 Syslog and CEF security event formatters (`SecurityEvent`, `SecuritySeverity`, `SecurityEventKind`, `format_rfc5424`, `format_cef`) and `TagCatalogConfig::to_yaml_string`.
- `scadar-store`: add bitemporal manual lab sample storage (`LabSample`, `LabSampleQuery`, `SqliteStore::record_lab_sample`, `SqliteStore::query_lab_samples`) and sealed effluent compliance report generation (`EffluentStandard`, `ComplianceReport`, `SealedComplianceReport`).
- `scadar`: add `scadar-sim` Modbus TCP virtual PLC simulator, `scadar-migrate` OpenSCADA CSV/SQLite to `schema_version = 1` YAML importer, `scadar-shadow` read-only shadow historian and ES2022 Canvas 2D web UI, and end-to-end integration tests.

### Changed

- `scadar-core`: SBO TTL is capped at `MAX_SBO_TTL_MS` (5000 ms) and `CoreError::InvalidSboTtl` gains `max_ms`. Keep `SboConfig::ttl_ms` in `1..=5000`.
- `scadar-core`: `TagDefinition` gains `write_policy`. Add `write_policy: WritePolicy::default()` to struct literals.
- `scadar-core`: shelve and out-of-service now require a bounded duration. Use `AlarmMachine::shelve` and `AlarmMachine::remove_from_service`; `apply(AlarmEvent::Shelve)` and `apply(AlarmEvent::RemoveFromService)` return `CoreError::DurationRequired`.
- `scadar-core`: `AlarmMachine::apply` rejects timestamps older than the last transition with `CoreError::NonMonotonicTimestamp`. Pass monotonic times.
- `scadar-core`: `Quality::Bad` renamed `Quality::BadCommFailure`, JSON alias `"Bad"` kept. Update Rust callers.
- `scadar-core`, `scadar-hmi`: new quality wire codes 5 (`BadSensorFailure`) and 6 (`Stale`) now appear in 13-byte deltas. Update HMI clients before upgrading the server.
- `scadar-core`: bad, stale, and config-error samples no longer raise or clear process alarms; they hold the condition and raise a quality alarm. Handle `AlarmOutcome::QualityAlarm`.
- `scadar-worm`: records and manifests carry Ed25519 signatures and the HA epoch (format v2), and the key trust store is anchored to a pinned root that signs every admission, rotation, and revocation. Re-seal archives; v1 manifests are refused.
- `scadar-verify`: requires `--trust-root <hex>` with the raw Ed25519 root public key. Pass the site root key on every run.
- `scadar-store`: `worm_audit` stores `epoch`, `sig_alg`, and `signature`, and `ComplianceReport::seal` takes a `WormSigner`. Open v1 databases with the previous release and re-seal them; v1 databases are refused.
- `scadar-shadow`: signs audit records with the seed in `SCADAR_SIGNING_SEED_HEX` and the epoch in `SCADAR_EPOCH` (default 1). Set `SCADAR_SIGNING_SEED_HEX` before starting; the binary refuses to start without it.

## [0.1.0] - 2026-12-08

### Added

- `scadar-worm`: add zero-SQLite SHA-256 WORM hash chain, Merkle root builder, `KeyTrustStore` with TPM-replacement continuity records, and archive manifest verifier.
- `scadar-core`: add deterministic VTQ Current Value Table (`Cvt`), versioned YAML/JSON `TagCatalogConfig` (`schema_version = 1`), ISA-18.2 alarm state machine, and two-tier bounded ingest policy.
- `scadar-store`: add `HistorianStore` and `AuditStore` traits, bundled `SqliteStore` backend, and Swinging Door Trending (SDT) compressor.
- `scadar-hmi`: add SVG `data-tag`/`data-bind`/`data-faceplate` binding validator and 13-byte binary WebSocket delta codec.
- `scadar`: add facade crate re-exports and standalone `scadar-verify` offline archive verifier binary.

[Unreleased]: https://github.com/ml-rust/scadar/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/ml-rust/scadar/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ml-rust/scadar/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ml-rust/scadar/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ml-rust/scadar/releases/tag/v0.1.0
